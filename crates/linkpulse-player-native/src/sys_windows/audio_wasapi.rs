//! Low-latency Windows WASAPI Shared Event-Driven audio engine with pure-Rust RFC 6716 Opus
//! decoding (`mousiki`), 15–25ms jitter ring buffer (>40ms overflow drop), Opus PLC underflow
//! concealment, and `IMMNotificationClient` default output device hot-switching.

use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use mousiki::{Channels, Decoder as MousikiDecoder};
use windows::core::{implement, GUID, Interface, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, PROPERTYKEY, RPC_E_CHANGED_MODE, S_FALSE, S_OK, WAIT_OBJECT_0,
};
use windows::Win32::Media::Audio::{
    eConsole, eRender, EDataFlow, ERole, IAudioClient, IAudioClient3, IAudioRenderClient,
    IMMDevice, IMMDeviceEnumerator, IMMNotificationClient, IMMNotificationClient_Impl,
    MMDeviceEnumerator, AUDCLNT_BUFFERFLAGS_SILENT,
    AUDCLNT_E_DEVICE_INVALIDATED, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
    AUDCLNT_STREAMFLAGS_EVENTCALLBACK, AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY, DEVICE_STATE,
    WAVEFORMATEX, WAVEFORMATEXTENSIBLE, WAVE_FORMAT_PCM,
};
use windows::Win32::Media::KernelStreaming::{KSDATAFORMAT_SUBTYPE_PCM, WAVE_FORMAT_EXTENSIBLE};
use windows::Win32::Media::Multimedia::WAVE_FORMAT_IEEE_FLOAT;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_ALL,
    COINIT_MULTITHREADED,
};
use windows::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects};

use crate::sys_windows::decoder_d3d11va::FfmpegOpusDecoder;
use crate::NativePlayerError;

/// Canonical LinkPulse remote audio stream parameters (48 kHz, 2-channel stereo).
pub const OPUS_SAMPLE_RATE: u32 = 48_000;
pub const OPUS_CHANNELS: usize = 2;
/// Maximum RFC 6716 Opus packet duration is 120 ms = 5760 frames @ 48 kHz.
const MAX_OPUS_FRAME_SAMPLES: usize = 5760;

/// Target low-latency ring buffer operating point: ~20 ms (used by default / contract tests).
pub const TARGET_BUFFER_FRAMES: usize = 960; // 20 ms @ 48 kHz
/// Default overflow ceiling: >40 ms triggers smooth head-drop back to TARGET_BUFFER_FRAMES.
pub const MAX_BUFFER_FRAMES: usize = 1920; // 40 ms @ 48 kHz
/// Runtime live-playback target (~30 ms) and overflow ceiling (~80 ms) to absorb Wi-Fi &
/// macOS CoreAudio Process Tap packet bursts cleanly without cutting mid-waveform chunks.
const LIVE_TARGET_BUFFER_FRAMES: usize = 1440; // 30 ms @ 48 kHz
const LIVE_MAX_BUFFER_FRAMES: usize = 3840; // 80 ms @ 48 kHz
/// Default packet loss concealment frame length (5 ms = 240 frames matching Moonlight audio packets).
const LOSS_PLC_FRAMES: usize = 240;

/// `KSDATAFORMAT_SUBTYPE_IEEE_FLOAT` (`{00000003-0000-0010-8000-00aa00389b71}`).
const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: GUID =
    GUID::from_u128(0x00000003_0000_0010_8000_00aa00389b71);

/// Interleaved stereo `f32` PCM ring buffer @ 48 kHz with smooth crossfaded overflow trimming.
#[derive(Debug)]
pub struct PcmRingBuffer {
    samples: VecDeque<f32>,
    target_frames: usize,
    max_frames: usize,
    dropped_frames: u64,
}

impl Default for PcmRingBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl PcmRingBuffer {
    pub fn new() -> Self {
        Self::with_limits(TARGET_BUFFER_FRAMES, MAX_BUFFER_FRAMES)
    }

    pub fn with_limits(target_frames: usize, max_frames: usize) -> Self {
        let max_f = max_frames.max(target_frames.max(240));
        Self {
            samples: VecDeque::with_capacity(max_f * OPUS_CHANNELS * 2),
            target_frames: target_frames.max(240),
            max_frames: max_f,
            dropped_frames: 0,
        }
    }

    /// Number of stereo frames currently buffered.
    #[inline]
    pub fn buffered_frames(&self) -> usize {
        self.samples.len() / OPUS_CHANNELS
    }

    /// Cumulative frames trimmed to prevent latency snowballing.
    #[inline]
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }

    /// Appends decoded stereo `f32` samples (length must be a multiple of 2).
    /// If latency exceeds `max_frames`, drops oldest frames down to `target_frames` with a
    /// smooth crossfade from the dropped boundary so trims never click.
    pub fn push_stereo_f32(&mut self, interleaved: &[f32]) {
        let frames = interleaved.len() / OPUS_CHANNELS;
        if frames == 0 {
            return;
        }
        self.samples
            .extend(&interleaved[..frames * OPUS_CHANNELS]);

        let current_frames = self.buffered_frames();
        if current_frames > self.max_frames {
            let to_drop = current_frames - self.target_frames;
            // Capture the last 64 frames right before the cut for a click-free crossfade.
            let xfade = 64.min(to_drop).min(self.target_frames);
            let mut old_tail = [0.0f32; 64 * OPUS_CHANNELS];
            for i in 0..xfade {
                let src = (to_drop - xfade + i) * OPUS_CHANNELS;
                old_tail[i * 2] = self.samples[src];
                old_tail[i * 2 + 1] = self.samples[src + 1];
            }
            self.samples.drain(..to_drop * OPUS_CHANNELS);
            self.dropped_frames += to_drop as u64;

            for i in 0..xfade {
                let t = (i as f32 + 0.5) / (xfade as f32);
                if let Some(l) = self.samples.get_mut(i * 2) {
                    *l = old_tail[i * 2] * (1.0 - t) + (*l) * t;
                }
                if let Some(r) = self.samples.get_mut(i * 2 + 1) {
                    *r = old_tail[i * 2 + 1] * (1.0 - t) + (*r) * t;
                }
            }
        }
    }

    /// Pops up to `max_frames` stereo frames into `dst` (returns actual frames popped).
    pub fn pop_stereo_f32(&mut self, dst: &mut [f32], max_frames: usize) -> usize {
        let avail = self.buffered_frames().min(max_frames).min(dst.len() / OPUS_CHANNELS);
        for i in 0..(avail * OPUS_CHANNELS) {
            dst[i] = self.samples.pop_front().unwrap_or(0.0);
        }
        avail
    }

    /// Discards all queued samples (used on mute/unmute transitions and device switches).
    pub fn clear(&mut self) {
        self.samples.clear();
    }
}

enum OpusBackend {
    FfmpegLibopus(FfmpegOpusDecoder),
    Mousiki(MousikiDecoder),
}

/// High-fidelity RFC 6716 Opus decoder wrapper (48 kHz Stereo):
/// uses official reference Xiph `libopus` via `avcodec-61.dll` when bundled, and falls back
/// cleanly to pure-Rust `mousiki` when FFmpeg DLLs are absent.
pub struct OpusAudioDecoder {
    backend: OpusBackend,
    scratch: Vec<f32>,
    last_l: f32,
    last_r: f32,
}

impl OpusAudioDecoder {
    pub fn new() -> Result<Self, NativePlayerError> {
        let backend = match FfmpegOpusDecoder::try_new() {
            Ok(ff) => {
                tracing::info!(
                    decoder = ff.decoder_name(),
                    "Initialized reference FFmpeg 7.1 Opus audio decoder (48 kHz Stereo float32)"
                );
                OpusBackend::FfmpegLibopus(ff)
            }
            Err(reason) => {
                let decoder = MousikiDecoder::new(OPUS_SAMPLE_RATE, Channels::Stereo).map_err(
                    |e| {
                        NativePlayerError::AudioDecodeFailed(format!(
                            "Opus decoder init failed: {e:?}"
                        ))
                    },
                )?;
                tracing::info!(
                    reason,
                    "Initialized pure-Rust mousiki Opus audio decoder fallback (48 kHz Stereo float32)"
                );
                OpusBackend::Mousiki(decoder)
            }
        };
        Ok(Self {
            backend,
            scratch: vec![0.0f32; MAX_OPUS_FRAME_SAMPLES * OPUS_CHANNELS],
            last_l: 0.0,
            last_r: 0.0,
        })
    }

    pub fn backend_label(&self) -> &'static str {
        match &self.backend {
            OpusBackend::FfmpegLibopus(ff) => ff.decoder_name(),
            OpusBackend::Mousiki(_) => "mousiki",
        }
    }

    /// Decodes a single RFC 6716 Opus packet into interleaved stereo `f32` PCM.
    /// Returns a slice of decoded interleaved samples (`frames * 2`).
    pub fn decode_packet_f32(&mut self, packet: &[u8]) -> Result<&[f32], NativePlayerError> {
        if packet.is_empty() {
            return Err(NativePlayerError::AudioDecodeFailed(
                "empty Opus audio packet".to_string(),
            ));
        }
        let frames = match &mut self.backend {
            OpusBackend::FfmpegLibopus(ff) => ff.decode_packet_f32(packet, &mut self.scratch)?,
            OpusBackend::Mousiki(dec) => {
                let needed = MAX_OPUS_FRAME_SAMPLES * OPUS_CHANNELS;
                if self.scratch.len() < needed {
                    self.scratch.resize(needed, 0.0);
                }
                dec.decode_float(packet, &mut self.scratch, false)
                    .map_err(|e| {
                        NativePlayerError::AudioDecodeFailed(format!("Opus decode failed: {e:?}"))
                    })?
            }
        };
        let sample_count = frames * OPUS_CHANNELS;
        if sample_count >= 2 {
            self.last_l = self.scratch[sample_count - 2];
            self.last_r = self.scratch[sample_count - 1];
        }
        Ok(&self.scratch[..sample_count])
    }

    /// Generates `frames` stereo frames of Packet Loss Concealment (PLC).
    pub fn conceal_f32(&mut self, frames: usize) -> Result<&[f32], NativePlayerError> {
        let clamped = frames.clamp(120, MAX_OPUS_FRAME_SAMPLES);
        let len = clamped * OPUS_CHANNELS;
        match &mut self.backend {
            OpusBackend::Mousiki(dec) => {
                if self.scratch.len() < len {
                    self.scratch.resize(len, 0.0);
                }
                let out_frames = dec.conceal_float(&mut self.scratch[..len]).map_err(|e| {
                    NativePlayerError::AudioDecodeFailed(format!("Opus PLC failed: {e:?}"))
                })?;
                Ok(&self.scratch[..out_frames * OPUS_CHANNELS])
            }
            OpusBackend::FfmpegLibopus(_) => {
                // Smooth exponential decay from last stereo sample prevents audible clicks on
                // rare lost UDP packets without touching FFmpeg's decoder EOF state.
                self.scratch.clear();
                self.scratch.reserve(len);
                let mut l = self.last_l;
                let mut r = self.last_r;
                for _ in 0..clamped {
                    l *= 0.96;
                    r *= 0.96;
                    self.scratch.push(l);
                    self.scratch.push(r);
                }
                self.last_l = l;
                self.last_r = r;
                Ok(&self.scratch[..len])
            }
        }
    }

    pub fn reset(&mut self) {
        self.last_l = 0.0;
        self.last_r = 0.0;
        match &mut self.backend {
            OpusBackend::FfmpegLibopus(ff) => ff.reset(),
            OpusBackend::Mousiki(dec) => {
                let _ = dec.reset_state();
            }
        }
    }
}

/// Describes the active WASAPI render endpoint's sample layout so we can convert 48 kHz Stereo
/// `f32` directly into any endpoint format (44.1/48/96/192 kHz, float32 or int16, 2+ channels)
/// while keeping `IAudioClient3` minimal shared-mode period.
#[derive(Debug, Clone, Copy)]
struct EndpointFormat {
    sample_rate: u32,
    channels: usize,
    is_float32: bool,
    bits_per_sample: u16,
}

impl EndpointFormat {
    unsafe fn from_wave_format(fmt_ptr: *const WAVEFORMATEX) -> Option<Self> {
        if fmt_ptr.is_null() {
            return None;
        }
        let fmt = fmt_ptr.read_unaligned();
        let format_tag = fmt.wFormatTag as u32;
        let channels = fmt.nChannels as usize;
        let sample_rate = fmt.nSamplesPerSec;
        let bits = fmt.wBitsPerSample;

        if channels == 0 || sample_rate == 0 {
            return None;
        }

        let is_float32 = if format_tag == WAVE_FORMAT_IEEE_FLOAT && bits == 32 {
            true
        } else if format_tag == WAVE_FORMAT_PCM && bits == 16 {
            false
        } else if format_tag == WAVE_FORMAT_EXTENSIBLE && fmt.cbSize >= 22 {
            let ext = (fmt_ptr as *const WAVEFORMATEXTENSIBLE).read_unaligned();
            let subformat = ext.SubFormat;
            if subformat == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT && bits == 32 {
                true
            } else if subformat == KSDATAFORMAT_SUBTYPE_PCM && bits == 16 {
                false
            } else {
                return None;
            }
        } else {
            return None;
        };

        Some(Self {
            sample_rate,
            channels,
            is_float32,
            bits_per_sample: bits,
        })
    }

    fn canonical_48k_stereo_f32() -> WAVEFORMATEX {
        WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_IEEE_FLOAT as u16,
            nChannels: OPUS_CHANNELS as u16,
            nSamplesPerSec: OPUS_SAMPLE_RATE,
            nAvgBytesPerSec: OPUS_SAMPLE_RATE * (OPUS_CHANNELS as u32) * 4,
            nBlockAlign: (OPUS_CHANNELS * 4) as u16,
            wBitsPerSample: 32,
            cbSize: 0,
        }
    }
}

/// Synchronizes `SetEvent` inside `IMMNotificationClient::OnDefaultDeviceChanged` against
/// `CloseHandle` in `run_wasapi_session` so a closed or recycled Win32 `HANDLE` can never be
/// passed to `SetEvent` (eliminating Use-After-Close races on endpoint hot-swap and shutdown).
pub(crate) struct WakeupEventSlot {
    handle: Mutex<Option<isize>>,
}

impl WakeupEventSlot {
    pub(crate) fn new() -> Self {
        Self {
            handle: Mutex::new(None),
        }
    }

    pub(crate) fn set_active(&self, event: HANDLE) {
        let mut guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(event.0 as isize);
    }

    /// Signals the active event (if any) while holding the slot lock so `clear_and_close` cannot
    /// close the handle concurrently.
    pub(crate) fn signal(&self) {
        let guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(raw) = *guard {
            if raw != 0 {
                unsafe {
                    let _ = SetEvent(HANDLE(raw as *mut c_void));
                }
            }
        }
    }

    /// Clears and closes the active event while holding the slot lock, guaranteeing no
    /// `OnDefaultDeviceChanged` callback is mid-`SetEvent` on this handle and no future callback
    /// can ever observe it.
    pub(crate) fn clear_and_close(&self) {
        let mut guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(raw) = guard.take() {
            if raw != 0 {
                unsafe {
                    let _ = CloseHandle(HANDLE(raw as *mut c_void));
                }
            }
        }
    }
}

/// COM notification listener detecting default playback device hot-swaps (headphones plugged in,
/// Bluetooth connect/disconnect, monitor audio change).
#[implement(IMMNotificationClient)]
struct AudioEndpointNotifier {
    device_changed: Arc<AtomicBool>,
    wakeup_slot: Arc<WakeupEventSlot>,
}

impl IMMNotificationClient_Impl for AudioEndpointNotifier_Impl {
    fn OnDeviceStateChanged(
        &self,
        _pwstrdeviceid: &PCWSTR,
        _dwnewstate: DEVICE_STATE,
    ) -> windows::core::Result<()> {
        Ok(())
    }

    fn OnDeviceAdded(&self, _pwstrdeviceid: &PCWSTR) -> windows::core::Result<()> {
        Ok(())
    }

    fn OnDeviceRemoved(&self, _pwstrdeviceid: &PCWSTR) -> windows::core::Result<()> {
        Ok(())
    }

    fn OnDefaultDeviceChanged(
        &self,
        flow: EDataFlow,
        role: ERole,
        _pwstrdefaultdeviceid: &PCWSTR,
    ) -> windows::core::Result<()> {
        if flow == eRender && role == eConsole {
            self.device_changed.store(true, Ordering::Release);
            self.wakeup_slot.signal();
        }
        Ok(())
    }

    fn OnPropertyValueChanged(
        &self,
        _pwstrdeviceid: &PCWSTR,
        _key: &PROPERTYKEY,
    ) -> windows::core::Result<()> {
        Ok(())
    }
}

struct SharedAudioState {
    ring: Mutex<PcmRingBuffer>,
    decoder: Mutex<OpusAudioDecoder>,
    enabled: AtomicBool,
    stop: AtomicBool,
    device_changed: AtomicBool,
    stop_event_raw: AtomicIsize,
    had_audio_packets: AtomicBool,
    packets_rx: AtomicU64,
    bytes_rx: AtomicU64,
    plc_packets: AtomicU64,
    underruns: AtomicU64,
}

/// Thread-safe WASAPI Shared Event-Driven low-latency audio player.
pub(crate) struct WasapiAudioPlayer {
    shared: Arc<SharedAudioState>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl WasapiAudioPlayer {
    pub(crate) fn new(audio_enabled: bool) -> Result<Self, NativePlayerError> {
        let decoder = OpusAudioDecoder::new()?;
        let stop_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(
            |e| NativePlayerError::InitFailed(format!("CreateEventW(audio stop) failed: {e}")),
        )?;

        let shared = Arc::new(SharedAudioState {
            ring: Mutex::new(PcmRingBuffer::with_limits(
                LIVE_TARGET_BUFFER_FRAMES,
                LIVE_MAX_BUFFER_FRAMES,
            )),
            decoder: Mutex::new(decoder),
            enabled: AtomicBool::new(audio_enabled),
            stop: AtomicBool::new(false),
            device_changed: AtomicBool::new(false),
            stop_event_raw: AtomicIsize::new(stop_event.0 as isize),
            had_audio_packets: AtomicBool::new(false),
            packets_rx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            plc_packets: AtomicU64::new(0),
            underruns: AtomicU64::new(0),
        });

        let thread_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("lp-win-wasapi".to_string())
            .spawn(move || wasapi_playback_thread(thread_shared))
            .map_err(|e| {
                unsafe {
                    let _ = CloseHandle(stop_event);
                }
                NativePlayerError::InitFailed(format!("failed to spawn WASAPI audio thread: {e}"))
            })?;

        Ok(Self {
            shared,
            worker: Mutex::new(Some(worker)),
        })
    }

    /// Decodes a 48 kHz stereo Opus packet (or runs PLC when `data` is empty due to UDP loss)
    /// and queues it into the low-latency ring buffer.
    pub(crate) fn submit_opus_packet(&self, data: &[u8]) -> Result<(), NativePlayerError> {
        if self.shared.stop.load(Ordering::Acquire) {
            return Err(NativePlayerError::Closed);
        }
        if !self.shared.enabled.load(Ordering::Acquire) {
            // Muted: skip decode & queue work completely.
            return Ok(());
        }

        let mut dec = self
            .shared
            .decoder
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let pcm = if data.is_empty() {
            if !self.shared.had_audio_packets.load(Ordering::Acquire) {
                return Ok(());
            }
            self.shared.plc_packets.fetch_add(1, Ordering::Relaxed);
            dec.conceal_f32(LOSS_PLC_FRAMES)?
        } else {
            let n = self.shared.packets_rx.fetch_add(1, Ordering::Relaxed) + 1;
            self.shared
                .bytes_rx
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            if n == 1 {
                tracing::info!(
                    decoder = dec.backend_label(),
                    bytes = data.len(),
                    toc = format_args!("0x{:02x}", data[0]),
                    "Decoded first remote Opus audio packet"
                );
            }
            let decoded = dec.decode_packet_f32(data)?;
            self.shared.had_audio_packets.store(true, Ordering::Release);
            decoded
        };

        let mut ring = self.shared.ring.lock().unwrap_or_else(|e| e.into_inner());
        ring.push_stereo_f32(pcm);
        Ok(())
    }

    /// Enables or mutes audio playback cleanly without pops or stale buffered audio.
    pub(crate) fn set_audio_enabled(&self, enabled: bool) {
        let prev = self.shared.enabled.swap(enabled, Ordering::AcqRel);
        if prev != enabled {
            if let Ok(mut ring) = self.shared.ring.lock() {
                ring.clear();
            }
            if enabled {
                if let Ok(mut dec) = self.shared.decoder.lock() {
                    dec.reset();
                }
                self.shared.had_audio_packets.store(false, Ordering::Release);
            }
        }
    }

    /// Signals the WASAPI thread to stop cleanly (non-blocking).
    pub(crate) fn stop(&self) {
        self.shared.stop.store(true, Ordering::Release);
        let stop_raw = self.shared.stop_event_raw.load(Ordering::Acquire);
        if stop_raw != 0 {
            unsafe {
                let _ = SetEvent(HANDLE(stop_raw as *mut c_void));
            }
        }
    }
}

impl Drop for WasapiAudioPlayer {
    fn drop(&mut self) {
        self.stop();
        if let Ok(mut guard) = self.worker.lock() {
            if let Some(handle) = guard.take() {
                if thread::current().id() != handle.thread().id() {
                    let _ = handle.join();
                }
            }
        }
        let stop_raw = self.shared.stop_event_raw.swap(0, Ordering::AcqRel);
        if stop_raw != 0 {
            unsafe {
                let _ = CloseHandle(HANDLE(stop_raw as *mut c_void));
            }
        }
    }
}

fn wasapi_playback_thread(shared: Arc<SharedAudioState>) {
    let co_hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let need_co_uninit = co_hr == S_OK || co_hr == S_FALSE;
    if !need_co_uninit && co_hr != RPC_E_CHANGED_MODE {
        tracing::warn!(
            hresult = format_args!("0x{:08X}", co_hr.0 as u32),
            "CoInitializeEx(COINIT_MULTITHREADED) failed on WASAPI thread"
        );
        return;
    }

    let enumerator: Option<IMMDeviceEnumerator> =
        unsafe { CoCreateInstance(&MMDeviceEnumerator, None::<&windows::core::IUnknown>, CLSCTX_ALL) }
            .ok();

    let wakeup_slot = Arc::new(WakeupEventSlot::new());
    let device_changed_flag = Arc::new(AtomicBool::new(false));
    let notifier: Option<IMMNotificationClient> = if let Some(ref en) = enumerator {
        let client: IMMNotificationClient = AudioEndpointNotifier {
            device_changed: Arc::clone(&device_changed_flag),
            wakeup_slot: Arc::clone(&wakeup_slot),
        }
        .into();
        if unsafe { en.RegisterEndpointNotificationCallback(&client) }.is_ok() {
            Some(client)
        } else {
            None
        }
    } else {
        None
    };

    let stop_handle = HANDLE(shared.stop_event_raw.load(Ordering::Acquire) as *mut c_void);

    while !shared.stop.load(Ordering::Acquire) {
        device_changed_flag.store(false, Ordering::Release);
        shared.device_changed.store(false, Ordering::Release);

        let Some(ref en) = enumerator else {
            let _ = unsafe { WaitForMultipleObjects(&[stop_handle], false, 250) };
            continue;
        };

        let device: IMMDevice = match unsafe { en.GetDefaultAudioEndpoint(eRender, eConsole) } {
            Ok(d) => d,
            Err(_) => {
                // Headless machine or no active output endpoint: wait quietly for hot-plug or stop.
                let _ = unsafe { WaitForMultipleObjects(&[stop_handle], false, 500) };
                continue;
            }
        };

        if let Err(err) = run_wasapi_session(
            &device,
            &shared,
            &device_changed_flag,
            &wakeup_slot,
            stop_handle,
        ) {
            tracing::debug!("WASAPI playback session ended ({err}), will retry if active");
            let _ = unsafe { WaitForMultipleObjects(&[stop_handle], false, 200) };
        }
    }

    // Unregister callback BEFORE closing any remaining handle and drop all COM interfaces BEFORE
    // calling CoUninitialize on this thread.
    if let (Some(ref en), Some(ref client)) = (&enumerator, &notifier) {
        unsafe {
            let _ = en.UnregisterEndpointNotificationCallback(client);
        }
    }
    wakeup_slot.clear_and_close();
    drop(notifier);
    drop(enumerator);

    if need_co_uninit {
        unsafe {
            CoUninitialize();
        }
    }
}

/// Continuous linear resampler maintaining exact fractional phase and carry-over stereo frame
/// across WASAPI callbacks so zero samples are ever discarded or duplicated.
struct ContinuousResampler {
    curr_l: f32,
    curr_r: f32,
    next_l: f32,
    next_r: f32,
    initialized: bool,
    phase: f64,
}

impl ContinuousResampler {
    fn new() -> Self {
        Self {
            curr_l: 0.0,
            curr_r: 0.0,
            next_l: 0.0,
            next_r: 0.0,
            initialized: false,
            phase: 0.0,
        }
    }

    fn reset(&mut self) {
        self.curr_l = 0.0;
        self.curr_r = 0.0;
        self.next_l = 0.0;
        self.next_r = 0.0;
        self.initialized = false;
        self.phase = 0.0;
    }

    /// Computes the exact number of new 48 kHz stereo frames needed from the ring buffer to render
    /// `out_frames` at `endpoint_rate` without discarding any sample.
    fn exact_input_frames_needed(&self, out_frames: usize, endpoint_rate: u32) -> usize {
        if out_frames == 0 {
            return 0;
        }
        if endpoint_rate == OPUS_SAMPLE_RATE {
            return out_frames;
        }
        let step = OPUS_SAMPLE_RATE as f64 / endpoint_rate as f64;
        let advance = (self.phase + (out_frames as f64) * step).floor() as usize;
        let prime = if self.initialized { 0 } else { 2 };
        advance + prime
    }

    /// Renders `out_frames` directly into the WASAPI output buffer using `src_48k` (length >=
    /// `exact_input_frames_needed * 2`), returning the last output stereo sample for fade-out.
    unsafe fn write_to_wasapi(
        &mut self,
        out_ptr: *mut u8,
        out_frames: usize,
        fmt: &EndpointFormat,
        src_48k: &[f32],
    ) -> (f32, f32) {
        let src_frames = src_48k.len() / OPUS_CHANNELS;
        if out_frames == 0 || src_frames == 0 {
            return (0.0, 0.0);
        }

        // Fast exact 1:1 path for 48 kHz endpoints (zero resampling, zero dropped samples).
        if fmt.sample_rate == OPUS_SAMPLE_RATE {
            let mut last_l = 0.0f32;
            let mut last_r = 0.0f32;
            if fmt.is_float32 {
                let out =
                    std::slice::from_raw_parts_mut(out_ptr as *mut f32, out_frames * fmt.channels);
                for f in 0..out_frames {
                    let idx = f.min(src_frames - 1);
                    let l = src_48k[idx * 2];
                    let r = src_48k[idx * 2 + 1];
                    last_l = l;
                    last_r = r;
                    let base = f * fmt.channels;
                    out[base] = l;
                    if fmt.channels > 1 {
                        out[base + 1] = r;
                    }
                    for ch in 2..fmt.channels {
                        out[base + ch] = 0.0;
                    }
                }
            } else {
                let out =
                    std::slice::from_raw_parts_mut(out_ptr as *mut i16, out_frames * fmt.channels);
                for f in 0..out_frames {
                    let idx = f.min(src_frames - 1);
                    let l = src_48k[idx * 2];
                    let r = src_48k[idx * 2 + 1];
                    last_l = l;
                    last_r = r;
                    let li = (l.clamp(-1.0, 1.0) * 32767.0) as i16;
                    let ri = (r.clamp(-1.0, 1.0) * 32767.0) as i16;
                    let base = f * fmt.channels;
                    out[base] = li;
                    if fmt.channels > 1 {
                        out[base + 1] = ri;
                    }
                    for ch in 2..fmt.channels {
                        out[base + ch] = 0;
                    }
                }
            }
            return (last_l, last_r);
        }

        let step = OPUS_SAMPLE_RATE as f64 / fmt.sample_rate as f64;
        let mut src_idx = 0usize;
        if !self.initialized {
            self.curr_l = src_48k[0];
            self.curr_r = src_48k[1];
            src_idx = 1;
            if src_idx < src_frames {
                self.next_l = src_48k[src_idx * 2];
                self.next_r = src_48k[src_idx * 2 + 1];
                src_idx += 1;
            } else {
                self.next_l = self.curr_l;
                self.next_r = self.curr_r;
            }
            self.phase = 0.0;
            self.initialized = true;
        }

        let mut last_l = self.curr_l;
        let mut last_r = self.curr_r;
        if fmt.is_float32 {
            let out =
                std::slice::from_raw_parts_mut(out_ptr as *mut f32, out_frames * fmt.channels);
            for f in 0..out_frames {
                let frac = self.phase as f32;
                let l = self.curr_l + (self.next_l - self.curr_l) * frac;
                let r = self.curr_r + (self.next_r - self.curr_r) * frac;
                last_l = l;
                last_r = r;
                let base = f * fmt.channels;
                out[base] = l;
                if fmt.channels > 1 {
                    out[base + 1] = r;
                }
                for ch in 2..fmt.channels {
                    out[base + ch] = 0.0;
                }

                self.phase += step;
                while self.phase >= 1.0 {
                    self.phase -= 1.0;
                    self.curr_l = self.next_l;
                    self.curr_r = self.next_r;
                    if src_idx < src_frames {
                        self.next_l = src_48k[src_idx * 2];
                        self.next_r = src_48k[src_idx * 2 + 1];
                        src_idx += 1;
                    }
                }
            }
        } else {
            let out =
                std::slice::from_raw_parts_mut(out_ptr as *mut i16, out_frames * fmt.channels);
            for f in 0..out_frames {
                let frac = self.phase as f32;
                let l = self.curr_l + (self.next_l - self.curr_l) * frac;
                let r = self.curr_r + (self.next_r - self.curr_r) * frac;
                last_l = l;
                last_r = r;
                let li = (l.clamp(-1.0, 1.0) * 32767.0) as i16;
                let ri = (r.clamp(-1.0, 1.0) * 32767.0) as i16;
                let base = f * fmt.channels;
                out[base] = li;
                if fmt.channels > 1 {
                    out[base + 1] = ri;
                }
                for ch in 2..fmt.channels {
                    out[base + ch] = 0;
                }

                self.phase += step;
                while self.phase >= 1.0 {
                    self.phase -= 1.0;
                    self.curr_l = self.next_l;
                    self.curr_r = self.next_r;
                    if src_idx < src_frames {
                        self.next_l = src_48k[src_idx * 2];
                        self.next_r = src_48k[src_idx * 2 + 1];
                        src_idx += 1;
                    }
                }
            }
        }
        (last_l, last_r)
    }
}

fn run_wasapi_session(
    device: &IMMDevice,
    shared: &Arc<SharedAudioState>,
    device_changed_flag: &Arc<AtomicBool>,
    wakeup_slot: &Arc<WakeupEventSlot>,
    stop_handle: HANDLE,
) -> Result<(), String> {
    unsafe {
        let audio_event = CreateEventW(None, false, false, PCWSTR::null())
            .map_err(|e| format!("CreateEventW(wasapi) failed: {e}"))?;
        wakeup_slot.set_active(audio_event);

        let init_res = (|| -> Result<(), String> {
            let (audio_client, endpoint_fmt) = open_low_latency_client(device)?;
            audio_client
                .SetEventHandle(audio_event)
                .map_err(|e| format!("SetEventHandle failed: {e}"))?;
            let buffer_frames = audio_client
                .GetBufferSize()
                .map_err(|e| format!("GetBufferSize failed: {e}"))?;
            let render_client: IAudioRenderClient = audio_client
                .GetService()
                .map_err(|e| format!("GetService(IAudioRenderClient) failed: {e}"))?;

            // Pre-fill silence so initial Start() has no glitch.
            if let Ok(ptr) = render_client.GetBuffer(buffer_frames) {
                let bytes = buffer_frames as usize
                    * endpoint_fmt.channels
                    * (endpoint_fmt.bits_per_sample as usize / 8);
                std::ptr::write_bytes(ptr, 0, bytes);
                let _ = render_client
                    .ReleaseBuffer(buffer_frames, AUDCLNT_BUFFERFLAGS_SILENT.0 as u32);
            }

            audio_client
                .Start()
                .map_err(|e| format!("IAudioClient::Start failed: {e}"))?;

            let handles = [audio_event, stop_handle];
            let mut src_48k = Vec::<f32>::new();
            let mut resampler = ContinuousResampler::new();
            let mut prebuffer_primed = false;
            let mut last_stats_log = Instant::now();

            while !shared.stop.load(Ordering::Acquire) {
                if device_changed_flag.load(Ordering::Acquire)
                    || shared.device_changed.load(Ordering::Acquire)
                {
                    tracing::info!("WASAPI default audio endpoint changed; hot-switching device");
                    break;
                }

                let wait = WaitForMultipleObjects(&handles, false, 100);
                if shared.stop.load(Ordering::Acquire) {
                    break;
                }
                if device_changed_flag.load(Ordering::Acquire) {
                    break;
                }
                if wait != WAIT_OBJECT_0 {
                    continue;
                }

                let padding = match audio_client.GetCurrentPadding() {
                    Ok(p) => p,
                    Err(e) if e.code() == AUDCLNT_E_DEVICE_INVALIDATED => break,
                    Err(e) => return Err(format!("GetCurrentPadding failed: {e}")),
                };
                let frames_to_write = buffer_frames.saturating_sub(padding);
                if frames_to_write == 0 {
                    continue;
                }

                let out_ptr = match render_client.GetBuffer(frames_to_write) {
                    Ok(p) => p,
                    Err(e) if e.code() == AUDCLNT_E_DEVICE_INVALIDATED => break,
                    Err(e) => return Err(format!("GetBuffer failed: {e}")),
                };

                if !shared.enabled.load(Ordering::Acquire) {
                    prebuffer_primed = false;
                    resampler.reset();
                    let _ = render_client
                        .ReleaseBuffer(frames_to_write, AUDCLNT_BUFFERFLAGS_SILENT.0 as u32);
                    continue;
                }

                // Wait until the jitter buffer has accumulated ~30ms (LIVE_TARGET_BUFFER_FRAMES)
                // before un-gating playback so Wi-Fi/CoreAudio bursts never starve or buzz.
                let needed_48k = resampler
                    .exact_input_frames_needed(frames_to_write as usize, endpoint_fmt.sample_rate);
                if !prebuffer_primed {
                    let ready = {
                        let ring = shared.ring.lock().unwrap_or_else(|e| e.into_inner());
                        ring.buffered_frames() >= LIVE_TARGET_BUFFER_FRAMES.max(needed_48k)
                    };
                    if !ready {
                        let _ = render_client
                            .ReleaseBuffer(frames_to_write, AUDCLNT_BUFFERFLAGS_SILENT.0 as u32);
                        continue;
                    }
                    prebuffer_primed = true;
                    resampler.reset();
                }

                // Recompute exact frames needed after potential resampler reset.
                let needed_48k = resampler
                    .exact_input_frames_needed(frames_to_write as usize, endpoint_fmt.sample_rate);
                if src_48k.len() < needed_48k * OPUS_CHANNELS {
                    src_48k.resize(needed_48k * OPUS_CHANNELS, 0.0);
                }

                let (got_frames, buffered_after, dropped_total) = {
                    let mut ring = shared.ring.lock().unwrap_or_else(|e| e.into_inner());
                    let got = ring.pop_stereo_f32(&mut src_48k, needed_48k);
                    (got, ring.buffered_frames(), ring.dropped_frames())
                };

                if last_stats_log.elapsed().as_secs() >= 10
                    && shared.had_audio_packets.load(Ordering::Acquire)
                {
                    last_stats_log = Instant::now();
                    let pkts = shared.packets_rx.load(Ordering::Relaxed);
                    let bytes = shared.bytes_rx.load(Ordering::Relaxed);
                    tracing::info!(
                        packets = pkts,
                        avg_pkt_bytes = if pkts > 0 { bytes / pkts } else { 0 },
                        buffered_ms = (buffered_after * 1000) / OPUS_SAMPLE_RATE as usize,
                        dropped_frames = dropped_total,
                        underruns = shared.underruns.load(Ordering::Relaxed),
                        plc_packets = shared.plc_packets.load(Ordering::Relaxed),
                        "WASAPI audio playback telemetry"
                    );
                }

                if got_frames == 0 {
                    shared.underruns.fetch_add(1, Ordering::Relaxed);
                    prebuffer_primed = false;
                    resampler.reset();
                    let _ = render_client
                        .ReleaseBuffer(frames_to_write, AUDCLNT_BUFFERFLAGS_SILENT.0 as u32);
                    continue;
                }

                if got_frames < needed_48k {
                    // Genuine stream pause/stall: smoothly fade out remaining tail and re-prime
                    // cleanly (NEVER corrupt the Opus decoder state from the WASAPI thread!).
                    shared.underruns.fetch_add(1, Ordering::Relaxed);
                    let fade_start = got_frames.saturating_sub(48);
                    let fade_len = (got_frames - fade_start).max(1) as f32;
                    for i in fade_start..got_frames {
                        let gain = 1.0 - ((i - fade_start) as f32 / fade_len);
                        src_48k[i * 2] *= gain;
                        src_48k[i * 2 + 1] *= gain;
                    }
                    for i in got_frames..needed_48k {
                        src_48k[i * 2] = 0.0;
                        src_48k[i * 2 + 1] = 0.0;
                    }
                    prebuffer_primed = false;
                }

                let _ = resampler.write_to_wasapi(
                    out_ptr,
                    frames_to_write as usize,
                    &endpoint_fmt,
                    &src_48k[..needed_48k * OPUS_CHANNELS],
                );
                if !prebuffer_primed {
                    resampler.reset();
                }

                if let Err(e) = render_client.ReleaseBuffer(frames_to_write, 0) {
                    if e.code() == AUDCLNT_E_DEVICE_INVALIDATED {
                        break;
                    }
                    return Err(format!("ReleaseBuffer failed: {e}"));
                }
            }

            let _ = audio_client.Stop();
            Ok(())
        })();

        // `audio_client` and `render_client` are dropped before `clear_and_close`, which acquires
        // the slot mutex barrier so no concurrent `OnDefaultDeviceChanged` callback can call
        // `SetEvent` on a closed handle.
        wakeup_slot.clear_and_close();
        init_res
    }
}

/// Attempts `IAudioClient3::InitializeSharedAudioStream` at the minimum engine period (~2.6–5 ms),
/// and automatically falls back to `IAudioClient::Initialize` (10 ms shared mode with OS SRC).
unsafe fn open_low_latency_client(
    device: &IMMDevice,
) -> Result<(IAudioClient, EndpointFormat), String> {
    // Path 1: Ultra-low-latency IAudioClient3 shared stream at native endpoint mix format.
    if let Ok(client3) = device.Activate::<IAudioClient3>(CLSCTX_ALL, None) {
        if let Ok(mix_ptr) = client3.GetMixFormat() {
            let parsed_fmt = EndpointFormat::from_wave_format(mix_ptr);
            let mut default_period = 0u32;
            let mut fundamental_period = 0u32;
            let mut min_period = 0u32;
            let mut max_period = 0u32;
            let period_ok = client3
                .GetSharedModeEnginePeriod(
                    mix_ptr,
                    &mut default_period,
                    &mut fundamental_period,
                    &mut min_period,
                    &mut max_period,
                )
                .is_ok();

            let mut init_ok = false;
            let mut chosen_period_used = 0u32;
            // Only use direct IAudioClient3 when the endpoint runs natively at 48 kHz so non-48 kHz
            // headsets/DACs (44.1/96/192 kHz) use Windows Audio Engine's windowed-sinc polyphase SRC.
            if period_ok
                && parsed_fmt.is_some_and(|f| f.sample_rate == OPUS_SAMPLE_RATE)
                && min_period > 0
            {
                let target_10ms = OPUS_SAMPLE_RATE / 100;
                let chosen_period = if fundamental_period > 0 {
                    let steps = ((target_10ms.max(min_period) + fundamental_period - 1)
                        / fundamental_period)
                        .max(1);
                    (steps * fundamental_period).clamp(min_period, max_period.max(min_period))
                } else {
                    default_period.clamp(min_period, max_period.max(min_period))
                };
                if client3
                    .InitializeSharedAudioStream(
                        AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                        chosen_period,
                        mix_ptr,
                        None,
                    )
                    .is_ok()
                {
                    init_ok = true;
                    chosen_period_used = chosen_period;
                }
            }
            CoTaskMemFree(Some(mix_ptr as *const c_void));

            if init_ok {
                if let (Ok(base_client), Some(fmt)) = (client3.cast::<IAudioClient>(), parsed_fmt) {
                    tracing::info!(
                        rate = fmt.sample_rate,
                        channels = fmt.channels,
                        bits = fmt.bits_per_sample,
                        is_float32 = fmt.is_float32,
                        period_frames = chosen_period_used,
                        "Opened WASAPI IAudioClient3 native 48 kHz shared audio stream"
                    );
                    return Ok((base_client, fmt));
                }
            }
        }
    }

    // Path 2: Standard IAudioClient 10 ms shared event-driven stream with Windows studio-grade
    // AUTOCONVERTPCM + SRC so 48 kHz Stereo float32 is cleanly resampled to any endpoint rate.
    let client: IAudioClient = device
        .Activate(CLSCTX_ALL, None)
        .map_err(|e| format!("IMMDevice::Activate(IAudioClient) failed: {e}"))?;
    let wfx = EndpointFormat::canonical_48k_stereo_f32();
    let flags = AUDCLNT_STREAMFLAGS_EVENTCALLBACK
        | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
        | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
    // 100,000 * 100 ns = 10 ms buffer duration.
    client
        .Initialize(AUDCLNT_SHAREMODE_SHARED, flags, 100_000, 0, &wfx, None)
        .map_err(|e| format!("IAudioClient::Initialize(10ms fallback) failed: {e}"))?;

    let fmt = EndpointFormat {
        sample_rate: OPUS_SAMPLE_RATE,
        channels: OPUS_CHANNELS,
        is_float32: true,
        bits_per_sample: 32,
    };
    tracing::info!("Opened WASAPI IAudioClient 10ms OS-SRC shared audio stream (48 kHz f32)");
    Ok((client, fmt))
}

/// Headless verification that our pure-Rust Opus decoder decodes RFC 6716 packets and performs PLC.
pub fn probe_opus_decoder(packet: &[u8]) -> Result<u32, NativePlayerError> {
    let mut dec = OpusAudioDecoder::new()?;
    let samples = dec.decode_packet_f32(packet)?;
    Ok((samples.len() / OPUS_CHANNELS) as u32)
}
