//! Low-latency Windows WASAPI Shared Event-Driven audio engine with pure-Rust RFC 6716 Opus
//! decoding (`mousiki`), 15–25ms jitter ring buffer (>40ms overflow drop), Opus PLC underflow
//! concealment, and `IMMNotificationClient` default output device hot-switching.

use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use mousiki::{Channels, Decoder as MousikiDecoder};
use windows::core::{implement, GUID, Interface, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, PROPERTYKEY, RPC_E_CHANGED_MODE, S_FALSE, S_OK, WAIT_OBJECT_0,
};
use windows::Win32::Media::Audio::{
    eConsole, eMultimedia, eRender, EDataFlow, ERole, IAudioClient, IAudioClient3,
    IAudioRenderClient, IMMDevice, IMMDeviceEnumerator, IMMNotificationClient,
    IMMNotificationClient_Impl, MMDeviceEnumerator, AUDCLNT_BUFFERFLAGS_SILENT,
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
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, SetEvent, SetThreadPriority, WaitForMultipleObjects,
    THREAD_PRIORITY_TIME_CRITICAL,
};

use crate::NativePlayerError;

/// Canonical LinkPulse remote audio stream parameters (48 kHz, 2-channel stereo).
pub const OPUS_SAMPLE_RATE: u32 = 48_000;
pub const OPUS_CHANNELS: usize = 2;
/// Maximum RFC 6716 Opus packet duration is 120 ms = 5760 frames @ 48 kHz.
const MAX_OPUS_FRAME_SAMPLES: usize = 5760;

/// Target low-latency ring buffer operating point: ~20 ms (15–25 ms window).
pub const TARGET_BUFFER_FRAMES: usize = 960; // 20 ms @ 48 kHz
/// Overflow ceiling: >40 ms triggers smooth head-drop back to TARGET_BUFFER_FRAMES.
pub const MAX_BUFFER_FRAMES: usize = 1920; // 40 ms @ 48 kHz
/// Maximum consecutive PLC packets (10 ms each = 30 ms) before fading smoothly to silence.
const MAX_CONSECUTIVE_PLC: u32 = 3;
const PLC_FRAMES: usize = 480; // 10 ms @ 48 kHz
/// Default per-packet Opus PLC frame duration (5 ms @ 48 kHz, matching Moonlight's Opus framing)
/// before the first real Opus packet updates `last_frame_size`.
const DEFAULT_INBAND_PLC_FRAMES: usize = 240;

/// `KSDATAFORMAT_SUBTYPE_IEEE_FLOAT` (`{00000003-0000-0010-8000-00aa00389b71}`).
const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: GUID =
    GUID::from_u128(0x00000003_0000_0010_8000_00aa00389b71);

/// Interleaved stereo `f32` PCM ring buffer @ 48 kHz with automatic >40 ms latency cap.
#[derive(Debug)]
pub struct PcmRingBuffer {
    samples: VecDeque<f32>,
    dropped_frames: u64,
}

impl Default for PcmRingBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl PcmRingBuffer {
    pub fn new() -> Self {
        Self {
            samples: VecDeque::with_capacity(MAX_BUFFER_FRAMES * OPUS_CHANNELS * 2),
            dropped_frames: 0,
        }
    }

    /// Number of stereo frames currently buffered.
    #[inline]
    pub fn buffered_frames(&self) -> usize {
        self.samples.len() / OPUS_CHANNELS
    }

    /// Cumulative frames trimmed to prevent latency snowballing (>40 ms).
    #[inline]
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }

    /// Appends decoded stereo `f32` samples (length must be a multiple of 2).
    /// If latency exceeds `MAX_BUFFER_FRAMES` (40 ms), drops oldest frames down to
    /// `TARGET_BUFFER_FRAMES` (20 ms) with a 16-frame micro-fade to avoid clicks.
    pub fn push_stereo_f32(&mut self, interleaved: &[f32]) {
        let frames = interleaved.len() / OPUS_CHANNELS;
        if frames == 0 {
            return;
        }
        self.samples
            .extend(&interleaved[..frames * OPUS_CHANNELS]);

        let current_frames = self.buffered_frames();
        if current_frames > MAX_BUFFER_FRAMES {
            let to_drop = current_frames - TARGET_BUFFER_FRAMES;
            self.samples.drain(..to_drop * OPUS_CHANNELS);
            self.dropped_frames += to_drop as u64;

            // Gentle 16-frame fade-in at the new head to prevent an audible pop.
            let fade_frames = 16.min(self.buffered_frames());
            for i in 0..fade_frames {
                let gain = (i as f32) / (fade_frames as f32);
                if let Some(l) = self.samples.get_mut(i * 2) {
                    *l *= gain;
                }
                if let Some(r) = self.samples.get_mut(i * 2 + 1) {
                    *r *= gain;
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

/// Safe pure-Rust RFC 6716 Opus decoder wrapper (48 kHz Stereo).
pub struct OpusAudioDecoder {
    decoder: MousikiDecoder,
    scratch: Vec<f32>,
    last_frame_size: usize,
}

impl OpusAudioDecoder {
    pub fn new() -> Result<Self, NativePlayerError> {
        let decoder = MousikiDecoder::new(OPUS_SAMPLE_RATE, Channels::Stereo).map_err(|e| {
            NativePlayerError::AudioDecodeFailed(format!("Opus decoder init failed: {e:?}"))
        })?;
        Ok(Self {
            decoder,
            scratch: vec![0.0f32; MAX_OPUS_FRAME_SAMPLES * OPUS_CHANNELS],
            last_frame_size: DEFAULT_INBAND_PLC_FRAMES,
        })
    }

    /// Decodes a single RFC 6716 Opus packet into interleaved stereo `f32` PCM.
    /// An empty slice (`&[]`) directly triggers in-band Opus PLC (`conceal_f32`) matching the
    /// most recently decoded packet duration rather than failing.
    pub fn decode_packet_f32(&mut self, packet: &[u8]) -> Result<&[f32], NativePlayerError> {
        if packet.is_empty() {
            return self.conceal_f32(self.last_frame_size);
        }
        let frames = self
            .decoder
            .decode_float(packet, &mut self.scratch, false)
            .map_err(|e| {
                NativePlayerError::AudioDecodeFailed(format!("Opus decode failed: {e:?}"))
            })?;
        if frames > 0 {
            self.last_frame_size = frames;
        }
        Ok(&self.scratch[..frames * OPUS_CHANNELS])
    }

    /// Generates `frames` stereo frames of Opus Packet Loss Concealment (PLC).
    pub fn conceal_f32(&mut self, frames: usize) -> Result<&[f32], NativePlayerError> {
        let clamped = frames.clamp(120, MAX_OPUS_FRAME_SAMPLES);
        let len = clamped * OPUS_CHANNELS;
        let out_frames = self
            .decoder
            .conceal_float(&mut self.scratch[..len])
            .map_err(|e| NativePlayerError::AudioDecodeFailed(format!("Opus PLC failed: {e:?}")))?;
        Ok(&self.scratch[..out_frames * OPUS_CHANNELS])
    }

    pub fn reset(&mut self) {
        let _ = self.decoder.reset_state();
        self.last_frame_size = DEFAULT_INBAND_PLC_FRAMES;
    }
}

/// Zero-drop fractional-phase linear stereo resampler (48 kHz -> arbitrary WASAPI endpoint rate).
///
/// Retains unconsumed boundary tail sample(s) in a tiny staging buffer and consumes strictly
/// `floor(next_phase)` integer frames per callback, guaranteeing 0 dropped frames and seamless
/// phase continuity across 44.1 / 48 / 88.2 / 96 / 192 kHz endpoints of any period size.
#[derive(Debug, Clone)]
pub struct LinearStereoResampler {
    out_sample_rate: u32,
    phase: f64,
    staging: Vec<f32>,
    last_l: f32,
    last_r: f32,
}

impl LinearStereoResampler {
    pub fn new(out_sample_rate: u32) -> Self {
        Self {
            out_sample_rate: out_sample_rate.max(1),
            phase: 0.0,
            staging: Vec::with_capacity(2048),
            last_l: 0.0,
            last_r: 0.0,
        }
    }

    #[inline]
    pub fn phase(&self) -> f64 {
        self.phase
    }

    #[inline]
    pub fn buffered_staging_frames(&self) -> usize {
        self.staging.len() / OPUS_CHANNELS
    }

    /// Clears staged samples and resets fractional phase to 0.0 (used on mute or device hot-swap).
    pub fn reset(&mut self) {
        self.phase = 0.0;
        self.staging.clear();
        self.last_l = 0.0;
        self.last_r = 0.0;
    }

    /// Computes `(total_staging_frames_needed, integer_frames_to_consume, next_phase_frac)` for
    /// rendering `out_frames` at `self.out_sample_rate`.
    fn plan(&self, out_frames: usize) -> (usize, usize, f64) {
        if out_frames == 0 {
            return (0, 0, self.phase);
        }
        if self.out_sample_rate == OPUS_SAMPLE_RATE && self.phase == 0.0 {
            return (out_frames, out_frames, 0.0);
        }
        let step = OPUS_SAMPLE_RATE as f64 / self.out_sample_rate as f64;
        let last_pos = self.phase + (out_frames - 1) as f64 * step;
        let max_idx1 = (last_pos.floor() as usize) + 1;
        let next_pos = self.phase + out_frames as f64 * step;
        let consume = next_pos.floor() as usize;
        let next_frac = (next_pos - consume as f64).max(0.0);
        let total_needed = (max_idx1 + 1).max(consume);
        (total_needed, consume, next_frac)
    }

    /// Returns the exact number of additional 48 kHz frames needed from the jitter ring buffer
    /// to synthesize `out_frames` without discarding any source frames.
    pub fn frames_needed_from_ring(&self, out_frames: usize) -> usize {
        let (total_needed, _, _) = self.plan(out_frames);
        total_needed.saturating_sub(self.buffered_staging_frames())
    }

    /// Appends freshly popped 48 kHz interleaved stereo frames to the staging buffer.
    pub fn push_source_frames(&mut self, interleaved: &[f32]) {
        let frames = interleaved.len() / OPUS_CHANNELS;
        if frames > 0 {
            self.staging
                .extend_from_slice(&interleaved[..frames * OPUS_CHANNELS]);
        }
    }

    /// Synthesizes `out_frames` stereo `f32` frames into `out_stereo` (len >= `out_frames * 2`),
    /// consuming ONLY `floor(next_phase)` integer source frames and preserving the fractional
    /// phase and boundary tail sample(s) for the next callback.
    ///
    /// Returns `false` if staging is completely empty (caller should emit silence).
    pub fn render_stereo_f32(&mut self, out_stereo: &mut [f32], out_frames: usize) -> bool {
        if out_frames == 0 {
            return true;
        }
        let real_frames = self.buffered_staging_frames();
        if real_frames == 0 {
            return false;
        }

        let (total_needed, consume, next_frac) = self.plan(out_frames);
        self.last_l = self.staging[(real_frames - 1) * 2];
        self.last_r = self.staging[(real_frames - 1) * 2 + 1];

        let underflowed = real_frames < total_needed;
        if underflowed {
            self.staging
                .reserve((total_needed - real_frames) * OPUS_CHANNELS);
            for _ in real_frames..total_needed {
                self.last_l *= 0.85;
                self.last_r *= 0.85;
                self.staging.push(self.last_l);
                self.staging.push(self.last_r);
            }
        }

        let src_frames = self.buffered_staging_frames();
        let same_rate = self.out_sample_rate == OPUS_SAMPLE_RATE && self.phase == 0.0;
        let step = OPUS_SAMPLE_RATE as f64 / self.out_sample_rate as f64;
        let mut pos = self.phase;

        for f in 0..out_frames {
            let (l, r) = if same_rate {
                let idx = f.min(src_frames - 1);
                (self.staging[idx * 2], self.staging[idx * 2 + 1])
            } else {
                sample_linear_stereo(&self.staging, src_frames, pos)
            };
            out_stereo[f * 2] = l;
            out_stereo[f * 2 + 1] = r;
            if !same_rate {
                pos += step;
            }
        }

        if underflowed {
            if consume >= real_frames {
                self.staging.clear();
                self.phase = 0.0;
            } else {
                self.staging.drain(..consume * OPUS_CHANNELS);
                self.staging
                    .truncate((real_frames - consume) * OPUS_CHANNELS);
                self.phase = next_frac;
            }
        } else {
            self.staging.drain(..consume * OPUS_CHANNELS);
            self.phase = next_frac;
        }

        true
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

/// COM notification listener detecting default playback device hot-swaps (headphones plugged in,
/// Bluetooth connect/disconnect, monitor audio change).
#[implement(IMMNotificationClient)]
struct AudioEndpointNotifier {
    device_changed: Arc<AtomicBool>,
    wakeup_event_raw: Arc<AtomicIsize>,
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
        if flow == eRender && (role == eConsole || role == eMultimedia) {
            self.device_changed.store(true, Ordering::Release);
            let raw = self.wakeup_event_raw.load(Ordering::Acquire);
            if raw != 0 {
                unsafe {
                    let _ = SetEvent(HANDLE(raw as *mut c_void));
                }
            }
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
    audio_event_raw: AtomicIsize,
    had_audio_packets: AtomicBool,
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
            ring: Mutex::new(PcmRingBuffer::new()),
            decoder: Mutex::new(decoder),
            enabled: AtomicBool::new(audio_enabled),
            stop: AtomicBool::new(false),
            device_changed: AtomicBool::new(false),
            stop_event_raw: AtomicIsize::new(stop_event.0 as isize),
            audio_event_raw: AtomicIsize::new(0),
            had_audio_packets: AtomicBool::new(false),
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

    /// Decodes a 48 kHz stereo Opus packet and queues it into the low-latency ring buffer.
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
        let pcm = dec.decode_packet_f32(data)?;
        self.shared.had_audio_packets.store(true, Ordering::Release);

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
    // Elevate WASAPI render thread to time-critical priority to prevent audio scheduling glitches
    // under heavy GPU/CPU streaming load.
    unsafe {
        if let Err(err) = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL) {
            tracing::debug!("SetThreadPriority(THREAD_PRIORITY_TIME_CRITICAL) failed: {err}");
        }
    }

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

    let wakeup_raw = Arc::new(AtomicIsize::new(0));
    let device_changed_flag = Arc::new(AtomicBool::new(false));
    let notifier: Option<IMMNotificationClient> = if let Some(ref en) = enumerator {
        let client: IMMNotificationClient = AudioEndpointNotifier {
            device_changed: Arc::clone(&device_changed_flag),
            wakeup_event_raw: Arc::clone(&wakeup_raw),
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
    let mut is_reconnect = false;

    while !shared.stop.load(Ordering::Acquire) {
        let changed = device_changed_flag.swap(false, Ordering::AcqRel)
            || shared.device_changed.swap(false, Ordering::AcqRel);
        if is_reconnect || changed {
            if let Ok(mut ring) = shared.ring.lock() {
                ring.clear();
            }
        }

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

        is_reconnect = true;
        if let Err(err) = run_wasapi_session(
            &device,
            &shared,
            &device_changed_flag,
            &wakeup_raw,
            stop_handle,
        ) {
            tracing::debug!("WASAPI playback session ended ({err}), will retry if active");
            let _ = unsafe { WaitForMultipleObjects(&[stop_handle], false, 200) };
        }
    }

    if let (Some(ref en), Some(ref client)) = (enumerator, notifier) {
        unsafe {
            let _ = en.UnregisterEndpointNotificationCallback(client);
        }
    }

    if need_co_uninit {
        unsafe {
            CoUninitialize();
        }
    }
}

fn run_wasapi_session(
    device: &IMMDevice,
    shared: &Arc<SharedAudioState>,
    device_changed_flag: &Arc<AtomicBool>,
    wakeup_raw: &Arc<AtomicIsize>,
    stop_handle: HANDLE,
) -> Result<(), String> {
    unsafe {
        let (audio_client, endpoint_fmt) = open_low_latency_client(device)?;
        let audio_event = CreateEventW(None, false, false, PCWSTR::null())
            .map_err(|e| format!("CreateEventW(wasapi) failed: {e}"))?;
        wakeup_raw.store(audio_event.0 as isize, Ordering::Release);
        shared
            .audio_event_raw
            .store(audio_event.0 as isize, Ordering::Release);

        let init_res = (|| -> Result<(), String> {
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
            let mut pop_scratch = Vec::<f32>::new();
            let mut resampled_scratch = Vec::<f32>::new();
            let mut resampler = LinearStereoResampler::new(endpoint_fmt.sample_rate);
            let mut consecutive_plc = 0u32;

            while !shared.stop.load(Ordering::Acquire) {
                if device_changed_flag.load(Ordering::Acquire)
                    || shared.device_changed.load(Ordering::Acquire)
                {
                    tracing::info!("WASAPI default audio endpoint changed; hot-switching device");
                    if let Ok(mut ring) = shared.ring.lock() {
                        ring.clear();
                    }
                    resampler.reset();
                    break;
                }

                let wait = WaitForMultipleObjects(&handles, false, 100);
                if shared.stop.load(Ordering::Acquire) {
                    break;
                }
                if device_changed_flag.load(Ordering::Acquire)
                    || shared.device_changed.load(Ordering::Acquire)
                {
                    if let Ok(mut ring) = shared.ring.lock() {
                        ring.clear();
                    }
                    resampler.reset();
                    break;
                }
                if wait != WAIT_OBJECT_0 {
                    continue;
                }

                let padding = match audio_client.GetCurrentPadding() {
                    Ok(p) => p,
                    Err(e) if e.code() == AUDCLNT_E_DEVICE_INVALIDATED => {
                        if let Ok(mut ring) = shared.ring.lock() {
                            ring.clear();
                        }
                        resampler.reset();
                        break;
                    }
                    Err(e) => return Err(format!("GetCurrentPadding failed: {e}")),
                };
                let frames_to_write = buffer_frames.saturating_sub(padding);
                if frames_to_write == 0 {
                    continue;
                }

                let out_ptr = match render_client.GetBuffer(frames_to_write) {
                    Ok(p) => p,
                    Err(e) if e.code() == AUDCLNT_E_DEVICE_INVALIDATED => {
                        if let Ok(mut ring) = shared.ring.lock() {
                            ring.clear();
                        }
                        resampler.reset();
                        break;
                    }
                    Err(e) => return Err(format!("GetBuffer failed: {e}")),
                };

                if !shared.enabled.load(Ordering::Acquire) {
                    resampler.reset();
                    let _ = render_client
                        .ReleaseBuffer(frames_to_write, AUDCLNT_BUFFERFLAGS_SILENT.0 as u32);
                    continue;
                }

                // Pull ONLY the exact additional 48 kHz frames needed; retain leftover boundary
                // samples + fractional phase across callbacks so 0 frames are ever dropped.
                let out_frames = frames_to_write as usize;
                let to_pop = resampler.frames_needed_from_ring(out_frames);
                if to_pop > 0 {
                    if pop_scratch.len() < to_pop * OPUS_CHANNELS {
                        pop_scratch.resize(to_pop * OPUS_CHANNELS, 0.0);
                    }
                    let got_frames = {
                        let mut ring = shared.ring.lock().unwrap_or_else(|e| e.into_inner());
                        ring.pop_stereo_f32(&mut pop_scratch, to_pop)
                    };
                    if got_frames > 0 {
                        resampler.push_source_frames(&pop_scratch[..got_frames * OPUS_CHANNELS]);
                        consecutive_plc = 0;
                    } else if shared.had_audio_packets.load(Ordering::Acquire)
                        && consecutive_plc < MAX_CONSECUTIVE_PLC
                    {
                        // Underflow: run short Opus PLC if a stream was active, otherwise silence.
                        if let Ok(mut dec) = shared.decoder.try_lock() {
                            if let Ok(plc_pcm) = dec.conceal_f32(PLC_FRAMES) {
                                consecutive_plc += 1;
                                resampler.push_source_frames(plc_pcm);
                            }
                        }
                    }
                }

                if resampler.buffered_staging_frames() == 0 {
                    let _ = render_client
                        .ReleaseBuffer(frames_to_write, AUDCLNT_BUFFERFLAGS_SILENT.0 as u32);
                    continue;
                }

                if resampled_scratch.len() < out_frames * OPUS_CHANNELS {
                    resampled_scratch.resize(out_frames * OPUS_CHANNELS, 0.0);
                }
                if !resampler.render_stereo_f32(&mut resampled_scratch, out_frames) {
                    let _ = render_client
                        .ReleaseBuffer(frames_to_write, AUDCLNT_BUFFERFLAGS_SILENT.0 as u32);
                    continue;
                }

                write_endpoint_pcm(out_ptr, out_frames, &endpoint_fmt, &resampled_scratch);

                if let Err(e) = render_client.ReleaseBuffer(frames_to_write, 0) {
                    if e.code() == AUDCLNT_E_DEVICE_INVALIDATED {
                        if let Ok(mut ring) = shared.ring.lock() {
                            ring.clear();
                        }
                        resampler.reset();
                        break;
                    }
                    return Err(format!("ReleaseBuffer failed: {e}"));
                }
            }

            let _ = audio_client.Stop();
            Ok(())
        })();

        wakeup_raw.store(0, Ordering::Release);
        shared.audio_event_raw.store(0, Ordering::Release);
        let _ = CloseHandle(audio_event);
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
            if period_ok && parsed_fmt.is_some() && min_period > 0 {
                if client3
                    .InitializeSharedAudioStream(
                        AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                        min_period,
                        mix_ptr,
                        None,
                    )
                    .is_ok()
                {
                    init_ok = true;
                }
            }
            CoTaskMemFree(Some(mix_ptr as *const c_void));

            if init_ok {
                if let (Ok(base_client), Some(fmt)) = (client3.cast::<IAudioClient>(), parsed_fmt) {
                    tracing::debug!(
                        rate = fmt.sample_rate,
                        channels = fmt.channels,
                        min_period_frames = min_period,
                        "Opened WASAPI IAudioClient3 low-latency shared stream"
                    );
                    return Ok((base_client, fmt));
                }
            }
        }
    }

    // Path 2: Automatic fallback to standard IAudioClient 10 ms shared event-driven stream
    // with Windows AUTOCONVERTPCM + SRC so 48 kHz Stereo float32 is always accepted.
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
    tracing::debug!("Opened WASAPI IAudioClient 10ms fallback shared stream");
    Ok((client, fmt))
}

/// Writes already-resampled interleaved stereo `f32` frames into the WASAPI endpoint buffer
/// (converting to float32 or int16 and zeroing any extra channels beyond stereo).
unsafe fn write_endpoint_pcm(
    out_ptr: *mut u8,
    out_frames: usize,
    fmt: &EndpointFormat,
    stereo_f32: &[f32],
) {
    if out_frames == 0 || stereo_f32.len() < out_frames * OPUS_CHANNELS {
        return;
    }

    if fmt.is_float32 {
        let out = std::slice::from_raw_parts_mut(out_ptr as *mut f32, out_frames * fmt.channels);
        for f in 0..out_frames {
            let l = stereo_f32[f * 2];
            let r = stereo_f32[f * 2 + 1];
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
        let out = std::slice::from_raw_parts_mut(out_ptr as *mut i16, out_frames * fmt.channels);
        for f in 0..out_frames {
            let l = stereo_f32[f * 2];
            let r = stereo_f32[f * 2 + 1];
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
}

#[inline]
fn sample_linear_stereo(src: &[f32], src_frames: usize, pos: f64) -> (f32, f32) {
    let idx0 = (pos.floor() as usize).min(src_frames - 1);
    let idx1 = (idx0 + 1).min(src_frames - 1);
    let frac = (pos - pos.floor()) as f32;
    let l0 = src[idx0 * 2];
    let r0 = src[idx0 * 2 + 1];
    let l1 = src[idx1 * 2];
    let r1 = src[idx1 * 2 + 1];
    (l0 + (l1 - l0) * frac, r0 + (r1 - r0) * frac)
}

/// Headless verification that our pure-Rust Opus decoder decodes RFC 6716 packets and performs PLC.
pub fn probe_opus_decoder(packet: &[u8]) -> Result<u32, NativePlayerError> {
    let mut dec = OpusAudioDecoder::new()?;
    let samples = dec.decode_packet_f32(packet)?;
    Ok((samples.len() / OPUS_CHANNELS) as u32)
}
