package dev.linkpulse.android.streaming

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioDeviceCallback
import android.media.AudioDeviceInfo
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Handler
import android.os.Looper
import dev.linkpulse.android.ffi.AudioPacketSink
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Direct JNI bridge to `apps/android/app/src/main/cpp/oboe_audio_engine.cpp`
 * (Apache-2.0 Google Oboe low-latency AAudio/OpenSL ES renderer).
 */
internal class OboeNativeBridge {
    external fun nativeCreate(sampleRate: Int, channelCount: Int): Long
    external fun nativeStart(enginePtr: Long): Int
    external fun nativeRestartRoute(enginePtr: Long): Int
    external fun nativeStop(enginePtr: Long)
    external fun nativeDestroy(enginePtr: Long)
    external fun nativeWritePcm16(
        enginePtr: Long,
        pcmBuffer: ByteBuffer,
        byteOffset: Int,
        byteLength: Int
    ): Int
    external fun nativeSetMuted(enginePtr: Long, muted: Boolean)
    external fun nativeGetUnderrunCount(enginePtr: Long): Int
    external fun nativeGetCurrentSampleRate(enginePtr: Long): Int
}

/**
 * Low-latency Opus audio playback pipeline backed by Android's built-in FOSS `audio/opus`
 * `MediaCodec` decoder feeding directly into Google Oboe (`oboe_audio_engine.cpp`), with an
 * automatic low-latency `AudioTrack` fallback and audio output hot-swap recovery (Bluetooth /
 * USB-C / wired headset connect & disconnect).
 */
class OboeAudioPlayer(
    context: Context,
    private val sampleRateHz: Int = DEFAULT_SAMPLE_RATE,
    private val channelCount: Int = DEFAULT_CHANNELS
) : AudioPacketSink {

    private val audioManager = context.applicationContext.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
    private val lock = Any()
    private val started = AtomicBoolean(false)
    private val muted = AtomicBoolean(false)

    private var oboeBridge: OboeNativeBridge? = null
    private var oboeEnginePtr: Long = 0L
    private var fallbackAudioTrack: AudioTrack? = null
    private var opusDecoder: MediaCodec? = null
    private val pcmInfo = MediaCodec.BufferInfo()
    private var deviceCallback: AudioDeviceCallback? = null

    val isMuted: Boolean get() = muted.get()

    val underrunCount: Int
        get() = synchronized(lock) {
            if (oboeEnginePtr != 0L) {
                runCatching { oboeBridge?.nativeGetUnderrunCount(oboeEnginePtr) ?: 0 }.getOrDefault(0)
            } else {
                fallbackAudioTrack?.underrunCount ?: 0
            }
        }

    fun start() {
        synchronized(lock) {
            if (started.get()) return
            openOpusDecoderLocked()
            val openedOboe = openOboeEngineLocked()
            if (!openedOboe) {
                openFallbackAudioTrackLocked()
            }
            registerAudioRouteCallbackLocked()
            started.set(true)
        }
    }

    fun setMuted(value: Boolean) {
        muted.set(value)
        synchronized(lock) {
            if (oboeEnginePtr != 0L) {
                runCatching { oboeBridge?.nativeSetMuted(oboeEnginePtr, value) }
            }
            fallbackAudioTrack?.setVolume(if (value) 0f else 1f)
        }
    }

    /**
     * Re-routes the active audio output cleanly when Bluetooth / USB-C / wired audio devices
     * are attached or removed without interrupting remote desktop video.
     */
    fun handleAudioDeviceHotSwap() {
        synchronized(lock) {
            if (!started.get()) return
            if (oboeEnginePtr != 0L) {
                val rc = runCatching { oboeBridge?.nativeRestartRoute(oboeEnginePtr) ?: -1 }.getOrDefault(-1)
                if (rc == 0) {
                    oboeBridge?.nativeSetMuted(oboeEnginePtr, muted.get())
                    return
                }
            }
            // Rebuild AudioTrack fallback on route change if Oboe wasn't active
            closeFallbackAudioTrackLocked()
            openFallbackAudioTrackLocked()
        }
    }

    /**
     * Synchronous hot-path Opus packet ingestion (`linkpulse_ffi.h` rule #4).
     * Copies borrowed [opusPacket] synchronously into the Opus decoder before returning to Rust.
     */
    override fun onAudioPacket(opusPacket: ByteBuffer, ptsUs: Long) {
        val packetSize = opusPacket.remaining()
        if (packetSize <= 0 || !started.get()) return

        synchronized(lock) {
            val decoder = opusDecoder ?: return
            try {
                val inputIndex = decoder.dequeueInputBuffer(OPUS_DEQUEUE_TIMEOUT_US)
                if (inputIndex >= 0) {
                    val inBuf = decoder.getInputBuffer(inputIndex)
                    if (inBuf != null && inBuf.capacity() >= packetSize) {
                        inBuf.clear()
                        inBuf.put(opusPacket)
                        decoder.queueInputBuffer(inputIndex, 0, packetSize, ptsUs, 0)
                    } else {
                        decoder.queueInputBuffer(inputIndex, 0, 0, ptsUs, 0)
                    }
                }

                // Drain all decoded PCM buffers synchronously into Oboe lock-free ring buffer
                var outIndex = decoder.dequeueOutputBuffer(pcmInfo, 0L)
                while (outIndex >= 0) {
                    val pcmBuf = decoder.getOutputBuffer(outIndex)
                    if (pcmBuf != null && pcmInfo.size > 0) {
                        writeDecodedPcmLocked(pcmBuf, pcmInfo.offset, pcmInfo.size)
                    }
                    decoder.releaseOutputBuffer(outIndex, false)
                    outIndex = decoder.dequeueOutputBuffer(pcmInfo, 0L)
                }
            } catch (_: Exception) {
                // Recover decoder silently without tearing down video streaming
                closeOpusDecoderLocked()
                openOpusDecoderLocked()
            }
        }
    }

    fun stop() {
        synchronized(lock) {
            if (!started.compareAndSet(true, false)) return
            unregisterAudioRouteCallbackLocked()
            closeOpusDecoderLocked()
            closeOboeEngineLocked()
            closeFallbackAudioTrackLocked()
        }
    }

    private fun writeDecodedPcmLocked(pcmBuf: ByteBuffer, offset: Int, size: Int) {
        if (oboeEnginePtr != 0L && pcmBuf.isDirect) {
            oboeBridge?.nativeWritePcm16(oboeEnginePtr, pcmBuf, offset, size)
            return
        }
        val track = fallbackAudioTrack ?: return
        if (muted.get()) return
        val dup = pcmBuf.duplicate()
        dup.position(offset)
        dup.limit(offset + size)
        track.write(dup, size, AudioTrack.WRITE_NON_BLOCKING)
    }

    private fun openOpusDecoderLocked() {
        closeOpusDecoderLocked()
        runCatching {
            val format = MediaFormat.createAudioFormat(
                MediaFormat.MIMETYPE_AUDIO_OPUS,
                sampleRateHz,
                channelCount
            ).apply {
                setByteBuffer("csd-0", buildOpusHead(sampleRateHz, channelCount))
                setByteBuffer("csd-1", longToLeBytes(OPUS_PRE_SKIP_NS))
                setByteBuffer("csd-2", longToLeBytes(OPUS_SEEK_PREROLL_NS))
            }
            val mc = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
            mc.configure(format, null, null, 0)
            mc.start()
            opusDecoder = mc
        }
    }

    private fun closeOpusDecoderLocked() {
        opusDecoder?.let { mc ->
            runCatching { mc.stop() }
            runCatching { mc.release() }
        }
        opusDecoder = null
    }

    private fun openOboeEngineLocked(): Boolean = runCatching {
        System.loadLibrary("linkpulse_jni")
        val bridge = OboeNativeBridge()
        val ptr = bridge.nativeCreate(sampleRateHz, channelCount)
        if (ptr == 0L) return false
        val rc = bridge.nativeStart(ptr)
        if (rc != 0) {
            bridge.nativeDestroy(ptr)
            return false
        }
        bridge.nativeSetMuted(ptr, muted.get())
        oboeBridge = bridge
        oboeEnginePtr = ptr
        true
    }.getOrDefault(false)

    private fun closeOboeEngineLocked() {
        val ptr = oboeEnginePtr
        oboeEnginePtr = 0L
        if (ptr != 0L) {
            runCatching {
                oboeBridge?.nativeStop(ptr)
                oboeBridge?.nativeDestroy(ptr)
            }
        }
        oboeBridge = null
    }

    private fun openFallbackAudioTrackLocked() {
        val channelMask = if (channelCount == 1) {
            AudioFormat.CHANNEL_OUT_MONO
        } else {
            AudioFormat.CHANNEL_OUT_STEREO
        }
        val minBuf = AudioTrack.getMinBufferSize(
            sampleRateHz,
            channelMask,
            AudioFormat.ENCODING_PCM_16BIT
        ).coerceAtLeast(3840)

        val track = AudioTrack.Builder()
            .setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_GAME)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                    .build()
            )
            .setAudioFormat(
                AudioFormat.Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(sampleRateHz)
                    .setChannelMask(channelMask)
                    .build()
            )
            .setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
            .setTransferMode(AudioTrack.MODE_STREAM)
            .setBufferSizeInBytes(minBuf)
            .build()

        track.setVolume(if (muted.get()) 0f else 1f)
        track.play()
        fallbackAudioTrack = track
    }

    private fun closeFallbackAudioTrackLocked() {
        fallbackAudioTrack?.let { track ->
            runCatching { track.pause() }
            runCatching { track.flush() }
            runCatching { track.release() }
        }
        fallbackAudioTrack = null
    }

    private fun registerAudioRouteCallbackLocked() {
        val manager = audioManager ?: return
        val cb = object : AudioDeviceCallback() {
            override fun onAudioDevicesAdded(addedDevices: Array<out AudioDeviceInfo>) {
                if (addedDevices.any { it.isSink }) {
                    handleAudioDeviceHotSwap()
                }
            }

            override fun onAudioDevicesRemoved(removedDevices: Array<out AudioDeviceInfo>) {
                if (removedDevices.any { it.isSink }) {
                    handleAudioDeviceHotSwap()
                }
            }
        }
        deviceCallback = cb
        manager.registerAudioDeviceCallback(cb, Handler(Looper.getMainLooper()))
    }

    private fun unregisterAudioRouteCallbackLocked() {
        val cb = deviceCallback ?: return
        deviceCallback = null
        audioManager?.unregisterAudioDeviceCallback(cb)
    }

    companion object {
        const val DEFAULT_SAMPLE_RATE = 48_000
        const val DEFAULT_CHANNELS = 2
        private const val OPUS_DEQUEUE_TIMEOUT_US = 1_500L
        private const val OPUS_PRE_SKIP_NS = 0L
        private const val OPUS_SEEK_PREROLL_NS = 80_000_000L

        /**
         * Builds a standard 19-byte RFC 7845 OpusHead identification header required by
         * Android `MediaCodec(audio/opus)` as `csd-0`.
         */
        internal fun buildOpusHead(sampleRate: Int, channels: Int): ByteBuffer {
            val buf = ByteBuffer.allocate(19).order(ByteOrder.LITTLE_ENDIAN)
            buf.put("OpusHead".toByteArray(Charsets.US_ASCII))
            buf.put(1.toByte()) // Version
            buf.put(channels.toByte())
            buf.putShort(0.toShort()) // Pre-skip
            buf.putInt(sampleRate)
            buf.putShort(0.toShort()) // Output gain
            buf.put(0.toByte()) // Channel mapping family 0
            buf.flip()
            return buf
        }

        private fun longToLeBytes(value: Long): ByteBuffer =
            ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).apply { flip() }
    }
}
