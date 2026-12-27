package dev.linkpulse.android.streaming

import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.media.MediaFormat
import android.os.Build
import android.os.Process
import android.view.Surface
import dev.linkpulse.android.ffi.VideoFrameSink
import dev.linkpulse.android.model.VideoCodec
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Low-latency hardware `MediaCodec` video decoder outputting directly to a `SurfaceView` [Surface].
 *
 * Key engineering invariants:
 * - Zero-copy display path: decoded frames are rendered straight to the `Surface` via
 *   `releaseOutputBuffer(index, true)` without CPU YUV readback.
 * - Supports H.264 (`video/avc`), HEVC (`video/hevc`), and AV1 (`video/av01`), preferring
 *   hardware-accelerated low-latency decoders (`KEY_LOW_LATENCY = 1` on Android 11+ / API 30+).
 * - Implements [VideoFrameSink] synchronously: copies borrowed Annex-B [ByteBuffer] bytes into
 *   MediaCodec's native input buffer before returning to Rust (`linkpulse_ffi.h` rule #4).
 * - Handles foreground/background `Surface` destruction and recreation gracefully: caches the
 *   latest SPS/PPS/VPS parameter sets, detaches/releases cleanly before `Surface` destruction,
 *   reconfigures when a fresh `Surface` arrives, and waits for an IDR frame cleanly.
 */
class MediaCodecSurfaceDecoder(
    private val onFirstFramePresented: () -> Unit = {},
    private val onVideoSizeChanged: (width: Int, height: Int) -> Unit = { _, _ -> },
    private val onKeyFrameRequired: () -> Unit = {},
    private val onDecoderError: (String) -> Unit = {}
) : VideoFrameSink {

    private val lock = Any()
    private var codec: MediaCodec? = null
    private var currentSurface: Surface? = null
    private var currentVideoCodec: VideoCodec = VideoCodec.H264
    private var configuredWidth: Int = 1920
    private var configuredHeight: Int = 1080
    private var activeCodecName: String? = null

    private var cachedParameterSets: ByteArray? = null

    private val running = AtomicBoolean(false)
    private val awaitingIdr = AtomicBoolean(true)
    private val firstFrameEmitted = AtomicBoolean(false)
    private val decodedFrames = AtomicLong(0L)
    private val droppedFrames = AtomicLong(0L)
    private val outputWidth = AtomicInteger(1920)
    private val outputHeight = AtomicInteger(1080)

    private var outputThread: Thread? = null

    val decodedFrameCount: Long get() = decodedFrames.get()
    val droppedFrameCount: Long get() = droppedFrames.get()
    val videoWidth: Int get() = outputWidth.get()
    val videoHeight: Int get() = outputHeight.get()
    val decoderName: String? get() = activeCodecName

    /**
     * Selects codec format and initial stream geometry before or during a session.
     * If a valid [Surface] is already attached and codec changed, reconfigures immediately.
     */
    fun configure(videoCodec: VideoCodec, width: Int, height: Int) {
        synchronized(lock) {
            val changed = currentVideoCodec != videoCodec ||
                configuredWidth != width ||
                configuredHeight != height
            currentVideoCodec = videoCodec
            configuredWidth = width.coerceAtLeast(16)
            configuredHeight = height.coerceAtLeast(16)
            outputWidth.set(configuredWidth)
            outputHeight.set(configuredHeight)
            if (changed) {
                cachedParameterSets = null
                firstFrameEmitted.set(false)
                val surface = currentSurface
                if (surface != null && surface.isValid) {
                    teardownCodecLocked()
                    startCodecLocked(surface)
                }
            }
        }
    }

    /**
     * Binds or replaces the `SurfaceView` [Surface] (called from `SurfaceHolder.Callback.surfaceCreated`
     * and after returning from background). Uses `MediaCodec.setOutputSurface` when possible to
     * avoid a cold restart; otherwise rebuilds the decoder and requests an IDR keyframe.
     */
    fun attachSurface(surface: Surface) {
        if (!surface.isValid) return
        synchronized(lock) {
            currentSurface = surface
            val existing = codec
            if (existing != null && running.get()) {
                val swapped = runCatching {
                    existing.setOutputSurface(surface)
                }.isSuccess
                if (swapped) {
                    return
                }
                teardownCodecLocked()
            }
            startCodecLocked(surface)
        }
    }

    /**
     * Detaches the `Surface` synchronously before `SurfaceHolder.Callback.surfaceDestroyed`
     * returns so the hardware decoder never writes into an abandoned BufferQueue.
     */
    fun detachSurface() {
        synchronized(lock) {
            currentSurface = null
            teardownCodecLocked()
            awaitingIdr.set(true)
        }
    }

    /**
     * Resets decoder state on session stop or stream recovery.
     */
    fun release() {
        synchronized(lock) {
            currentSurface = null
            cachedParameterSets = null
            teardownCodecLocked()
            firstFrameEmitted.set(false)
            awaitingIdr.set(true)
        }
    }

    /**
     * Synchronous hot-path Annex-B access unit ingestion invoked from `linkpulse_jni.c`.
     * MUST NOT retain a reference to [annexB] after returning.
     */
    override fun onVideoFrame(annexB: ByteBuffer, ptsUs: Long, isIdr: Boolean) {
        val frameSize = annexB.remaining()
        if (frameSize <= 0) return

        // Inspect/cache Annex-B parameter sets on keyframes for fast Surface-rebuild recovery.
        if (isIdr) {
            val copy = ByteArray(frameSize)
            val startPos = annexB.position()
            annexB.get(copy)
            annexB.position(startPos)
            extractParameterSets(currentVideoCodec, copy)?.let { csd ->
                synchronized(lock) { cachedParameterSets = csd }
            }
        }

        if (awaitingIdr.get()) {
            if (!isIdr) {
                droppedFrames.incrementAndGet()
                return
            }
            awaitingIdr.set(false)
        }

        synchronized(lock) {
            val activeCodec = codec
            if (activeCodec == null || !running.get()) {
                droppedFrames.incrementAndGet()
                return
            }

            try {
                val inputIndex = activeCodec.dequeueInputBuffer(INPUT_DEQUEUE_TIMEOUT_US)
                if (inputIndex < 0) {
                    droppedFrames.incrementAndGet()
                    return
                }
                val inputBuffer = activeCodec.getInputBuffer(inputIndex)
                if (inputBuffer == null || inputBuffer.capacity() < frameSize) {
                    activeCodec.queueInputBuffer(inputIndex, 0, 0, ptsUs, 0)
                    droppedFrames.incrementAndGet()
                    return
                }
                inputBuffer.clear()
                inputBuffer.put(annexB)
                val flags = if (isIdr) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
                activeCodec.queueInputBuffer(inputIndex, 0, frameSize, ptsUs, flags)
            } catch (e: MediaCodec.CodecException) {
                handleCodecFailureLocked("MediaCodec input error: ${e.diagnosticInfo}", e.isRecoverable)
            } catch (e: IllegalStateException) {
                handleCodecFailureLocked("MediaCodec illegal input state: ${e.message}", recoverable = true)
            }
        }
    }

    private fun startCodecLocked(surface: Surface) {
        val mime = mimeTypeFor(currentVideoCodec)
        val selection = selectHardwareDecoder(mime)
        if (selection == null) {
            onDecoderError("当前设备不支持 $mime 解码器")
            return
        }

        val format = MediaFormat.createVideoFormat(mime, configuredWidth, configuredHeight).apply {
            // Realtime decoding priority (0 = realtime)
            setInteger(MediaFormat.KEY_PRIORITY, 0)
            // Android 11+ (API 30+) explicit low-latency decoding flag when supported
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && selection.supportsLowLatency) {
                setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
            }
            // Request maximum decoder clock / operating rate to avoid frame queuing delay
            setInteger(MediaFormat.KEY_OPERATING_RATE, Short.MAX_VALUE.toInt())
            cachedParameterSets?.let { csd ->
                setByteBuffer("csd-0", ByteBuffer.wrap(csd))
            }
        }

        try {
            val mc = MediaCodec.createByCodecName(selection.name)
            try {
                mc.configure(format, surface, null, 0)
            } catch (_: IllegalArgumentException) {
                // Retry without vendor-sensitive KEY_OPERATING_RATE if rejected by specific SoC HAL
                val fallbackFormat = MediaFormat.createVideoFormat(mime, configuredWidth, configuredHeight).apply {
                    setInteger(MediaFormat.KEY_PRIORITY, 0)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && selection.supportsLowLatency) {
                        setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
                    }
                    cachedParameterSets?.let { csd ->
                        setByteBuffer("csd-0", ByteBuffer.wrap(csd))
                    }
                }
                mc.configure(fallbackFormat, surface, null, 0)
            }
            mc.start()
            codec = mc
            activeCodecName = selection.name
            running.set(true)
            awaitingIdr.set(true)
            startOutputDrainThreadLocked(mc)
            onKeyFrameRequired()
        } catch (e: Exception) {
            teardownCodecLocked()
            onDecoderError("初始化硬件解码器 ${selection.name} 失败: ${e.message}")
        }
    }

    private fun startOutputDrainThreadLocked(mc: MediaCodec) {
        val thread = Thread({
            Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_DISPLAY)
            val bufferInfo = MediaCodec.BufferInfo()
            while (running.get()) {
                try {
                    val outIndex = mc.dequeueOutputBuffer(bufferInfo, OUTPUT_DEQUEUE_TIMEOUT_US)
                    when {
                        outIndex >= 0 -> {
                            val render = bufferInfo.size > 0
                            mc.releaseOutputBuffer(outIndex, render)
                            if (render) {
                                decodedFrames.incrementAndGet()
                                if (firstFrameEmitted.compareAndSet(false, true)) {
                                    onFirstFramePresented()
                                }
                            }
                        }

                        outIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                            val outFormat = mc.outputFormat
                            val w = resolveDimension(outFormat, MediaFormat.KEY_WIDTH, "crop-left", "crop-right")
                            val h = resolveDimension(outFormat, MediaFormat.KEY_HEIGHT, "crop-top", "crop-bottom")
                            if (w > 0 && h > 0) {
                                outputWidth.set(w)
                                outputHeight.set(h)
                                onVideoSizeChanged(w, h)
                            }
                        }
                    }
                } catch (e: MediaCodec.CodecException) {
                    synchronized(lock) {
                        handleCodecFailureLocked("MediaCodec output error: ${e.diagnosticInfo}", e.isRecoverable)
                    }
                    break
                } catch (_: IllegalStateException) {
                    break
                }
            }
        }, "linkpulse-mediacodec-out").apply {
            isDaemon = true
        }
        outputThread = thread
        thread.start()
    }

    private fun handleCodecFailureLocked(message: String, recoverable: Boolean) {
        awaitingIdr.set(true)
        val surface = currentSurface
        teardownCodecLocked()
        if (recoverable && surface != null && surface.isValid) {
            startCodecLocked(surface)
        } else {
            onDecoderError(message)
        }
    }

    private fun teardownCodecLocked() {
        running.set(false)
        val active = codec
        codec = null
        activeCodecName = null
        val thread = outputThread
        outputThread = null
        if (active != null) {
            runCatching { active.stop() }
            runCatching { active.release() }
        }
        if (thread != null && thread !== Thread.currentThread()) {
            runCatching { thread.join(300) }
        }
    }

    private data class SelectedDecoder(
        val name: String,
        val supportsLowLatency: Boolean
    )

    private fun selectHardwareDecoder(mime: String): SelectedDecoder? {
        val list = MediaCodecList(MediaCodecList.REGULAR_CODECS)
        var bestHardware: SelectedDecoder? = null
        var bestFallback: SelectedDecoder? = null

        for (info in list.codecInfos) {
            if (info.isEncoder) continue
            if (!info.supportedTypes.any { it.equals(mime, ignoreCase = true) }) continue

            val caps = runCatching { info.getCapabilitiesForType(mime) }.getOrNull() ?: continue
            val lowLatency = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                caps.isFeatureSupported(MediaCodecInfo.CodecCapabilities.FEATURE_LowLatency)
            val isHardware = info.isHardwareAccelerated && !info.isSoftwareOnly
            val candidate = SelectedDecoder(info.name, lowLatency)

            if (isHardware) {
                if (bestHardware == null || (lowLatency && !bestHardware.supportsLowLatency)) {
                    bestHardware = candidate
                }
            } else if (bestFallback == null) {
                bestFallback = candidate
            }
        }
        return bestHardware ?: bestFallback
    }

    private fun resolveDimension(
        format: MediaFormat,
        sizeKey: String,
        cropMinKey: String,
        cropMaxKey: String
    ): Int {
        if (format.containsKey(cropMinKey) && format.containsKey(cropMaxKey)) {
            return format.getInteger(cropMaxKey) - format.getInteger(cropMinKey) + 1
        }
        return if (format.containsKey(sizeKey)) format.getInteger(sizeKey) else 0
    }

    companion object {
        private const val INPUT_DEQUEUE_TIMEOUT_US = 2_000L
        private const val OUTPUT_DEQUEUE_TIMEOUT_US = 8_000L

        fun mimeTypeFor(codec: VideoCodec): String = when (codec) {
            VideoCodec.H264 -> MediaFormat.MIMETYPE_VIDEO_AVC
            VideoCodec.HEVC -> MediaFormat.MIMETYPE_VIDEO_HEVC
            VideoCodec.AV1 -> MediaFormat.MIMETYPE_VIDEO_AV1
        }

        /**
         * Extracts leading Annex-B parameter-set NALUs (H.264 SPS/PPS or HEVC VPS/SPS/PPS)
         * from a keyframe access unit so Surface recreation can pass `csd-0` immediately.
         */
        internal fun extractParameterSets(codec: VideoCodec, annexB: ByteArray): ByteArray? {
            if (codec == VideoCodec.AV1 || annexB.size < 5) return null
            val ranges = mutableListOf<IntRange>()
            var idx = findStartCode(annexB, 0)
            while (idx >= 0) {
                val scLen = if (idx + 3 < annexB.size && annexB[idx + 2] == 0.toByte() && annexB[idx + 3] == 1.toByte()) 4 else 3
                val naluStart = idx + scLen
                val next = findStartCode(annexB, naluStart)
                val naluEnd = if (next >= 0) next else annexB.size
                if (naluStart < naluEnd) {
                    val header = annexB[naluStart].toInt() and 0xFF
                    val isParamSet = when (codec) {
                        VideoCodec.H264 -> {
                            val naluType = header and 0x1F
                            naluType == 7 || naluType == 8
                        }

                        VideoCodec.HEVC -> {
                            val naluType = (header shr 1) and 0x3F
                            naluType == 32 || naluType == 33 || naluType == 34
                        }

                        VideoCodec.AV1 -> false
                    }
                    if (isParamSet) {
                        ranges.add(idx until naluEnd)
                    }
                }
                idx = next
            }
            if (ranges.isEmpty()) return null
            val total = ranges.sumOf { it.last - it.first + 1 }
            val out = ByteArray(total)
            var cursor = 0
            for (r in ranges) {
                val len = r.last - r.first + 1
                System.arraycopy(annexB, r.first, out, cursor, len)
                cursor += len
            }
            return out
        }

        private fun findStartCode(data: ByteArray, from: Int): Int {
            var i = from
            while (i + 3 <= data.size) {
                if (data[i] == 0.toByte() && data[i + 1] == 0.toByte()) {
                    if (data[i + 2] == 1.toByte()) return i
                    if (i + 4 <= data.size && data[i + 2] == 0.toByte() && data[i + 3] == 1.toByte()) return i
                }
                i++
            }
            return -1
        }
    }
}
