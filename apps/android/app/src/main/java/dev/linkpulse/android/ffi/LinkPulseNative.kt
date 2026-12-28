package dev.linkpulse.android.ffi

import dev.linkpulse.android.model.AuthSessionState
import dev.linkpulse.android.model.CapabilityGate
import dev.linkpulse.android.model.DeviceInfo
import dev.linkpulse.android.model.HostCapabilities
import dev.linkpulse.android.model.LpFfiStatus
import dev.linkpulse.android.model.LpTouchAction
import dev.linkpulse.android.model.NativeControllerEvent
import dev.linkpulse.android.model.NativeSessionDescriptor
import dev.linkpulse.android.model.SessionEventDeduplicator
import dev.linkpulse.android.model.SessionRequest
import dev.linkpulse.android.model.SpkiValidator
import dev.linkpulse.android.model.TerminalOpenRequest
import dev.linkpulse.android.model.TerminalSessionInfo
import dev.linkpulse.android.model.TransferItem
import dev.linkpulse.android.model.TransferRequest
import dev.linkpulse.android.model.TrustedHostRecord
import dev.linkpulse.android.model.VideoCodec
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.Closeable
import java.nio.ByteBuffer
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/**
 * Result tuple instantiated directly by `linkpulse_jni.c` (`(ILjava/lang/String;)V`) for
 * FFI calls that return `LpFfiStatus` alongside an out-parameter JSON string.
 */
data class NativeJsonResult(
    val statusCode: Int,
    val json: String?
) {
    val status: LpFfiStatus get() = LpFfiStatus.fromCode(statusCode)
}

/**
 * Callback interface invoked from native Rust worker threads via `linkpulse_jni.c`.
 *
 * CRITICAL CONTRACT (`crates/linkpulse-ffi/include/linkpulse_ffi.h` §4):
 * `annexB` and `opusPacket` are zero-copy borrowed `DirectByteBuffer` views valid ONLY for the
 * synchronous duration of the callback invocation. Receivers MUST consume or copy before returning.
 */
interface NativeCallbackDispatcher {
    fun onNativeEvent(eventJson: String)
    fun onNativeVideoFrame(annexB: ByteBuffer, ptsUs: Long, isIdr: Boolean)
    fun onNativeAudioPacket(opusPacket: ByteBuffer, ptsUs: Long)
}

fun interface VideoFrameSink {
    fun onVideoFrame(annexB: ByteBuffer, ptsUs: Long, isIdr: Boolean)
}

fun interface AudioPacketSink {
    fun onAudioPacket(opusPacket: ByteBuffer, ptsUs: Long)
}

data class NegotiatedVideoFormat(
    val videoFormat: Int,
    val videoCodec: VideoCodec,
    val width: Int = 0,
    val height: Int = 0,
    val fps: Int = 0,
    val is10Bit: Boolean = false
)

fun interface VideoFormatSink {
    fun onVideoFormatNegotiated(format: NegotiatedVideoFormat)
}

class LinkPulseFfiException(
    val status: LpFfiStatus,
    message: String
) : RuntimeException("$message (status=${status.name}/${status.code})")

/**
 * Injectable low-level binding surface mirroring the 20 JNI entrypoints in `linkpulse_jni.c`
 * (the 21st C-ABI function, `lp_ffi_free_string`, is enforced internally inside `linkpulse_jni.c`).
 * Separating this interface allows pure-JVM JUnit verification without loading `.so` binaries.
 */
internal interface LinkPulseNativeBindings {
    fun abiVersion(): Int
    fun clientCreate(dataDir: String, deviceName: String): Long
    fun clientDestroy(ctxPtr: Long)
    fun setCallbacks(ctxPtr: Long, dispatcher: NativeCallbackDispatcher?): Int
    fun listDevicesJson(ctxPtr: Long): String?
    fun getAuthStateJson(ctxPtr: Long): String?
    fun getCapabilitiesJson(ctxPtr: Long): String?
    fun redeemLanPairJson(
        ctxPtr: Long,
        targetAddr: String,
        code: String,
        expectedSpki: String
    ): NativeJsonResult?
    fun revokeHost(ctxPtr: Long, deviceId: String): Int
    fun startSessionJson(ctxPtr: Long, sessionRequestJson: String): NativeJsonResult?
    fun stopSession(ctxPtr: Long): Int
    fun sendTouch(
        ctxPtr: Long,
        pointerId: Int,
        action: Int,
        xNorm: Float,
        yNorm: Float,
        pressure: Float
    ): Int
    fun sendMouseAbs(
        ctxPtr: Long,
        x: Short,
        y: Short,
        refWidth: Short,
        refHeight: Short
    ): Int
    fun sendKey(ctxPtr: Long, vkCode: Short, pressed: Boolean, modifiers: Byte): Int
    fun clipboardSyncText(ctxPtr: Long, targetDeviceId: String, text: String): Int
    fun fileTransferEnqueueJson(ctxPtr: Long, transferRequestJson: String): NativeJsonResult?
    fun terminalOpenJson(ctxPtr: Long, openRequestJson: String): NativeJsonResult?
    fun terminalWriteB64(ctxPtr: Long, terminalId: String, dataB64: String): Int
    fun terminalResize(ctxPtr: Long, terminalId: String, cols: Int, rows: Int): Int
    fun terminalClose(ctxPtr: Long, terminalId: String): Int
}

/**
 * Safe Kotlin wrapper over `liblinkpulse_jni.so` (`linkpulse_jni.c` -> `crates/linkpulse-ffi`).
 *
 * Thread-safety & lifecycle guarantees:
 * - Guards native handle lifetime with a [ReentrantReadWriteLock] so [close] never races with
 *   concurrent FFI calls from UI/IO/touch threads.
 * - Verifies [EXPECTED_ABI_VERSION] before initializing the Rust client.
 * - Applies [SessionEventDeduplicator] to all inbound JSON events exposed via [events].
 * - Routes borrowed zero-copy DirectByteBuffer frames synchronously to [videoFrameSink] and
 *   [audioPacketSink] with zero heap allocation on the hot path.
 */
class LinkPulseNative internal constructor(
    bindingsOverride: LinkPulseNativeBindings?,
    private val deduplicator: SessionEventDeduplicator = SessionEventDeduplicator()
) : Closeable {

    private val bindings: LinkPulseNativeBindings = bindingsOverride ?: object : LinkPulseNativeBindings {
        override fun abiVersion(): Int {
            ensureNativeLoaded()
            return nativeAbiVersion()
        }

        override fun clientCreate(dataDir: String, deviceName: String): Long {
            ensureNativeLoaded()
            return nativeClientCreate(dataDir, deviceName)
        }

        override fun clientDestroy(ctxPtr: Long) = nativeClientDestroy(ctxPtr)

        override fun setCallbacks(ctxPtr: Long, dispatcher: NativeCallbackDispatcher?): Int =
            nativeSetCallbacks(ctxPtr, dispatcher)

        override fun listDevicesJson(ctxPtr: Long): String? = nativeListDevicesJson(ctxPtr)
        override fun getAuthStateJson(ctxPtr: Long): String? = nativeGetAuthStateJson(ctxPtr)
        override fun getCapabilitiesJson(ctxPtr: Long): String? = nativeGetCapabilitiesJson(ctxPtr)

        override fun redeemLanPairJson(
            ctxPtr: Long,
            targetAddr: String,
            code: String,
            expectedSpki: String
        ): NativeJsonResult? = nativeRedeemLanPairJson(ctxPtr, targetAddr, code, expectedSpki)

        override fun revokeHost(ctxPtr: Long, deviceId: String): Int =
            nativeRevokeHost(ctxPtr, deviceId)

        override fun startSessionJson(ctxPtr: Long, sessionRequestJson: String): NativeJsonResult? =
            nativeStartSessionJson(ctxPtr, sessionRequestJson)

        override fun stopSession(ctxPtr: Long): Int = nativeStopSession(ctxPtr)

        override fun sendTouch(
            ctxPtr: Long,
            pointerId: Int,
            action: Int,
            xNorm: Float,
            yNorm: Float,
            pressure: Float
        ): Int = nativeSendTouch(ctxPtr, pointerId, action, xNorm, yNorm, pressure)

        override fun sendMouseAbs(
            ctxPtr: Long,
            x: Short,
            y: Short,
            refWidth: Short,
            refHeight: Short
        ): Int = nativeSendMouseAbs(ctxPtr, x, y, refWidth, refHeight)

        override fun sendKey(
            ctxPtr: Long,
            vkCode: Short,
            pressed: Boolean,
            modifiers: Byte
        ): Int = nativeSendKey(ctxPtr, vkCode, pressed, modifiers)

        override fun clipboardSyncText(ctxPtr: Long, targetDeviceId: String, text: String): Int =
            nativeClipboardSyncText(ctxPtr, targetDeviceId, text)

        override fun fileTransferEnqueueJson(ctxPtr: Long, transferRequestJson: String): NativeJsonResult? =
            nativeFileTransferEnqueueJson(ctxPtr, transferRequestJson)

        override fun terminalOpenJson(ctxPtr: Long, openRequestJson: String): NativeJsonResult? =
            nativeTerminalOpenJson(ctxPtr, openRequestJson)

        override fun terminalWriteB64(ctxPtr: Long, terminalId: String, dataB64: String): Int =
            nativeTerminalWriteB64(ctxPtr, terminalId, dataB64)

        override fun terminalResize(ctxPtr: Long, terminalId: String, cols: Int, rows: Int): Int =
            nativeTerminalResize(ctxPtr, terminalId, cols, rows)

        override fun terminalClose(ctxPtr: Long, terminalId: String): Int =
            nativeTerminalClose(ctxPtr, terminalId)
    }

    private val handleLock = ReentrantReadWriteLock()
    private var ctxHandle: Long = 0L

    @Volatile
    var videoFrameSink: VideoFrameSink? = null

    @Volatile
    var audioPacketSink: AudioPacketSink? = null

    @Volatile
    var videoFormatSink: VideoFormatSink? = null

    @Volatile
    var activeNegotiatedVideoFormat: NegotiatedVideoFormat? = null
        private set

    private val _rawEvents = MutableSharedFlow<String>(
        replay = 0,
        extraBufferCapacity = 128,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    val rawEvents: SharedFlow<String> = _rawEvents.asSharedFlow()

    private val _events = MutableSharedFlow<NativeControllerEvent>(
        replay = 0,
        extraBufferCapacity = 128,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    val events: SharedFlow<NativeControllerEvent> = _events.asSharedFlow()

    private val dispatcher = object : NativeCallbackDispatcher {
        override fun onNativeEvent(eventJson: String) {
            _rawEvents.tryEmit(eventJson)
            val parsed = runCatching {
                jsonCodec.decodeFromString<NativeControllerEvent>(eventJson)
            }.getOrNull() ?: return
            if (deduplicator.shouldAccept(parsed)) {
                if (parsed.type == "video_format_negotiated") {
                    parsed.resolvedVideoCodec()?.let { codec ->
                        val negotiated = NegotiatedVideoFormat(
                            videoFormat = parsed.videoFormat ?: 0,
                            videoCodec = codec,
                            width = parsed.width ?: 0,
                            height = parsed.height ?: 0,
                            fps = parsed.fps ?: 0,
                            is10Bit = parsed.resolvedIs10Bit()
                        )
                        activeNegotiatedVideoFormat = negotiated
                        videoFormatSink?.onVideoFormatNegotiated(negotiated)
                    }
                }
                _events.tryEmit(parsed)
            }
        }

        override fun onNativeVideoFrame(annexB: ByteBuffer, ptsUs: Long, isIdr: Boolean) {
            // Consumed synchronously before returning to Rust (`linkpulse_ffi.h` ownership rule #4)
            videoFrameSink?.onVideoFrame(annexB, ptsUs, isIdr)
        }

        override fun onNativeAudioPacket(opusPacket: ByteBuffer, ptsUs: Long) {
            // Consumed synchronously before returning to Rust (`linkpulse_ffi.h` ownership rule #4)
            audioPacketSink?.onAudioPacket(opusPacket, ptsUs)
        }
    }

    constructor() : this(bindingsOverride = null)

    val isOpen: Boolean
        get() = handleLock.read { ctxHandle != 0L }

    fun abiVersion(): Int = bindings.abiVersion()

    /**
     * Verifies frozen C-ABI version (`LINKPULSE_FFI_ABI_VERSION == 1`), creates the pure-controller
     * Rust client handle, and registers JavaVM callbacks.
     */
    fun initialize(dataDir: String, deviceName: String) {
        val version = bindings.abiVersion()
        if (version != EXPECTED_ABI_VERSION) {
            throw LinkPulseFfiException(
                LpFfiStatus.ERR_UNSUPPORTED,
                "Incompatible linkpulse_ffi ABI version: expected=$EXPECTED_ABI_VERSION, actual=$version"
            )
        }
        require(dataDir.isNotBlank()) { "dataDir must not be blank" }
        require(deviceName.isNotBlank()) { "deviceName must not be blank" }

        handleLock.write {
            if (ctxHandle != 0L) return
            val created = bindings.clientCreate(dataDir, deviceName)
            if (created == 0L) {
                throw LinkPulseFfiException(
                    LpFfiStatus.ERR_INTERNAL,
                    "lp_ffi_client_create returned NULL"
                )
            }
            val cbStatus = LpFfiStatus.fromCode(bindings.setCallbacks(created, dispatcher))
            if (!cbStatus.isOk) {
                bindings.clientDestroy(created)
                throw LinkPulseFfiException(cbStatus, "lp_ffi_set_callbacks failed")
            }
            ctxHandle = created
        }
    }

    fun beginSessionAttempt(attemptId: String) {
        deduplicator.beginAttempt(attemptId)
    }

    fun listDevices(): List<DeviceInfo> = withHandle { handle ->
        val raw = bindings.listDevicesJson(handle)
            ?: throw LinkPulseFfiException(LpFfiStatus.ERR_INTERNAL, "lp_ffi_list_devices_json returned null")
        jsonCodec.decodeFromString(raw)
    }

    fun getAuthState(): AuthSessionState = withHandle { handle ->
        val raw = bindings.getAuthStateJson(handle)
            ?: throw LinkPulseFfiException(LpFfiStatus.ERR_INTERNAL, "lp_ffi_get_auth_state_json returned null")
        jsonCodec.decodeFromString(raw)
    }

    fun getCapabilities(): HostCapabilities = withHandle { handle ->
        val raw = bindings.getCapabilitiesJson(handle)
            ?: throw LinkPulseFfiException(LpFfiStatus.ERR_INTERNAL, "lp_ffi_get_capabilities_json returned null")
        jsonCodec.decodeFromString(raw)
    }

    /**
     * Redeems a 6-digit LAN trust code over pinned TLS 1.3 (`lp_ffi_redeem_lan_pair_json`).
     * Enforces complete 64-hex SPKI SHA-256 validation BEFORE crossing JNI.
     */
    fun redeemLanPair(
        targetAddr: String,
        code: String,
        expectedSpki: String
    ): TrustedHostRecord {
        val normalizedSpki = SpkiValidator.normalizeSpkiSha256(expectedSpki)
            ?: throw LinkPulseFfiException(
                LpFfiStatus.ERR_INVALID_ARG,
                "拒绝无完整 64 位十六进制 SPKI SHA-256 指纹的局域网配对请求"
            )
        val normalizedCode = SpkiValidator.normalizeTrustCode(code)
        if (normalizedCode.length != 6) {
            throw LinkPulseFfiException(
                LpFfiStatus.ERR_INVALID_ARG,
                "6 位信任码格式无效"
            )
        }
        return withHandle { handle ->
            val res = bindings.redeemLanPairJson(handle, targetAddr.trim(), normalizedCode, normalizedSpki)
                ?: throw LinkPulseFfiException(LpFfiStatus.ERR_INTERNAL, "JNI returned null NativeJsonResult")
            requireJsonResult(res, "lp_ffi_redeem_lan_pair_json")
        }
    }

    fun revokeHost(deviceId: String) {
        if (deviceId.isBlank()) {
            throw LinkPulseFfiException(LpFfiStatus.ERR_INVALID_ARG, "deviceId must not be blank")
        }
        withHandle { handle ->
            requireOk(bindings.revokeHost(handle, deviceId), "lp_ffi_revoke_host")
        }
    }

    fun startSession(request: SessionRequest): NativeSessionDescriptor = withHandle { handle ->
        activeNegotiatedVideoFormat = null
        request.attemptId?.takeIf { it.isNotBlank() }?.let { deduplicator.beginAttempt(it) }
        val payload = jsonCodec.encodeToString(request)
        val res = bindings.startSessionJson(handle, payload)
            ?: throw LinkPulseFfiException(LpFfiStatus.ERR_INTERNAL, "JNI returned null NativeJsonResult")
        val descriptor: NativeSessionDescriptor = requireJsonResult(res, "lp_ffi_start_session_json")
        deduplicator.adoptSessionDescriptor(descriptor.attemptId, descriptor.sessionId)
        if (activeNegotiatedVideoFormat == null) {
            descriptor.resolvedVideoCodec()?.let { codec ->
                activeNegotiatedVideoFormat = NegotiatedVideoFormat(
                    videoFormat = descriptor.videoFormat ?: 0,
                    videoCodec = codec,
                    width = descriptor.clientWidth ?: 0,
                    height = descriptor.clientHeight ?: 0,
                    fps = descriptor.clientFps ?: 0,
                    is10Bit = descriptor.resolvedIs10Bit()
                )
            }
        }
        descriptor
    }

    fun stopSession() {
        activeNegotiatedVideoFormat = null
        withHandle { handle ->
            requireOk(bindings.stopSession(handle), "lp_ffi_stop_session")
        }
        deduplicator.reset()
    }

    /**
     * Hot-path multi-touch input (`lp_ffi_send_touch`). Returns status code directly without
     * allocating exceptions on normal flow.
     */
    fun sendTouch(
        pointerId: Int,
        action: LpTouchAction,
        xNorm: Float,
        yNorm: Float,
        pressure: Float
    ): LpFfiStatus = handleLock.read {
        val handle = ctxHandle
        if (handle == 0L) return LpFfiStatus.ERR_NOT_CONNECTED
        val clampedX = xNorm.coerceIn(0f, 1f)
        val clampedY = yNorm.coerceIn(0f, 1f)
        val clampedPressure = pressure.coerceIn(0f, 1f)
        LpFfiStatus.fromCode(
            bindings.sendTouch(handle, pointerId, action.code, clampedX, clampedY, clampedPressure)
        )
    }

    fun sendMouseAbs(
        x: Short,
        y: Short,
        refWidth: Short,
        refHeight: Short
    ): LpFfiStatus = handleLock.read {
        val handle = ctxHandle
        if (handle == 0L) return LpFfiStatus.ERR_NOT_CONNECTED
        LpFfiStatus.fromCode(bindings.sendMouseAbs(handle, x, y, refWidth, refHeight))
    }

    fun sendKey(
        vkCode: Short,
        pressed: Boolean,
        modifiers: Byte
    ): LpFfiStatus = handleLock.read {
        val handle = ctxHandle
        if (handle == 0L) return LpFfiStatus.ERR_NOT_CONNECTED
        LpFfiStatus.fromCode(bindings.sendKey(handle, vkCode, pressed, modifiers))
    }

    fun clipboardSyncText(targetDeviceId: String, text: String) {
        val byteLen = text.toByteArray(Charsets.UTF_8).size
        if (byteLen > CapabilityGate.MAX_CLIPBOARD_BYTES) {
            throw LinkPulseFfiException(
                LpFfiStatus.ERR_INVALID_ARG,
                "剪贴板文本超出 1 MiB 限制 ($byteLen bytes)"
            )
        }
        withHandle { handle ->
            requireOk(
                bindings.clipboardSyncText(handle, targetDeviceId, text),
                "lp_ffi_clipboard_sync_text"
            )
        }
    }

    fun enqueueTransfer(request: TransferRequest): TransferItem = withHandle { handle ->
        val payload = jsonCodec.encodeToString(request)
        val res = bindings.fileTransferEnqueueJson(handle, payload)
            ?: throw LinkPulseFfiException(LpFfiStatus.ERR_INTERNAL, "JNI returned null NativeJsonResult")
        requireJsonResult(res, "lp_ffi_file_transfer_enqueue_json")
    }

    fun terminalOpen(request: TerminalOpenRequest): TerminalSessionInfo = withHandle { handle ->
        val payload = jsonCodec.encodeToString(request)
        val res = bindings.terminalOpenJson(handle, payload)
            ?: throw LinkPulseFfiException(LpFfiStatus.ERR_INTERNAL, "JNI returned null NativeJsonResult")
        requireJsonResult(res, "lp_ffi_terminal_open_json")
    }

    fun terminalWriteB64(terminalId: String, dataB64: String) {
        withHandle { handle ->
            requireOk(
                bindings.terminalWriteB64(handle, terminalId, dataB64),
                "lp_ffi_terminal_write_b64"
            )
        }
    }

    fun terminalResize(terminalId: String, cols: Int, rows: Int) {
        if (cols !in 1..65535 || rows !in 1..65535) {
            throw LinkPulseFfiException(
                LpFfiStatus.ERR_INVALID_ARG,
                "终端尺寸超出范围: ${cols}x${rows}"
            )
        }
        withHandle { handle ->
            requireOk(
                bindings.terminalResize(handle, terminalId, cols, rows),
                "lp_ffi_terminal_resize"
            )
        }
    }

    fun terminalClose(terminalId: String) {
        withHandle { handle ->
            requireOk(bindings.terminalClose(handle, terminalId), "lp_ffi_terminal_close")
        }
    }

    override fun close() {
        handleLock.write {
            val handle = ctxHandle
            if (handle != 0L) {
                ctxHandle = 0L
                videoFrameSink = null
                audioPacketSink = null
                videoFormatSink = null
                activeNegotiatedVideoFormat = null
                bindings.setCallbacks(handle, null)
                bindings.clientDestroy(handle)
                deduplicator.reset()
            }
        }
    }

    private inline fun <T> withHandle(block: (Long) -> T): T = handleLock.read {
        val handle = ctxHandle
        if (handle == 0L) {
            throw LinkPulseFfiException(
                LpFfiStatus.ERR_NOT_CONNECTED,
                "LinkPulseNative handle is not initialized or already destroyed"
            )
        }
        block(handle)
    }

    private fun requireOk(statusCode: Int, opName: String) {
        val status = LpFfiStatus.fromCode(statusCode)
        if (!status.isOk) {
            throw LinkPulseFfiException(status, "$opName failed")
        }
    }

    private inline fun <reified T> requireJsonResult(result: NativeJsonResult, opName: String): T {
        if (!result.status.isOk) {
            throw LinkPulseFfiException(result.status, "$opName failed")
        }
        val payload = result.json
            ?: throw LinkPulseFfiException(LpFfiStatus.ERR_INTERNAL, "$opName returned empty JSON")
        return jsonCodec.decodeFromString(payload)
    }

    /* -------------------------------------------------------------------------
     * Direct JNI declarations (1:1 exact symbol match with `linkpulse_jni.c`)
     * ------------------------------------------------------------------------- */
    private external fun nativeAbiVersion(): Int
    private external fun nativeClientCreate(dataDir: String, deviceName: String): Long
    private external fun nativeClientDestroy(ctxPtr: Long)
    private external fun nativeSetCallbacks(ctxPtr: Long, dispatcher: NativeCallbackDispatcher?): Int
    private external fun nativeListDevicesJson(ctxPtr: Long): String?
    private external fun nativeGetAuthStateJson(ctxPtr: Long): String?
    private external fun nativeGetCapabilitiesJson(ctxPtr: Long): String?
    private external fun nativeRedeemLanPairJson(
        ctxPtr: Long,
        targetAddr: String,
        code: String,
        expectedSpki: String
    ): NativeJsonResult?
    private external fun nativeRevokeHost(ctxPtr: Long, deviceId: String): Int
    private external fun nativeStartSessionJson(ctxPtr: Long, sessionRequestJson: String): NativeJsonResult?
    private external fun nativeStopSession(ctxPtr: Long): Int
    private external fun nativeSendTouch(
        ctxPtr: Long,
        pointerId: Int,
        action: Int,
        xNorm: Float,
        yNorm: Float,
        pressure: Float
    ): Int
    private external fun nativeSendMouseAbs(
        ctxPtr: Long,
        x: Short,
        y: Short,
        refWidth: Short,
        refHeight: Short
    ): Int
    private external fun nativeSendKey(ctxPtr: Long, vkCode: Short, pressed: Boolean, modifiers: Byte): Int
    private external fun nativeClipboardSyncText(ctxPtr: Long, targetDeviceId: String, text: String): Int
    private external fun nativeFileTransferEnqueueJson(ctxPtr: Long, transferRequestJson: String): NativeJsonResult?
    private external fun nativeTerminalOpenJson(ctxPtr: Long, openRequestJson: String): NativeJsonResult?
    private external fun nativeTerminalWriteB64(ctxPtr: Long, terminalId: String, dataB64: String): Int
    private external fun nativeTerminalResize(ctxPtr: Long, terminalId: String, cols: Int, rows: Int): Int
    private external fun nativeTerminalClose(ctxPtr: Long, terminalId: String): Int

    companion object {
        const val EXPECTED_ABI_VERSION: Int = 1

        val jsonCodec: Json = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
            explicitNulls = false
        }

        @Volatile
        private var nativeLoaded: Boolean = false

        private fun ensureNativeLoaded() {
            if (!nativeLoaded) {
                synchronized(this) {
                    if (!nativeLoaded) {
                        System.loadLibrary("linkpulse_jni")
                        nativeLoaded = true
                    }
                }
            }
        }
    }
}
