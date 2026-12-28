package dev.linkpulse.android.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.math.roundToInt

/**
 * Frozen Wave 3 FFI status codes (`LpFfiStatus` in `crates/linkpulse-ffi/include/linkpulse_ffi.h`).
 */
enum class LpFfiStatus(val code: Int) {
    OK(0),
    ERR_NULL_PTR(1),
    ERR_INVALID_UTF8(2),
    ERR_INVALID_ARG(3),
    ERR_UNAUTHORIZED(4),
    ERR_UNSUPPORTED(5),
    ERR_INTERNAL(6),
    ERR_NOT_CONNECTED(7);

    val isOk: Boolean get() = this == OK

    companion object {
        fun fromCode(code: Int): LpFfiStatus =
            entries.firstOrNull { it.code == code } ?: ERR_INTERNAL
    }
}

/**
 * Frozen Wave 3 touch action enum (`LpTouchAction` in `crates/linkpulse-ffi/include/linkpulse_ffi.h`).
 */
enum class LpTouchAction(val code: Int) {
    DOWN(0),
    MOVE(1),
    UP(2),
    CANCEL(3);

    companion object {
        fun fromCode(code: Int): LpTouchAction? = entries.firstOrNull { it.code == code }
    }
}

@Serializable
enum class DeviceOs {
    @SerialName("windows") WINDOWS,
    @SerialName("macos") MACOS,
    @SerialName("ios") IOS,
    @SerialName("android") ANDROID
}

@Serializable
enum class DeviceStatus {
    @SerialName("online") ONLINE,
    @SerialName("offline") OFFLINE,
    @SerialName("connecting") CONNECTING,
    @SerialName("in_session") IN_SESSION
}

@Serializable
enum class VideoCodec {
    @SerialName("hevc") HEVC,
    @SerialName("av1") AV1,
    @SerialName("h264") H264;

    companion object {
        fun fromWireName(raw: String?): VideoCodec? = when (raw?.trim()?.lowercase()) {
            "h264", "avc" -> H264
            "hevc", "h265" -> HEVC
            "av1" -> AV1
            else -> null
        }

        fun fromVideoFormatMask(mask: Int?): VideoCodec? {
            val bits = mask ?: return null
            if (bits == 0) return null
            return when {
                (bits and 0x0000F000) != 0 -> AV1
                (bits and 0x00000F00) != 0 -> HEVC
                (bits and 0x0000000F) != 0 -> H264
                else -> null
            }
        }

        fun is10BitFormatMask(mask: Int?): Boolean =
            mask != null && (mask and 0x0000AA00) != 0
    }
}

@Serializable
enum class QualityPreset(val label: String, val maxWidth: Int, val maxHeight: Int, val maxFps: Int) {
    @SerialName("smooth") SMOOTH("流畅 1080p", 1920, 1080, 60),
    @SerialName("balanced") BALANCED("均衡 2K", 2560, 1440, 60),
    @SerialName("original") ORIGINAL("原画 4K", 3840, 2160, 120)
}

@Serializable
enum class CandidateType {
    @SerialName("lan_ipv4") LAN_IPV4,
    @SerialName("lan_ipv6") LAN_IPV6,
    @SerialName("p2p_virtual") P2P_VIRTUAL,
    @SerialName("relay") RELAY
}

@Serializable
enum class ConnectionState {
    @SerialName("disconnected") DISCONNECTED,
    @SerialName("connecting") CONNECTING,
    @SerialName("connected") CONNECTED,
    @SerialName("reconnecting") RECONNECTING
}

@Serializable
enum class HostSupportLevel {
    @SerialName("full_host") FULL_HOST,
    @SerialName("view_only_host") VIEW_ONLY_HOST,
    @SerialName("controller_only_fallback") CONTROLLER_ONLY_FALLBACK,
    @SerialName("unsupported") UNSUPPORTED
}

@Serializable
enum class VirtualDisplayCapability {
    @SerialName("unsupported") UNSUPPORTED,
    @SerialName("driver_missing") DRIVER_MISSING,
    @SerialName("ready") READY,
    @SerialName("experimental_opt_in") EXPERIMENTAL_OPT_IN
}

@Serializable
enum class AudioCaptureMode {
    @SerialName("wasapi_loopback") WASAPI_LOOPBACK,
    @SerialName("core_audio_process_tap") CORE_AUDIO_PROCESS_TAP,
    @SerialName("unavailable_muted") UNAVAILABLE_MUTED,
    @SerialName("disabled") DISABLED
}

@Serializable
enum class RemoteAuthPolicy {
    @SerialName("lan_local_trust") LAN_LOCAL_TRUST,
    @SerialName("same_account_preferred") SAME_ACCOUNT_PREFERRED,
    @SerialName("same_account_required") SAME_ACCOUNT_REQUIRED;

    companion object {
        fun fromTxtCode(raw: String?): RemoteAuthPolicy = when (raw?.trim()?.lowercase()) {
            "preferred", "same_account_preferred" -> SAME_ACCOUNT_PREFERRED
            "required", "same_account_required" -> SAME_ACCOUNT_REQUIRED
            else -> LAN_LOCAL_TRUST
        }
    }
}

@Serializable
enum class TrustOrigin {
    @SerialName("lan_interactive") LAN_INTERACTIVE,
    @SerialName("lan_otp_qr") LAN_OTP_QR,
    @SerialName("same_account") SAME_ACCOUNT
}

@Serializable
enum class TransferDirection {
    @SerialName("upload") UPLOAD,
    @SerialName("download") DOWNLOAD
}

@Serializable
enum class TransferState {
    @SerialName("pending") PENDING,
    @SerialName("active") ACTIVE,
    @SerialName("paused") PAUSED,
    @SerialName("completed") COMPLETED,
    @SerialName("cancelled") CANCELLED,
    @SerialName("failed") FAILED
}

@Serializable
enum class ConflictPolicy {
    @SerialName("rename") RENAME,
    @SerialName("overwrite") OVERWRITE,
    @SerialName("skip") SKIP
}

@Serializable
enum class TransferSourceKind {
    @SerialName("file_manager") FILE_MANAGER,
    @SerialName("window_drop") WINDOW_DROP,
    @SerialName("host_send_float") HOST_SEND_FLOAT,
    @SerialName("clipboard_file") CLIPBOARD_FILE
}

@Serializable
data class ConnectionCandidate(
    @SerialName("type") val candidateType: CandidateType,
    val addr: String,
    val priority: Int
)

@Serializable
data class DeviceCapabilities(
    val os: DeviceOs = DeviceOs.WINDOWS,
    @SerialName("max_resolution") val maxResolution: String = "1920x1080",
    @SerialName("max_fps") val maxFps: Int = 60,
    val codecs: List<VideoCodec> = listOf(VideoCodec.H264),
    @SerialName("chroma_444") val chroma444: Boolean = false,
    @SerialName("virtual_display") val virtualDisplay: Boolean = false
)

@Serializable
data class DeviceInfo(
    @SerialName("device_id") val deviceId: String,
    val name: String,
    val os: DeviceOs,
    @SerialName("os_version") val osVersion: String = "",
    val status: DeviceStatus = DeviceStatus.OFFLINE,
    @SerialName("latency_ms") val latencyMs: Int? = null,
    @SerialName("connection_label") val connectionLabel: String = "LAN",
    @SerialName("display_label") val displayLabel: String = "",
    @SerialName("codec_label") val codecLabel: String = "H.264",
    val capabilities: DeviceCapabilities = DeviceCapabilities(),
    val candidates: List<ConnectionCandidate> = emptyList(),
    @SerialName("mac_address") val macAddress: String? = null,
    @SerialName("allow_remote") val allowRemote: Boolean = true,
    @SerialName("last_seen") val lastSeen: String? = null,
    @SerialName("probe_port") val probePort: Int? = null,
    @SerialName("is_self") val isSelf: Boolean = false,
    @SerialName("apollo_http_port") val apolloHttpPort: Int? = null,
    @SerialName("apollo_https_port") val apolloHttpsPort: Int? = null,
    @SerialName("is_trusted") val isTrusted: Boolean = false,
    @SerialName("trust_origin") val trustOrigin: TrustOrigin? = null,
    @SerialName("spki_sha256") val spkiSha256: String? = null
)

@Serializable
data class ToolCapabilities(
    @SerialName("bus_tls_h2") val busTlsH2: Boolean = false,
    val terminal: Boolean = false,
    @SerialName("port_mapping") val portMapping: Boolean = false,
    @SerialName("clipboard_text") val clipboardText: Boolean = false,
    @SerialName("clipboard_files") val clipboardFiles: Boolean = false,
    @SerialName("file_transfer") val fileTransfer: Boolean = false,
    @SerialName("drag_drop") val dragDrop: Boolean = false,
    @SerialName("host_send_float") val hostSendFloat: Boolean = false
)

@Serializable
data class ToolPermission(
    @SerialName("clipboard_read") val clipboardRead: Boolean = false,
    @SerialName("clipboard_write") val clipboardWrite: Boolean = false,
    @SerialName("file_upload") val fileUpload: Boolean = false,
    @SerialName("file_download") val fileDownload: Boolean = false,
    val terminal: Boolean = false,
    @SerialName("port_mapping") val portMapping: Boolean = false
) {
    fun intersect(other: ToolPermission): ToolPermission = ToolPermission(
        clipboardRead = clipboardRead && other.clipboardRead,
        clipboardWrite = clipboardWrite && other.clipboardWrite,
        fileUpload = fileUpload && other.fileUpload,
        fileDownload = fileDownload && other.fileDownload,
        terminal = terminal && other.terminal,
        portMapping = portMapping && other.portMapping
    )

    companion object {
        val NONE = ToolPermission()
    }
}

@Serializable
data class SessionPermission(
    val view: Boolean = true,
    val input: Boolean = false,
    val tools: ToolPermission = ToolPermission.NONE
) {
    fun intersect(other: SessionPermission): SessionPermission = SessionPermission(
        view = view && other.view,
        input = input && other.input,
        tools = tools.intersect(other.tools)
    )

    companion object {
        val VIEW_ONLY = SessionPermission(view = true, input = false, tools = ToolPermission.NONE)
        val CONTROL_ONLY = SessionPermission(view = true, input = true, tools = ToolPermission.NONE)
    }
}

@Serializable
data class HostCapabilities(
    @SerialName("contract_version") val contractVersion: Int = 1,
    @SerialName("support_level") val supportLevel: HostSupportLevel = HostSupportLevel.CONTROLLER_ONLY_FALLBACK,
    @SerialName("virtual_display") val virtualDisplay: VirtualDisplayCapability = VirtualDisplayCapability.UNSUPPORTED,
    @SerialName("audio_capture") val audioCapture: AudioCaptureMode = AudioCaptureMode.DISABLED,
    val codecs: List<VideoCodec> = listOf(VideoCodec.H264, VideoCodec.HEVC),
    @SerialName("supports_hevc_10bit") val supportsHevc10Bit: Boolean = false,
    @SerialName("supports_av1") val supportsAv1: Boolean = false,
    @SerialName("supports_yuv444") val supportsYuv444: Boolean = false,
    @SerialName("supports_sas") val supportsSas: Boolean = true,
    @SerialName("supports_per_client_virtual_display") val supportsPerClientVirtualDisplay: Boolean = false,
    @SerialName("max_width") val maxWidth: Int = 1920,
    @SerialName("max_height") val maxHeight: Int = 1080,
    @SerialName("max_fps") val maxFps: Int = 60,
    @SerialName("stream_http_port") val streamHttpPort: Int = 48189,
    @SerialName("stream_https_port") val streamHttpsPort: Int = 48184,
    @SerialName("lan_ctrl_port") val lanCtrlPort: Int = 48191,
    @SerialName("rtsp_port") val rtspPort: Int = 48210,
    @SerialName("gpu_adapter") val gpuAdapter: String? = null,
    val tools: ToolCapabilities = ToolCapabilities()
)

@Serializable
data class UserProfile(
    @SerialName("user_id") val userId: String,
    val account: String,
    @SerialName("display_name") val displayName: String
)

@Serializable
data class AuthSessionState(
    val authenticated: Boolean = false,
    @SerialName("server_url") val serverUrl: String = "",
    val user: UserProfile? = null,
    @SerialName("connection_state") val connectionState: ConnectionState = ConnectionState.DISCONNECTED
)

@Serializable
data class TrustedHostRecord(
    @SerialName("device_id") val deviceId: String,
    val name: String,
    val os: DeviceOs = DeviceOs.WINDOWS,
    @SerialName("spki_sha256") val spkiSha256: String,
    val origin: TrustOrigin = TrustOrigin.LAN_OTP_QR,
    @SerialName("last_known_addr") val lastKnownAddr: String? = null,
    @SerialName("stream_http_port") val streamHttpPort: Int? = null,
    @SerialName("stream_https_port") val streamHttpsPort: Int? = null,
    @SerialName("lan_ctrl_port") val lanCtrlPort: Int? = null,
    @SerialName("mac_address") val macAddress: String? = null,
    @SerialName("account_id") val accountId: String? = null,
    @SerialName("trusted_at") val trustedAt: String = "",
    @SerialName("last_connected_at") val lastConnectedAt: String? = null
)

@Serializable
data class SessionRequest(
    @SerialName("target_device_id") val targetDeviceId: String,
    val quality: QualityPreset = QualityPreset.BALANCED,
    @SerialName("view_only") val viewOnly: Boolean = false,
    @SerialName("virtual_display") val virtualDisplay: Boolean = false,
    @SerialName("client_width") val clientWidth: Int = 1920,
    @SerialName("client_height") val clientHeight: Int = 1080,
    @SerialName("client_fps") val clientFps: Int = 60,
    @SerialName("client_name") val clientName: String? = null,
    @SerialName("controller_spki_sha256") val controllerSpkiSha256: String? = null,
    @SerialName("requested_permissions") val requestedPermissions: SessionPermission? = null,
    @SerialName("attempt_id") val attemptId: String? = null,
    @SerialName("host_addr") val hostAddr: String? = null,
    @SerialName("host_spki_sha256") val hostSpkiSha256: String? = null
)

@Serializable
data class NativeSessionDescriptor(
    @SerialName("session_id") val sessionId: String,
    @SerialName("attempt_id") val attemptId: String? = null,
    @SerialName("target_device_id") val targetDeviceId: String,
    val quality: QualityPreset = QualityPreset.BALANCED,
    val backend: String = "android_mediacodec_surfaceview",
    @SerialName("view_only") val viewOnly: Boolean = false,
    @SerialName("virtual_display") val virtualDisplay: Boolean = false,
    @SerialName("client_width") val clientWidth: Int? = null,
    @SerialName("client_height") val clientHeight: Int? = null,
    @SerialName("client_fps") val clientFps: Int? = null,
    @SerialName("media_connected") val mediaConnected: Boolean? = null,
    @SerialName("video_codec") val videoCodec: String? = null,
    @SerialName("video_format") val videoFormat: Int? = null,
    @SerialName("effective_permissions") val effectivePermissions: SessionPermission? = null,
    @SerialName("host_spki_sha256") val hostSpkiSha256: String? = null
) {
    /**
     * Resolves the real negotiated [VideoCodec] from Rust FFI (`video_codec` / `video_format`),
     * returning `null` when absent (e.g. tools-only or bus-only sessions).
     */
    fun resolvedVideoCodec(): VideoCodec? =
        VideoCodec.fromWireName(videoCodec) ?: VideoCodec.fromVideoFormatMask(videoFormat)

    fun resolvedIs10Bit(): Boolean = VideoCodec.is10BitFormatMask(videoFormat)
    /**
     * Strictly verifies that `host_spki_sha256` is present, valid 64-hex, and matches the pinned
     * trusted host SPKI (C19 fail-closed verification).
     */
    fun requireVerifiedHostSpki(expectedPinnedSpki: String): Result<String> {
        val expected = SpkiValidator.normalizeSpkiSha256(expectedPinnedSpki)
            ?: return Result.failure(IllegalArgumentException("本地固定主机 SPKI 指纹无效"))
        val actual = SpkiValidator.normalizeSpkiSha256(hostSpkiSha256)
            ?: return Result.failure(
                IllegalStateException("会话描述符缺少或包含非法 host_spki_sha256，已按 Fail-Closed 中止会话")
            )
        if (actual != expected) {
            return Result.failure(
                SecurityException("远端主机 host_spki_sha256 与固定信任指纹不匹配，已按 Fail-Closed 中止会话")
            )
        }
        return Result.success(actual)
    }
}

@Serializable
data class SessionEventMeta(
    @SerialName("attempt_id") val attemptId: String? = null,
    @SerialName("session_id") val sessionId: String? = null,
    val seq: Long = 0L
)

/**
 * Unified native event envelope received from `LpEventCallback` (`linkpulse_ffi.h`).
 * Tolerates both flat (`attempt_id`, `session_id`, `seq`) and nested `meta` forms emitted by FFI.
 */
@Serializable
data class NativeControllerEvent(
    val type: String = "session_status",
    @SerialName("session_id") val sessionId: String? = null,
    @SerialName("target_device_id") val targetDeviceId: String? = null,
    val phase: String? = null,
    val message: String? = null,
    val reason: String? = null,
    @SerialName("attempt_id") val attemptId: String? = null,
    val seq: Long? = null,
    val meta: SessionEventMeta? = null,
    @SerialName("terminal_id") val terminalId: String? = null,
    @SerialName("data_b64") val dataB64: String? = null,
    @SerialName("transfer_item") val transferItem: TransferItem? = null,
    @SerialName("rtt_ms") val rttMs: Int? = null,
    val fps: Int? = null,
    val width: Int? = null,
    val height: Int? = null,
    @SerialName("bitrate_kbps") val bitrateKbps: Int? = null,
    val codec: VideoCodec? = null,
    @SerialName("video_codec") val videoCodec: String? = null,
    @SerialName("video_format") val videoFormat: Int? = null,
    @SerialName("is_10bit") val is10Bit: Boolean? = null
) {
    fun effectiveSeq(): Long = seq ?: meta?.seq ?: 0L
    fun effectiveAttemptId(): String? = attemptId ?: meta?.attemptId
    fun effectiveSessionId(): String? = sessionId ?: meta?.sessionId
    fun resolvedVideoCodec(): VideoCodec? =
        VideoCodec.fromWireName(videoCodec)
            ?: VideoCodec.fromVideoFormatMask(videoFormat)
            ?: codec
    fun resolvedIs10Bit(): Boolean = is10Bit ?: VideoCodec.is10BitFormatMask(videoFormat)
}

@Serializable
data class TransferRequest(
    @SerialName("transfer_id") val transferId: String,
    val direction: TransferDirection = TransferDirection.UPLOAD,
    @SerialName("source_kind") val sourceKind: TransferSourceKind = TransferSourceKind.FILE_MANAGER,
    @SerialName("local_path") val localPath: String,
    @SerialName("remote_dir") val remoteDir: String = "Downloads",
    @SerialName("conflict_policy") val conflictPolicy: ConflictPolicy = ConflictPolicy.RENAME
)

@Serializable
data class TransferItem(
    @SerialName("transfer_id") val transferId: String,
    val direction: TransferDirection = TransferDirection.UPLOAD,
    @SerialName("source_kind") val sourceKind: TransferSourceKind = TransferSourceKind.FILE_MANAGER,
    @SerialName("file_name") val fileName: String,
    @SerialName("local_path") val localPath: String = "",
    @SerialName("remote_path") val remotePath: String = "",
    @SerialName("total_bytes") val totalBytes: Long = 0L,
    @SerialName("transferred_bytes") val transferredBytes: Long = 0L,
    val sha256: String? = null,
    val state: TransferState = TransferState.PENDING,
    @SerialName("conflict_policy") val conflictPolicy: ConflictPolicy = ConflictPolicy.RENAME,
    val error: String? = null
)

@Serializable
data class TerminalOpenRequest(
    @SerialName("target_device_id") val targetDeviceId: String,
    val cols: Int = 80,
    val rows: Int = 24,
    val shell: String? = null,
    val cwd: String? = null
)

@Serializable
data class TerminalSessionInfo(
    @SerialName("terminal_id") val terminalId: String,
    val shell: String = "default",
    val pid: Int? = null,
    val cols: Int = 80,
    val rows: Int = 24
)

/**
 * Parsed `linkpulse://pair?v=1&id=...&host=...&port=...&code=...&fp=...` QR payload with mandatory
 * complete 64-hex SPKI SHA-256 fingerprint (`fp`), matching `crates/linkpulse-core/src/lan_pair.rs`.
 */
data class ParsedPairQrUri(
    val hostDeviceId: String,
    val host: String,
    val port: Int,
    val code: String,
    val hostSpkiSha256: String
) {
    val targetAddr: String get() = if (host.contains(':') && !host.startsWith('[')) {
        "[$host]:$port"
    } else {
        "$host:$port"
    }
}

/**
 * Strict SPKI SHA-256 fingerprint & QR URI validation (zero truncated fingerprints allowed).
 * Mirrors `parse_spki_sha256_digest`, `normalize_spki_sha256`, and `parse_pair_qr_uri` in Rust.
 */
object SpkiValidator {
    private val HEX_64 = Regex("^[0-9a-fA-F]{64}$")

    fun normalizeSpkiSha256(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val trimmed = raw.trim()
        val hexPart = if (trimmed.length >= 5 && trimmed.substring(0, 5).equals("spki-", ignoreCase = true)) {
            trimmed.substring(5)
        } else {
            trimmed
        }
        if (!HEX_64.matches(hexPart)) return null
        return "spki-${hexPart.lowercase()}"
    }

    fun isValidSpkiSha256(raw: String?): Boolean = normalizeSpkiSha256(raw) != null

    fun normalizeTrustCode(raw: String): String =
        raw.filter { it.isLetterOrDigit() }.uppercase()

    fun parsePairQrUri(qrUri: String): Result<ParsedPairQrUri> {
        val trimmed = qrUri.trim()
        if (!trimmed.startsWith("linkpulse://pair?")) {
            return Result.failure(IllegalArgumentException("配对二维码 URI 必须以 linkpulse://pair? 开头"))
        }
        val query = trimmed.removePrefix("linkpulse://pair?")
        val params = mutableMapOf<String, String>()
        for (segment in query.split('&')) {
            val eqIdx = segment.indexOf('=')
            if (eqIdx <= 0) continue
            val key = segment.substring(0, eqIdx).trim()
            val value = segment.substring(eqIdx + 1).trim()
            params[key] = value
        }

        val hostDeviceId = params["id"]?.takeIf { it.isNotEmpty() }
            ?: return Result.failure(IllegalArgumentException("配对二维码缺少主机标识 id"))
        val host = params["host"]?.takeIf { it.isNotEmpty() }
            ?: return Result.failure(IllegalArgumentException("配对二维码缺少主机地址 host"))
        val port = params["port"]?.toIntOrNull()?.takeIf { it in 1..65535 }
            ?: return Result.failure(IllegalArgumentException("配对二维码端口 port 无效"))
        val code = params["code"]?.let(::normalizeTrustCode)?.takeIf { it.length == 6 }
            ?: return Result.failure(IllegalArgumentException("配对二维码缺少合法的 6 位信任码 code"))
        val rawFp = params["fp"]?.takeIf { it.isNotEmpty() }
            ?: return Result.failure(IllegalArgumentException("配对二维码缺少服务端 SPKI 指纹 fp，拒绝无指纹配对"))
        val normalizedFp = normalizeSpkiSha256(rawFp)
            ?: return Result.failure(IllegalArgumentException("配对二维码 SPKI 指纹必须为完整 64 位十六进制 SHA-256"))

        return Result.success(
            ParsedPairQrUri(
                hostDeviceId = hostDeviceId,
                host = host,
                port = port,
                code = code,
                hostSpkiSha256 = normalizedFp
            )
        )
    }
}

/**
 * Aspect-ratio-preserving viewport geometry and normalized touch / absolute mouse coordinate mapping.
 * Mirrors `crates/linkpulse-player-native/src/geometry.rs` with top-left origin.
 */
data class VideoViewportRect(
    val x: Float,
    val y: Float,
    val width: Float,
    val height: Float
)

data class NormalizedTouchPoint(
    val xNorm: Float,
    val yNorm: Float,
    val insideVideo: Boolean
)

data class MappedAbsoluteMousePoint(
    val x: Short,
    val y: Short,
    val refWidth: Short,
    val refHeight: Short,
    val insideVideo: Boolean
)

object TouchCoordinateMapper {
    fun computeViewport(
        viewWidth: Float,
        viewHeight: Float,
        videoWidth: Int,
        videoHeight: Int
    ): VideoViewportRect? {
        if (viewWidth <= 0f || viewHeight <= 0f || videoWidth <= 0 || videoHeight <= 0) {
            return null
        }
        val viewAspect = viewWidth / viewHeight
        val videoAspect = videoWidth.toFloat() / videoHeight.toFloat()

        val rectWidth: Float
        val rectHeight: Float
        if (viewAspect > videoAspect) {
            // Pillarbox left & right
            rectHeight = viewHeight
            rectWidth = viewHeight * videoAspect
        } else {
            // Letterbox top & bottom
            rectWidth = viewWidth
            rectHeight = viewWidth / videoAspect
        }
        return VideoViewportRect(
            x = (viewWidth - rectWidth) * 0.5f,
            y = (viewHeight - rectHeight) * 0.5f,
            width = rectWidth,
            height = rectHeight
        )
    }

    fun mapToNormalizedTouch(
        viewX: Float,
        viewY: Float,
        viewWidth: Float,
        viewHeight: Float,
        videoWidth: Int,
        videoHeight: Int
    ): NormalizedTouchPoint? {
        val rect = computeViewport(viewWidth, viewHeight, videoWidth, videoHeight) ?: return null
        val rawU = (viewX - rect.x) / rect.width
        val rawV = (viewY - rect.y) / rect.height
        val inside = rawU in 0f..1f && rawV in 0f..1f
        return NormalizedTouchPoint(
            xNorm = rawU.coerceIn(0f, 1f),
            yNorm = rawV.coerceIn(0f, 1f),
            insideVideo = inside
        )
    }

    fun mapToAbsoluteMouse(
        viewX: Float,
        viewY: Float,
        viewWidth: Float,
        viewHeight: Float,
        videoWidth: Int,
        videoHeight: Int
    ): MappedAbsoluteMousePoint? {
        val norm = mapToNormalizedTouch(viewX, viewY, viewWidth, viewHeight, videoWidth, videoHeight)
            ?: return null
        val refW = videoWidth.coerceIn(1, Short.MAX_VALUE.toInt())
        val refH = videoHeight.coerceIn(1, Short.MAX_VALUE.toInt())
        val maxX = (refW - 1).coerceAtLeast(0)
        val maxY = (refH - 1).coerceAtLeast(0)
        val x = (norm.xNorm * maxX).roundToInt().coerceIn(0, maxX).toShort()
        val y = (norm.yNorm * maxY).roundToInt().coerceIn(0, maxY).toShort()
        return MappedAbsoluteMousePoint(
            x = x,
            y = y,
            refWidth = refW.toShort(),
            refHeight = refH.toShort(),
            insideVideo = norm.insideVideo
        )
    }
}

/**
 * Monotonic sequence deduplicator and stale-attempt filter for `NativeControllerEvent` streams.
 * Prevents delayed events from superseded connection attempts or reordered callbacks from
 * corrupting active session UI state.
 */
class SessionEventDeduplicator {
    private var activeAttemptId: String? = null
    private var activeSessionId: String? = null
    private var lastSeq: Long = 0L

    @Synchronized
    fun beginAttempt(attemptId: String, sessionId: String? = null) {
        activeAttemptId = attemptId
        activeSessionId = sessionId
        lastSeq = 0L
    }

    @Synchronized
    fun bindSession(sessionId: String) {
        activeSessionId = sessionId
    }

    /**
     * Adopts the authoritative `attempt_id` and `session_id` returned synchronously by Rust's
     * `lp_ffi_start_session_json` (I21). Preserves `lastSeq` when `attempt_id` already matches
     * the pre-registered attempt so in-flight synchronous callbacks are never replayed or dropped.
     */
    @Synchronized
    fun adoptSessionDescriptor(attemptId: String?, sessionId: String) {
        val authoritativeAttempt = attemptId?.takeIf { it.isNotBlank() }
        if (authoritativeAttempt != null && activeAttemptId != authoritativeAttempt) {
            activeAttemptId = authoritativeAttempt
            lastSeq = 0L
        }
        activeSessionId = sessionId
    }

    @Synchronized
    fun reset() {
        activeAttemptId = null
        activeSessionId = null
        lastSeq = 0L
    }

    @Synchronized
    fun shouldAccept(event: NativeControllerEvent): Boolean {
        val eventAttempt = event.effectiveAttemptId()
        if (activeAttemptId != null && eventAttempt != null && eventAttempt != activeAttemptId) {
            return false
        }
        val eventSession = event.effectiveSessionId()
        if (activeSessionId != null && eventSession != null && eventSession != activeSessionId) {
            return false
        }
        val seq = event.effectiveSeq()
        if (seq > 0L) {
            if (seq <= lastSeq) {
                return false
            }
            lastSeq = seq
        }
        return true
    }
}

/**
 * Strict fail-closed capability gate enforcing:
 * 1. Android runs strictly in pure-controller mode (`controller_only_fallback`, never a host).
 * 2. View-only sessions block all input and mutating host tools.
 * 3. Host tools (terminal, file upload, clipboard sync) require explicit host capability AND
 *    granted session permission intersection.
 */
object CapabilityGate {
    const val MAX_CLIPBOARD_BYTES: Int = 1024 * 1024

    fun isPureController(capabilities: HostCapabilities): Boolean =
        capabilities.supportLevel == HostSupportLevel.CONTROLLER_ONLY_FALLBACK ||
            capabilities.supportLevel == HostSupportLevel.UNSUPPORTED

    fun canSendInput(viewOnly: Boolean, permission: SessionPermission): Boolean =
        !viewOnly && permission.view && permission.input

    fun canOpenTerminal(
        viewOnly: Boolean,
        hostTools: ToolCapabilities,
        permission: SessionPermission
    ): Boolean = !viewOnly && hostTools.busTlsH2 && hostTools.terminal && permission.tools.terminal

    fun canUploadFile(
        viewOnly: Boolean,
        hostTools: ToolCapabilities,
        permission: SessionPermission
    ): Boolean = !viewOnly && hostTools.busTlsH2 && hostTools.fileTransfer && permission.tools.fileUpload

    fun canSyncClipboardText(
        viewOnly: Boolean,
        hostTools: ToolCapabilities,
        permission: SessionPermission,
        textUtf8Bytes: Int
    ): Boolean = !viewOnly &&
        hostTools.busTlsH2 &&
        hostTools.clipboardText &&
        permission.tools.clipboardWrite &&
        textUtf8Bytes in 1..MAX_CLIPBOARD_BYTES
}

/**
 * Moonlight/Sunshine keyboard modifier flags matching `crates/linkpulse-player-native/src/keymap.rs`.
 */
object RemoteKeyModifiers {
    const val SHIFT: Byte = 0x01
    const val CTRL: Byte = 0x02
    const val ALT: Byte = 0x04
    const val META: Byte = 0x08
    const val EXTENDED: Byte = 0x10
}

/**
 * Maps common Android `KeyEvent.KEYCODE_*` constants to Win32 `VK_*` codes for `lp_ffi_send_key`.
 */
data class MappedRemoteKey(val vkCode: Short, val extended: Boolean = false)

object AndroidKeyMapper {
    // Raw Android KeyEvent integer constants to keep this mapper pure JVM testable without Android framework stubs.
    const val KEYCODE_0 = 7
    const val KEYCODE_9 = 16
    const val KEYCODE_DPAD_UP = 19
    const val KEYCODE_DPAD_DOWN = 20
    const val KEYCODE_DPAD_LEFT = 21
    const val KEYCODE_DPAD_RIGHT = 22
    const val KEYCODE_A = 29
    const val KEYCODE_Z = 54
    const val KEYCODE_TAB = 61
    const val KEYCODE_SPACE = 62
    const val KEYCODE_ENTER = 66
    const val KEYCODE_DEL = 67
    const val KEYCODE_ESCAPE = 111
    const val KEYCODE_FORWARD_DEL = 112
    const val KEYCODE_CTRL_LEFT = 113
    const val KEYCODE_CTRL_RIGHT = 114
    const val KEYCODE_META_LEFT = 117
    const val KEYCODE_META_RIGHT = 118
    const val KEYCODE_ALT_LEFT = 57
    const val KEYCODE_ALT_RIGHT = 58
    const val KEYCODE_SHIFT_LEFT = 59
    const val KEYCODE_SHIFT_RIGHT = 60
    const val KEYCODE_F1 = 131
    const val KEYCODE_F12 = 142

    fun androidKeyCodeToVk(keyCode: Int): MappedRemoteKey? = when {
        keyCode in KEYCODE_A..KEYCODE_Z -> MappedRemoteKey((0x41 + (keyCode - KEYCODE_A)).toShort())
        keyCode in KEYCODE_0..KEYCODE_9 -> MappedRemoteKey((0x30 + (keyCode - KEYCODE_0)).toShort())
        keyCode in KEYCODE_F1..KEYCODE_F12 -> MappedRemoteKey((0x70 + (keyCode - KEYCODE_F1)).toShort())
        keyCode == KEYCODE_ENTER -> MappedRemoteKey(0x0D)
        keyCode == KEYCODE_TAB -> MappedRemoteKey(0x09)
        keyCode == KEYCODE_SPACE -> MappedRemoteKey(0x20)
        keyCode == KEYCODE_DEL -> MappedRemoteKey(0x08)
        keyCode == KEYCODE_ESCAPE -> MappedRemoteKey(0x1B)
        keyCode == KEYCODE_FORWARD_DEL -> MappedRemoteKey(0x2E, extended = true)
        keyCode == KEYCODE_DPAD_LEFT -> MappedRemoteKey(0x25, extended = true)
        keyCode == KEYCODE_DPAD_UP -> MappedRemoteKey(0x26, extended = true)
        keyCode == KEYCODE_DPAD_RIGHT -> MappedRemoteKey(0x27, extended = true)
        keyCode == KEYCODE_DPAD_DOWN -> MappedRemoteKey(0x28, extended = true)
        keyCode == KEYCODE_SHIFT_LEFT -> MappedRemoteKey(0xA0)
        keyCode == KEYCODE_SHIFT_RIGHT -> MappedRemoteKey(0xA1)
        keyCode == KEYCODE_CTRL_LEFT -> MappedRemoteKey(0xA2)
        keyCode == KEYCODE_CTRL_RIGHT -> MappedRemoteKey(0xA3, extended = true)
        keyCode == KEYCODE_ALT_LEFT -> MappedRemoteKey(0xA4)
        keyCode == KEYCODE_ALT_RIGHT -> MappedRemoteKey(0xA5, extended = true)
        keyCode == KEYCODE_META_LEFT -> MappedRemoteKey(0x5B, extended = true)
        keyCode == KEYCODE_META_RIGHT -> MappedRemoteKey(0x5C, extended = true)
        else -> null
    }
}
