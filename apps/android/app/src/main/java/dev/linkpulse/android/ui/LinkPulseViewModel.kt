package dev.linkpulse.android.ui

import android.app.Application
import android.net.Uri
import android.os.Build
import android.util.Base64
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.linkpulse.android.discovery.DiscoveredLanHost
import dev.linkpulse.android.discovery.NsdDiscoveryService
import dev.linkpulse.android.ffi.LinkPulseNative
import dev.linkpulse.android.ffi.VideoFormatSink
import dev.linkpulse.android.model.AuthSessionState
import dev.linkpulse.android.model.CapabilityGate
import dev.linkpulse.android.model.DeviceInfo
import dev.linkpulse.android.model.HostCapabilities
import dev.linkpulse.android.model.LpTouchAction
import dev.linkpulse.android.model.NativeControllerEvent
import dev.linkpulse.android.model.NativeSessionDescriptor
import dev.linkpulse.android.model.QualityPreset
import dev.linkpulse.android.model.SessionPermission
import dev.linkpulse.android.model.SessionRequest
import dev.linkpulse.android.model.SpkiValidator
import dev.linkpulse.android.model.TerminalOpenRequest
import dev.linkpulse.android.model.TerminalSessionInfo
import dev.linkpulse.android.model.ToolCapabilities
import dev.linkpulse.android.model.ToolPermission
import dev.linkpulse.android.model.TransferItem
import dev.linkpulse.android.model.TransferState
import dev.linkpulse.android.model.VideoCodec
import dev.linkpulse.android.streaming.MediaCodecSurfaceDecoder
import dev.linkpulse.android.streaming.NetworkLifecycleMonitor
import dev.linkpulse.android.streaming.NetworkRecoveryState
import dev.linkpulse.android.streaming.OboeAudioPlayer
import dev.linkpulse.android.streaming.PinnedSessionTarget
import dev.linkpulse.android.streaming.SessionForegroundService
import dev.linkpulse.android.tools.SafFileTransferBridge
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID

sealed interface AndroidRoute {
    data object DeviceList : AndroidRoute
    data class DeviceDetail(val deviceId: String) : AndroidRoute
    data class LanPair(val prefillQrUri: String? = null) : AndroidRoute
    data object RemoteSession : AndroidRoute
    data class Terminal(val deviceId: String) : AndroidRoute
    data class TransferQueue(val deviceId: String) : AndroidRoute
}

enum class PointerInputMode(val label: String) {
    MULTI_TOUCH("多点触控"),
    ABSOLUTE_MOUSE("绝对鼠标")
}

data class ActiveSessionUiState(
    val descriptor: NativeSessionDescriptor,
    val targetDevice: DeviceInfo,
    val viewOnly: Boolean,
    val muted: Boolean = false,
    val firstFramePresented: Boolean = false,
    val pointerMode: PointerInputMode = PointerInputMode.MULTI_TOUCH,
    val videoWidth: Int = 1920,
    val videoHeight: Int = 1080,
    val negotiatedVideoCodec: VideoCodec? = null,
    val negotiatedVideoFormat: Int? = null,
    val is10Bit: Boolean = false,
    val rttMs: Int? = null,
    val fps: Int? = null,
    val bitrateKbps: Int? = null,
    val phaseMessage: String = "正在建立加密会话…",
    val hostTools: ToolCapabilities = ToolCapabilities(),
    val effectivePermission: SessionPermission = SessionPermission.CONTROL_ONLY
)

data class LinkPulseUiState(
    val route: AndroidRoute = AndroidRoute.DeviceList,
    val nativeReady: Boolean = false,
    val nativeInitError: String? = null,
    val localCapabilities: HostCapabilities = HostCapabilities(),
    val authState: AuthSessionState = AuthSessionState(),
    val devices: List<DeviceInfo> = emptyList(),
    val lanHosts: List<DiscoveredLanHost> = emptyList(),
    val isScanningLan: Boolean = false,
    val activeSession: ActiveSessionUiState? = null,
    val networkRecovery: NetworkRecoveryState = NetworkRecoveryState.Idle,
    val transfers: List<TransferItem> = emptyList(),
    val activeTerminal: TerminalSessionInfo? = null,
    val terminalOutputLines: List<String> = emptyList(),
    val statusBanner: String? = null,
    val pairingInProgress: Boolean = false
)

/**
 * Main controller-only Android ViewModel orchestrating:
 * - [LinkPulseNative] (`linkpulse_jni.c` -> `crates/linkpulse-ffi`)
 * - [NsdDiscoveryService] (`_linkpulse._udp.`)
 * - [MediaCodecSurfaceDecoder] + [OboeAudioPlayer]
 * - [NetworkLifecycleMonitor] (Wi-Fi/5G handover & SPKI-pinned recovery)
 * - [SafFileTransferBridge] (`ActivityResultContracts.OpenDocument`)
 */
class LinkPulseViewModel(application: Application) : AndroidViewModel(application) {

    val nativeClient = LinkPulseNative()
    private val nsdService = NsdDiscoveryService(application)
    val safTransferBridge = SafFileTransferBridge(application, nativeClient)
    val audioPlayer = OboeAudioPlayer(application)

    private val _uiState = MutableStateFlow(LinkPulseUiState())
    val uiState: StateFlow<LinkPulseUiState> = _uiState.asStateFlow()

    val videoDecoder = MediaCodecSurfaceDecoder(
        onFirstFramePresented = {
            _uiState.update { state ->
                val session = state.activeSession ?: return@update state
                state.copy(
                    activeSession = session.copy(
                        firstFramePresented = true,
                        phaseMessage = "串流中"
                    )
                )
            }
        },
        onVideoSizeChanged = { w, h ->
            _uiState.update { state ->
                val session = state.activeSession ?: return@update state
                state.copy(activeSession = session.copy(videoWidth = w, videoHeight = h))
            }
        },
        onKeyFrameRequired = {
            // Surface rebuilt or decoder recovered; keep UI aware until next IDR arrives
        },
        onDecoderError = { msg ->
            postBanner("硬件解码提示: $msg")
        }
    )

    private val networkMonitor = NetworkLifecycleMonitor(
        context = application,
        scope = viewModelScope,
        onReconnectRequested = { target, transport ->
            reconnectPinnedSession(target, transport.label)
        }
    )

    private var ffiDevicesCache: List<DeviceInfo> = emptyList()

    init {
        initializeControllerRuntime()
        observeDiscoveryAndEvents()
    }

    private fun initializeControllerRuntime() {
        viewModelScope.launch(Dispatchers.IO) {
            val dataDir = File(getApplication<Application>().filesDir, "linkpulse_data").apply {
                mkdirs()
            }
            val deviceName = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifBlank { "Android Controller" }
            runCatching {
                nativeClient.initialize(dataDir.absolutePath, deviceName)
                nativeClient.videoFormatSink = VideoFormatSink { fmt ->
                    val w = fmt.width.takeIf { it > 0 }
                        ?: _uiState.value.activeSession?.videoWidth
                        ?: 1920
                    val h = fmt.height.takeIf { it > 0 }
                        ?: _uiState.value.activeSession?.videoHeight
                        ?: 1080
                    videoDecoder.configure(fmt.videoCodec, w, h)
                }
                nativeClient.videoFrameSink = videoDecoder
                nativeClient.audioPacketSink = audioPlayer

                val caps = nativeClient.getCapabilities()
                val auth = nativeClient.getAuthState()
                ffiDevicesCache = nativeClient.listDevices()

                _uiState.update { state ->
                    state.copy(
                        nativeReady = true,
                        nativeInitError = null,
                        localCapabilities = caps,
                        authState = auth,
                        devices = mergeDevices(ffiDevicesCache, state.lanHosts)
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    state.copy(
                        nativeReady = false,
                        nativeInitError = err.message ?: "无法加载原生 linkpulse_ffi 引擎"
                    )
                }
            }
        }
    }

    private fun observeDiscoveryAndEvents() {
        nsdService.start()
        networkMonitor.startMonitoring()

        viewModelScope.launch {
            nsdService.hosts.collect { hosts ->
                _uiState.update { state ->
                    state.copy(
                        lanHosts = hosts,
                        devices = mergeDevices(ffiDevicesCache, hosts)
                    )
                }
            }
        }

        viewModelScope.launch {
            nsdService.isScanning.collect { scanning ->
                _uiState.update { it.copy(isScanningLan = scanning) }
            }
        }

        viewModelScope.launch {
            networkMonitor.state.collect { recovery ->
                _uiState.update { it.copy(networkRecovery = recovery) }
            }
        }

        viewModelScope.launch {
            nativeClient.events.collect { event ->
                handleNativeEvent(event)
            }
        }
    }

    fun navigateTo(route: AndroidRoute) {
        _uiState.update { it.copy(route = route) }
    }

    fun openPairFromDeepLink(qrUri: String) {
        _uiState.update { it.copy(route = AndroidRoute.LanPair(prefillQrUri = qrUri)) }
    }

    fun dismissBanner() {
        _uiState.update { it.copy(statusBanner = null) }
    }

    fun refreshDevices() {
        viewModelScope.launch(Dispatchers.IO) {
            if (!nativeClient.isOpen) return@launch
            runCatching {
                ffiDevicesCache = nativeClient.listDevices()
                val auth = nativeClient.getAuthState()
                _uiState.update { state ->
                    state.copy(
                        authState = auth,
                        devices = mergeDevices(ffiDevicesCache, state.lanHosts)
                    )
                }
            }.onFailure { err ->
                postBanner("刷新设备列表失败: ${err.message}")
            }
        }
    }

    /**
     * Redeems a 6-digit LAN trust code or `linkpulse://pair?...` URI with mandatory full
     * 64-hex SPKI SHA-256 pinning (`lp_ffi_redeem_lan_pair_json`).
     */
    fun redeemLanPair(targetAddr: String, code: String, expectedSpki: String) {
        val normalizedSpki = SpkiValidator.normalizeSpkiSha256(expectedSpki)
        if (normalizedSpki == null) {
            postBanner("必须提供完整的 64 位十六进制 SPKI SHA-256 指纹，拒绝无指纹配对")
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(pairingInProgress = true) }
            runCatching {
                val record = nativeClient.redeemLanPair(targetAddr, code, normalizedSpki)
                ffiDevicesCache = nativeClient.listDevices()
                _uiState.update { state ->
                    state.copy(
                        pairingInProgress = false,
                        devices = mergeDevices(ffiDevicesCache, state.lanHosts),
                        route = AndroidRoute.DeviceDetail(record.deviceId),
                        statusBanner = "已安全配对 ${record.name}（SPKI 指纹已固定）"
                    )
                }
            }.onFailure { err ->
                _uiState.update { it.copy(pairingInProgress = false) }
                postBanner("配对失败: ${err.message}")
            }
        }
    }

    fun revokeHost(deviceId: String) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                nativeClient.revokeHost(deviceId)
                if (_uiState.value.activeSession?.targetDevice?.deviceId == deviceId) {
                    cleanupSessionResources()
                }
                ffiDevicesCache = nativeClient.listDevices()
                _uiState.update { state ->
                    state.copy(
                        devices = mergeDevices(ffiDevicesCache, state.lanHosts),
                        activeSession = if (state.activeSession?.targetDevice?.deviceId == deviceId) null else state.activeSession,
                        route = AndroidRoute.DeviceList,
                        statusBanner = "已撤销主机信任并清理本地凭证"
                    )
                }
            }.onFailure { err ->
                postBanner("撤销信任失败: ${err.message}")
            }
        }
    }

    fun startSession(
        device: DeviceInfo,
        quality: QualityPreset,
        viewOnly: Boolean,
        requestHostTools: Boolean
    ) {
        val pinnedSpki = SpkiValidator.normalizeSpkiSha256(device.spkiSha256)
        if (pinnedSpki == null) {
            postBanner("目标主机缺少完整 64 位 SPKI SHA-256 指纹，请先通过二维码或 6 位信任码配对")
            return
        }

        val attemptId = UUID.randomUUID().toString()
        val lanBusAddr = _uiState.value.lanHosts
            .firstOrNull { it.deviceId == device.deviceId }
            ?.pairEndpoint
        val permissions = if (viewOnly) {
            SessionPermission.VIEW_ONLY
        } else if (requestHostTools) {
            SessionPermission(
                view = true,
                input = true,
                tools = ToolPermission(
                    clipboardRead = true,
                    clipboardWrite = true,
                    fileUpload = true,
                    fileDownload = true,
                    terminal = true,
                    portMapping = false
                )
            )
        } else {
            SessionPermission.CONTROL_ONLY
        }

        val request = SessionRequest(
            targetDeviceId = device.deviceId,
            quality = quality,
            viewOnly = viewOnly,
            virtualDisplay = false,
            clientWidth = quality.maxWidth,
            clientHeight = quality.maxHeight,
            clientFps = quality.maxFps,
            clientName = "${Build.MANUFACTURER} ${Build.MODEL}".trim(),
            requestedPermissions = permissions,
            attemptId = attemptId,
            hostAddr = lanBusAddr,
            hostSpkiSha256 = pinnedSpki
        )

        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                nativeClient.beginSessionAttempt(attemptId)
                audioPlayer.start()

                val descriptor = nativeClient.startSession(request)
                // C19: Fail closed if host_spki_sha256 is missing, malformed, or mismatched.
                val verifiedSpki = descriptor.requireVerifiedHostSpki(pinnedSpki).getOrElse { err ->
                    runCatching { nativeClient.stopSession() }
                    throw err
                }

                // C17: Configure MediaCodec from the real negotiated codec/format returned by Rust FFI
                // (`video_format_negotiated` / `NativeSessionDescriptor.video_codec` / `video_format`)
                // instead of guessing the first advertised codec.
                val negotiatedFmt = nativeClient.activeNegotiatedVideoFormat
                val negotiatedCodec = descriptor.resolvedVideoCodec()
                    ?: negotiatedFmt?.videoCodec
                    ?: VideoCodec.H264
                val negotiatedWidth = negotiatedFmt?.width?.takeIf { it > 0 }
                    ?: descriptor.clientWidth?.takeIf { it > 0 }
                    ?: quality.maxWidth
                val negotiatedHeight = negotiatedFmt?.height?.takeIf { it > 0 }
                    ?: descriptor.clientHeight?.takeIf { it > 0 }
                    ?: quality.maxHeight
                if (descriptor.mediaConnected != false) {
                    videoDecoder.configure(negotiatedCodec, negotiatedWidth, negotiatedHeight)
                }

                val effectivePermission = descriptor.effectivePermissions
                    ?: if (viewOnly || descriptor.viewOnly) SessionPermission.VIEW_ONLY else permissions
                val effectiveViewOnly = viewOnly || descriptor.viewOnly || !effectivePermission.input
                val hostTools = ToolCapabilities(
                    busTlsH2 = true,
                    terminal = !effectiveViewOnly && effectivePermission.tools.terminal,
                    clipboardText = !effectiveViewOnly && effectivePermission.tools.clipboardWrite,
                    fileTransfer = !effectiveViewOnly &&
                        (effectivePermission.tools.fileUpload || effectivePermission.tools.fileDownload)
                )

                networkMonitor.pinActiveSession(
                    PinnedSessionTarget(
                        deviceId = device.deviceId,
                        hostSpkiSha256 = verifiedSpki,
                        sessionRequest = request.copy(hostSpkiSha256 = verifiedSpki)
                    )
                )

                SessionForegroundService.start(getApplication(), device.name)

                _uiState.update { state ->
                    state.copy(
                        route = AndroidRoute.RemoteSession,
                        activeSession = ActiveSessionUiState(
                            descriptor = descriptor,
                            targetDevice = device,
                            viewOnly = effectiveViewOnly,
                            muted = audioPlayer.isMuted,
                            firstFramePresented = false,
                            videoWidth = negotiatedWidth,
                            videoHeight = negotiatedHeight,
                            negotiatedVideoCodec = descriptor.resolvedVideoCodec() ?: negotiatedFmt?.videoCodec,
                            negotiatedVideoFormat = descriptor.videoFormat ?: negotiatedFmt?.videoFormat,
                            is10Bit = negotiatedFmt?.is10Bit ?: descriptor.resolvedIs10Bit(),
                            fps = negotiatedFmt?.fps?.takeIf { it > 0 } ?: descriptor.clientFps,
                            phaseMessage = "已连接，等待硬件首帧呈递…",
                            hostTools = hostTools,
                            effectivePermission = effectivePermission
                        )
                    )
                }
            }.onFailure { err ->
                cleanupSessionResources()
                postBanner("发起远程会话失败: ${err.message}")
            }
        }
    }

    fun stopSession() {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { nativeClient.stopSession() }
            cleanupSessionResources()
            _uiState.update { state ->
                state.copy(
                    activeSession = null,
                    activeTerminal = null,
                    route = AndroidRoute.DeviceList
                )
            }
        }
    }

    fun toggleViewOnly() {
        _uiState.update { state ->
            val session = state.activeSession ?: return@update state
            state.copy(activeSession = session.copy(viewOnly = !session.viewOnly))
        }
    }

    fun toggleMute() {
        val nextMuted = !audioPlayer.isMuted
        audioPlayer.setMuted(nextMuted)
        _uiState.update { state ->
            val session = state.activeSession ?: return@update state
            state.copy(activeSession = session.copy(muted = nextMuted))
        }
    }

    fun togglePointerMode() {
        _uiState.update { state ->
            val session = state.activeSession ?: return@update state
            val next = if (session.pointerMode == PointerInputMode.MULTI_TOUCH) {
                PointerInputMode.ABSOLUTE_MOUSE
            } else {
                PointerInputMode.MULTI_TOUCH
            }
            state.copy(activeSession = session.copy(pointerMode = next))
        }
    }

    fun sendNormalizedTouch(
        pointerId: Int,
        action: LpTouchAction,
        xNorm: Float,
        yNorm: Float,
        pressure: Float
    ) {
        val session = _uiState.value.activeSession ?: return
        if (!CapabilityGate.canSendInput(session.viewOnly, session.effectivePermission)) return
        nativeClient.sendTouch(pointerId, action, xNorm, yNorm, pressure)
    }

    fun sendAbsoluteMouse(x: Short, y: Short, refWidth: Short, refHeight: Short) {
        val session = _uiState.value.activeSession ?: return
        if (!CapabilityGate.canSendInput(session.viewOnly, session.effectivePermission)) return
        nativeClient.sendMouseAbs(x, y, refWidth, refHeight)
    }

    fun sendRemoteKey(vkCode: Short, pressed: Boolean, modifiers: Byte) {
        val session = _uiState.value.activeSession ?: return
        if (!CapabilityGate.canSendInput(session.viewOnly, session.effectivePermission)) return
        nativeClient.sendKey(vkCode, pressed, modifiers)
    }

    fun sendKeyTap(vkCode: Short, modifiers: Byte = 0) {
        sendRemoteKey(vkCode, pressed = true, modifiers = modifiers)
        sendRemoteKey(vkCode, pressed = false, modifiers = modifiers)
    }

    fun handleSafFileSelected(uri: Uri, remoteDir: String = "Downloads") {
        val session = _uiState.value.activeSession
        if (session != null && !CapabilityGate.canUploadFile(
                session.viewOnly,
                session.hostTools,
                session.effectivePermission
            )
        ) {
            postBanner("当前会话未授予文件上传权限或处于仅观看模式")
            return
        }
        viewModelScope.launch {
            safTransferBridge.stageAndEnqueueUpload(uri, remoteDir)
                .onSuccess { item ->
                    _uiState.update { state ->
                        state.copy(
                            transfers = upsertTransfer(state.transfers, item),
                            statusBanner = "已加入传输队列: ${item.fileName}"
                        )
                    }
                }
                .onFailure { err ->
                    postBanner("SAF 文件入队失败: ${err.message}")
                }
        }
    }

    fun syncClipboardText(targetDeviceId: String, text: String) {
        val session = _uiState.value.activeSession
        val utf8Bytes = text.toByteArray(Charsets.UTF_8).size
        if (session != null && !CapabilityGate.canSyncClipboardText(
                session.viewOnly,
                session.hostTools,
                session.effectivePermission,
                utf8Bytes
            )
        ) {
            postBanner("剪贴板同步被策略拦截（检查仅看模式、权限或 1 MiB 限制）")
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                nativeClient.clipboardSyncText(targetDeviceId, text)
                postBanner("已同步文本到远端剪贴板")
            }.onFailure { err ->
                postBanner("剪贴板同步失败: ${err.message}")
            }
        }
    }

    fun openTerminal(targetDeviceId: String, cols: Int = 80, rows: Int = 24) {
        val session = _uiState.value.activeSession
        if (session != null && !CapabilityGate.canOpenTerminal(
                session.viewOnly,
                session.hostTools,
                session.effectivePermission
            )
        ) {
            postBanner("当前会话未授予远端终端权限或处于仅观看模式")
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                val info = nativeClient.terminalOpen(
                    TerminalOpenRequest(targetDeviceId = targetDeviceId, cols = cols, rows = rows)
                )
                _uiState.update { state ->
                    state.copy(
                        activeTerminal = info,
                        terminalOutputLines = listOf("[LinkPulse PTY #${info.terminalId.take(8)} (${info.shell}) 已打开]")
                    )
                }
            }.onFailure { err ->
                postBanner("打开远端终端失败: ${err.message}")
            }
        }
    }

    fun writeTerminalInput(text: String) {
        val term = _uiState.value.activeTerminal ?: return
        val b64 = Base64.encodeToString(text.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                nativeClient.terminalWriteB64(term.terminalId, b64)
            }.onFailure { err ->
                postBanner("终端写入失败: ${err.message}")
            }
        }
    }

    fun resizeTerminal(cols: Int, rows: Int) {
        val term = _uiState.value.activeTerminal ?: return
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                nativeClient.terminalResize(term.terminalId, cols, rows)
                _uiState.update { state ->
                    state.copy(activeTerminal = term.copy(cols = cols, rows = rows))
                }
            }
        }
    }

    fun closeTerminal() {
        val term = _uiState.value.activeTerminal ?: return
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { nativeClient.terminalClose(term.terminalId) }
            _uiState.update { it.copy(activeTerminal = null) }
        }
    }

    private suspend fun reconnectPinnedSession(
        target: PinnedSessionTarget,
        transportLabel: String
    ): Boolean = withContext(Dispatchers.IO) {
        if (!nativeClient.isOpen) return@withContext false
        val verifiedPin = SpkiValidator.normalizeSpkiSha256(target.hostSpkiSha256)
            ?: return@withContext false
        runCatching {
            val attemptId = UUID.randomUUID().toString()
            val reconnectRequest = target.sessionRequest.copy(
                attemptId = attemptId,
                hostSpkiSha256 = verifiedPin
            )
            nativeClient.beginSessionAttempt(attemptId)
            val descriptor = nativeClient.startSession(reconnectRequest)
            // C19: Fail closed if host_spki_sha256 is missing, malformed, or mismatched.
            descriptor.requireVerifiedHostSpki(verifiedPin).getOrElse { err ->
                runCatching { nativeClient.stopSession() }
                throw err
            }
            val negotiatedFmt = nativeClient.activeNegotiatedVideoFormat
            val negotiatedCodec = descriptor.resolvedVideoCodec()
                ?: negotiatedFmt?.videoCodec
                ?: _uiState.value.activeSession?.negotiatedVideoCodec
                ?: VideoCodec.H264
            val negotiatedWidth = negotiatedFmt?.width?.takeIf { it > 0 }
                ?: descriptor.clientWidth?.takeIf { it > 0 }
                ?: _uiState.value.activeSession?.videoWidth
                ?: target.sessionRequest.clientWidth
            val negotiatedHeight = negotiatedFmt?.height?.takeIf { it > 0 }
                ?: descriptor.clientHeight?.takeIf { it > 0 }
                ?: _uiState.value.activeSession?.videoHeight
                ?: target.sessionRequest.clientHeight
            if (descriptor.mediaConnected != false) {
                videoDecoder.configure(negotiatedCodec, negotiatedWidth, negotiatedHeight)
            }
            _uiState.update { state ->
                val session = state.activeSession ?: return@update state
                val effectivePermission = descriptor.effectivePermissions ?: session.effectivePermission
                state.copy(
                    activeSession = session.copy(
                        descriptor = descriptor,
                        viewOnly = descriptor.viewOnly || !effectivePermission.input,
                        effectivePermission = effectivePermission,
                        firstFramePresented = false,
                        videoWidth = negotiatedWidth,
                        videoHeight = negotiatedHeight,
                        negotiatedVideoCodec = descriptor.resolvedVideoCodec() ?: negotiatedFmt?.videoCodec,
                        negotiatedVideoFormat = descriptor.videoFormat ?: negotiatedFmt?.videoFormat,
                        is10Bit = negotiatedFmt?.is10Bit ?: descriptor.resolvedIs10Bit(),
                        phaseMessage = "已通过 $transportLabel 恢复加密连接（SPKI 固定）"
                    )
                )
            }
            true
        }.getOrDefault(false)
    }

    private fun handleNativeEvent(event: NativeControllerEvent) {
        when (event.type) {
            "video_format_negotiated" -> {
                val negotiatedCodec = event.resolvedVideoCodec()
                val w = event.width?.takeIf { it > 0 }
                    ?: _uiState.value.activeSession?.videoWidth
                    ?: 1920
                val h = event.height?.takeIf { it > 0 }
                    ?: _uiState.value.activeSession?.videoHeight
                    ?: 1080
                if (negotiatedCodec != null) {
                    videoDecoder.configure(negotiatedCodec, w, h)
                }
                _uiState.update { state ->
                    val session = state.activeSession ?: return@update state
                    state.copy(
                        activeSession = session.copy(
                            negotiatedVideoCodec = negotiatedCodec ?: session.negotiatedVideoCodec,
                            negotiatedVideoFormat = event.videoFormat ?: session.negotiatedVideoFormat,
                            is10Bit = event.resolvedIs10Bit(),
                            videoWidth = w,
                            videoHeight = h,
                            fps = event.fps?.takeIf { it > 0 } ?: session.fps
                        )
                    )
                }
            }

            "session_status" -> {
                _uiState.update { state ->
                    val session = state.activeSession ?: return@update state
                    val firstFrame = session.firstFramePresented || event.phase == "first_frame_presented"
                    val isViewOnly = if (event.phase == "view_only") true else session.viewOnly
                    state.copy(
                        activeSession = session.copy(
                            firstFramePresented = firstFrame,
                            viewOnly = isViewOnly,
                            phaseMessage = event.message ?: event.phase ?: session.phaseMessage
                        )
                    )
                }
            }

            "session_ended" -> {
                cleanupSessionResources()
                _uiState.update { state ->
                    state.copy(
                        activeSession = null,
                        activeTerminal = null,
                        route = AndroidRoute.DeviceList,
                        statusBanner = "远程会话已结束: ${event.reason ?: "对端断开"}"
                    )
                }
            }

            "telemetry" -> {
                event.codec?.let { codec ->
                    val w = event.width ?: _uiState.value.activeSession?.videoWidth ?: 1920
                    val h = event.height ?: _uiState.value.activeSession?.videoHeight ?: 1080
                    videoDecoder.configure(codec, w, h)
                }
                _uiState.update { state ->
                    val session = state.activeSession ?: return@update state
                    state.copy(
                        activeSession = session.copy(
                            rttMs = event.rttMs ?: session.rttMs,
                            fps = event.fps ?: session.fps,
                            bitrateKbps = event.bitrateKbps ?: session.bitrateKbps,
                            videoWidth = event.width ?: session.videoWidth,
                            videoHeight = event.height ?: session.videoHeight
                        )
                    )
                }
            }

            "terminal_output" -> {
                val b64 = event.dataB64 ?: return
                val decoded = runCatching {
                    String(Base64.decode(b64, Base64.DEFAULT), Charsets.UTF_8)
                }.getOrNull() ?: return
                _uiState.update { state ->
                    val next = (state.terminalOutputLines + decoded.lines()).takeLast(MAX_TERMINAL_LINES)
                    state.copy(terminalOutputLines = next)
                }
            }

            "transfer_updated", "transfer_complete" -> {
                val item = event.transferItem ?: return
                if (item.state in setOf(TransferState.COMPLETED, TransferState.CANCELLED, TransferState.FAILED)) {
                    safTransferBridge.cleanupStagedTransfer(item.transferId)
                }
                _uiState.update { state ->
                    state.copy(transfers = upsertTransfer(state.transfers, item))
                }
            }
        }
    }

    private fun cleanupSessionResources() {
        networkMonitor.clearActiveSession()
        videoDecoder.release()
        audioPlayer.stop()
        SessionForegroundService.stop(getApplication())
    }

    private fun postBanner(message: String) {
        _uiState.update { it.copy(statusBanner = message) }
    }

    private fun mergeDevices(
        ffiDevices: List<DeviceInfo>,
        lanHosts: List<DiscoveredLanHost>
    ): List<DeviceInfo> {
        val merged = LinkedHashMap<String, DeviceInfo>()
        ffiDevices.forEach { merged[it.deviceId] = it }
        lanHosts.forEach { lan ->
            val existing = merged[lan.deviceId]
            if (existing == null) {
                merged[lan.deviceId] = lan.toDeviceInfo()
            } else {
                merged[lan.deviceId] = existing.copy(
                    status = dev.linkpulse.android.model.DeviceStatus.ONLINE,
                    connectionLabel = "LAN (${lan.hostAddress})",
                    spkiSha256 = existing.spkiSha256 ?: lan.hostSpkiSha256
                )
            }
        }
        return merged.values.sortedWith(
            compareByDescending<DeviceInfo> { it.isTrusted }
                .thenByDescending { it.status == dev.linkpulse.android.model.DeviceStatus.ONLINE }
                .thenBy { it.name.lowercase() }
        )
    }

    private fun upsertTransfer(list: List<TransferItem>, item: TransferItem): List<TransferItem> {
        val mutable = list.toMutableList()
        val idx = mutable.indexOfFirst { it.transferId == item.transferId }
        if (idx >= 0) {
            mutable[idx] = item
        } else {
            mutable.add(0, item)
        }
        return mutable
    }

    override fun onCleared() {
        super.onCleared()
        nsdService.stop()
        networkMonitor.stopMonitoring()
        videoDecoder.release()
        audioPlayer.stop()
        safTransferBridge.cleanupAllStagedTransfers()
        SessionForegroundService.stop(getApplication())
        nativeClient.close()
    }

    companion object {
        private const val MAX_TERMINAL_LINES = 500
    }
}
