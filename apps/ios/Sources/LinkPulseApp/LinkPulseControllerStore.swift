import Foundation
import Combine
import CoreGraphics
import SwiftUI
import UIKit
import LinkPulseCore
import LinkPulseStreaming

// MARK: - Session & Terminal UI State Models

public enum RemoteSessionPhase: Equatable, Sendable {
    case connecting
    case awaitingFirstFrame
    case streaming
    case reconnecting(attempt: Int, maxAttempts: Int, pinnedSpkiPrefix: String)
    case disconnected(String?)
}

public struct ActiveRemoteSessionState: Equatable, Sendable {
    public let device: LinkPulseDevice
    public let descriptor: NativeSessionDescriptor
    public let pinnedSpkiSha256: String
    public var phase: RemoteSessionPhase
    public var firstFramePresented: Bool
    public var presentedMetrics: PresentedFrameMetrics?
    public var videoSize: CGSize
    public var isViewOnly: Bool
    public var isAudioMuted: Bool
    public var inputMode: TouchInputMode
    public var idrRequestCount: Int
    public var lastIdrReason: String?
    public var negotiatedVideoCodec: VideoCodec?
    public var negotiatedVideoFormat: UInt32?
    public var is10Bit: Bool
}

public struct RemoteTerminalState: Equatable, Sendable {
    public let descriptor: TerminalSessionDescriptor
    public var outputLog: String
    public var cols: UInt16
    public var rows: UInt16
    public var isExited: Bool
    public var exitMessage: String?
}

// MARK: - Main Controller Store

@MainActor
public final class LinkPulseControllerStore: ObservableObject {
    @Published public private(set) var devices: [LinkPulseDevice] = []
    @Published public private(set) var authState = LinkPulseAuthState()
    @Published public private(set) var capabilities = LinkPulseControllerCapabilities()
    @Published public private(set) var activeSession: ActiveRemoteSessionState?
    @Published public private(set) var transfers: [LinkPulseTransferItem] = []
    @Published public private(set) var activeTerminal: RemoteTerminalState?
    @Published public private(set) var lastReceivedClipboardText: String?
    @Published public var lastErrorBanner: String?
    @Published public var pendingQrUriFromDeepLink: String?
    @Published public var isPresentingPairingSheet = false
    @Published public var prefilledPairingHost: DiscoveredLanHost?

    public let discovery: LocalNetworkDiscovery
    public let lifecycleRecovery: AppLifecycleRecovery
    public let videoDecoder: VideoToolboxDecoder
    public let metalRenderer: MetalVideoRenderer
    public let audioPlayer: AudioToolboxOpusPlayer

    private let bridge: LinkPulseControllerBridgeProtocol?
    private var eventTask: Task<Void, Never>?
    private var discoveryObserverTask: Task<Void, Never>?
    private var recoveryObserverTask: Task<Void, Never>?
    private var dedupGuard = SessionEventDedupGuard()
    private var bridgeDevicesCache: [LinkPulseDevice] = []

    public init(
        bridge: LinkPulseControllerBridgeProtocol? = nil,
        discovery: LocalNetworkDiscovery = LocalNetworkDiscovery(),
        lifecycleRecovery: AppLifecycleRecovery = AppLifecycleRecovery()
    ) {
        self.discovery = discovery
        self.lifecycleRecovery = lifecycleRecovery
        self.videoDecoder = VideoToolboxDecoder(codec: .h264, prefer10BitP010: false)
        self.metalRenderer = MetalVideoRenderer()
        self.audioPlayer = AudioToolboxOpusPlayer()

        if let injected = bridge {
            self.bridge = injected
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            let dataDir = appSupport.appendingPathComponent("LinkPulseController", isDirectory: true)
            do {
                self.bridge = try LinkPulseBridge(dataDir: dataDir, deviceName: UIDevice.current.name)
            } catch {
                self.bridge = nil
                self.lastErrorBanner = error.localizedDescription
            }
        }

        wireMediaPipeline()
        wireLifecycleRecovery()
        startEventLoop()
        startObservers()
        refreshAll()
        discovery.start()
        lifecycleRecovery.startMonitoring()
    }

    deinit {
        eventTask?.cancel()
        discoveryObserverTask?.cancel()
        recoveryObserverTask?.cancel()
        bridge?.close()
    }

    // MARK: - Wiring

    private func wireMediaPipeline() {
        let renderer = self.metalRenderer
        let decoder = self.videoDecoder
        let audio = self.audioPlayer

        decoder.onDecodedFrame = { decodedFrame in
            renderer.enqueueDecodedFrame(decodedFrame)
        }

        decoder.onRequestIDR = { [weak self] reason in
            Task { @MainActor in
                guard var session = self?.activeSession else { return }
                session.idrRequestCount += 1
                session.lastIdrReason = reason
                self?.activeSession = session
            }
        }

        renderer.onVideoSizeChanged = { [weak self] newSize in
            guard var session = self?.activeSession else { return }
            session.videoSize = newSize
            self?.activeSession = session
        }

        renderer.onFirstFramePresented = { [weak self] metrics in
            guard var session = self?.activeSession else { return }
            session.firstFramePresented = true
            session.presentedMetrics = metrics
            session.phase = .streaming
            self?.activeSession = session
        }

        renderer.onFramePresented = { [weak self] metrics in
            guard var session = self?.activeSession else { return }
            session.presentedMetrics = metrics
            self?.activeSession = session
        }

        bridge?.setVideoFormatSink { negotiated in
            decoder.configure(
                codec: negotiated.videoCodec,
                prefer10BitP010: negotiated.is10Bit
            )
        }

        bridge?.setMediaSinks(
            video: { bytes, ptsUs, isIdr in
                decoder.decodeAnnexB(bytes: bytes, ptsUs: ptsUs, isIdr: isIdr)
            },
            audio: { bytes, ptsUs in
                audio.enqueueOpusPacket(bytes, ptsUs: ptsUs)
            }
        )
    }

    private func wireLifecycleRecovery() {
        lifecycleRecovery.onSuspendMediaForBackground = { [weak self] in
            self?.videoDecoder.suspendForBackground()
            self?.audioPlayer.stop()
        }

        lifecycleRecovery.onReconnectSession = { [weak self] anchor in
            guard let self else { return }
            try await self.reconnectPinnedSession(anchor)
        }
    }

    private func startEventLoop() {
        guard let bridge else { return }
        eventTask = Task { @MainActor [weak self] in
            for await event in bridge.events {
                if Task.isCancelled { break }
                self?.handleFfiEvent(event)
            }
        }
    }

    private func startObservers() {
        discoveryObserverTask = Task { @MainActor [weak self] in
            guard let self else { return }
            for await _ in self.discovery.$hosts.values {
                if Task.isCancelled { break }
                self.mergeDevices()
            }
        }

        recoveryObserverTask = Task { @MainActor [weak self] in
            guard let self else { return }
            for await state in self.lifecycleRecovery.$recoveryState.values {
                if Task.isCancelled { break }
                self.syncRecoveryState(state)
            }
        }
    }

    // MARK: - Scene & Deep Link Handling

    public func handleScenePhase(_ phase: ScenePhase) {
        switch phase {
        case .active:
            lifecycleRecovery.handleScenePhaseChange(.active)
            if activeSession == nil {
                discovery.start()
            }
        case .inactive:
            lifecycleRecovery.handleScenePhaseChange(.inactive)
        case .background:
            lifecycleRecovery.handleScenePhaseChange(.background)
            discovery.stop()
        @unknown default:
            break
        }
    }

    public func handleIncomingUrl(_ url: URL) {
        guard url.scheme?.lowercased() == "linkpulse" else { return }
        pendingQrUriFromDeepLink = url.absoluteString
        isPresentingPairingSheet = true
    }

    // MARK: - Discovery, Auth, Trust & Pairing

    public func refreshAll() {
        guard let bridge else { return }
        do {
            bridgeDevicesCache = try bridge.listDevices()
            authState = try bridge.getAuthState()
            capabilities = try bridge.getCapabilities()
            mergeDevices()
        } catch {
            lastErrorBanner = error.localizedDescription
        }
    }

    public func redeemLanPair(
        targetAddr: String,
        code: String,
        expectedSpki: String
    ) throws -> TrustedHostRecord {
        guard let bridge else { throw LinkPulseFFIError.clientClosed }
        let record = try bridge.redeemLanPair(
            targetAddr: targetAddr,
            code: code,
            expectedSpki: expectedSpki
        )
        refreshAll()
        return record
    }

    public func revokeHost(deviceId: String) {
        guard let bridge else { return }
        do {
            try bridge.revokeHost(deviceId: deviceId)
            if activeSession?.device.deviceId == deviceId {
                teardownLocalSessionState()
            }
            refreshAll()
        } catch {
            lastErrorBanner = error.localizedDescription
        }
    }

    // MARK: - Session Control

    public func connect(
        to device: LinkPulseDevice,
        quality: QualityPreset,
        viewOnly: Bool,
        tools: ToolPermission
    ) {
        guard let bridge else {
            lastErrorBanner = LinkPulseFFIError.clientClosed.localizedDescription
            return
        }
        guard let rawSpki = device.spkiSha256,
              let canonicalSpki = try? SpkiValidator.normalize(rawSpki) else {
            lastErrorBanner = "Host lacks a verified 64-hex SPKI SHA-256 fingerprint. Pair via QR or 6-digit code first."
            return
        }

        let screenBounds = UIScreen.main.nativeBounds
        let width = max(1280, UInt32(max(screenBounds.width, screenBounds.height)))
        let height = max(720, UInt32(min(screenBounds.width, screenBounds.height)))
        let permission = SessionPermission(
            view: true,
            input: !viewOnly,
            tools: viewOnly ? .none : tools
        )

        let attemptId = UUID().uuidString.lowercased()
        let discoveredBusAddr: String? = discovery.hosts
            .first(where: { $0.deviceId == device.deviceId })
            .flatMap { lanHost -> String? in
                guard let addr = lanHost.resolvedAddress, !addr.isEmpty else { return nil }
                return addr.contains(":")
                    ? "[\(addr)]:\(lanHost.lanCtrlPort)"
                    : "\(addr):\(lanHost.lanCtrlPort)"
            }
        let request = LinkPulseSessionRequest(
            targetDeviceId: device.deviceId,
            quality: quality,
            viewOnly: viewOnly,
            virtualDisplay: false,
            clientWidth: width,
            clientHeight: height,
            clientFps: quality.targetFps,
            clientName: UIDevice.current.name,
            controllerSpkiSha256: authState.spkiSha256.isEmpty ? nil : authState.spkiSha256,
            requestedPermissions: permission,
            attemptId: attemptId,
            hostAddr: discoveredBusAddr,
            hostSpkiSha256: canonicalSpki
        )

        do {
            metalRenderer.resetPresentationState()
            dedupGuard.beginAttempt(attemptId: attemptId, sessionId: nil)
            let descriptor = try bridge.startSession(request: request)
            // C19: Fail closed if host_spki_sha256 is missing, empty, malformed, or mismatched.
            let verifiedSpki: String
            do {
                verifiedSpki = try descriptor.verifiedHostSpkiSha256(matching: canonicalSpki)
            } catch {
                try? bridge.stopSession()
                throw error
            }

            dedupGuard.beginAttempt(
                attemptId: descriptor.attemptId ?? attemptId,
                sessionId: descriptor.sessionId
            )
            let negotiatedFmt = bridge.activeNegotiatedVideoFormat
            let resolvedCodec = descriptor.negotiatedVideoCodec
                ?? negotiatedFmt?.videoCodec
                ?? (device.capabilities.codecs.contains(.h264) ? .h264 : (device.capabilities.codecs.first ?? .h264))
            let resolvedFormatMask = descriptor.videoFormat ?? negotiatedFmt?.videoFormat
            let resolvedIs10Bit = (descriptor.negotiatedIs10Bit ?? negotiatedFmt?.is10Bit ?? false)
                && capabilities.supportsHevc10Bit
            if descriptor.mediaConnected != false {
                videoDecoder.configure(codec: resolvedCodec, prefer10BitP010: resolvedIs10Bit)
            }
            audioPlayer.start()

            let effectiveViewOnly = descriptor.viewOnly || !descriptor.effectivePermissions.input
            let anchor = try PinnedSessionAnchor(
                targetDeviceId: device.deviceId,
                pinnedHostSpkiSha256: verifiedSpki,
                request: request
            )
            lifecycleRecovery.registerActiveSession(anchor)

            let resolvedWidth = negotiatedFmt.flatMap { $0.width > 0 ? CGFloat($0.width) : nil }
                ?? descriptor.clientWidth.map { CGFloat($0) }
                ?? CGFloat(width)
            let resolvedHeight = negotiatedFmt.flatMap { $0.height > 0 ? CGFloat($0.height) : nil }
                ?? descriptor.clientHeight.map { CGFloat($0) }
                ?? CGFloat(height)

            activeSession = ActiveRemoteSessionState(
                device: device,
                descriptor: descriptor,
                pinnedSpkiSha256: verifiedSpki,
                phase: .awaitingFirstFrame,
                firstFramePresented: false,
                presentedMetrics: nil,
                videoSize: CGSize(width: resolvedWidth, height: resolvedHeight),
                isViewOnly: effectiveViewOnly,
                isAudioMuted: false,
                inputMode: .directMultiTouch,
                idrRequestCount: 0,
                lastIdrReason: nil,
                negotiatedVideoCodec: descriptor.negotiatedVideoCodec ?? negotiatedFmt?.videoCodec,
                negotiatedVideoFormat: resolvedFormatMask,
                is10Bit: resolvedIs10Bit
            )
            lastErrorBanner = nil
        } catch {
            dedupGuard.reset()
            audioPlayer.stop()
            lastErrorBanner = error.localizedDescription
        }
    }

    public func disconnect() {
        if let terminalId = activeTerminal?.descriptor.terminalId {
            try? bridge?.terminalClose(terminalId: terminalId)
        }
        try? bridge?.stopSession()
        teardownLocalSessionState()
    }

    private func reconnectPinnedSession(_ anchor: PinnedSessionAnchor) async throws {
        guard let bridge else { throw LinkPulseFFIError.clientClosed }
        // Verify pinned SPKI was not altered or cleared.
        let verifiedPin = try SpkiValidator.normalize(anchor.pinnedHostSpkiSha256)
        try? bridge.stopSession()
        metalRenderer.resetPresentationState()

        let attemptId = UUID().uuidString.lowercased()
        var reconnectRequest = anchor.request
        reconnectRequest.attemptId = attemptId
        reconnectRequest.hostSpkiSha256 = verifiedPin
        dedupGuard.beginAttempt(attemptId: attemptId, sessionId: nil)

        let descriptor = try bridge.startSession(request: reconnectRequest)
        // C19: Fail closed whenever `host_spki_sha256` is missing, empty, malformed, or mismatched.
        let confirmedPin: String
        do {
            confirmedPin = try descriptor.verifiedHostSpkiSha256(matching: verifiedPin)
        } catch {
            try? bridge.stopSession()
            dedupGuard.reset()
            throw error
        }

        dedupGuard.beginAttempt(
            attemptId: descriptor.attemptId ?? attemptId,
            sessionId: descriptor.sessionId
        )
        let negotiatedFmt = bridge.activeNegotiatedVideoFormat
        let resolvedCodec = descriptor.negotiatedVideoCodec
            ?? negotiatedFmt?.videoCodec
            ?? activeSession?.negotiatedVideoCodec
            ?? .h264
        let resolvedFormatMask = descriptor.videoFormat ?? negotiatedFmt?.videoFormat
        let resolvedIs10Bit = (descriptor.negotiatedIs10Bit ?? negotiatedFmt?.is10Bit ?? false)
            && capabilities.supportsHevc10Bit
        if descriptor.mediaConnected != false {
            videoDecoder.configure(codec: resolvedCodec, prefer10BitP010: resolvedIs10Bit)
        }
        audioPlayer.start()

        if var current = activeSession {
            let resolvedSize: CGSize
            if let negotiatedFmt, negotiatedFmt.width > 0, negotiatedFmt.height > 0 {
                resolvedSize = CGSize(width: CGFloat(negotiatedFmt.width), height: CGFloat(negotiatedFmt.height))
            } else {
                resolvedSize = current.videoSize
            }
            current = ActiveRemoteSessionState(
                device: current.device,
                descriptor: descriptor,
                pinnedSpkiSha256: confirmedPin,
                phase: .awaitingFirstFrame,
                firstFramePresented: false,
                presentedMetrics: nil,
                videoSize: resolvedSize,
                isViewOnly: descriptor.viewOnly || !descriptor.effectivePermissions.input,
                isAudioMuted: current.isAudioMuted,
                inputMode: current.inputMode,
                idrRequestCount: current.idrRequestCount,
                lastIdrReason: nil,
                negotiatedVideoCodec: descriptor.negotiatedVideoCodec ?? negotiatedFmt?.videoCodec,
                negotiatedVideoFormat: resolvedFormatMask,
                is10Bit: resolvedIs10Bit
            )
            activeSession = current
        }
    }

    private func teardownLocalSessionState() {
        lifecycleRecovery.clearActiveSession()
        dedupGuard.reset()
        videoDecoder.invalidate()
        metalRenderer.resetPresentationState()
        audioPlayer.stop()
        activeTerminal = nil
        activeSession = nil
    }

    // MARK: - Hot-Path Input & Session Toggles

    public func sendTouch(
        pointerId: UInt32,
        action: TouchPhaseAction,
        xNorm: Float,
        yNorm: Float,
        pressure: Float
    ) {
        guard let session = activeSession, !session.isViewOnly else { return }
        try? bridge?.sendTouch(
            pointerId: pointerId,
            action: action,
            xNorm: xNorm,
            yNorm: yNorm,
            pressure: pressure
        )
    }

    public func sendMouseAbs(x: Int16, y: Int16, refWidth: Int16, refHeight: Int16) {
        guard let session = activeSession, !session.isViewOnly else { return }
        try? bridge?.sendMouseAbs(x: x, y: y, refWidth: refWidth, refHeight: refHeight)
    }

    public func sendKey(vkCode: Int16, pressed: Bool, modifiers: LinkPulseKeyModifiers) {
        guard let session = activeSession, !session.isViewOnly else { return }
        try? bridge?.sendKey(vkCode: vkCode, pressed: pressed, modifiers: modifiers)
    }

    public func toggleViewOnly() {
        guard var session = activeSession else { return }
        // Never allow promoting past host-granted effective input permission.
        if !session.descriptor.effectivePermissions.input {
            session.isViewOnly = true
        } else {
            session.isViewOnly.toggle()
        }
        activeSession = session
    }

    public func toggleAudioMute() {
        guard var session = activeSession else { return }
        session.isAudioMuted.toggle()
        audioPlayer.setMuted(session.isAudioMuted)
        activeSession = session
    }

    public func setInputMode(_ mode: TouchInputMode) {
        guard var session = activeSession else { return }
        session.inputMode = mode
        activeSession = session
    }

    // MARK: - Ordinary-User Host Tools (Clipboard, File Transfer, Terminal)

    public func syncClipboardToRemote(_ text: String) throws {
        guard let bridge else { throw LinkPulseFFIError.clientClosed }
        guard let session = activeSession else { throw LinkPulseFFIError.notConnected }
        guard !session.isViewOnly else { throw LinkPulseFFIError.unauthorized }
        try bridge.clipboardSyncText(targetDeviceId: session.device.deviceId, text: text)
    }

    public func enqueueUploadFile(
        localFileURL: URL,
        remoteDir: String = "Downloads",
        conflictPolicy: ConflictPolicy = .rename
    ) throws -> LinkPulseTransferItem {
        guard let bridge else { throw LinkPulseFFIError.clientClosed }
        guard activeSession != nil else { throw LinkPulseFFIError.notConnected }

        let request = LinkPulseTransferRequest(
            direction: .upload,
            sourceKind: .fileManager,
            localPath: localFileURL.path,
            remoteDir: remoteDir,
            conflictPolicy: conflictPolicy
        )
        let item = try bridge.enqueueTransfer(request: request)
        if let idx = transfers.firstIndex(where: { $0.transferId == item.transferId }) {
            transfers[idx] = item
        } else {
            transfers.insert(item, at: 0)
        }
        return item
    }

    public func openTerminal(cols: UInt16 = 80, rows: UInt16 = 24) throws {
        guard let bridge else { throw LinkPulseFFIError.clientClosed }
        guard let session = activeSession else { throw LinkPulseFFIError.notConnected }
        let descriptor = try bridge.terminalOpen(
            request: TerminalOpenRequest(
                targetDeviceId: session.device.deviceId,
                cols: cols,
                rows: rows
            )
        )
        activeTerminal = RemoteTerminalState(
            descriptor: descriptor,
            outputLog: "Connected to remote shell (\(descriptor.shell)) [\(descriptor.cols)x\(descriptor.rows)]\n",
            cols: descriptor.cols,
            rows: descriptor.rows,
            isExited: false,
            exitMessage: nil
        )
    }

    public func writeTerminalText(_ text: String) throws {
        guard let bridge else { throw LinkPulseFFIError.clientClosed }
        guard let terminal = activeTerminal, !terminal.isExited else { return }
        guard let data = text.data(using: .utf8) else { throw LinkPulseFFIError.invalidUtf8 }
        try bridge.terminalWrite(terminalId: terminal.descriptor.terminalId, data: data)
    }

    public func resizeTerminal(cols: UInt16, rows: UInt16) {
        guard let bridge, var terminal = activeTerminal, !terminal.isExited else { return }
        guard cols > 0, rows > 0, (cols != terminal.cols || rows != terminal.rows) else { return }
        do {
            try bridge.terminalResize(terminalId: terminal.descriptor.terminalId, cols: cols, rows: rows)
            terminal.cols = cols
            terminal.rows = rows
            activeTerminal = terminal
        } catch {
            lastErrorBanner = error.localizedDescription
        }
    }

    public func closeTerminal() {
        guard let terminal = activeTerminal else { return }
        try? bridge?.terminalClose(terminalId: terminal.descriptor.terminalId)
        activeTerminal = nil
    }

    // MARK: - Event Processing & Device Merging

    private func handleFfiEvent(_ event: LinkPulseEvent) {
        guard dedupGuard.shouldAccept(event) else { return }

        switch event.event {
        case "video_format_negotiated":
            if let negotiated = event.negotiatedVideoFormat {
                let use10Bit = negotiated.is10Bit && capabilities.supportsHevc10Bit
                videoDecoder.configure(codec: negotiated.videoCodec, prefer10BitP010: use10Bit)
                if var session = activeSession {
                    session.negotiatedVideoCodec = negotiated.videoCodec
                    session.negotiatedVideoFormat = negotiated.videoFormat
                    session.is10Bit = use10Bit
                    if negotiated.width > 0 && negotiated.height > 0 {
                        session.videoSize = CGSize(
                            width: CGFloat(negotiated.width),
                            height: CGFloat(negotiated.height)
                        )
                    }
                    activeSession = session
                }
            }

        case "session_status", "session_state", "session_connected", "session_disconnected", "session_ended", "peer_disconnected":
            if event.state == "disconnected"
                || event.state == "error"
                || event.event == "session_disconnected"
                || event.event == "session_ended"
                || event.event == "peer_disconnected" {
                if var session = activeSession {
                    session.phase = .disconnected(event.reason ?? event.message)
                    activeSession = session
                }
            }

        case "terminal_output":
            if var terminal = activeTerminal,
               event.terminalId == nil || event.terminalId == terminal.descriptor.terminalId,
               let b64 = event.dataB64,
               let decoded = Data(base64Encoded: b64),
               let chunk = String(data: decoded, encoding: .utf8) {
                terminal.outputLog.append(chunk)
                if terminal.outputLog.count > 64_000 {
                    terminal.outputLog = String(terminal.outputLog.suffix(48_000))
                }
                activeTerminal = terminal
            }

        case "terminal_exited", "terminal_closed":
            if var terminal = activeTerminal,
               event.terminalId == nil || event.terminalId == terminal.descriptor.terminalId {
                terminal.isExited = true
                terminal.exitMessage = event.reason ?? "Remote terminal closed."
                activeTerminal = terminal
            }

        case "clipboard_text", "clipboard_update":
            if let text = event.clipboardText {
                lastReceivedClipboardText = text
            }

        case "transfer_progress", "transfer_complete", "transfer_error":
            if let transferId = event.transferId,
               let idx = transfers.firstIndex(where: { $0.transferId == transferId }) {
                let existing = transfers[idx]
                let newState: TransferState
                if event.event == "transfer_complete" {
                    newState = .completed
                } else if event.event == "transfer_error" {
                    newState = .failed
                } else {
                    newState = .active
                }
                transfers[idx] = LinkPulseTransferItem(
                    transferId: existing.transferId,
                    direction: existing.direction,
                    sourceKind: existing.sourceKind,
                    fileName: existing.fileName,
                    localPath: existing.localPath,
                    remotePath: existing.remotePath,
                    totalBytes: event.totalBytes ?? existing.totalBytes,
                    transferredBytes: event.transferredBytes ?? existing.transferredBytes,
                    sha256: existing.sha256,
                    state: newState,
                    conflictPolicy: existing.conflictPolicy,
                    error: event.event == "transfer_error" ? event.message : existing.error
                )
            }

        case "error", "notice":
            if let msg = event.message, !msg.isEmpty {
                lastErrorBanner = msg
            }

        default:
            break
        }
    }

    private func syncRecoveryState(_ state: LifecycleRecoveryState) {
        guard var session = activeSession else { return }
        switch state {
        case .reconnecting(let attempt, let maxAttempts, let spkiPrefix):
            session.phase = .reconnecting(
                attempt: attempt,
                maxAttempts: maxAttempts,
                pinnedSpkiPrefix: spkiPrefix
            )
            session.firstFramePresented = false
            activeSession = session
        case .failed(let message):
            session.phase = .disconnected(message)
            activeSession = session
        case .active:
            if session.firstFramePresented {
                session.phase = .streaming
                activeSession = session
            }
        default:
            break
        }
    }

    private func mergeDevices() {
        var byId: [String: LinkPulseDevice] = [:]
        for dev in bridgeDevicesCache where !dev.isSelf {
            byId[dev.deviceId] = dev
        }

        for lanHost in discovery.hosts {
            if let existing = byId[lanHost.deviceId] {
                let mergedSpki = existing.spkiSha256 ?? lanHost.hostSpkiSha256
                let lanCandidate = lanHost.asDeviceInfo().candidates
                let mergedCandidates = lanCandidate.isEmpty ? existing.candidates : lanCandidate + existing.candidates
                byId[lanHost.deviceId] = LinkPulseDevice(
                    deviceId: existing.deviceId,
                    name: existing.name,
                    os: lanHost.os,
                    osVersion: existing.osVersion.isEmpty ? lanHost.arch : existing.osVersion,
                    status: lanHost.allowRemote ? .online : existing.status,
                    latencyMs: existing.latencyMs,
                    connectionLabel: "LAN Bonjour",
                    displayLabel: existing.displayLabel.isEmpty ? (lanHost.virtualDisplay ? "Virtual Display Ready" : "Physical Display") : existing.displayLabel,
                    codecLabel: existing.codecLabel,
                    capabilities: existing.capabilities,
                    candidates: mergedCandidates,
                    macAddress: existing.macAddress ?? lanHost.macAddress,
                    allowRemote: lanHost.allowRemote,
                    lastSeen: ISO8601DateFormatter().string(from: lanHost.lastSeen),
                    probePort: lanHost.probePort ?? existing.probePort,
                    isSelf: false,
                    apolloHttpPort: lanHost.hostPort,
                    apolloHttpsPort: lanHost.httpsPort,
                    isTrusted: existing.isTrusted,
                    trustOrigin: existing.trustOrigin,
                    spkiSha256: mergedSpki
                )
            } else {
                byId[lanHost.deviceId] = lanHost.asDeviceInfo(isTrusted: false, trustOrigin: nil)
            }
        }

        devices = byId.values.sorted { lhs, rhs in
            if lhs.isTrusted != rhs.isTrusted { return lhs.isTrusted }
            if lhs.status != rhs.status { return lhs.status == .online }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }
    }
}
