import Foundation
import CLinkPulseFFI

// MARK: - Hot-Path Synchronous Media Sinks

/// Synchronous zero-copy video receiver invoked on the FFI video callback thread.
/// Implementations MUST decode or copy `bytes` before returning (pointer is borrowed only for call duration).
public typealias LinkPulseVideoFrameSink = @Sendable (
    _ bytes: UnsafeBufferPointer<UInt8>,
    _ ptsUs: UInt64,
    _ isIdr: Bool
) -> Void

/// Synchronous zero-copy Opus audio receiver invoked on the FFI audio callback thread.
/// Implementations MUST decode or copy `bytes` before returning.
public typealias LinkPulseAudioPacketSink = @Sendable (
    _ bytes: UnsafeBufferPointer<UInt8>,
    _ ptsUs: UInt64
) -> Void

/// Synchronous callback invoked immediately when Rust FFI reports `video_format_negotiated`
/// from `DecoderRendererSetup`, BEFORE the first Annex-B video frame arrives (C17).
public typealias LinkPulseVideoFormatSink = @Sendable (_ negotiated: NegotiatedVideoFormat) -> Void

// MARK: - Protocol Abstraction

public protocol LinkPulseControllerBridgeProtocol: AnyObject {
    var abiVersion: UInt32 { get }
    var events: AsyncStream<LinkPulseEvent> { get }
    var activeNegotiatedVideoFormat: NegotiatedVideoFormat? { get }

    func setMediaSinks(video: LinkPulseVideoFrameSink?, audio: LinkPulseAudioPacketSink?)
    func setVideoFormatSink(_ sink: LinkPulseVideoFormatSink?)
    func listDevices() throws -> [LinkPulseDevice]
    func getAuthState() throws -> LinkPulseAuthState
    func getCapabilities() throws -> LinkPulseControllerCapabilities
    func redeemLanPair(targetAddr: String, code: String, expectedSpki: String) throws -> TrustedHostRecord
    func revokeHost(deviceId: String) throws
    func startSession(request: LinkPulseSessionRequest) throws -> NativeSessionDescriptor
    func stopSession() throws
    func sendTouch(pointerId: UInt32, action: TouchPhaseAction, xNorm: Float, yNorm: Float, pressure: Float) throws
    func sendMouseAbs(x: Int16, y: Int16, refWidth: Int16, refHeight: Int16) throws
    func sendKey(vkCode: Int16, pressed: Bool, modifiers: LinkPulseKeyModifiers) throws
    func clipboardSyncText(targetDeviceId: String, text: String) throws
    func enqueueTransfer(request: LinkPulseTransferRequest) throws -> LinkPulseTransferItem
    func terminalOpen(request: TerminalOpenRequest) throws -> TerminalSessionDescriptor
    func terminalWrite(terminalId: String, data: Data) throws
    func terminalResize(terminalId: String, cols: UInt16, rows: UInt16) throws
    func terminalClose(terminalId: String) throws
    func close()
}

public extension LinkPulseControllerBridgeProtocol {
    var activeNegotiatedVideoFormat: NegotiatedVideoFormat? { nil }
    func setVideoFormatSink(_ sink: LinkPulseVideoFormatSink?) {}
}

// MARK: - UAF-Safe Callback Trampoline Box

/// Retains a stable heap identity passed to `lp_ffi_set_callbacks(user_data)` while holding only a
/// `weak` reference back to `LinkPulseBridge`.
///
/// Lifecycle invariant (eliminates both retain cycles and callback UAF):
/// 1. `LinkPulseBridge.init` retains `CallbackContext` via `Unmanaged.passRetained` and passes its
///    opaque pointer to `lp_ffi_set_callbacks`.
/// 2. C callbacks read `Unmanaged<CallbackContext>.fromOpaque(userData).takeUnretainedValue()` and
///    safely check `withOwner { ... }` under a lock.
/// 3. `LinkPulseBridge.close()` / `deinit` executes in strict order:
///    a) `context.invalidate()` (immediately blocks further forwarding)
///    b) `lp_ffi_set_callbacks(handle, nil, nil, nil, nil)`
///    c) `lp_ffi_client_destroy(handle)` (blocks until all native callbacks have ceased)
///    d) `Unmanaged<CallbackContext>.fromOpaque(ctxPtr).release()`
private final class CallbackContext {
    private let lock = NSLock()
    private weak var owner: LinkPulseBridge?
    private var invalidated = false

    init(owner: LinkPulseBridge) {
        self.owner = owner
    }

    func invalidate() {
        lock.lock()
        invalidated = true
        owner = nil
        lock.unlock()
    }

    func resolveOwner() -> LinkPulseBridge? {
        lock.lock()
        defer { lock.unlock() }
        guard !invalidated else { return nil }
        return owner
    }
}

private func linkPulseOnEventTrampoline(
    _ userData: UnsafeMutableRawPointer?,
    _ eventJson: UnsafePointer<CChar>?
) {
    guard let userData, let eventJson else { return }
    let ctx = Unmanaged<CallbackContext>.fromOpaque(userData).takeUnretainedValue()
    guard let bridge = ctx.resolveOwner() else { return }
    // Copy borrowed C string synchronously before returning to Rust.
    let copied = String(cString: eventJson)
    bridge.handleNativeEventJson(copied)
}

private func linkPulseOnVideoTrampoline(
    _ userData: UnsafeMutableRawPointer?,
    _ annexBPtr: UnsafePointer<UInt8>?,
    _ annexBLen: Int,
    _ ptsUs: UInt64,
    _ isIdr: Bool
) {
    guard let userData, let annexBPtr, annexBLen > 0 else { return }
    let ctx = Unmanaged<CallbackContext>.fromOpaque(userData).takeUnretainedValue()
    guard let bridge = ctx.resolveOwner() else { return }
    let slice = UnsafeBufferPointer(start: annexBPtr, count: annexBLen)
    bridge.handleNativeVideoFrame(slice, ptsUs: ptsUs, isIdr: isIdr)
}

private func linkPulseOnAudioTrampoline(
    _ userData: UnsafeMutableRawPointer?,
    _ opusPtr: UnsafePointer<UInt8>?,
    _ opusLen: Int,
    _ ptsUs: UInt64
) {
    guard let userData, let opusPtr, opusLen > 0 else { return }
    let ctx = Unmanaged<CallbackContext>.fromOpaque(userData).takeUnretainedValue()
    guard let bridge = ctx.resolveOwner() else { return }
    let slice = UnsafeBufferPointer(start: opusPtr, count: opusLen)
    bridge.handleNativeAudioPacket(slice, ptsUs: ptsUs)
}

// MARK: - Native Swift <-> C-ABI Controller Bridge

/// Thread-safe Swift bridge bound 1:1 to every symbol in `crates/linkpulse-ffi/include/linkpulse_ffi.h`.
///
/// Strictly operates in mobile controller-only mode (`ControllerOnly`); never binds host ports or
/// desktop capture engines.
public final class LinkPulseBridge: LinkPulseControllerBridgeProtocol, @unchecked Sendable {
    public let abiVersion: UInt32
    public let events: AsyncStream<LinkPulseEvent>

    private let lifecycleLock = NSLock()
    private var handle: OpaquePointer?
    private var retainedCallbackContextPtr: UnsafeMutableRawPointer?
    private var callbackContext: CallbackContext?

    private let mediaSinkLock = NSLock()
    private var videoSink: LinkPulseVideoFrameSink?
    private var audioSink: LinkPulseAudioPacketSink?
    private var videoFormatSink: LinkPulseVideoFormatSink?
    private var negotiatedVideoFormatState: NegotiatedVideoFormat?

    public var activeNegotiatedVideoFormat: NegotiatedVideoFormat? {
        mediaSinkLock.lock()
        defer { mediaSinkLock.unlock() }
        return negotiatedVideoFormatState
    }

    private let eventContinuation: AsyncStream<LinkPulseEvent>.Continuation
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    public init(dataDir: URL, deviceName: String) throws {
        let reportedAbi = lp_ffi_abi_version()
        let expectedAbi = UInt32(LINKPULSE_FFI_ABI_VERSION)
        guard reportedAbi == expectedAbi else {
            throw LinkPulseFFIError.abiVersionMismatch(expected: expectedAbi, actual: reportedAbi)
        }
        self.abiVersion = reportedAbi

        try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)

        var continuation: AsyncStream<LinkPulseEvent>.Continuation!
        self.events = AsyncStream<LinkPulseEvent>(bufferingPolicy: .bufferingNewest(256)) { cont in
            continuation = cont
        }
        self.eventContinuation = continuation

        let createdHandle: OpaquePointer? = dataDir.path.withCString { dirPtr in
            deviceName.withCString { namePtr in
                lp_ffi_client_create(dirPtr, namePtr)
            }
        }

        guard let validHandle = createdHandle else {
            eventContinuation.finish()
            throw LinkPulseFFIError.clientCreationFailed
        }

        self.handle = validHandle

        let context = CallbackContext(owner: self)
        let retainedPtr = Unmanaged.passRetained(context).toOpaque()
        let status = lp_ffi_set_callbacks(
            validHandle,
            retainedPtr,
            linkPulseOnEventTrampoline,
            linkPulseOnVideoTrampoline,
            linkPulseOnAudioTrampoline
        )

        if status != LP_FFI_OK {
            context.invalidate()
            lp_ffi_client_destroy(validHandle)
            Unmanaged<CallbackContext>.fromOpaque(retainedPtr).release()
            self.handle = nil
            eventContinuation.finish()
            throw Self.mapStatus(status, detail: "lp_ffi_set_callbacks failed during init")
        }

        self.callbackContext = context
        self.retainedCallbackContextPtr = retainedPtr
    }

    deinit {
        close()
    }

    /// Deterministically unregisters native callbacks, destroys `LpClientHandle*`, and releases
    /// the retained `CallbackContext` without UAF or memory leaks.
    public func close() {
        lifecycleLock.lock()
        let currentHandle = handle
        let currentContext = callbackContext
        let currentCtxPtr = retainedCallbackContextPtr
        handle = nil
        callbackContext = nil
        retainedCallbackContextPtr = nil
        lifecycleLock.unlock()

        setMediaSinks(video: nil, audio: nil)
        setVideoFormatSink(nil)
        clearNegotiatedVideoFormat()
        currentContext?.invalidate()

        if let currentHandle {
            _ = lp_ffi_set_callbacks(currentHandle, nil, nil, nil, nil)
            lp_ffi_client_destroy(currentHandle)
        }

        if let currentCtxPtr {
            Unmanaged<CallbackContext>.fromOpaque(currentCtxPtr).release()
        }

        eventContinuation.finish()
    }

    public func setMediaSinks(video: LinkPulseVideoFrameSink?, audio: LinkPulseAudioPacketSink?) {
        mediaSinkLock.lock()
        videoSink = video
        audioSink = audio
        mediaSinkLock.unlock()
    }

    public func setVideoFormatSink(_ sink: LinkPulseVideoFormatSink?) {
        mediaSinkLock.lock()
        videoFormatSink = sink
        mediaSinkLock.unlock()
    }

    private func clearNegotiatedVideoFormat() {
        mediaSinkLock.lock()
        negotiatedVideoFormatState = nil
        mediaSinkLock.unlock()
    }

    // MARK: - Discovery, Auth & Capabilities

    public func listDevices() throws -> [LinkPulseDevice] {
        let jsonString = try withActiveHandle { h -> String in
            let rawPtr = lp_ffi_list_devices_json(h)
            defer { lp_ffi_free_string(rawPtr) }
            guard let rawPtr else {
                throw LinkPulseFFIError.internalError("lp_ffi_list_devices_json returned NULL")
            }
            return String(cString: rawPtr)
        }

        guard let data = jsonString.data(using: .utf8) else {
            throw LinkPulseFFIError.invalidUtf8
        }

        if let list = try? decoder.decode([LinkPulseDevice].self, from: data) {
            return list
        }
        struct WrappedDevices: Decodable {
            let devices: [LinkPulseDevice]
        }
        do {
            return try decoder.decode(WrappedDevices.self, from: data).devices
        } catch {
            throw LinkPulseFFIError.decodingFailed("devices: \(error.localizedDescription)")
        }
    }

    public func getAuthState() throws -> LinkPulseAuthState {
        let jsonString = try withActiveHandle { h -> String in
            let rawPtr = lp_ffi_get_auth_state_json(h)
            defer { lp_ffi_free_string(rawPtr) }
            guard let rawPtr else {
                throw LinkPulseFFIError.internalError("lp_ffi_get_auth_state_json returned NULL")
            }
            return String(cString: rawPtr)
        }
        return try decodeJson(LinkPulseAuthState.self, from: jsonString, label: "auth_state")
    }

    public func getCapabilities() throws -> LinkPulseControllerCapabilities {
        let jsonString = try withActiveHandle { h -> String in
            let rawPtr = lp_ffi_get_capabilities_json(h)
            defer { lp_ffi_free_string(rawPtr) }
            guard let rawPtr else {
                throw LinkPulseFFIError.internalError("lp_ffi_get_capabilities_json returned NULL")
            }
            return String(cString: rawPtr)
        }
        return try decodeJson(LinkPulseControllerCapabilities.self, from: jsonString, label: "capabilities")
    }

    // MARK: - SPKI-Pinned LAN Pairing & Trust Revocation

    public func redeemLanPair(
        targetAddr: String,
        code: String,
        expectedSpki: String
    ) throws -> TrustedHostRecord {
        let cleanAddr = targetAddr.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanAddr.isEmpty else {
            throw LinkPulseFFIError.invalidArgument("targetAddr must not be empty")
        }
        let cleanCode = PairQrUriParser.normalizeTrustCode(code)
        guard !cleanCode.isEmpty else {
            throw LinkPulseFFIError.invalidArgument("6-digit trust code must not be empty")
        }
        let canonicalSpki = try SpkiValidator.normalize(expectedSpki)

        let recordJson = try withActiveHandle { h -> String in
            var outPtr: UnsafeMutablePointer<CChar>? = nil
            defer { lp_ffi_free_string(outPtr) }

            let status = cleanAddr.withCString { addrPtr in
                cleanCode.withCString { codePtr in
                    canonicalSpki.withCString { spkiPtr in
                        lp_ffi_redeem_lan_pair_json(h, addrPtr, codePtr, spkiPtr, &outPtr)
                    }
                }
            }

            guard status == LP_FFI_OK else {
                throw Self.mapStatus(status, detail: "lp_ffi_redeem_lan_pair_json")
            }
            guard let outPtr else {
                throw LinkPulseFFIError.internalError("lp_ffi_redeem_lan_pair_json succeeded with NULL output")
            }
            return String(cString: outPtr)
        }

        return try decodeJson(TrustedHostRecord.self, from: recordJson, label: "trusted_host_record")
    }

    public func revokeHost(deviceId: String) throws {
        let trimmed = deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw LinkPulseFFIError.invalidArgument("deviceId must not be empty")
        }
        try withActiveHandle { h in
            let status = trimmed.withCString { idPtr in
                lp_ffi_revoke_host(h, idPtr)
            }
            guard status == LP_FFI_OK else {
                throw Self.mapStatus(status, detail: "lp_ffi_revoke_host")
            }
        }
    }

    // MARK: - Session Control

    public func startSession(request: LinkPulseSessionRequest) throws -> NativeSessionDescriptor {
        guard !request.targetDeviceId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw LinkPulseFFIError.invalidArgument("target_device_id must not be empty")
        }
        clearNegotiatedVideoFormat()
        let reqJson = try encodeJsonString(request)

        let descriptorJson = try withActiveHandle { h -> String in
            var outPtr: UnsafeMutablePointer<CChar>? = nil
            defer { lp_ffi_free_string(outPtr) }

            let status = reqJson.withCString { reqPtr in
                lp_ffi_start_session_json(h, reqPtr, &outPtr)
            }
            guard status == LP_FFI_OK else {
                throw Self.mapStatus(status, detail: "lp_ffi_start_session_json")
            }
            guard let outPtr else {
                throw LinkPulseFFIError.internalError("lp_ffi_start_session_json returned NULL descriptor")
            }
            return String(cString: outPtr)
        }

        let descriptor = try decodeJson(NativeSessionDescriptor.self, from: descriptorJson, label: "session_descriptor")
        if let negotiatedCodec = descriptor.negotiatedVideoCodec {
            mediaSinkLock.lock()
            if negotiatedVideoFormatState == nil {
                negotiatedVideoFormatState = NegotiatedVideoFormat(
                    videoFormat: descriptor.videoFormat ?? 0,
                    videoCodec: negotiatedCodec,
                    width: Int(descriptor.clientWidth ?? 0),
                    height: Int(descriptor.clientHeight ?? 0),
                    fps: Int(descriptor.clientFps ?? 0),
                    is10Bit: descriptor.negotiatedIs10Bit
                )
            }
            mediaSinkLock.unlock()
        }
        return descriptor
    }

    public func stopSession() throws {
        clearNegotiatedVideoFormat()
        try withActiveHandle { h in
            let status = lp_ffi_stop_session(h)
            guard status == LP_FFI_OK || status == LP_FFI_ERR_NOT_CONNECTED else {
                throw Self.mapStatus(status, detail: "lp_ffi_stop_session")
            }
        }
    }

    // MARK: - Hot-Path Controller Input

    public func sendTouch(
        pointerId: UInt32,
        action: TouchPhaseAction,
        xNorm: Float,
        yNorm: Float,
        pressure: Float
    ) throws {
        guard xNorm.isFinite && yNorm.isFinite && pressure.isFinite else {
            throw LinkPulseFFIError.invalidArgument("Touch coordinates and pressure must be finite")
        }
        let clampedX = min(1.0, max(0.0, xNorm))
        let clampedY = min(1.0, max(0.0, yNorm))
        let clampedP = min(1.0, max(0.0, pressure))

        let cAction: LpTouchAction
        switch action {
        case .down: cAction = LP_TOUCH_DOWN
        case .move: cAction = LP_TOUCH_MOVE
        case .up: cAction = LP_TOUCH_UP
        case .cancel: cAction = LP_TOUCH_CANCEL
        }

        try withActiveHandle { h in
            let status = lp_ffi_send_touch(h, pointerId, cAction, clampedX, clampedY, clampedP)
            guard status == LP_FFI_OK else {
                throw Self.mapStatus(status, detail: "lp_ffi_send_touch")
            }
        }
    }

    public func sendMouseAbs(
        x: Int16,
        y: Int16,
        refWidth: Int16,
        refHeight: Int16
    ) throws {
        guard refWidth > 0 && refHeight > 0 else {
            throw LinkPulseFFIError.invalidArgument("Mouse reference dimensions must be > 0")
        }
        let clampedX = min(refWidth - 1, max(0, x))
        let clampedY = min(refHeight - 1, max(0, y))

        try withActiveHandle { h in
            let status = lp_ffi_send_mouse_abs(h, clampedX, clampedY, refWidth, refHeight)
            guard status == LP_FFI_OK else {
                throw Self.mapStatus(status, detail: "lp_ffi_send_mouse_abs")
            }
        }
    }

    public func sendKey(
        vkCode: Int16,
        pressed: Bool,
        modifiers: LinkPulseKeyModifiers
    ) throws {
        try withActiveHandle { h in
            let status = lp_ffi_send_key(h, vkCode, pressed, modifiers.rawValue)
            guard status == LP_FFI_OK else {
                throw Self.mapStatus(status, detail: "lp_ffi_send_key")
            }
        }
    }

    // MARK: - Ordinary-User Host Tools (Clipboard, File Transfer, Terminal)

    public func clipboardSyncText(targetDeviceId: String, text: String) throws {
        let trimmedTarget = targetDeviceId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedTarget.isEmpty else {
            throw LinkPulseFFIError.invalidArgument("targetDeviceId must not be empty")
        }
        let byteCount = text.utf8.count
        guard byteCount <= LinkPulseConstants.maxClipboardBytes else {
            throw LinkPulseFFIError.clipboardTooLarge(
                bytes: byteCount,
                limit: LinkPulseConstants.maxClipboardBytes
            )
        }

        try withActiveHandle { h in
            let status = trimmedTarget.withCString { targetPtr in
                text.withCString { textPtr in
                    lp_ffi_clipboard_sync_text(h, targetPtr, textPtr)
                }
            }
            guard status == LP_FFI_OK else {
                throw Self.mapStatus(status, detail: "lp_ffi_clipboard_sync_text")
            }
        }
    }

    public func enqueueTransfer(request: LinkPulseTransferRequest) throws -> LinkPulseTransferItem {
        let reqJson = try encodeJsonString(request)

        let itemJson = try withActiveHandle { h -> String in
            var outPtr: UnsafeMutablePointer<CChar>? = nil
            defer { lp_ffi_free_string(outPtr) }

            let status = reqJson.withCString { reqPtr in
                lp_ffi_file_transfer_enqueue_json(h, reqPtr, &outPtr)
            }
            guard status == LP_FFI_OK else {
                throw Self.mapStatus(status, detail: "lp_ffi_file_transfer_enqueue_json")
            }
            guard let outPtr else {
                throw LinkPulseFFIError.internalError("lp_ffi_file_transfer_enqueue_json returned NULL item")
            }
            return String(cString: outPtr)
        }

        return try decodeJson(LinkPulseTransferItem.self, from: itemJson, label: "transfer_item")
    }

    public func terminalOpen(request: TerminalOpenRequest) throws -> TerminalSessionDescriptor {
        let reqJson = try encodeJsonString(request)

        let sessionJson = try withActiveHandle { h -> String in
            var outPtr: UnsafeMutablePointer<CChar>? = nil
            defer { lp_ffi_free_string(outPtr) }

            let status = reqJson.withCString { reqPtr in
                lp_ffi_terminal_open_json(h, reqPtr, &outPtr)
            }
            guard status == LP_FFI_OK else {
                throw Self.mapStatus(status, detail: "lp_ffi_terminal_open_json")
            }
            guard let outPtr else {
                throw LinkPulseFFIError.internalError("lp_ffi_terminal_open_json returned NULL session")
            }
            return String(cString: outPtr)
        }

        return try decodeJson(TerminalSessionDescriptor.self, from: sessionJson, label: "terminal_session")
    }

    public func terminalWrite(terminalId: String, data: Data) throws {
        guard !terminalId.isEmpty else {
            throw LinkPulseFFIError.invalidArgument("terminalId must not be empty")
        }
        let encodedB64 = data.base64EncodedString()
        try withActiveHandle { h in
            let status = terminalId.withCString { idPtr in
                encodedB64.withCString { b64Ptr in
                    lp_ffi_terminal_write_b64(h, idPtr, b64Ptr)
                }
            }
            guard status == LP_FFI_OK else {
                throw Self.mapStatus(status, detail: "lp_ffi_terminal_write_b64")
            }
        }
    }

    public func terminalResize(terminalId: String, cols: UInt16, rows: UInt16) throws {
        guard !terminalId.isEmpty, cols > 0, rows > 0 else {
            throw LinkPulseFFIError.invalidArgument("terminalResize requires non-empty terminalId and cols/rows > 0")
        }
        try withActiveHandle { h in
            let status = terminalId.withCString { idPtr in
                lp_ffi_terminal_resize(h, idPtr, cols, rows)
            }
            guard status == LP_FFI_OK else {
                throw Self.mapStatus(status, detail: "lp_ffi_terminal_resize")
            }
        }
    }

    public func terminalClose(terminalId: String) throws {
        guard !terminalId.isEmpty else {
            throw LinkPulseFFIError.invalidArgument("terminalId must not be empty")
        }
        try withActiveHandle { h in
            let status = terminalId.withCString { idPtr in
                lp_ffi_terminal_close(h, idPtr)
            }
            guard status == LP_FFI_OK else {
                throw Self.mapStatus(status, detail: "lp_ffi_terminal_close")
            }
        }
    }

    // MARK: - Internal Callback Dispatch

    fileprivate func handleNativeEventJson(_ json: String) {
        if let data = json.data(using: .utf8),
           var parsed = try? decoder.decode(LinkPulseEvent.self, from: data) {
            parsed = LinkPulseEvent(
                event: parsed.event,
                sessionId: parsed.sessionId,
                attemptId: parsed.attemptId,
                seq: parsed.seq,
                state: parsed.state,
                reason: parsed.reason,
                message: parsed.message,
                terminalId: parsed.terminalId,
                dataB64: parsed.dataB64,
                transferId: parsed.transferId,
                transferredBytes: parsed.transferredBytes,
                totalBytes: parsed.totalBytes,
                clipboardText: parsed.clipboardText,
                videoFormat: parsed.videoFormat,
                videoCodec: parsed.videoCodec,
                width: parsed.width,
                height: parsed.height,
                fps: parsed.fps,
                is10Bit: parsed.is10Bit,
                rawJson: json
            )
            if parsed.event == "video_format_negotiated", let negotiated = parsed.negotiatedVideoFormat {
                mediaSinkLock.lock()
                negotiatedVideoFormatState = negotiated
                let formatSink = videoFormatSink
                mediaSinkLock.unlock()
                formatSink?(negotiated)
            }
            eventContinuation.yield(parsed)
        } else {
            eventContinuation.yield(LinkPulseEvent(event: "raw_event", message: json, rawJson: json))
        }
    }

    fileprivate func handleNativeVideoFrame(
        _ slice: UnsafeBufferPointer<UInt8>,
        ptsUs: UInt64,
        isIdr: Bool
    ) {
        mediaSinkLock.lock()
        let sink = videoSink
        mediaSinkLock.unlock()
        sink?(slice, ptsUs, isIdr)
    }

    fileprivate func handleNativeAudioPacket(
        _ slice: UnsafeBufferPointer<UInt8>,
        ptsUs: UInt64
    ) {
        mediaSinkLock.lock()
        let sink = audioSink
        mediaSinkLock.unlock()
        sink?(slice, ptsUs)
    }

    // MARK: - Helpers

    private func withActiveHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        lifecycleLock.lock()
        defer { lifecycleLock.unlock() }
        guard let currentHandle = handle else {
            throw LinkPulseFFIError.clientClosed
        }
        return try body(currentHandle)
    }

    private func encodeJsonString<T: Encodable>(_ value: T) throws -> String {
        let data = try encoder.encode(value)
        guard let str = String(data: data, encoding: .utf8) else {
            throw LinkPulseFFIError.invalidUtf8
        }
        return str
    }

    private func decodeJson<T: Decodable>(_ type: T.Type, from json: String, label: String) throws -> T {
        guard let data = json.data(using: .utf8) else {
            throw LinkPulseFFIError.invalidUtf8
        }
        do {
            return try decoder.decode(type, from: data)
        } catch {
            throw LinkPulseFFIError.decodingFailed("\(label): \(error.localizedDescription)")
        }
    }

    private static func mapStatus(_ status: LpFfiStatus, detail: String) -> LinkPulseFFIError {
        switch status {
        case LP_FFI_ERR_NULL_PTR:
            return .nullPointer
        case LP_FFI_ERR_INVALID_UTF8:
            return .invalidUtf8
        case LP_FFI_ERR_INVALID_ARG:
            return .invalidArgument(detail)
        case LP_FFI_ERR_UNAUTHORIZED:
            return .unauthorized
        case LP_FFI_ERR_UNSUPPORTED:
            return .unsupported
        case LP_FFI_ERR_INTERNAL:
            return .internalError(detail)
        case LP_FFI_ERR_NOT_CONNECTED:
            return .notConnected
        default:
            return .unknownStatus(status.rawValue)
        }
    }
}
