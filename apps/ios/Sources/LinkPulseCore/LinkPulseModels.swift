import Foundation

// MARK: - Canonical Constants

public enum LinkPulseConstants {
    public static let expectedAbiVersion: UInt32 = 1
    public static let bonjourServiceType = "_linkpulse._udp"
    public static let bonjourDomain = "local."
    public static let defaultHttpPort: UInt16 = 48189
    public static let defaultHttpsPort: UInt16 = 48184
    public static let defaultLanCtrlPort: UInt16 = 48191
    public static let defaultUdpDiscoveryPort: UInt16 = 48192
    public static let maxClipboardBytes: Int = 1_048_576 // 1 MiB
    public static let controllerOnlySupportLevel = "controller_only_fallback"
}

// MARK: - FFI Error & Status Mapping

public enum LinkPulseFFIError: Error, LocalizedError, Equatable, Sendable {
    case abiVersionMismatch(expected: UInt32, actual: UInt32)
    case clientCreationFailed
    case clientClosed
    case nullPointer
    case invalidUtf8
    case invalidArgument(String)
    case unauthorized
    case unsupported
    case internalError(String)
    case notConnected
    case invalidSpki(String)
    case clipboardTooLarge(bytes: Int, limit: Int)
    case decodingFailed(String)
    case unknownStatus(UInt32)

    public var errorDescription: String? {
        switch self {
        case .abiVersionMismatch(let expected, let actual):
            return "LinkPulse FFI ABI mismatch: expected v\(expected), got v\(actual)."
        case .clientCreationFailed:
            return "Failed to initialize LinkPulse native controller handle."
        case .clientClosed:
            return "LinkPulse controller handle has already been destroyed."
        case .nullPointer:
            return "FFI returned null pointer error."
        case .invalidUtf8:
            return "Invalid UTF-8 string across FFI boundary."
        case .invalidArgument(let detail):
            return "Invalid argument: \(detail)"
        case .unauthorized:
            return "Action not permitted under current session permissions (view-only or unauthorized)."
        case .unsupported:
            return "Operation is unsupported in mobile controller-only mode."
        case .internalError(let detail):
            return "LinkPulse core error: \(detail)"
        case .notConnected:
            return "No active remote session is connected."
        case .invalidSpki(let detail):
            return "Invalid SPKI SHA-256 fingerprint: \(detail)"
        case .clipboardTooLarge(let bytes, let limit):
            return "Clipboard payload (\(bytes) bytes) exceeds the \(limit)-byte limit."
        case .decodingFailed(let detail):
            return "Failed to decode FFI JSON payload: \(detail)"
        case .unknownStatus(let code):
            return "Unknown FFI status code: \(code)"
        }
    }
}

// MARK: - SPKI SHA-256 Strict Validation

public enum SpkiValidator {
    /// Validates and normalizes a full 64-hex-character SPKI SHA-256 fingerprint to
    /// canonical `"spki-<64 lowercase hex>"`. Rejects empty, truncated, or non-hex input.
    public static func normalize(_ raw: String) throws -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let hexPart: Substring
        if trimmed.lowercased().hasPrefix("spki-") {
            hexPart = trimmed.dropFirst(5)
        } else {
            hexPart = Substring(trimmed)
        }

        guard hexPart.count == 64 else {
            throw LinkPulseFFIError.invalidSpki(
                "Expected full 64 hex characters (got \(hexPart.count)). Truncated fingerprints are rejected."
            )
        }

        var normalized = String()
        normalized.reserveCapacity(69)
        normalized.append("spki-")
        for scalar in hexPart.unicodeScalars {
            switch scalar.value {
            case 0x30...0x39, 0x61...0x66:
                normalized.unicodeScalars.append(scalar)
            case 0x41...0x46:
                if let lower = UnicodeScalar(scalar.value + 32) {
                    normalized.unicodeScalars.append(lower)
                }
            default:
                throw LinkPulseFFIError.invalidSpki("Contains non-hex character '\(scalar)'.")
            }
        }
        return normalized
    }

    public static func isValid(_ raw: String) -> Bool {
        (try? normalize(raw)) != nil
    }

    /// Formats a canonical SPKI fingerprint in readable 8-char grouped display form.
    public static func displayFormatted(_ spki: String) -> String {
        let clean = spki.lowercased().hasPrefix("spki-") ? String(spki.dropFirst(5)) : spki
        guard clean.count == 64 else { return spki }
        var groups: [String] = []
        groups.reserveCapacity(8)
        var idx = clean.startIndex
        for _ in 0..<8 {
            let next = clean.index(idx, offsetBy: 8)
            groups.append(String(clean[idx..<next]).uppercased())
            idx = next
        }
        return groups.joined(separator: " ")
    }
}

// MARK: - LAN Pair QR URI Parser (`linkpulse://pair?...`)

public struct ParsedPairQrUri: Equatable, Sendable {
    public let hostDeviceId: String
    public let host: String
    public let port: UInt16
    public let code: String
    public let hostSpkiSha256: String

    public var targetAddr: String {
        if host.contains(":") && !host.hasPrefix("[") {
            return "[\(host)]:\(port)"
        }
        return "\(host):\(port)"
    }
}

public enum PairQrUriParser {
    /// Normalizes a 6-digit trust code by stripping whitespace and hyphens.
    public static func normalizeTrustCode(_ raw: String) -> String {
        let allowed = raw.unicodeScalars.filter { scalar in
            (0x30...0x39).contains(scalar.value)
                || (0x41...0x5A).contains(scalar.value)
                || (0x61...0x7A).contains(scalar.value)
        }
        return String(String.UnicodeScalarView(allowed)).uppercased()
    }

    /// Parses `linkpulse://pair?v=1&id=...&host=...&port=...&code=...&fp=...` and enforces
    /// a valid full 64-hex SPKI fingerprint (`fp`) before allowing trust-code redemption.
    public static func parse(_ rawUri: String) throws -> ParsedPairQrUri {
        let trimmed = rawUri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.lowercased().hasPrefix("linkpulse://pair?"),
              let components = URLComponents(string: trimmed),
              let items = components.queryItems else {
            throw LinkPulseFFIError.invalidArgument("Invalid LinkPulse QR URI format (expected linkpulse://pair?...)")
        }

        var params: [String: String] = [:]
        for item in items {
            if let value = item.value {
                params[item.name.lowercased()] = value.trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }

        guard let hostDeviceId = params["id"], !hostDeviceId.isEmpty else {
            throw LinkPulseFFIError.invalidArgument("QR URI is missing host device id (id).")
        }
        guard let host = params["host"], !host.isEmpty else {
            throw LinkPulseFFIError.invalidArgument("QR URI is missing host address (host).")
        }
        guard let portStr = params["port"], let port = UInt16(portStr), port > 0 else {
            throw LinkPulseFFIError.invalidArgument("QR URI has missing or invalid port (port).")
        }
        guard let rawCode = params["code"] else {
            throw LinkPulseFFIError.invalidArgument("QR URI is missing 6-digit trust code (code).")
        }
        let code = normalizeTrustCode(rawCode)
        guard !code.isEmpty else {
            throw LinkPulseFFIError.invalidArgument("QR URI trust code is empty.")
        }
        guard let rawFp = params["fp"], !rawFp.isEmpty else {
            throw LinkPulseFFIError.invalidSpki("QR URI is missing required host SPKI fingerprint (fp); refusing to transmit trust code.")
        }

        let canonicalSpki = try SpkiValidator.normalize(rawFp)
        return ParsedPairQrUri(
            hostDeviceId: hostDeviceId,
            host: host,
            port: port,
            code: code,
            hostSpkiSha256: canonicalSpki
        )
    }
}

// MARK: - Protocol DTOs (Aligned with `crates/linkpulse-proto`)

public enum DeviceOs: String, Codable, Hashable, Sendable {
    case windows
    case macos
    case ios
    case android

    public var displayName: String {
        switch self {
        case .windows: return "Windows"
        case .macos: return "macOS"
        case .ios: return "iOS"
        case .android: return "Android"
        }
    }

    public var symbolName: String {
        switch self {
        case .windows: return "pc"
        case .macos: return "desktopcomputer"
        case .ios: return "iphone"
        case .android: return "smartphone"
        }
    }
}

public enum DeviceStatus: String, Codable, Hashable, Sendable {
    case online
    case offline
    case connecting
    case inSession = "in_session"

    public var displayName: String {
        switch self {
        case .online: return "Online"
        case .offline: return "Offline"
        case .connecting: return "Connecting"
        case .inSession: return "In Session"
        }
    }
}

public enum VideoCodec: String, Codable, Hashable, CaseIterable, Sendable {
    case hevc
    case av1
    case h264

    public var displayName: String {
        switch self {
        case .hevc: return "HEVC"
        case .av1: return "AV1"
        case .h264: return "H.264"
        }
    }

    /// Parses a canonical wire codec string (`"h264"`, `"hevc"`, `"av1"`).
    public static func fromWireName(_ raw: String?) -> VideoCodec? {
        guard let normalized = raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !normalized.isEmpty else {
            return nil
        }
        switch normalized {
        case "h264", "avc": return .h264
        case "hevc", "h265": return .hevc
        case "av1": return .av1
        default: return nil
        }
    }

    /// Maps a Moonlight `VIDEO_FORMAT_*` bitmask (`0x0001`/`0x0004` H.264, `0x0100`-`0x0800` HEVC,
    /// `0x1000`-`0x8000` AV1) to its canonical `VideoCodec`.
    public static func fromVideoFormatMask(_ mask: UInt32) -> VideoCodec? {
        guard mask != 0 else { return nil }
        if (mask & 0x0000_F000) != 0 { return .av1 }
        if (mask & 0x0000_0F00) != 0 { return .hevc }
        if (mask & 0x0000_000F) != 0 { return .h264 }
        return nil
    }

    /// Returns `true` when the Moonlight `VIDEO_FORMAT_*` mask negotiates a 10-bit profile (`0xAA00`).
    public static func is10BitFormatMask(_ mask: UInt32) -> Bool {
        (mask & 0x0000_AA00) != 0
    }
}

public struct NegotiatedVideoFormat: Equatable, Sendable {
    public let videoFormat: UInt32
    public let videoCodec: VideoCodec
    public let width: Int
    public let height: Int
    public let fps: Int
    public let is10Bit: Bool

    public init(
        videoFormat: UInt32,
        videoCodec: VideoCodec,
        width: Int = 0,
        height: Int = 0,
        fps: Int = 0,
        is10Bit: Bool? = nil
    ) {
        self.videoFormat = videoFormat
        self.videoCodec = videoCodec
        self.width = width
        self.height = height
        self.fps = fps
        self.is10Bit = is10Bit ?? VideoCodec.is10BitFormatMask(videoFormat)
    }
}

public enum QualityPreset: String, Codable, Hashable, CaseIterable, Identifiable, Sendable {
    case smooth
    case balanced
    case original

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .smooth: return "Smooth (1080p60)"
        case .balanced: return "Balanced (2K60)"
        case .original: return "Original (4K120)"
        }
    }

    public var targetFps: UInt32 {
        switch self {
        case .smooth, .balanced: return 60
        case .original: return 120
        }
    }
}

public enum CandidateType: String, Codable, Hashable, Sendable {
    case lanIpv4 = "lan_ipv4"
    case lanIpv6 = "lan_ipv6"
    case p2pVirtual = "p2p_virtual"
    case relay
}

public enum RemoteAuthPolicy: String, Codable, Hashable, Sendable {
    case lanLocalTrust = "lan_local_trust"
    case sameAccountPreferred = "same_account_preferred"
    case sameAccountRequired = "same_account_required"

    public static func fromTxtCode(_ code: String) -> RemoteAuthPolicy? {
        switch code.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "lan", "lan_local_trust": return .lanLocalTrust
        case "preferred", "same_account_preferred": return .sameAccountPreferred
        case "required", "same_account_required": return .sameAccountRequired
        default: return nil
        }
    }

    public var displayName: String {
        switch self {
        case .lanLocalTrust: return "LAN Local Trust"
        case .sameAccountPreferred: return "Same-Account Preferred"
        case .sameAccountRequired: return "Same-Account Required"
        }
    }
}

public enum TrustOrigin: String, Codable, Hashable, Sendable {
    case lanInteractive = "lan_interactive"
    case lanOtpQr = "lan_otp_qr"
    case sameAccount = "same_account"

    public var displayName: String {
        switch self {
        case .lanInteractive: return "LAN SAS Interactive"
        case .lanOtpQr: return "LAN QR / 6-Digit Code"
        case .sameAccount: return "Same Account"
        }
    }
}

public struct ConnectionCandidate: Codable, Hashable, Sendable {
    public let type: CandidateType
    public let addr: String
    public let priority: UInt16

    public init(type: CandidateType, addr: String, priority: UInt16) {
        self.type = type
        self.addr = addr
        self.priority = priority
    }
}

public struct DeviceCapabilities: Codable, Hashable, Sendable {
    public let os: DeviceOs
    public let maxResolution: String
    public let maxFps: UInt32
    public let codecs: [VideoCodec]
    public let chroma444: Bool
    public let virtualDisplay: Bool

    enum CodingKeys: String, CodingKey {
        case os
        case maxResolution = "max_resolution"
        case maxFps = "max_fps"
        case codecs
        case chroma444 = "chroma_444"
        case virtualDisplay = "virtual_display"
    }

    public init(
        os: DeviceOs,
        maxResolution: String = "1920x1080",
        maxFps: UInt32 = 60,
        codecs: [VideoCodec] = [.hevc, .h264],
        chroma444: Bool = false,
        virtualDisplay: Bool = false
    ) {
        self.os = os
        self.maxResolution = maxResolution
        self.maxFps = maxFps
        self.codecs = codecs
        self.chroma444 = chroma444
        self.virtualDisplay = virtualDisplay
    }
}

public struct LinkPulseDevice: Codable, Identifiable, Hashable, Sendable {
    public var id: String { deviceId }
    public let deviceId: String
    public let name: String
    public let os: DeviceOs
    public let osVersion: String
    public let status: DeviceStatus
    public let latencyMs: UInt32?
    public let connectionLabel: String
    public let displayLabel: String
    public let codecLabel: String
    public let capabilities: DeviceCapabilities
    public let candidates: [ConnectionCandidate]
    public let macAddress: String?
    public let allowRemote: Bool
    public let lastSeen: String?
    public let probePort: UInt16?
    public let isSelf: Bool
    public let apolloHttpPort: UInt16?
    public let apolloHttpsPort: UInt16?
    public let isTrusted: Bool
    public let trustOrigin: String?
    public let spkiSha256: String?

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case name
        case os
        case osVersion = "os_version"
        case status
        case latencyMs = "latency_ms"
        case connectionLabel = "connection_label"
        case displayLabel = "display_label"
        case codecLabel = "codec_label"
        case capabilities
        case candidates
        case macAddress = "mac_address"
        case allowRemote = "allow_remote"
        case lastSeen = "last_seen"
        case probePort = "probe_port"
        case isSelf = "is_self"
        case apolloHttpPort = "apollo_http_port"
        case apolloHttpsPort = "apollo_https_port"
        case isTrusted = "is_trusted"
        case trustOrigin = "trust_origin"
        case spkiSha256 = "spki_sha256"
    }

    public init(
        deviceId: String,
        name: String,
        os: DeviceOs,
        osVersion: String = "",
        status: DeviceStatus = .online,
        latencyMs: UInt32? = nil,
        connectionLabel: String = "LAN",
        displayLabel: String = "Desktop",
        codecLabel: String = "HEVC",
        capabilities: DeviceCapabilities? = nil,
        candidates: [ConnectionCandidate] = [],
        macAddress: String? = nil,
        allowRemote: Bool = true,
        lastSeen: String? = nil,
        probePort: UInt16? = nil,
        isSelf: Bool = false,
        apolloHttpPort: UInt16? = LinkPulseConstants.defaultHttpPort,
        apolloHttpsPort: UInt16? = LinkPulseConstants.defaultHttpsPort,
        isTrusted: Bool = false,
        trustOrigin: String? = nil,
        spkiSha256: String? = nil
    ) {
        self.deviceId = deviceId
        self.name = name
        self.os = os
        self.osVersion = osVersion
        self.status = status
        self.latencyMs = latencyMs
        self.connectionLabel = connectionLabel
        self.displayLabel = displayLabel
        self.codecLabel = codecLabel
        self.capabilities = capabilities ?? DeviceCapabilities(os: os)
        self.candidates = candidates
        self.macAddress = macAddress
        self.allowRemote = allowRemote
        self.lastSeen = lastSeen
        self.probePort = probePort
        self.isSelf = isSelf
        self.apolloHttpPort = apolloHttpPort
        self.apolloHttpsPort = apolloHttpsPort
        self.isTrusted = isTrusted
        self.trustOrigin = trustOrigin
        self.spkiSha256 = spkiSha256
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        deviceId = try c.decode(String.self, forKey: .deviceId)
        name = try c.decode(String.self, forKey: .name)
        let decodedOs = try c.decodeIfPresent(DeviceOs.self, forKey: .os) ?? .windows
        os = decodedOs
        osVersion = try c.decodeIfPresent(String.self, forKey: .osVersion) ?? ""
        status = try c.decodeIfPresent(DeviceStatus.self, forKey: .status) ?? .offline
        latencyMs = try c.decodeIfPresent(UInt32.self, forKey: .latencyMs)
        connectionLabel = try c.decodeIfPresent(String.self, forKey: .connectionLabel) ?? "LAN"
        displayLabel = try c.decodeIfPresent(String.self, forKey: .displayLabel) ?? ""
        codecLabel = try c.decodeIfPresent(String.self, forKey: .codecLabel) ?? "HEVC"
        capabilities = try c.decodeIfPresent(DeviceCapabilities.self, forKey: .capabilities)
            ?? DeviceCapabilities(os: decodedOs)
        candidates = try c.decodeIfPresent([ConnectionCandidate].self, forKey: .candidates) ?? []
        macAddress = try c.decodeIfPresent(String.self, forKey: .macAddress)
        allowRemote = try c.decodeIfPresent(Bool.self, forKey: .allowRemote) ?? true
        lastSeen = try c.decodeIfPresent(String.self, forKey: .lastSeen)
        probePort = try c.decodeIfPresent(UInt16.self, forKey: .probePort)
        isSelf = try c.decodeIfPresent(Bool.self, forKey: .isSelf) ?? false
        apolloHttpPort = try c.decodeIfPresent(UInt16.self, forKey: .apolloHttpPort)
        apolloHttpsPort = try c.decodeIfPresent(UInt16.self, forKey: .apolloHttpsPort)
        isTrusted = try c.decodeIfPresent(Bool.self, forKey: .isTrusted) ?? false
        trustOrigin = try c.decodeIfPresent(String.self, forKey: .trustOrigin)
        spkiSha256 = try c.decodeIfPresent(String.self, forKey: .spkiSha256)
    }

    public var primaryLanAddress: String? {
        candidates
            .sorted { $0.priority < $1.priority }
            .first?.addr
    }
}

public struct ToolPermission: Codable, Hashable, Sendable {
    public var clipboardRead: Bool
    public var clipboardWrite: Bool
    public var fileUpload: Bool
    public var fileDownload: Bool
    public var terminal: Bool
    public var portMapping: Bool

    enum CodingKeys: String, CodingKey {
        case clipboardRead = "clipboard_read"
        case clipboardWrite = "clipboard_write"
        case fileUpload = "file_upload"
        case fileDownload = "file_download"
        case terminal
        case portMapping = "port_mapping"
    }

    public static let none = ToolPermission()

    public init(
        clipboardRead: Bool = false,
        clipboardWrite: Bool = false,
        fileUpload: Bool = false,
        fileDownload: Bool = false,
        terminal: Bool = false,
        portMapping: Bool = false
    ) {
        self.clipboardRead = clipboardRead
        self.clipboardWrite = clipboardWrite
        self.fileUpload = fileUpload
        self.fileDownload = fileDownload
        self.terminal = terminal
        self.portMapping = portMapping
    }
}

public struct SessionPermission: Codable, Hashable, Sendable {
    public var view: Bool
    public var input: Bool
    public var tools: ToolPermission

    public static let viewOnly = SessionPermission(view: true, input: false, tools: .none)
    public static let controlOnly = SessionPermission(view: true, input: true, tools: .none)

    public init(view: Bool = true, input: Bool = false, tools: ToolPermission = .none) {
        self.view = view
        self.input = input
        self.tools = tools
    }
}

public struct LinkPulseSessionRequest: Codable, Equatable, Sendable {
    public var targetDeviceId: String
    public var quality: QualityPreset
    public var viewOnly: Bool
    public var virtualDisplay: Bool
    public var clientWidth: UInt32
    public var clientHeight: UInt32
    public var clientFps: UInt32
    public var clientCertPem: String?
    public var clientUniqueId: String?
    public var clientName: String?
    public var controllerSpkiSha256: String?
    public var requestedPermissions: SessionPermission?
    public var attemptId: String?
    public var hostAddr: String?
    public var hostSpkiSha256: String?

    enum CodingKeys: String, CodingKey {
        case targetDeviceId = "target_device_id"
        case quality
        case viewOnly = "view_only"
        case virtualDisplay = "virtual_display"
        case clientWidth = "client_width"
        case clientHeight = "client_height"
        case clientFps = "client_fps"
        case clientCertPem = "client_cert_pem"
        case clientUniqueId = "client_unique_id"
        case clientName = "client_name"
        case controllerSpkiSha256 = "controller_spki_sha256"
        case requestedPermissions = "requested_permissions"
        case attemptId = "attempt_id"
        case hostAddr = "host_addr"
        case hostSpkiSha256 = "host_spki_sha256"
    }

    public init(
        targetDeviceId: String,
        quality: QualityPreset = .balanced,
        viewOnly: Bool = false,
        virtualDisplay: Bool = false,
        clientWidth: UInt32 = 1920,
        clientHeight: UInt32 = 1080,
        clientFps: UInt32 = 60,
        clientCertPem: String? = nil,
        clientUniqueId: String? = nil,
        clientName: String? = nil,
        controllerSpkiSha256: String? = nil,
        requestedPermissions: SessionPermission? = nil,
        attemptId: String? = nil,
        hostAddr: String? = nil,
        hostSpkiSha256: String? = nil
    ) {
        self.targetDeviceId = targetDeviceId
        self.quality = quality
        self.viewOnly = viewOnly
        self.virtualDisplay = virtualDisplay
        self.clientWidth = clientWidth
        self.clientHeight = clientHeight
        self.clientFps = clientFps
        self.clientCertPem = clientCertPem
        self.clientUniqueId = clientUniqueId
        self.clientName = clientName
        self.controllerSpkiSha256 = controllerSpkiSha256
        self.requestedPermissions = requestedPermissions
        self.attemptId = attemptId
        self.hostAddr = hostAddr
        self.hostSpkiSha256 = hostSpkiSha256
    }
}

public struct NativeSessionDescriptor: Codable, Equatable, Sendable {
    public let sessionId: String
    public let attemptId: String?
    public let targetDeviceId: String
    /// Canonical frozen host SPKI SHA-256 field (`host_spki_sha256`) aligned with Rust & Android (C19).
    public let hostSpkiSha256: String?
    public let viewOnly: Bool
    public let quality: QualityPreset
    public let codec: VideoCodec
    /// Actual negotiated video codec wire string (`"h264"`, `"hevc"`, `"av1"`) from Rust FFI (C17).
    public let videoCodec: String?
    /// Actual negotiated Moonlight `VIDEO_FORMAT_*` bitmask from Rust FFI (C17).
    public let videoFormat: UInt32?
    public let clientWidth: UInt32?
    public let clientHeight: UInt32?
    public let clientFps: UInt32?
    public let mediaConnected: Bool?
    public let effectivePermissions: SessionPermission
    public let state: String

    enum CodingKeys: String, CodingKey {
        case sessionId = "session_id"
        case attemptId = "attempt_id"
        case targetDeviceId = "target_device_id"
        case hostSpkiSha256 = "host_spki_sha256"
        case viewOnly = "view_only"
        case quality
        case codec
        case videoCodec = "video_codec"
        case videoFormat = "video_format"
        case clientWidth = "client_width"
        case clientHeight = "client_height"
        case clientFps = "client_fps"
        case mediaConnected = "media_connected"
        case effectivePermissions = "effective_permissions"
        case state
    }

    /// Explicitly negotiated codec parsed from `video_codec` or `video_format`, or `nil` when absent.
    public var negotiatedVideoCodec: VideoCodec? {
        if let parsed = VideoCodec.fromWireName(videoCodec) {
            return parsed
        }
        if let mask = videoFormat, let parsed = VideoCodec.fromVideoFormatMask(mask) {
            return parsed
        }
        return nil
    }

    /// Returns whether the negotiated `video_format` mask selects a 10-bit profile, or `nil` if unknown.
    public var negotiatedIs10Bit: Bool? {
        videoFormat.map(VideoCodec.is10BitFormatMask)
    }

    public init(
        sessionId: String,
        attemptId: String? = nil,
        targetDeviceId: String,
        hostSpkiSha256: String? = nil,
        viewOnly: Bool = false,
        quality: QualityPreset = .balanced,
        codec: VideoCodec? = nil,
        videoCodec: String? = nil,
        videoFormat: UInt32? = nil,
        clientWidth: UInt32? = nil,
        clientHeight: UInt32? = nil,
        clientFps: UInt32? = nil,
        mediaConnected: Bool? = nil,
        effectivePermissions: SessionPermission = .viewOnly,
        state: String = "connecting"
    ) {
        self.sessionId = sessionId
        self.attemptId = attemptId
        self.targetDeviceId = targetDeviceId
        self.hostSpkiSha256 = hostSpkiSha256
        self.viewOnly = viewOnly
        self.quality = quality
        self.videoCodec = videoCodec
        self.videoFormat = videoFormat
        self.clientWidth = clientWidth
        self.clientHeight = clientHeight
        self.clientFps = clientFps
        self.mediaConnected = mediaConnected
        self.codec = VideoCodec.fromWireName(videoCodec)
            ?? videoFormat.flatMap(VideoCodec.fromVideoFormatMask)
            ?? codec
            ?? .h264
        self.effectivePermissions = effectivePermissions
        self.state = state
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        sessionId = try c.decodeIfPresent(String.self, forKey: .sessionId) ?? UUID().uuidString.lowercased()
        attemptId = try c.decodeIfPresent(String.self, forKey: .attemptId)
        targetDeviceId = try c.decodeIfPresent(String.self, forKey: .targetDeviceId) ?? ""
        hostSpkiSha256 = try c.decodeIfPresent(String.self, forKey: .hostSpkiSha256)
        viewOnly = try c.decodeIfPresent(Bool.self, forKey: .viewOnly) ?? false
        quality = try c.decodeIfPresent(QualityPreset.self, forKey: .quality) ?? .balanced
        videoCodec = try c.decodeIfPresent(String.self, forKey: .videoCodec)
        videoFormat = try c.decodeIfPresent(UInt32.self, forKey: .videoFormat)
        clientWidth = try c.decodeIfPresent(UInt32.self, forKey: .clientWidth)
        clientHeight = try c.decodeIfPresent(UInt32.self, forKey: .clientHeight)
        clientFps = try c.decodeIfPresent(UInt32.self, forKey: .clientFps)
        mediaConnected = try c.decodeIfPresent(Bool.self, forKey: .mediaConnected)
        let explicitLegacyCodec = try c.decodeIfPresent(VideoCodec.self, forKey: .codec)
        codec = VideoCodec.fromWireName(videoCodec)
            ?? videoFormat.flatMap(VideoCodec.fromVideoFormatMask)
            ?? explicitLegacyCodec
            ?? .h264
        effectivePermissions = try c.decodeIfPresent(SessionPermission.self, forKey: .effectivePermissions)
            ?? (viewOnly ? .viewOnly : .controlOnly)
        state = try c.decodeIfPresent(String.self, forKey: .state) ?? "connecting"
    }

    /// Strictly validates that `host_spki_sha256` is present, canonical 64-hex, and matches
    /// `expectedPinnedSpki`. Fails closed on missing, empty, malformed, or mismatched values (C19).
    public func verifiedHostSpkiSha256(matching expectedPinnedSpki: String) throws -> String {
        let expected = try SpkiValidator.normalize(expectedPinnedSpki)
        guard let raw = hostSpkiSha256?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            throw LinkPulseFFIError.invalidSpki(
                "Session descriptor is missing required host_spki_sha256; aborting session fail-closed."
            )
        }
        let actual = try SpkiValidator.normalize(raw)
        guard actual == expected else {
            throw LinkPulseFFIError.invalidSpki(
                "Host SPKI fingerprint mismatch (\(actual) != \(expected)); aborting session fail-closed."
            )
        }
        return actual
    }
}

public struct TrustedHostRecord: Codable, Identifiable, Equatable, Sendable {
    public var id: String { deviceId }
    public let deviceId: String
    public let name: String
    public let os: DeviceOs
    public let spkiSha256: String
    public let origin: TrustOrigin
    public let lastKnownAddr: String?
    public let streamHttpPort: UInt16?
    public let streamHttpsPort: UInt16?
    public let lanCtrlPort: UInt16?
    public let macAddress: String?
    public let accountId: String?
    public let trustedAt: String?
    public let lastConnectedAt: String?

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case name
        case os
        case spkiSha256 = "spki_sha256"
        case origin
        case lastKnownAddr = "last_known_addr"
        case streamHttpPort = "stream_http_port"
        case streamHttpsPort = "stream_https_port"
        case lanCtrlPort = "lan_ctrl_port"
        case macAddress = "mac_address"
        case accountId = "account_id"
        case trustedAt = "trusted_at"
        case lastConnectedAt = "last_connected_at"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        deviceId = try c.decode(String.self, forKey: .deviceId)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? deviceId
        os = try c.decodeIfPresent(DeviceOs.self, forKey: .os) ?? .windows
        spkiSha256 = try c.decode(String.self, forKey: .spkiSha256)
        origin = try c.decodeIfPresent(TrustOrigin.self, forKey: .origin) ?? .lanOtpQr
        lastKnownAddr = try c.decodeIfPresent(String.self, forKey: .lastKnownAddr)
        streamHttpPort = try c.decodeIfPresent(UInt16.self, forKey: .streamHttpPort)
        streamHttpsPort = try c.decodeIfPresent(UInt16.self, forKey: .streamHttpsPort)
        lanCtrlPort = try c.decodeIfPresent(UInt16.self, forKey: .lanCtrlPort)
        macAddress = try c.decodeIfPresent(String.self, forKey: .macAddress)
        accountId = try c.decodeIfPresent(String.self, forKey: .accountId)
        trustedAt = try c.decodeIfPresent(String.self, forKey: .trustedAt)
        lastConnectedAt = try c.decodeIfPresent(String.self, forKey: .lastConnectedAt)
    }
}

public struct LinkPulseAuthState: Codable, Equatable, Sendable {
    public let deviceId: String
    public let deviceName: String
    public let spkiSha256: String
    public let authPolicy: RemoteAuthPolicy
    public let role: String
    public let trustedHostCount: Int
    public let authenticated: Bool
    public let account: String?

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case deviceName = "device_name"
        case spkiSha256 = "spki_sha256"
        case authPolicy = "auth_policy"
        case role
        case trustedHostCount = "trusted_host_count"
        case authenticated
        case account
    }

    public init(
        deviceId: String = "",
        deviceName: String = "iOS Controller",
        spkiSha256: String = "",
        authPolicy: RemoteAuthPolicy = .lanLocalTrust,
        role: String = "controller_only",
        trustedHostCount: Int = 0,
        authenticated: Bool = false,
        account: String? = nil
    ) {
        self.deviceId = deviceId
        self.deviceName = deviceName
        self.spkiSha256 = spkiSha256
        self.authPolicy = authPolicy
        self.role = role
        self.trustedHostCount = trustedHostCount
        self.authenticated = authenticated
        self.account = account
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        deviceId = try c.decodeIfPresent(String.self, forKey: .deviceId) ?? ""
        deviceName = try c.decodeIfPresent(String.self, forKey: .deviceName) ?? "iOS Controller"
        spkiSha256 = try c.decodeIfPresent(String.self, forKey: .spkiSha256) ?? ""
        authPolicy = try c.decodeIfPresent(RemoteAuthPolicy.self, forKey: .authPolicy) ?? .lanLocalTrust
        role = try c.decodeIfPresent(String.self, forKey: .role) ?? "controller_only"
        trustedHostCount = try c.decodeIfPresent(Int.self, forKey: .trustedHostCount) ?? 0
        authenticated = try c.decodeIfPresent(Bool.self, forKey: .authenticated) ?? false
        account = try c.decodeIfPresent(String.self, forKey: .account)
    }
}

public struct LinkPulseControllerCapabilities: Codable, Equatable, Sendable {
    public let contractVersion: UInt32
    public let supportLevel: String
    public let codecs: [VideoCodec]
    public let supportsHevc10Bit: Bool
    public let supportsAv1: Bool
    public let maxWidth: UInt32
    public let maxHeight: UInt32
    public let maxFps: UInt32

    enum CodingKeys: String, CodingKey {
        case contractVersion = "contract_version"
        case supportLevel = "support_level"
        case codecs
        case supportsHevc10Bit = "supports_hevc_10bit"
        case supportsAv1 = "supports_av1"
        case maxWidth = "max_width"
        case maxHeight = "max_height"
        case maxFps = "max_fps"
    }

    public var isControllerOnly: Bool {
        supportLevel == LinkPulseConstants.controllerOnlySupportLevel
    }

    public init(
        contractVersion: UInt32 = 1,
        supportLevel: String = LinkPulseConstants.controllerOnlySupportLevel,
        codecs: [VideoCodec] = [.hevc, .h264],
        supportsHevc10Bit: Bool = true,
        supportsAv1: Bool = false,
        maxWidth: UInt32 = 3840,
        maxHeight: UInt32 = 2160,
        maxFps: UInt32 = 120
    ) {
        self.contractVersion = contractVersion
        self.supportLevel = supportLevel
        self.codecs = codecs
        self.supportsHevc10Bit = supportsHevc10Bit
        self.supportsAv1 = supportsAv1
        self.maxWidth = maxWidth
        self.maxHeight = maxHeight
        self.maxFps = maxFps
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        contractVersion = try c.decodeIfPresent(UInt32.self, forKey: .contractVersion) ?? 1
        supportLevel = try c.decodeIfPresent(String.self, forKey: .supportLevel)
            ?? LinkPulseConstants.controllerOnlySupportLevel
        codecs = try c.decodeIfPresent([VideoCodec].self, forKey: .codecs) ?? [.hevc, .h264]
        supportsHevc10Bit = try c.decodeIfPresent(Bool.self, forKey: .supportsHevc10Bit) ?? true
        supportsAv1 = try c.decodeIfPresent(Bool.self, forKey: .supportsAv1) ?? false
        maxWidth = try c.decodeIfPresent(UInt32.self, forKey: .maxWidth) ?? 3840
        maxHeight = try c.decodeIfPresent(UInt32.self, forKey: .maxHeight) ?? 2160
        maxFps = try c.decodeIfPresent(UInt32.self, forKey: .maxFps) ?? 120
    }
}

// MARK: - File Transfer & Terminal DTOs

public enum TransferDirection: String, Codable, Sendable {
    case upload
    case download
}

public enum TransferState: String, Codable, Sendable {
    case pending
    case active
    case paused
    case completed
    case cancelled
    case failed
}

public enum ConflictPolicy: String, Codable, Sendable {
    case rename
    case overwrite
    case skip
}

public enum TransferSourceKind: String, Codable, Sendable {
    case fileManager = "file_manager"
    case windowDrop = "window_drop"
    case hostSendFloat = "host_send_float"
    case clipboardFile = "clipboard_file"
}

public struct LinkPulseTransferRequest: Codable, Equatable, Sendable {
    public let transferId: String
    public let direction: TransferDirection
    public let sourceKind: TransferSourceKind
    public let localPath: String
    public let remoteDir: String
    public let conflictPolicy: ConflictPolicy

    enum CodingKeys: String, CodingKey {
        case transferId = "transfer_id"
        case direction
        case sourceKind = "source_kind"
        case localPath = "local_path"
        case remoteDir = "remote_dir"
        case conflictPolicy = "conflict_policy"
    }

    public init(
        transferId: String = UUID().uuidString.lowercased(),
        direction: TransferDirection = .upload,
        sourceKind: TransferSourceKind = .fileManager,
        localPath: String,
        remoteDir: String = "Downloads",
        conflictPolicy: ConflictPolicy = .rename
    ) {
        self.transferId = transferId
        self.direction = direction
        self.sourceKind = sourceKind
        self.localPath = localPath
        self.remoteDir = remoteDir
        self.conflictPolicy = conflictPolicy
    }
}

public struct LinkPulseTransferItem: Codable, Identifiable, Equatable, Sendable {
    public var id: String { transferId }
    public let transferId: String
    public let direction: TransferDirection
    public let sourceKind: TransferSourceKind
    public let fileName: String
    public let localPath: String
    public let remotePath: String
    public let totalBytes: UInt64
    public let transferredBytes: UInt64
    public let sha256: String?
    public let state: TransferState
    public let conflictPolicy: ConflictPolicy
    public let error: String?

    enum CodingKeys: String, CodingKey {
        case transferId = "transfer_id"
        case direction
        case sourceKind = "source_kind"
        case fileName = "file_name"
        case localPath = "local_path"
        case remotePath = "remote_path"
        case totalBytes = "total_bytes"
        case transferredBytes = "transferred_bytes"
        case sha256
        case state
        case conflictPolicy = "conflict_policy"
        case error
    }

    public var progressFraction: Double {
        guard totalBytes > 0 else { return state == .completed ? 1.0 : 0.0 }
        return min(1.0, max(0.0, Double(transferredBytes) / Double(totalBytes)))
    }

    public init(
        transferId: String,
        direction: TransferDirection,
        sourceKind: TransferSourceKind = .fileManager,
        fileName: String,
        localPath: String,
        remotePath: String,
        totalBytes: UInt64,
        transferredBytes: UInt64 = 0,
        sha256: String? = nil,
        state: TransferState = .pending,
        conflictPolicy: ConflictPolicy = .rename,
        error: String? = nil
    ) {
        self.transferId = transferId
        self.direction = direction
        self.sourceKind = sourceKind
        self.fileName = fileName
        self.localPath = localPath
        self.remotePath = remotePath
        self.totalBytes = totalBytes
        self.transferredBytes = transferredBytes
        self.sha256 = sha256
        self.state = state
        self.conflictPolicy = conflictPolicy
        self.error = error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        transferId = try c.decode(String.self, forKey: .transferId)
        direction = try c.decodeIfPresent(TransferDirection.self, forKey: .direction) ?? .upload
        sourceKind = try c.decodeIfPresent(TransferSourceKind.self, forKey: .sourceKind) ?? .fileManager
        fileName = try c.decodeIfPresent(String.self, forKey: .fileName) ?? ""
        localPath = try c.decodeIfPresent(String.self, forKey: .localPath) ?? ""
        remotePath = try c.decodeIfPresent(String.self, forKey: .remotePath) ?? ""
        totalBytes = try c.decodeIfPresent(UInt64.self, forKey: .totalBytes) ?? 0
        transferredBytes = try c.decodeIfPresent(UInt64.self, forKey: .transferredBytes) ?? 0
        sha256 = try c.decodeIfPresent(String.self, forKey: .sha256)
        state = try c.decodeIfPresent(TransferState.self, forKey: .state) ?? .pending
        conflictPolicy = try c.decodeIfPresent(ConflictPolicy.self, forKey: .conflictPolicy) ?? .rename
        error = try c.decodeIfPresent(String.self, forKey: .error)
    }
}

public struct TerminalOpenRequest: Codable, Equatable, Sendable {
    public let targetDeviceId: String?
    public let terminalId: String
    public let cols: UInt16
    public let rows: UInt16
    public let shell: String?
    public let cwd: String?

    enum CodingKeys: String, CodingKey {
        case targetDeviceId = "target_device_id"
        case terminalId = "terminal_id"
        case cols
        case rows
        case shell
        case cwd
    }

    public init(
        targetDeviceId: String? = nil,
        terminalId: String = UUID().uuidString.lowercased(),
        cols: UInt16 = 80,
        rows: UInt16 = 24,
        shell: String? = nil,
        cwd: String? = nil
    ) {
        self.targetDeviceId = targetDeviceId
        self.terminalId = terminalId
        self.cols = max(1, cols)
        self.rows = max(1, rows)
        self.shell = shell
        self.cwd = cwd
    }
}

public struct TerminalSessionDescriptor: Codable, Identifiable, Equatable, Sendable {
    public var id: String { terminalId }
    public let terminalId: String
    public let shell: String
    public let cols: UInt16
    public let rows: UInt16
    public let pid: UInt32?

    enum CodingKeys: String, CodingKey {
        case terminalId = "terminal_id"
        case shell
        case cols
        case rows
        case pid
    }

    public init(terminalId: String, shell: String = "default", cols: UInt16 = 80, rows: UInt16 = 24, pid: UInt32? = nil) {
        self.terminalId = terminalId
        self.shell = shell
        self.cols = cols
        self.rows = rows
        self.pid = pid
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        terminalId = try c.decode(String.self, forKey: .terminalId)
        shell = try c.decodeIfPresent(String.self, forKey: .shell) ?? "default"
        cols = try c.decodeIfPresent(UInt16.self, forKey: .cols) ?? 80
        rows = try c.decodeIfPresent(UInt16.self, forKey: .rows) ?? 24
        pid = try c.decodeIfPresent(UInt32.self, forKey: .pid)
    }
}

// MARK: - Input Constants (`Limelight.h` / `keymap.rs` compatible)

public enum TouchPhaseAction: UInt32, Sendable {
    case down = 0
    case move = 1
    case up = 2
    case cancel = 3
}

public struct LinkPulseKeyModifiers: OptionSet, Hashable, Sendable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    public static let shift    = LinkPulseKeyModifiers(rawValue: 0x01)
    public static let ctrl     = LinkPulseKeyModifiers(rawValue: 0x02)
    public static let alt      = LinkPulseKeyModifiers(rawValue: 0x04)
    public static let meta     = LinkPulseKeyModifiers(rawValue: 0x08)
    public static let extended = LinkPulseKeyModifiers(rawValue: 0x10)
}

public enum LinkPulseVirtualKey {
    public static let backspace: Int16 = 0x08
    public static let tab: Int16 = 0x09
    public static let enter: Int16 = 0x0D
    public static let escape: Int16 = 0x1B
    public static let space: Int16 = 0x20
    public static let pageUp: Int16 = 0x21
    public static let pageDown: Int16 = 0x22
    public static let end: Int16 = 0x23
    public static let home: Int16 = 0x24
    public static let left: Int16 = 0x25
    public static let up: Int16 = 0x26
    public static let right: Int16 = 0x27
    public static let down: Int16 = 0x28
    public static let delete: Int16 = 0x2E
    public static let keyA: Int16 = 0x41
    public static let keyC: Int16 = 0x43
    public static let keyL: Int16 = 0x4C
    public static let keyV: Int16 = 0x56
    public static let keyX: Int16 = 0x58
    public static let keyZ: Int16 = 0x5A
    public static let leftWin: Int16 = 0x5B
    public static let f4: Int16 = 0x73
    public static let f5: Int16 = 0x74
    public static let f11: Int16 = 0x7A
    public static let leftShift: Int16 = 0xA0
    public static let leftCtrl: Int16 = 0xA2
    public static let leftAlt: Int16 = 0xA4
}

// MARK: - FFI Event Feed & Monotonic Sequence Dedup

public struct LinkPulseEvent: Codable, Equatable, Sendable {
    public let event: String
    public let sessionId: String?
    public let attemptId: String?
    public let seq: UInt64
    public let state: String?
    public let reason: String?
    public let message: String?
    public let terminalId: String?
    public let dataB64: String?
    public let transferId: String?
    public let transferredBytes: UInt64?
    public let totalBytes: UInt64?
    public let clipboardText: String?
    public let videoFormat: UInt32?
    public let videoCodec: String?
    public let width: Int?
    public let height: Int?
    public let fps: Int?
    public let is10Bit: Bool?
    public let rawJson: String

    enum CodingKeys: String, CodingKey {
        case event
        case kind
        case type
        case sessionId = "session_id"
        case attemptId = "attempt_id"
        case seq
        case state
        case phase
        case reason
        case message
        case terminalId = "terminal_id"
        case dataB64 = "data_b64"
        case transferId = "transfer_id"
        case transferredBytes = "transferred_bytes"
        case totalBytes = "total_bytes"
        case clipboardText = "text"
        case videoFormat = "video_format"
        case videoCodec = "video_codec"
        case width
        case height
        case fps
        case is10Bit = "is_10bit"
    }

    public var negotiatedVideoFormat: NegotiatedVideoFormat? {
        guard let codec = VideoCodec.fromWireName(videoCodec)
            ?? videoFormat.flatMap(VideoCodec.fromVideoFormatMask) else {
            return nil
        }
        return NegotiatedVideoFormat(
            videoFormat: videoFormat ?? 0,
            videoCodec: codec,
            width: width ?? 0,
            height: height ?? 0,
            fps: fps ?? 0,
            is10Bit: is10Bit
        )
    }

    public init(
        event: String,
        sessionId: String? = nil,
        attemptId: String? = nil,
        seq: UInt64 = 0,
        state: String? = nil,
        reason: String? = nil,
        message: String? = nil,
        terminalId: String? = nil,
        dataB64: String? = nil,
        transferId: String? = nil,
        transferredBytes: UInt64? = nil,
        totalBytes: UInt64? = nil,
        clipboardText: String? = nil,
        videoFormat: UInt32? = nil,
        videoCodec: String? = nil,
        width: Int? = nil,
        height: Int? = nil,
        fps: Int? = nil,
        is10Bit: Bool? = nil,
        rawJson: String = "{}"
    ) {
        self.event = event
        self.sessionId = sessionId
        self.attemptId = attemptId
        self.seq = seq
        self.state = state
        self.reason = reason
        self.message = message
        self.terminalId = terminalId
        self.dataB64 = dataB64
        self.transferId = transferId
        self.transferredBytes = transferredBytes
        self.totalBytes = totalBytes
        self.clipboardText = clipboardText
        self.videoFormat = videoFormat
        self.videoCodec = videoCodec
        self.width = width
        self.height = height
        self.fps = fps
        self.is10Bit = is10Bit
        self.rawJson = rawJson
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let primary = try c.decodeIfPresent(String.self, forKey: .event)
            ?? (try c.decodeIfPresent(String.self, forKey: .kind))
            ?? (try c.decodeIfPresent(String.self, forKey: .type))
            ?? "unknown"
        event = primary
        sessionId = try c.decodeIfPresent(String.self, forKey: .sessionId)
        attemptId = try c.decodeIfPresent(String.self, forKey: .attemptId)
        seq = try c.decodeIfPresent(UInt64.self, forKey: .seq) ?? 0
        state = try c.decodeIfPresent(String.self, forKey: .state)
            ?? (try c.decodeIfPresent(String.self, forKey: .phase))
        reason = try c.decodeIfPresent(String.self, forKey: .reason)
        message = try c.decodeIfPresent(String.self, forKey: .message)
        terminalId = try c.decodeIfPresent(String.self, forKey: .terminalId)
        dataB64 = try c.decodeIfPresent(String.self, forKey: .dataB64)
        transferId = try c.decodeIfPresent(String.self, forKey: .transferId)
        transferredBytes = try c.decodeIfPresent(UInt64.self, forKey: .transferredBytes)
        totalBytes = try c.decodeIfPresent(UInt64.self, forKey: .totalBytes)
        clipboardText = try c.decodeIfPresent(String.self, forKey: .clipboardText)
        videoFormat = try c.decodeIfPresent(UInt32.self, forKey: .videoFormat)
        videoCodec = try c.decodeIfPresent(String.self, forKey: .videoCodec)
        width = try c.decodeIfPresent(Int.self, forKey: .width)
        height = try c.decodeIfPresent(Int.self, forKey: .height)
        fps = try c.decodeIfPresent(Int.self, forKey: .fps)
        is10Bit = try c.decodeIfPresent(Bool.self, forKey: .is10Bit)
        rawJson = "{}"
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(event, forKey: .event)
        try c.encodeIfPresent(sessionId, forKey: .sessionId)
        try c.encodeIfPresent(attemptId, forKey: .attemptId)
        try c.encode(seq, forKey: .seq)
        try c.encodeIfPresent(state, forKey: .state)
        try c.encodeIfPresent(reason, forKey: .reason)
        try c.encodeIfPresent(message, forKey: .message)
        try c.encodeIfPresent(terminalId, forKey: .terminalId)
        try c.encodeIfPresent(dataB64, forKey: .dataB64)
        try c.encodeIfPresent(transferId, forKey: .transferId)
        try c.encodeIfPresent(transferredBytes, forKey: .transferredBytes)
        try c.encodeIfPresent(totalBytes, forKey: .totalBytes)
        try c.encodeIfPresent(clipboardText, forKey: .clipboardText)
        try c.encodeIfPresent(videoFormat, forKey: .videoFormat)
        try c.encodeIfPresent(videoCodec, forKey: .videoCodec)
        try c.encodeIfPresent(width, forKey: .width)
        try c.encodeIfPresent(height, forKey: .height)
        try c.encodeIfPresent(fps, forKey: .fps)
        try c.encodeIfPresent(is10Bit, forKey: .is10Bit)
    }
}

/// Drops out-of-order or stale-attempt FFI lifecycle events before mutating UI state.
public struct SessionEventDedupGuard: Sendable {
    public private(set) var activeAttemptId: String?
    public private(set) var activeSessionId: String?
    public private(set) var lastSeq: UInt64 = 0

    public init() {}

    public mutating func beginAttempt(attemptId: String?, sessionId: String?) {
        let sameAttempt = (activeAttemptId != nil && attemptId == activeAttemptId)
        activeAttemptId = attemptId
        activeSessionId = sessionId
        if !sameAttempt {
            lastSeq = 0
        }
    }

    public mutating func reset() {
        activeAttemptId = nil
        activeSessionId = nil
        lastSeq = 0
    }

    /// Returns `true` if `event` belongs to the active session/attempt and advances `seq`.
    public mutating func shouldAccept(_ event: LinkPulseEvent) -> Bool {
        if let activeAttemptId, let eventAttempt = event.attemptId, eventAttempt != activeAttemptId {
            return false
        }
        if let activeSessionId, let eventSession = event.sessionId, eventSession != activeSessionId {
            return false
        }
        if event.seq > 0 {
            if event.seq <= lastSeq {
                return false
            }
            lastSeq = event.seq
        }
        return true
    }
}
