import Foundation
import Combine
import Network

/// Parsed LAN desktop host discovered via `_linkpulse._udp.local.` Bonjour TXT records.
public struct DiscoveredLanHost: Identifiable, Hashable, Sendable {
    public var id: String { deviceId }
    public let protocolVersion: UInt8
    public let deviceId: String
    public let name: String
    public let os: DeviceOs
    public let arch: String
    public let allowRemote: Bool
    public let hostPort: UInt16
    public let httpsPort: UInt16
    public let lanCtrlPort: UInt16
    public let probePort: UInt16?
    public let virtualDisplay: Bool
    public let codecs: [VideoCodec]
    public let hostSpkiSha256: String?
    public let macAddress: String?
    public let authPolicy: RemoteAuthPolicy
    public let accountHash: String?
    public let resolvedAddress: String?
    public let lastSeen: Date

    /// Converts a Bonjour-discovered host into the unified `LinkPulseDevice` model used by UI lists.
    public func asDeviceInfo(isTrusted: Bool = false, trustOrigin: String? = nil) -> LinkPulseDevice {
        var candidates: [ConnectionCandidate] = []
        if let resolvedAddress, !resolvedAddress.isEmpty {
            let isIPv6 = resolvedAddress.contains(":")
            let formatted = isIPv6 ? "[\(resolvedAddress)]:\(lanCtrlPort)" : "\(resolvedAddress):\(lanCtrlPort)"
            candidates.append(
                ConnectionCandidate(
                    type: isIPv6 ? .lanIpv6 : .lanIpv4,
                    addr: formatted,
                    priority: isIPv6 ? 20 : 10
                )
            )
        }

        let codecSummary = codecs.isEmpty
            ? "H.264"
            : codecs.map(\.displayName).joined(separator: " / ")

        return LinkPulseDevice(
            deviceId: deviceId,
            name: name,
            os: os,
            osVersion: arch,
            status: allowRemote ? .online : .offline,
            latencyMs: nil,
            connectionLabel: "LAN Bonjour",
            displayLabel: virtualDisplay ? "Virtual Display Ready" : "Physical Display",
            codecLabel: codecSummary,
            capabilities: DeviceCapabilities(
                os: os,
                maxResolution: "4K",
                maxFps: 120,
                codecs: codecs.isEmpty ? [.h264] : codecs,
                chroma444: false,
                virtualDisplay: virtualDisplay
            ),
            candidates: candidates,
            macAddress: macAddress,
            allowRemote: allowRemote,
            lastSeen: ISO8601DateFormatter().string(from: lastSeen),
            probePort: probePort,
            isSelf: false,
            apolloHttpPort: hostPort,
            apolloHttpsPort: httpsPort,
            isTrusted: isTrusted,
            trustOrigin: trustOrigin,
            spkiSha256: hostSpkiSha256
        )
    }
}

public enum LocalDiscoveryState: Equatable, Sendable {
    case idle
    case browsing
    case permissionDeniedOrWaiting(String)
    case failed(String)
}

/// Pure-controller `NWBrowser` discovering `_linkpulse._udp.local.` desktop hosts on the LAN.
///
/// Strictly browse-only: never advertises an mDNS host service or opens listening ports.
@MainActor
public final class LocalNetworkDiscovery: ObservableObject {
    @Published public private(set) var hosts: [DiscoveredLanHost] = []
    @Published public private(set) var state: LocalDiscoveryState = .idle

    private let browserQueue = DispatchQueue(label: "dev.linkpulse.ios.bonjour", qos: .userInitiated)
    private var browser: NWBrowser?
    private var resolvedAddressesByKey: [String: String] = [:]
    private var pendingResolvers: [String: NWConnection] = [:]
    private var latestResults: Set<NWBrowser.Result> = []

    public init() {}

    deinit {
        browser?.cancel()
        for connection in pendingResolvers.values {
            connection.cancel()
        }
    }

    public func start() {
        stop()

        let descriptor = NWBrowser.Descriptor.bonjourWithTXTRecord(
            type: LinkPulseConstants.bonjourServiceType,
            domain: LinkPulseConstants.bonjourDomain
        )
        let params = NWParameters()
        params.includePeerToPeer = false

        let newBrowser = NWBrowser(for: descriptor, using: params)
        newBrowser.stateUpdateHandler = { [weak self] newState in
            Task { @MainActor in
                self?.handleBrowserState(newState)
            }
        }
        newBrowser.browseResultsChangedHandler = { [weak self] results, _ in
            Task { @MainActor in
                self?.handleBrowseResults(results)
            }
        }

        browser = newBrowser
        state = .browsing
        newBrowser.start(queue: browserQueue)
    }

    public func stop() {
        browser?.stateUpdateHandler = nil
        browser?.browseResultsChangedHandler = nil
        browser?.cancel()
        browser = nil

        for connection in pendingResolvers.values {
            connection.cancel()
        }
        pendingResolvers.removeAll()
        latestResults.removeAll()
        state = .idle
    }

    private func handleBrowserState(_ browserState: NWBrowser.State) {
        switch browserState {
        case .ready:
            state = .browsing
        case .waiting(let error):
            state = .permissionDeniedOrWaiting(
                "Local Network permission required or Wi-Fi unavailable (\(error.localizedDescription))."
            )
        case .failed(let error):
            state = .failed(error.localizedDescription)
        case .cancelled:
            state = .idle
        case .setup:
            break
        @unknown default:
            break
        }
    }

    private func handleBrowseResults(_ results: Set<NWBrowser.Result>) {
        latestResults = results
        rebuildHostsList()

        for result in results {
            let key = endpointCacheKey(result.endpoint)
            if resolvedAddressesByKey[key] == nil && pendingResolvers[key] == nil {
                resolveEndpointAddress(result.endpoint, cacheKey: key)
            }
        }
    }

    private func rebuildHostsList() {
        var decoded: [DiscoveredLanHost] = []
        decoded.reserveCapacity(latestResults.count)

        for result in latestResults {
            let key = endpointCacheKey(result.endpoint)
            if let host = Self.parseBrowseResult(result, resolvedAddress: resolvedAddressesByKey[key]) {
                decoded.append(host)
            }
        }

        hosts = decoded.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    private func endpointCacheKey(_ endpoint: NWEndpoint) -> String {
        switch endpoint {
        case .service(let name, let type, let domain, _):
            return "\(name).\(type).\(domain)"
        default:
            return "\(endpoint)"
        }
    }

    /// Resolves a Bonjour `NWEndpoint` to a concrete LAN IPv4/IPv6 string for SPKI-pinned pairing.
    private func resolveEndpointAddress(_ endpoint: NWEndpoint, cacheKey: String) {
        let params = NWParameters.udp
        let connection = NWConnection(to: endpoint, using: params)
        pendingResolvers[cacheKey] = connection

        connection.stateUpdateHandler = { [weak self] connState in
            switch connState {
            case .ready:
                if let remoteEndpoint = connection.currentPath?.remoteEndpoint,
                   case .hostPort(let host, _) = remoteEndpoint {
                    let ipString = Self.extractHostString(host)
                    Task { @MainActor in
                        self?.resolvedAddressesByKey[cacheKey] = ipString
                        self?.pendingResolvers.removeValue(forKey: cacheKey)
                        self?.rebuildHostsList()
                    }
                }
                connection.cancel()
            case .failed, .cancelled:
                Task { @MainActor in
                    self?.pendingResolvers.removeValue(forKey: cacheKey)
                }
            default:
                break
            }
        }

        connection.start(queue: browserQueue)
    }

    private static func extractHostString(_ host: NWEndpoint.Host) -> String {
        switch host {
        case .ipv4(let addr):
            return "\(addr)"
        case .ipv6(let addr):
            let raw = "\(addr)"
            if let zoneIndex = raw.firstIndex(of: "%") {
                return String(raw[..<zoneIndex])
            }
            return raw
        case .name(let hostname, _):
            return hostname
        @unknown default:
            return "\(host)"
        }
    }

    /// Parses `_linkpulse._udp.local.` v2 TXT records (`v/id/name/os/arch/role/hp/sp/cp/pp/ar/vdisp/codecs/fp/mac/pol/ah`).
    /// Controller-only peers (`role=controller`) are skipped so mobile only presents remote hosts.
    public static func parseTxtDictionary(
        _ txt: [String: String],
        fallbackServiceName: String,
        resolvedAddress: String? = nil,
        now: Date = Date()
    ) -> DiscoveredLanHost? {
        if let role = txt["role"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           role == "controller" || role == "controller_only" {
            return nil
        }

        guard let deviceId = (txt["id"] ?? txt["device_id"])?.trimmingCharacters(in: .whitespacesAndNewlines),
              !deviceId.isEmpty else {
            return nil
        }

        let name = txt["name"]?.trimmingCharacters(in: .whitespacesAndNewlines)
        let displayName = (name?.isEmpty == false) ? name! : fallbackServiceName

        let osRaw = (txt["os"] ?? "windows").lowercased()
        let os: DeviceOs
        switch osRaw {
        case "macos", "mac", "darwin": os = .macos
        case "ios": os = .ios
        case "android": os = .android
        default: os = .windows
        }

        let version = UInt8(txt["v"] ?? "") ?? 2
        let arch = txt["arch"] ?? "unknown"
        let hostPort = UInt16(txt["hp"] ?? txt["host_port"] ?? "") ?? LinkPulseConstants.defaultHttpPort
        let httpsPort = UInt16(txt["sp"] ?? "") ?? LinkPulseConstants.defaultHttpsPort
        let lanCtrlPort = UInt16(txt["cp"] ?? "") ?? LinkPulseConstants.defaultLanCtrlPort
        let probePort = UInt16(txt["pp"] ?? txt["probe_port"] ?? "")
        let allowRemote = parseBoolFlag(txt["ar"] ?? txt["allow_remote"], defaultValue: true)
        let virtualDisplay = parseBoolFlag(txt["vdisp"], defaultValue: false)
        let codecs = parseCodecs(txt["codecs"])
        let authPolicy = txt["pol"].flatMap(RemoteAuthPolicy.fromTxtCode) ?? .lanLocalTrust

        let normalizedSpki: String?
        if let rawFp = txt["fp"], let canonical = try? SpkiValidator.normalize(rawFp) {
            normalizedSpki = canonical
        } else {
            normalizedSpki = nil
        }

        return DiscoveredLanHost(
            protocolVersion: version,
            deviceId: deviceId,
            name: displayName,
            os: os,
            arch: arch,
            allowRemote: allowRemote,
            hostPort: hostPort,
            httpsPort: httpsPort,
            lanCtrlPort: lanCtrlPort,
            probePort: probePort,
            virtualDisplay: virtualDisplay,
            codecs: codecs,
            hostSpkiSha256: normalizedSpki,
            macAddress: txt["mac"],
            authPolicy: authPolicy,
            accountHash: txt["ah"],
            resolvedAddress: resolvedAddress,
            lastSeen: now
        )
    }

    private static func parseBrowseResult(
        _ result: NWBrowser.Result,
        resolvedAddress: String?
    ) -> DiscoveredLanHost? {
        let serviceName: String
        if case .service(let name, _, _, _) = result.endpoint {
            serviceName = name
        } else {
            serviceName = "LinkPulse Host"
        }

        guard case .bonjour(let txtRecord) = result.metadata else {
            return nil
        }

        let knownKeys = [
            "v", "id", "device_id", "name", "os", "arch", "role",
            "hp", "host_port", "sp", "cp", "pp", "probe_port",
            "ar", "allow_remote", "vdisp", "codecs", "fp", "mac", "pol", "ah"
        ]
        var dict: [String: String] = [:]
        for key in knownKeys {
            if let entry = txtRecord.getEntry(for: key), case .string(let value) = entry {
                dict[key] = value
            }
        }

        return parseTxtDictionary(dict, fallbackServiceName: serviceName, resolvedAddress: resolvedAddress)
    }

    private static func parseBoolFlag(_ raw: String?, defaultValue: Bool) -> Bool {
        guard let value = raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return defaultValue
        }
        switch value {
        case "1", "true", "yes": return true
        case "0", "false", "no": return false
        default: return defaultValue
        }
    }

    private static func parseCodecs(_ raw: String?) -> [VideoCodec] {
        guard let raw, !raw.isEmpty else { return [.hevc, .h264] }
        let parsed = raw
            .split(separator: ",")
            .compactMap { token -> VideoCodec? in
                switch token.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
                case "hevc", "h265": return .hevc
                case "av1": return .av1
                case "h264", "avc": return .h264
                default: return nil
                }
            }
        return parsed.isEmpty ? [.hevc, .h264] : parsed
    }
}
