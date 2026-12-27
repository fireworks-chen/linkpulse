import Foundation
import Combine
import Network

/// High-level network transport signature tracked across Wi-Fi <-> Cellular transitions.
public struct NetworkPathFingerprint: Equatable, Sendable {
    public let isSatisfied: Bool
    public let usesWifi: Bool
    public let usesCellular: Bool
    public let usesWiredEthernet: Bool
    public let interfaceSignature: String

    public static let offline = NetworkPathFingerprint(
        isSatisfied: false,
        usesWifi: false,
        usesCellular: false,
        usesWiredEthernet: false,
        interfaceSignature: "offline"
    )

    public init(
        isSatisfied: Bool,
        usesWifi: Bool,
        usesCellular: Bool,
        usesWiredEthernet: Bool,
        interfaceSignature: String
    ) {
        self.isSatisfied = isSatisfied
        self.usesWifi = usesWifi
        self.usesCellular = usesCellular
        self.usesWiredEthernet = usesWiredEthernet
        self.interfaceSignature = interfaceSignature
    }

    init(path: NWPath) {
        self.isSatisfied = (path.status == .satisfied)
        self.usesWifi = path.usesInterfaceType(.wifi)
        self.usesCellular = path.usesInterfaceType(.cellular)
        self.usesWiredEthernet = path.usesInterfaceType(.wiredEthernet)
        let names = path.availableInterfaces.map { "\($0.name):\($0.type)" }.sorted()
        self.interfaceSignature = names.joined(separator: "|")
    }

    public var summaryLabel: String {
        guard isSatisfied else { return "Offline" }
        if usesWiredEthernet { return "Ethernet" }
        if usesWifi { return "Wi-Fi" }
        if usesCellular { return "5G / Cellular" }
        return "Network"
    }
}

/// Pinned active session anchor preserved across app background/foreground & network handovers.
public struct PinnedSessionAnchor: Equatable, Sendable {
    public let targetDeviceId: String
    public let pinnedHostSpkiSha256: String
    public let request: LinkPulseSessionRequest

    public init(
        targetDeviceId: String,
        pinnedHostSpkiSha256: String,
        request: LinkPulseSessionRequest
    ) throws {
        self.targetDeviceId = targetDeviceId
        self.pinnedHostSpkiSha256 = try SpkiValidator.normalize(pinnedHostSpkiSha256)
        self.request = request
    }
}

public enum LifecycleRecoveryState: Equatable, Sendable {
    case idle
    case active
    case suspendedInBackground
    case waitingForNetwork
    case reconnecting(attempt: Int, maxAttempts: Int, pinnedSpkiPrefix: String)
    case failed(String)
}

public enum AppForegroundPhase: Equatable, Sendable {
    case active
    case inactive
    case background
}

/// Coordinates iOS foreground/background transitions (`scenePhase`) and `NWPathMonitor` network
/// switches (Wi-Fi <-> 5G), reconnecting active streaming sessions while strictly preserving the
/// pinned `host_spki_sha256` identity (zero downgrade / zero TOFU on reconnect).
@MainActor
public final class AppLifecycleRecovery: ObservableObject {
    @Published public private(set) var networkPath: NetworkPathFingerprint = .offline
    @Published public private(set) var recoveryState: LifecycleRecoveryState = .idle
    @Published public private(set) var activeAnchor: PinnedSessionAnchor?

    private let monitorQueue = DispatchQueue(label: "dev.linkpulse.ios.netmonitor", qos: .utility)
    private var pathMonitor: NWPathMonitor?
    private var currentPhase: AppForegroundPhase = .active
    private var reconnectTask: Task<Void, Never>?
    private var wasInterruptedInBackground = false
    private let maxReconnectAttempts: Int

    public var onSuspendMediaForBackground: (() -> Void)?
    public var onReconnectSession: ((PinnedSessionAnchor) async throws -> Void)?

    public init(maxReconnectAttempts: Int = 4) {
        self.maxReconnectAttempts = max(1, maxReconnectAttempts)
    }

    deinit {
        pathMonitor?.cancel()
        reconnectTask?.cancel()
    }

    public func startMonitoring() {
        guard pathMonitor == nil else { return }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] nwPath in
            let fingerprint = NetworkPathFingerprint(path: nwPath)
            Task { @MainActor in
                self?.handleNetworkPathChange(fingerprint)
            }
        }
        pathMonitor = monitor
        monitor.start(queue: monitorQueue)
    }

    public func stopMonitoring() {
        pathMonitor?.cancel()
        pathMonitor = nil
        reconnectTask?.cancel()
        reconnectTask = nil
    }

    /// Anchors an established session with its verified canonical host SPKI fingerprint.
    public func registerActiveSession(_ anchor: PinnedSessionAnchor) {
        reconnectTask?.cancel()
        reconnectTask = nil
        activeAnchor = anchor
        wasInterruptedInBackground = false
        recoveryState = .active
    }

    /// Clears recovery tracking when the user explicitly disconnects or host trust is revoked.
    public func clearActiveSession() {
        reconnectTask?.cancel()
        reconnectTask = nil
        activeAnchor = nil
        wasInterruptedInBackground = false
        recoveryState = .idle
    }

    /// Handles SwiftUI `scenePhase` transitions without ever weakening SPKI pinning.
    public func handleScenePhaseChange(_ phase: AppForegroundPhase) {
        let previous = currentPhase
        currentPhase = phase

        guard activeAnchor != nil else {
            recoveryState = .idle
            return
        }

        switch phase {
        case .background:
            wasInterruptedInBackground = true
            reconnectTask?.cancel()
            reconnectTask = nil
            recoveryState = .suspendedInBackground
            onSuspendMediaForBackground?()

        case .inactive:
            break

        case .active:
            if previous == .background || wasInterruptedInBackground {
                wasInterruptedInBackground = false
                if networkPath.isSatisfied {
                    schedulePinnedReconnect(reason: "foreground_resume")
                } else {
                    recoveryState = .waitingForNetwork
                }
            }
        }
    }

    /// Handles `NWPathMonitor` updates (Wi-Fi <-> 5G transitions, offline -> online restoration).
    public func handleNetworkPathChange(_ updated: NetworkPathFingerprint) {
        let previous = networkPath
        networkPath = updated

        guard activeAnchor != nil else { return }

        if !updated.isSatisfied {
            reconnectTask?.cancel()
            reconnectTask = nil
            recoveryState = .waitingForNetwork
            return
        }

        let switchedInterface = previous.isSatisfied && (
            previous.usesWifi != updated.usesWifi
                || previous.usesCellular != updated.usesCellular
                || previous.interfaceSignature != updated.interfaceSignature
        )
        let recoveredFromOffline = !previous.isSatisfied && updated.isSatisfied

        if currentPhase == .active && (switchedInterface || recoveredFromOffline || recoveryState == .waitingForNetwork) {
            schedulePinnedReconnect(reason: switchedInterface ? "interface_handover" : "network_restored")
        }
    }

    private func schedulePinnedReconnect(reason _: String) {
        guard let anchor = activeAnchor else { return }
        // Defensive re-validation: never reconnect without a canonical 64-hex SPKI pin.
        guard SpkiValidator.isValid(anchor.pinnedHostSpkiSha256) else {
            recoveryState = .failed("Pinned SPKI fingerprint invalid; refusing unpinned reconnect.")
            return
        }

        reconnectTask?.cancel()
        let spkiPrefix = String(anchor.pinnedHostSpkiSha256.prefix(17))
        let maxAttempts = self.maxReconnectAttempts

        reconnectTask = Task { @MainActor [weak self] in
            guard let self else { return }
            for attempt in 1...maxAttempts {
                if Task.isCancelled { return }
                guard let currentAnchor = self.activeAnchor,
                      currentAnchor.pinnedHostSpkiSha256 == anchor.pinnedHostSpkiSha256 else {
                    return
                }

                self.recoveryState = .reconnecting(
                    attempt: attempt,
                    maxAttempts: maxAttempts,
                    pinnedSpkiPrefix: spkiPrefix
                )

                do {
                    if let reconnectHandler = self.onReconnectSession {
                        try await reconnectHandler(currentAnchor)
                    }
                    if !Task.isCancelled {
                        self.recoveryState = .active
                    }
                    return
                } catch {
                    if attempt == maxAttempts {
                        self.recoveryState = .failed(
                            "Reconnect failed after \(maxAttempts) attempts (SPKI \(spkiPrefix)… preserved): \(error.localizedDescription)"
                        )
                        return
                    }
                    let backoffNanos = UInt64(min(8, 1 << (attempt - 1))) * 1_000_000_000
                    try? await Task.sleep(nanoseconds: backoffNanos)
                }
            }
        }
    }
}
