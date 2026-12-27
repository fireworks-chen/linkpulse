import SwiftUI
import LinkPulseCore

public struct DeviceListView: View {
    @ObservedObject var store: LinkPulseControllerStore
    @State private var selectedDevice: LinkPulseDevice?
    @State private var isShowingIdentitySheet = false

    public init(store: LinkPulseControllerStore) {
        self.store = store
    }

    private var trustedDevices: [LinkPulseDevice] {
        store.devices.filter(\.isTrusted)
    }

    private var discoveredUntrustedHosts: [LinkPulseDevice] {
        store.devices.filter { !$0.isTrusted }
    }

    public var body: some View {
        NavigationSplitView {
            List(selection: $selectedDevice) {
                statusHeaderSection

                if let banner = store.lastErrorBanner {
                    Section {
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text(banner)
                                .font(.footnote)
                            Spacer()
                            Button("Dismiss") {
                                store.lastErrorBanner = nil
                            }
                            .font(.caption.weight(.semibold))
                        }
                    }
                }

                Section {
                    if trustedDevices.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("No Trusted Computers Yet")
                                .font(.subheadline.weight(.medium))
                            Text("Scan a desktop host QR code or enter its 6-digit trust code and SPKI fingerprint to pair securely over TLS 1.3.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 6)
                    } else {
                        ForEach(trustedDevices) { device in
                            NavigationLink(value: device) {
                                DeviceRowView(device: device)
                            }
                        }
                    }
                } header: {
                    Text("Trusted Hosts")
                }

                Section {
                    if discoveredUntrustedHosts.isEmpty {
                        discoveryEmptyStateRow
                    } else {
                        ForEach(discoveredUntrustedHosts) { device in
                            HStack(spacing: 12) {
                                DeviceRowView(device: device)
                                Spacer(minLength: 8)
                                Button("Pair") {
                                    store.prefilledPairingHost = store.discovery.hosts.first { $0.deviceId == device.deviceId }
                                    store.isPresentingPairingSheet = true
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                            }
                        }
                    }
                } header: {
                    Text("Nearby LAN (_linkpulse._udp)")
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("LinkPulse")
            .refreshable {
                store.refreshAll()
                store.discovery.start()
            }
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button {
                        isShowingIdentitySheet = true
                    } label: {
                        Image(systemName: "person.badge.shield.checkmark")
                    }
                    .accessibilityLabel("Controller Identity")
                }
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button {
                        store.prefilledPairingHost = nil
                        store.isPresentingPairingSheet = true
                    } label: {
                        Label("Pair Host", systemImage: "qrcode.viewfinder")
                    }
                }
            }
            .sheet(isPresented: $isShowingIdentitySheet) {
                ControllerIdentitySheet(store: store)
            }
        } detail: {
            if let selectedDevice,
               let liveDevice = store.devices.first(where: { $0.deviceId == selectedDevice.deviceId }) {
                DeviceDetailView(store: store, device: liveDevice)
            } else {
                VStack(spacing: 12) {
                    Image(systemName: "display")
                        .font(.system(size: 40))
                        .foregroundStyle(.secondary)
                    Text("Select a Trusted Desktop")
                        .font(.headline)
                    Text("iOS runs in pure controller mode using VideoToolbox + Metal zero-copy decoding.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 320)
                }
                .padding()
            }
        }
    }

    private var statusHeaderSection: some View {
        Section {
            HStack(spacing: 12) {
                Label("Controller Only", systemImage: "iphone.radiowaves.left.and.right")
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(Color.accentColor.opacity(0.14), in: Capsule())
                    .foregroundStyle(Color.accentColor)

                Label(
                    store.lifecycleRecovery.networkPath.summaryLabel,
                    systemImage: store.lifecycleRecovery.networkPath.isSatisfied ? "wifi" : "wifi.slash"
                )
                .font(.caption.weight(.medium))
                .foregroundStyle(store.lifecycleRecovery.networkPath.isSatisfied ? .secondary : .orange)

                Spacer()

                Text(store.authState.authPolicy.displayName)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var discoveryEmptyStateRow: some View {
        switch store.discovery.state {
        case .permissionDeniedOrWaiting(let detail):
            VStack(alignment: .leading, spacing: 4) {
                Label("Local Network Permission Needed", systemImage: "network.badge.shield.half.filled")
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.orange)
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(.vertical, 4)
        case .failed(let detail):
            Text("Bonjour discovery failed: \(detail)")
                .font(.caption)
                .foregroundStyle(.red)
        case .browsing, .idle:
            HStack(spacing: 10) {
                ProgressView()
                Text("Scanning local Wi-Fi for LinkPulse hosts…")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .padding(.vertical, 4)
        }
    }
}

private struct DeviceRowView: View {
    let device: LinkPulseDevice

    var body: some View {
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color.secondary.opacity(0.12))
                    .frame(width: 42, height: 42)
                Image(systemName: device.os.symbolName)
                    .font(.title3)
                    .foregroundStyle(device.status == .online ? Color.accentColor : Color.secondary)
            }

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(device.name)
                        .font(.body.weight(.semibold))
                        .lineLimit(1)
                    if device.isTrusted {
                        Image(systemName: "checkmark.seal.fill")
                            .font(.caption)
                            .foregroundStyle(.green)
                    }
                }

                HStack(spacing: 6) {
                    Circle()
                        .fill(statusColor)
                        .frame(width: 7, height: 7)
                    Text(device.status.displayName)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if let rtt = device.latencyMs {
                        Text("• \(rtt) ms")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Text("• \(device.codecLabel)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 2)
    }

    private var statusColor: Color {
        switch device.status {
        case .online: return .green
        case .inSession: return .blue
        case .connecting: return .orange
        case .offline: return .gray
        }
    }
}

private struct ControllerIdentitySheet: View {
    @ObservedObject var store: LinkPulseControllerStore
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("Controller Identity") {
                    LabeledContent("Role", value: store.capabilities.supportLevel)
                    LabeledContent("Device Name", value: store.authState.deviceName)
                    LabeledContent("Auth Policy", value: store.authState.authPolicy.displayName)
                    LabeledContent("Trusted Hosts", value: "\(store.authState.trustedHostCount)")
                }

                Section("Controller SPKI SHA-256") {
                    Text(store.authState.spkiSha256.isEmpty ? "Unavailable" : SpkiValidator.displayFormatted(store.authState.spkiSha256))
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                }

                Section("Distribution & GPLv3 Compliance") {
                    Text("iOS distribution requires explicit pre-distribution legal clearance per docs/compliance/ios_gplv3_review.md before publishing to any external store or channel.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Controller Info")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}
