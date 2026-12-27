import SwiftUI
import LinkPulseCore

public struct DeviceDetailView: View {
    @ObservedObject var store: LinkPulseControllerStore
    public let device: LinkPulseDevice

    @State private var selectedQuality: QualityPreset = .balanced
    @State private var viewOnlyMode = false
    @State private var enableClipboardTool = false
    @State private var enableFileTransferTool = false
    @State private var enableTerminalTool = false
    @State private var showRevokeConfirmation = false

    public init(store: LinkPulseControllerStore, device: LinkPulseDevice) {
        self.store = store
        self.device = device
    }

    private var hasValidPinnedSpki: Bool {
        guard let spki = device.spkiSha256 else { return false }
        return SpkiValidator.isValid(spki)
    }

    public var body: some View {
        Form {
            Section("Desktop Host") {
                LabeledContent("Name", value: device.name)
                LabeledContent("Platform", value: "\(device.os.displayName) \(device.osVersion)".trimmingCharacters(in: .whitespaces))
                LabeledContent("Status", value: device.status.displayName)
                LabeledContent("Display", value: device.displayLabel)
                LabeledContent("Codecs", value: device.codecLabel)
                if let addr = device.primaryLanAddress {
                    LabeledContent("LAN Address", value: addr)
                        .font(.system(.body, design: .monospaced))
                }
            }

            Section("SPKI Pinning & Trust") {
                if let spki = device.spkiSha256, hasValidPinnedSpki {
                    VStack(alignment: .leading, spacing: 6) {
                        Label("Pinned SPKI SHA-256", systemImage: "lock.shield.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.green)
                        Text(SpkiValidator.displayFormatted(spki))
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                    .padding(.vertical, 2)
                } else {
                    Label("Missing verified 64-hex SPKI fingerprint", systemImage: "exclamationmark.shield.fill")
                        .foregroundStyle(.orange)
                        .font(.subheadline)
                }

                if let origin = device.trustOrigin {
                    LabeledContent("Trust Origin", value: origin)
                }
            }

            Section("Streaming Preferences") {
                Picker("Quality", selection: $selectedQuality) {
                    ForEach(QualityPreset.allCases) { preset in
                        Text(preset.title).tag(preset)
                    }
                }

                Toggle("View-Only Mode", isOn: $viewOnlyMode)
            }

            Section {
                Toggle("Clipboard Text Sync", isOn: $enableClipboardTool)
                    .disabled(viewOnlyMode)
                Toggle("File Transfer", isOn: $enableFileTransferTool)
                    .disabled(viewOnlyMode)
                Toggle("Remote Terminal", isOn: $enableTerminalTool)
                    .disabled(viewOnlyMode)
            } header: {
                Text("Requested Host Tools (Least Privilege)")
            } footer: {
                Text("Tools default to off and require explicit host-side authorization over the SPKI-pinned :48191 TLS 1.3 bus.")
            }

            Section {
                Button {
                    let tools = ToolPermission(
                        clipboardRead: enableClipboardTool,
                        clipboardWrite: enableClipboardTool,
                        fileUpload: enableFileTransferTool,
                        fileDownload: enableFileTransferTool,
                        terminal: enableTerminalTool,
                        portMapping: false
                    )
                    store.connect(
                        to: device,
                        quality: selectedQuality,
                        viewOnly: viewOnlyMode,
                        tools: tools
                    )
                } label: {
                    HStack {
                        Spacer()
                        Label("Connect Remote Desktop", systemImage: "play.display")
                            .font(.headline)
                        Spacer()
                    }
                }
                .disabled(!device.isTrusted || !hasValidPinnedSpki || !device.allowRemote)

                if device.isTrusted {
                    Button(role: .destructive) {
                        showRevokeConfirmation = true
                    } label: {
                        HStack {
                            Spacer()
                            Label("Revoke Host Trust", systemImage: "trash")
                            Spacer()
                        }
                    }
                }
            }
        }
        .navigationTitle(device.name)
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(
            "Revoke trust for \(device.name)?",
            isPresented: $showRevokeConfirmation,
            titleVisibility: .visible
        ) {
            Button("Revoke & Disconnect", role: .destructive) {
                store.revokeHost(deviceId: device.deviceId)
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The pinned SPKI certificate will be removed from this iOS controller and any active session will disconnect immediately.")
        }
    }
}
