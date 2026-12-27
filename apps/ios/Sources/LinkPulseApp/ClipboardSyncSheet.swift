import SwiftUI
import UIKit
import LinkPulseCore

/// Privacy-compliant iOS clipboard bridge.
///
/// Uses iOS 16+ system `PasteButton` for reading local clipboard contents without triggering
/// unsolicited background pasteboard access banners, and enforces the 1 MiB protocol limit.
public struct ClipboardSyncSheet: View {
    @ObservedObject var store: LinkPulseControllerStore
    @Environment(\.dismiss) private var dismiss

    @State private var draftText = ""
    @State private var statusBanner: String?
    @State private var isError = false

    public init(store: LinkPulseControllerStore) {
        self.store = store
    }

    private var isViewOnly: Bool {
        store.activeSession?.isViewOnly ?? true
    }

    private var utf8ByteCount: Int {
        draftText.utf8.count
    }

    public var body: some View {
        NavigationStack {
            Form {
                Section {
                    PasteButton(payloadType: String.self) { items in
                        guard let text = items.first, !text.isEmpty else { return }
                        draftText = text
                        sendText(text)
                    }
                    .disabled(isViewOnly)

                    TextEditor(text: $draftText)
                        .frame(minHeight: 110)
                        .font(.body)

                    HStack {
                        Text("\(utf8ByteCount) / \(LinkPulseConstants.maxClipboardBytes) bytes")
                            .font(.caption2)
                            .foregroundStyle(utf8ByteCount > LinkPulseConstants.maxClipboardBytes ? .red : .secondary)
                        Spacer()
                        Button("Send to Remote Host") {
                            sendText(draftText)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(isViewOnly || draftText.isEmpty || utf8ByteCount > LinkPulseConstants.maxClipboardBytes)
                    }
                } header: {
                    Text("Push iOS Clipboard to Host")
                } footer: {
                    Text("LinkPulse never reads the iOS pasteboard silently in the background. Tap the system Paste button or edit text explicitly to sync up to 1 MiB.")
                }

                if let statusBanner {
                    Section {
                        Label(statusBanner, systemImage: isError ? "xmark.circle.fill" : "checkmark.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(isError ? .red : .green)
                    }
                }

                Section("Received from Remote Host") {
                    if let remoteText = store.lastReceivedClipboardText, !remoteText.isEmpty {
                        Text(remoteText)
                            .font(.body)
                            .textSelection(.enabled)
                            .lineLimit(8)

                        Button {
                            UIPasteboard.general.string = remoteText
                            isError = false
                            statusBanner = "Copied remote text to iOS clipboard."
                        } label: {
                            Label("Copy to iOS Clipboard", systemImage: "doc.on.doc")
                        }
                    } else {
                        Text("No clipboard text received from host in this session.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .navigationTitle("Clipboard Sync")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    private func sendText(_ text: String) {
        do {
            try store.syncClipboardToRemote(text)
            isError = false
            statusBanner = "Synced \(text.utf8.count) bytes to remote desktop."
        } catch {
            isError = true
            statusBanner = error.localizedDescription
        }
    }
}
