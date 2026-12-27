import Foundation
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import LinkPulseCore

// MARK: - System UIDocumentPickerViewController Bridge

/// Presents the native iOS Files picker (`UIDocumentPickerViewController`) and copies selected files
/// safely into an app-container staging directory so `lp_ffi_file_transfer_enqueue_json` can read
/// them reliably without dangling security-scoped bookmarks.
public struct DocumentTransferPicker: UIViewControllerRepresentable {
    public let onFilesSelected: ([URL]) -> Void
    public let onCancel: () -> Void

    public init(
        onFilesSelected: @escaping ([URL]) -> Void,
        onCancel: @escaping () -> Void = {}
    ) {
        self.onFilesSelected = onFilesSelected
        self.onCancel = onCancel
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(onFilesSelected: onFilesSelected, onCancel: onCancel)
    }

    public func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.item], asCopy: true)
        picker.allowsMultipleSelection = true
        picker.delegate = context.coordinator
        return picker
    }

    public func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    public final class Coordinator: NSObject, UIDocumentPickerDelegate {
        private let onFilesSelected: ([URL]) -> Void
        private let onCancel: () -> Void

        init(onFilesSelected: @escaping ([URL]) -> Void, onCancel: @escaping () -> Void) {
            self.onFilesSelected = onFilesSelected
            self.onCancel = onCancel
        }

        public func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            let staged = urls.compactMap { Self.stagePickedFile($0) }
            onFilesSelected(staged)
        }

        public func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            onCancel()
        }

        /// Copies picked document into app-owned temporary upload staging directory.
        private static func stagePickedFile(_ sourceURL: URL) -> URL? {
            let didStartScoped = sourceURL.startAccessingSecurityScopedResource()
            defer {
                if didStartScoped {
                    sourceURL.stopAccessingSecurityScopedResource()
                }
            }

            let fm = FileManager.default
            let stagingDir = fm.temporaryDirectory
                .appendingPathComponent("LinkPulseUploads", isDirectory: true)
                .appendingPathComponent(UUID().uuidString.lowercased(), isDirectory: true)

            do {
                try fm.createDirectory(at: stagingDir, withIntermediateDirectories: true)
                let destination = stagingDir.appendingPathComponent(sourceURL.lastPathComponent)
                if fm.fileExists(atPath: destination.path) {
                    try fm.removeItem(at: destination)
                }
                try fm.copyItem(at: sourceURL, to: destination)
                return destination
            } catch {
                return nil
            }
        }
    }
}

// MARK: - Transfer Queue Sheet

public struct TransferQueueSheet: View {
    @ObservedObject var store: LinkPulseControllerStore
    @Environment(\.dismiss) private var dismiss

    @State private var isPresentingPicker = false
    @State private var remoteDirectory = "Downloads"
    @State private var conflictPolicy: ConflictPolicy = .rename
    @State private var transferError: String?

    public init(store: LinkPulseControllerStore) {
        self.store = store
    }

    public var body: some View {
        NavigationStack {
            List {
                Section("Upload Destination") {
                    TextField("Remote Directory (e.g. Downloads)", text: $remoteDirectory)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    Picker("On Name Conflict", selection: $conflictPolicy) {
                        Text("Rename").tag(ConflictPolicy.rename)
                        Text("Overwrite").tag(ConflictPolicy.overwrite)
                        Text("Skip").tag(ConflictPolicy.skip)
                    }

                    Button {
                        isPresentingPicker = true
                    } label: {
                        Label("Choose File from iOS Files…", systemImage: "doc.badge.plus")
                            .font(.headline)
                    }
                    .disabled(store.activeSession == nil)
                }

                if let transferError {
                    Section {
                        Label(transferError, systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }

                Section("Transfer Queue") {
                    if store.transfers.isEmpty {
                        Text("No active or completed transfers yet.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(store.transfers) { item in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text(item.fileName.isEmpty ? URL(fileURLWithPath: item.localPath).lastPathComponent : item.fileName)
                                        .font(.subheadline.weight(.semibold))
                                        .lineLimit(1)
                                    Spacer()
                                    Text(item.state.rawValue.capitalized)
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(stateColor(item.state))
                                }

                                ProgressView(value: item.progressFraction)

                                HStack {
                                    Text("\(ByteCountFormatter.string(fromByteCount: Int64(item.transferredBytes), countStyle: .file)) / \(ByteCountFormatter.string(fromByteCount: Int64(item.totalBytes), countStyle: .file))")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Text(item.remotePath)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }

                                if let err = item.error, !err.isEmpty {
                                    Text(err)
                                        .font(.caption2)
                                        .foregroundStyle(.red)
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("File Transfers")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .sheet(isPresented: $isPresentingPicker) {
                DocumentTransferPicker { urls in
                    isPresentingPicker = false
                    enqueueSelectedFiles(urls)
                } onCancel: {
                    isPresentingPicker = false
                }
            }
        }
    }

    private func enqueueSelectedFiles(_ urls: [URL]) {
        transferError = nil
        let targetDir = remoteDirectory.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedDir = targetDir.isEmpty ? "Downloads" : targetDir

        for url in urls {
            do {
                _ = try store.enqueueUploadFile(
                    localFileURL: url,
                    remoteDir: resolvedDir,
                    conflictPolicy: conflictPolicy
                )
            } catch {
                transferError = error.localizedDescription
            }
        }
    }

    private func stateColor(_ state: TransferState) -> Color {
        switch state {
        case .completed: return .green
        case .failed, .cancelled: return .red
        case .active: return .blue
        case .paused: return .orange
        case .pending: return .secondary
        }
    }
}
