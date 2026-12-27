import SwiftUI
import LinkPulseCore

/// Lightweight iOS remote PTY terminal bound to `lp_ffi_terminal_{open_json,write_b64,resize,close}`.
public struct RemoteTerminalView: View {
    @ObservedObject var store: LinkPulseControllerStore
    @Environment(\.dismiss) private var dismiss

    @State private var commandLine = ""
    @State private var terminalError: String?

    public init(store: LinkPulseControllerStore) {
        self.store = store
    }

    public var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                GeometryReader { geo in
                    let cols = UInt16(max(40, min(240, Int(geo.size.width / 7.8))))
                    let rows = UInt16(max(12, min(80, Int(geo.size.height / 16.5))))

                    ScrollViewReader { proxy in
                        ScrollView {
                            Text(store.activeTerminal?.outputLog ?? "Opening remote PTY session…")
                                .font(.system(size: 12.5, weight: .regular, design: .monospaced))
                                .foregroundStyle(Color(red: 0.88, green: 0.94, blue: 0.90))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .textSelection(.enabled)
                                .padding(12)
                                .id("terminalBottom")
                        }
                        .background(Color(red: 0.06, green: 0.07, blue: 0.09))
                        .onChange(of: store.activeTerminal?.outputLog) { _ in
                            withAnimation(.easeOut(duration: 0.1)) {
                                proxy.scrollTo("terminalBottom", anchor: .bottom)
                            }
                        }
                        .onAppear {
                            if store.activeTerminal == nil {
                                openShell(cols: cols, rows: rows)
                            } else {
                                store.resizeTerminal(cols: cols, rows: rows)
                            }
                        }
                        .onChange(of: geo.size) { _ in
                            store.resizeTerminal(cols: cols, rows: rows)
                        }
                    }
                }

                if let terminalError {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                        Text(terminalError)
                            .font(.caption)
                            .foregroundStyle(.primary)
                        Spacer()
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(Color.orange.opacity(0.15))
                }

                if let exitMsg = store.activeTerminal?.exitMessage {
                    HStack {
                        Text(exitMsg)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Reopen") {
                            openShell(cols: 80, rows: 24)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(.thinMaterial)
                }

                quickControlKeyStrip

                HStack(spacing: 8) {
                    TextField("Enter command…", text: $commandLine)
                        .font(.system(.callout, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .onSubmit {
                            sendCommandLine()
                        }

                    Button("Send") {
                        sendCommandLine()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(store.activeTerminal == nil || store.activeTerminal?.isExited == true)
                }
                .padding(10)
                .background(.bar)
            }
            .navigationTitle(terminalTitle)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    if store.activeTerminal != nil {
                        Button("Close PTY", role: .destructive) {
                            store.closeTerminal()
                        }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    private var terminalTitle: String {
        if let t = store.activeTerminal {
            return "Terminal (\(t.cols)×\(t.rows))"
        }
        return "Remote Terminal"
    }

    private var quickControlKeyStrip: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                terminalControlButton("Ctrl+C", sequence: "\u{03}")
                terminalControlButton("Ctrl+D", sequence: "\u{04}")
                terminalControlButton("Ctrl+L", sequence: "\u{0C}")
                terminalControlButton("Tab", sequence: "\t")
                terminalControlButton("Esc", sequence: "\u{1B}")
                terminalControlButton("↑", sequence: "\u{1B}[A")
                terminalControlButton("↓", sequence: "\u{1B}[B")
                terminalControlButton("←", sequence: "\u{1B}[D")
                terminalControlButton("→", sequence: "\u{1B}[C")
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
        }
        .background(Color(uiColor: .secondarySystemBackground))
    }

    private func terminalControlButton(_ label: String, sequence: String) -> some View {
        Button(label) {
            sendRawSequence(sequence)
        }
        .font(.system(.caption, design: .monospaced).weight(.semibold))
        .buttonStyle(.bordered)
        .controlSize(.small)
        .disabled(store.activeTerminal == nil || store.activeTerminal?.isExited == true)
    }

    private func openShell(cols: UInt16, rows: UInt16) {
        terminalError = nil
        do {
            try store.openTerminal(cols: cols, rows: rows)
        } catch {
            terminalError = error.localizedDescription
        }
    }

    private func sendCommandLine() {
        let payload = commandLine + "\n"
        commandLine = ""
        sendRawSequence(payload)
    }

    private func sendRawSequence(_ seq: String) {
        terminalError = nil
        do {
            try store.writeTerminalText(seq)
        } catch {
            terminalError = error.localizedDescription
        }
    }
}
