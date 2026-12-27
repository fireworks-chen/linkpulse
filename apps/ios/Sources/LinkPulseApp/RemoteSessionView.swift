import SwiftUI
import LinkPulseCore
import LinkPulseStreaming

public struct RemoteSessionView: View {
    @ObservedObject var store: LinkPulseControllerStore

    @State private var isToolbarCollapsed = false
    @State private var isKeyboardBarVisible = false
    @State private var isShowingFilesSheet = false
    @State private var isShowingClipboardSheet = false
    @State private var isShowingTerminalSheet = false
    @State private var textInputBuffer = ""
    @FocusState private var isSoftKeyboardFocused: Bool

    public init(store: LinkPulseControllerStore) {
        self.store = store
    }

    public var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            if let session = store.activeSession {
                MetalRendererView(renderer: store.metalRenderer)
                    .ignoresSafeArea()

                TouchInputOverlayView(
                    videoSize: session.videoSize,
                    inputMode: session.inputMode,
                    isViewOnly: session.isViewOnly,
                    callbacks: TouchInputCallbacks(
                        onTouch: { pointerId, action, xNorm, yNorm, pressure in
                            store.sendTouch(
                                pointerId: pointerId,
                                action: action,
                                xNorm: xNorm,
                                yNorm: yNorm,
                                pressure: pressure
                            )
                        },
                        onMouseAbs: { x, y, refW, refH in
                            store.sendMouseAbs(x: x, y: y, refWidth: refW, refHeight: refH)
                        },
                        onKey: { vk, pressed, mods in
                            store.sendKey(vkCode: vk, pressed: pressed, modifiers: mods)
                        }
                    )
                )
                .ignoresSafeArea()

                if !session.firstFramePresented || session.phase != .streaming {
                    RemoteConnectionStatusOverlay(
                        session: session,
                        networkLabel: store.lifecycleRecovery.networkPath.summaryLabel,
                        onDisconnect: { store.disconnect() }
                    )
                    .transition(.opacity)
                }

                VStack(spacing: 10) {
                    floatingControlHeader(session: session)
                    Spacer()

                    if isKeyboardBarVisible {
                        VStack(spacing: 8) {
                            softKeyboardStrip(isViewOnly: session.isViewOnly)
                            VirtualShortcutBarView(isViewOnly: session.isViewOnly) { vk, pressed, mods in
                                store.sendKey(vkCode: vk, pressed: pressed, modifiers: mods)
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.bottom, 8)
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                    }
                }
                .padding(.top, 8)
            }
        }
        .statusBarHidden(store.activeSession?.firstFramePresented == true)
        .persistentSystemOverlays(.hidden)
        .sheet(isPresented: $isShowingFilesSheet) {
            TransferQueueSheet(store: store)
        }
        .sheet(isPresented: $isShowingClipboardSheet) {
            ClipboardSyncSheet(store: store)
        }
        .sheet(isPresented: $isShowingTerminalSheet) {
            RemoteTerminalView(store: store)
        }
    }

    @ViewBuilder
    private func floatingControlHeader(session: ActiveRemoteSessionState) -> some View {
        HStack {
            Spacer()
            if isToolbarCollapsed {
                Button {
                    withAnimation(.spring(response: 0.25, dampingFraction: 0.85)) {
                        isToolbarCollapsed = false
                    }
                } label: {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(session.firstFramePresented ? Color.green : Color.orange)
                            .frame(width: 7, height: 7)
                        Text(session.device.name)
                            .font(.caption.weight(.semibold))
                            .lineLimit(1)
                        Image(systemName: "chevron.down")
                            .font(.caption2.weight(.bold))
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(.ultraThinMaterial, in: Capsule())
                    .overlay(Capsule().strokeBorder(Color.white.opacity(0.2), lineWidth: 0.75))
                }
                .buttonStyle(.plain)
            } else {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        SessionPillButton(
                            title: session.isViewOnly ? "View Only" : "Control",
                            systemImage: session.isViewOnly ? "eye.fill" : "hand.tap.fill",
                            isActive: session.isViewOnly
                        ) {
                            store.toggleViewOnly()
                        }

                        SessionPillButton(
                            title: session.isAudioMuted ? "Muted" : "Audio",
                            systemImage: session.isAudioMuted ? "speaker.slash.fill" : "speaker.wave.2.fill",
                            isActive: !session.isAudioMuted
                        ) {
                            store.toggleAudioMute()
                        }

                        SessionPillButton(
                            title: session.inputMode.label,
                            systemImage: session.inputMode.symbolName,
                            isActive: session.inputMode == .absoluteMouse
                        ) {
                            let next: TouchInputMode = session.inputMode == .directMultiTouch
                                ? .absoluteMouse
                                : .directMultiTouch
                            store.setInputMode(next)
                        }
                        .disabled(session.isViewOnly)

                        SessionPillButton(
                            title: "Keys",
                            systemImage: "keyboard",
                            isActive: isKeyboardBarVisible
                        ) {
                            withAnimation(.easeInOut(duration: 0.2)) {
                                isKeyboardBarVisible.toggle()
                            }
                        }
                        .disabled(session.isViewOnly)

                        SessionPillButton(
                            title: "Files",
                            systemImage: "folder.fill",
                            isActive: !store.transfers.isEmpty
                        ) {
                            isShowingFilesSheet = true
                        }

                        SessionPillButton(
                            title: "Clipboard",
                            systemImage: "doc.on.clipboard",
                            isActive: false
                        ) {
                            isShowingClipboardSheet = true
                        }

                        SessionPillButton(
                            title: "Terminal",
                            systemImage: "terminal.fill",
                            isActive: store.activeTerminal != nil
                        ) {
                            isShowingTerminalSheet = true
                        }

                        Divider()
                            .frame(height: 18)
                            .overlay(Color.white.opacity(0.25))

                        SessionPillButton(
                            title: "Hide",
                            systemImage: "chevron.up",
                            isActive: false
                        ) {
                            withAnimation(.spring(response: 0.25, dampingFraction: 0.85)) {
                                isToolbarCollapsed = true
                            }
                        }

                        SessionPillButton(
                            title: "End",
                            systemImage: "xmark.circle.fill",
                            isActive: false,
                            isDestructive: true
                        ) {
                            store.disconnect()
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                }
                .background(.ultraThinMaterial, in: Capsule())
                .overlay(Capsule().strokeBorder(Color.white.opacity(0.2), lineWidth: 0.75))
                .frame(maxWidth: 740)
            }
            Spacer()
        }
        .padding(.horizontal, 12)
    }

    private func softKeyboardStrip(isViewOnly: Bool) -> some View {
        HStack(spacing: 8) {
            TextField("Type ASCII text to send as keys…", text: $textInputBuffer)
                .textFieldStyle(.roundedBorder)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .focused($isSoftKeyboardFocused)
                .disabled(isViewOnly)
                .onSubmit {
                    sendTypedBuffer(includeReturn: true)
                }

            Button("Send") {
                sendTypedBuffer(includeReturn: false)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(isViewOnly || textInputBuffer.isEmpty)

            Button {
                isSoftKeyboardFocused = false
                withAnimation { isKeyboardBarVisible = false }
            } label: {
                Image(systemName: "keyboard.chevron.compact.down")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private func sendTypedBuffer(includeReturn: Bool) {
        let payload = textInputBuffer
        textInputBuffer = ""
        for scalar in payload.unicodeScalars {
            if let (vk, mods) = Self.asciiScalarToVirtualKey(scalar) {
                store.sendKey(vkCode: vk, pressed: true, modifiers: mods)
                store.sendKey(vkCode: vk, pressed: false, modifiers: mods)
            }
        }
        if includeReturn {
            store.sendKey(vkCode: LinkPulseVirtualKey.enter, pressed: true, modifiers: [])
            store.sendKey(vkCode: LinkPulseVirtualKey.enter, pressed: false, modifiers: [])
        }
    }

    private static func asciiScalarToVirtualKey(_ scalar: UnicodeScalar) -> (Int16, LinkPulseKeyModifiers)? {
        let v = scalar.value
        switch v {
        case 0x61...0x7A: // a-z
            return (Int16(v - 0x20), [])
        case 0x41...0x5A: // A-Z
            return (Int16(v), .shift)
        case 0x30...0x39: // 0-9
            return (Int16(v), [])
        case 0x20:
            return (LinkPulseVirtualKey.space, [])
        case 0x0A, 0x0D:
            return (LinkPulseVirtualKey.enter, [])
        case 0x09:
            return (LinkPulseVirtualKey.tab, [])
        case 0x2D: // -
            return (0xBD, [])
        case 0x3D: // =
            return (0xBB, [])
        case 0x2E: // .
            return (0xBE, [])
        case 0x2C: // ,
            return (0xBC, [])
        case 0x2F: // /
            return (0xBF, [])
        case 0x3B: // ;
            return (0xBA, [])
        default:
            return nil
        }
    }
}

private struct SessionPillButton: View {
    let title: String
    let systemImage: String
    let isActive: Bool
    var isDestructive: Bool = false
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: systemImage)
                    .font(.caption.weight(.semibold))
                Text(title)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(backgroundColor, in: Capsule())
            .foregroundStyle(foregroundColor)
        }
        .buttonStyle(.plain)
    }

    private var backgroundColor: Color {
        if isDestructive { return Color.red.opacity(0.85) }
        if isActive { return Color.accentColor }
        return Color.white.opacity(0.12)
    }

    private var foregroundColor: Color {
        if isDestructive || isActive { return .white }
        return .primary
    }
}

private struct RemoteConnectionStatusOverlay: View {
    let session: ActiveRemoteSessionState
    let networkLabel: String
    let onDisconnect: () -> Void

    var body: some View {
        VStack(spacing: 16) {
            if case .disconnected = session.phase {
                Image(systemName: "wifi.exclamationmark")
                    .font(.system(size: 36))
                    .foregroundStyle(.orange)
            } else {
                ProgressView()
                    .controlSize(.large)
                    .tint(.white)
            }

            VStack(spacing: 6) {
                Text(session.device.name)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(.white)

                Text(statusDescription)
                    .font(.subheadline)
                    .foregroundStyle(.white.opacity(0.82))
                    .multilineTextAlignment(.center)

                HStack(spacing: 8) {
                    Label("SPKI Pinned", systemImage: "lock.shield.fill")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.green)
                    Text(String(session.pinnedSpkiSha256.prefix(19)) + "…")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.75))
                    Text("• \(networkLabel)")
                        .font(.caption2)
                        .foregroundStyle(.white.opacity(0.75))
                }
            }

            Button(role: .destructive, action: onDisconnect) {
                Text("Disconnect")
                    .font(.subheadline.weight(.semibold))
                    .padding(.horizontal, 20)
                    .padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent)
            .tint(.red)
        }
        .padding(24)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .strokeBorder(Color.white.opacity(0.18), lineWidth: 1)
        )
        .padding(24)
    }

    private var statusDescription: String {
        switch session.phase {
        case .connecting:
            return "Establishing TLS 1.3 + SPKI-pinned controller session…"
        case .awaitingFirstFrame:
            return "Connected — waiting for first VideoToolbox + Metal frame to present…"
        case .streaming:
            return "Streaming"
        case .reconnecting(let attempt, let maxAttempts, _):
            return "Network changed — reconnecting (\(attempt)/\(maxAttempts)) with pinned SPKI…"
        case .disconnected(let reason):
            return reason ?? "Remote session ended."
        }
    }
}
