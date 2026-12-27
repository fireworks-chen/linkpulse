import SwiftUI
import LinkPulseCore

public struct LanPairingView: View {
    public enum PairingTab: String, CaseIterable, Identifiable {
        case qrUri = "QR URI"
        case sixDigitCode = "6-Digit Code"
        public var id: String { rawValue }
    }

    @ObservedObject var store: LinkPulseControllerStore
    public let prefilledHost: DiscoveredLanHost?
    public let initialQrUri: String?

    @Environment(\.dismiss) private var dismiss

    @State private var activeTab: PairingTab = .qrUri
    @State private var qrUriInput: String = ""
    @State private var targetAddrInput: String = ""
    @State private var trustCodeInput: String = ""
    @State private var expectedSpkiInput: String = ""
    @State private var isRedeeming = false
    @State private var errorMessage: String?
    @State private var pairedHostRecord: TrustedHostRecord?

    public init(
        store: LinkPulseControllerStore,
        prefilledHost: DiscoveredLanHost? = nil,
        initialQrUri: String? = nil
    ) {
        self.store = store
        self.prefilledHost = prefilledHost
        self.initialQrUri = initialQrUri
    }

    private var parsedQrResult: Result<ParsedPairQrUri, Error>? {
        let trimmed = qrUriInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return Result { try PairQrUriParser.parse(trimmed) }
    }

    private var manualSpkiValid: Bool {
        SpkiValidator.isValid(expectedSpkiInput)
    }

    private var canSubmitManual: Bool {
        !targetAddrInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && PairQrUriParser.normalizeTrustCode(trustCodeInput).count >= 6
            && manualSpkiValid
            && !isRedeeming
    }

    public var body: some View {
        NavigationStack {
            Form {
                Section {
                    Picker("Pairing Method", selection: $activeTab) {
                        ForEach(PairingTab.allCases) { tab in
                            Text(tab.rawValue).tag(tab)
                        }
                    }
                    .pickerStyle(.segmented)
                }

                if activeTab == .qrUri {
                    qrUriSection
                } else {
                    manualCodeSection
                }

                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "xmark.octagon.fill")
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }

                if let record = pairedHostRecord {
                    Section("Pairing Succeeded") {
                        Label("Trusted \(record.name)", systemImage: "checkmark.seal.fill")
                            .foregroundStyle(.green)
                        Text(SpkiValidator.displayFormatted(record.spkiSha256))
                            .font(.system(.caption2, design: .monospaced))
                    }
                }
            }
            .navigationTitle("Pair LAN Host")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
            .onAppear {
                if let initialQrUri, !initialQrUri.isEmpty {
                    activeTab = .qrUri
                    qrUriInput = initialQrUri
                } else if let host = prefilledHost {
                    activeTab = .sixDigitCode
                    if let ip = host.resolvedAddress {
                        targetAddrInput = ip.contains(":") ? "[\(ip)]:\(host.lanCtrlPort)" : "\(ip):\(host.lanCtrlPort)"
                    }
                    if let spki = host.hostSpkiSha256 {
                        expectedSpkiInput = spki
                    }
                }
            }
        }
    }

    private var qrUriSection: some View {
        Group {
            Section {
                TextField("linkpulse://pair?v=1&id=...&host=...&port=48191&code=...&fp=spki-...", text: $qrUriInput, axis: .vertical)
                    .font(.system(.footnote, design: .monospaced))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .lineLimit(3...6)

                PasteButton(payloadType: String.self) { strings in
                    if let first = strings.first {
                        qrUriInput = first
                    }
                }
            } header: {
                Text("Host QR Payload")
            } footer: {
                Text("Scan the desktop host QR code with the iOS Camera app to open LinkPulse automatically, or paste the linkpulse://pair URI here. Full 64-hex SPKI pinning is strictly enforced.")
            }

            if let parsedQrResult {
                Section("SPKI Pre-Verification") {
                    switch parsedQrResult {
                    case .success(let parsed):
                        LabeledContent("Target", value: parsed.targetAddr)
                        LabeledContent("Trust Code", value: parsed.code)
                        VStack(alignment: .leading, spacing: 4) {
                            Label("Full 64-Hex SPKI Verified", systemImage: "lock.shield.fill")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.green)
                            Text(SpkiValidator.displayFormatted(parsed.hostSpkiSha256))
                                .font(.system(.caption2, design: .monospaced))
                        }

                        Button {
                            redeem(
                                targetAddr: parsed.targetAddr,
                                code: parsed.code,
                                expectedSpki: parsed.hostSpkiSha256
                            )
                        } label: {
                            HStack {
                                Spacer()
                                if isRedeeming {
                                    ProgressView()
                                } else {
                                    Text("Redeem & Pin Host")
                                        .font(.headline)
                                }
                                Spacer()
                            }
                        }
                        .disabled(isRedeeming)

                    case .failure(let error):
                        Label(error.localizedDescription, systemImage: "exclamationmark.shield.fill")
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
            }
        }
    }

    private var manualCodeSection: some View {
        Group {
            Section("Host Connection") {
                TextField("LAN Address (e.g. 192.168.1.20:48191)", text: $targetAddrInput)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()

                TextField("6-Digit Trust Code (e.g. 482910)", text: $trustCodeInput)
                    .keyboardType(.asciiCapableNumberPad)
                    .font(.system(.body, design: .monospaced))
            }

            Section {
                TextField("spki-<64 hex SHA-256 fingerprint>", text: $expectedSpkiInput, axis: .vertical)
                    .font(.system(.caption, design: .monospaced))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .lineLimit(2...4)

                HStack {
                    if expectedSpkiInput.isEmpty {
                        Label("Required before sending trust code", systemImage: "shield")
                            .foregroundStyle(.secondary)
                    } else if manualSpkiValid {
                        Label("Valid 64-hex SPKI SHA-256", systemImage: "lock.shield.fill")
                            .foregroundStyle(.green)
                    } else {
                        Label("Must be complete 64-hex SPKI fingerprint", systemImage: "exclamationmark.shield.fill")
                            .foregroundStyle(.red)
                    }
                    Spacer()
                    PasteButton(payloadType: String.self) { strings in
                        if let first = strings.first {
                            expectedSpkiInput = first
                        }
                    }
                }
                .font(.caption)
            } header: {
                Text("Mandatory Host SPKI Fingerprint")
            } footer: {
                Text("LinkPulse verifies the remote host's TLS 1.3 SPKI fingerprint before transmitting any trust code (zero TOFU / zero plaintext downgrade).")
            }

            Section {
                Button {
                    redeem(
                        targetAddr: targetAddrInput,
                        code: trustCodeInput,
                        expectedSpki: expectedSpkiInput
                    )
                } label: {
                    HStack {
                        Spacer()
                        if isRedeeming {
                            ProgressView()
                        } else {
                            Text("Verify SPKI & Pair")
                                .font(.headline)
                        }
                        Spacer()
                    }
                }
                .disabled(!canSubmitManual)
            }
        }
    }

    private func redeem(targetAddr: String, code: String, expectedSpki: String) {
        errorMessage = nil
        pairedHostRecord = nil
        isRedeeming = true

        do {
            let record = try store.redeemLanPair(
                targetAddr: targetAddr,
                code: code,
                expectedSpki: expectedSpki
            )
            pairedHostRecord = record
            isRedeeming = false
        } catch {
            errorMessage = error.localizedDescription
            isRedeeming = false
        }
    }
}
