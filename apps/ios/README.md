# LinkPulse iOS / iPadOS Client (Pure Controller)

> **Compliance Gate (`PRE_DISTRIBUTION_REVIEW_REQUIRED`)**:
> Before publishing or distributing any binary build of this iOS client to **any external store or channel** (Apple App Store, TestFlight, AltStore/sideloaded IPA, or Enterprise distribution), you **MUST** review and obtain explicit legal/licensing sign-off under [`docs/compliance/ios_gplv3_review.md`](../../docs/compliance/ios_gplv3_review.md). Do not bypass or assume FFI wrappers exempt the combined application from GPLv3 obligations.

---

## 1. Role & Scope

- **Role**: Strictly **Controller-Only** (`support_level: "controller_only_fallback"`). This iOS/iPadOS project **never** binds remote host ports, advertises mDNS host presence, or bundles any desktop capture engine or virtual display driver.
- **Native Stack**: SwiftUI (iOS 16+) + `VideoToolbox` (`VTDecompressionSession` zero-copy `CVPixelBuffer`) + `Metal` (`MTKView` + `CVMetalTextureCache` NV12/P010 shaders + `MTLDrawable.addPresentedHandler`) + `AudioToolbox` (playback-only Opus) + `Network.framework` (`NWBrowser` / `NWPathMonitor`) + `UIDocumentPickerViewController` + frozen C-ABI `crates/linkpulse-ffi/include/linkpulse_ffi.h`.
- **Privacy & Permissions (`LinkPulse/Info.plist`)**:
  - `NSLocalNetworkUsageDescription` + `NSBonjourServices` (`_linkpulse._udp`) for LAN desktop discovery.
  - `UISupportedInterfaceOrientations` supporting portrait and landscape streaming.
  - `linkpulse://` URL scheme (`CFBundleURLTypes`) for system Camera QR handoff (`linkpulse://pair?...`).
  - **Zero** microphone recording or unrelated privacy usage keys are declared.
  - Clipboard reading uses iOS 16+ system `PasteButton` to respect iOS pasteboard privacy prompts without unsolicited background reads.

---

## 2. Project Layout

```text
apps/ios/
├── Package.swift                                   # SwiftPM manifest (CLinkPulseFFI -> ../../crates/linkpulse-ffi/include)
├── CLinkPulseFFI/
│   └── module.modulemap                            # Exposes crates/linkpulse-ffi/include/linkpulse_ffi.h to Swift
├── LinkPulse/
│   └── Info.plist                                  # Local network, _linkpulse._udp Bonjour, orientations, URL scheme
├── Scripts/
│   └── build_rust_ios.sh                           # macOS script building LinkPulseFFI.xcframework from crates/linkpulse-ffi
├── Sources/
│   ├── LinkPulseCore/
│   │   ├── LinkPulseModels.swift                   # Protocol DTOs, strict 64-hex SPKI validator, QR URI parser, seq dedup
│   │   ├── LinkPulseBridge.swift                   # 1:1 Swift wrapper over all 21 lp_ffi_* symbols (UAF-safe Unmanaged)
│   │   ├── LocalNetworkDiscovery.swift             # NWBrowser browsing _linkpulse._udp.local. (controller-only filter)
│   │   └── AppLifecycleRecovery.swift              # NWPathMonitor + scenePhase SPKI-pinned reconnect coordinator
│   ├── LinkPulseStreaming/
│   │   ├── VideoToolboxDecoder.swift               # Annex-B H.264/HEVC -> AVCC/HVCC + VTDecompressionSession + IDR recovery
│   │   ├── MetalRendererView.swift                 # MTKView zero-copy CVMetalTextureCache NV12/P010 + actual presented callback
│   │   ├── AudioToolboxOpusPlayer.swift            # Playback-only low-latency Opus AudioToolbox consumer
│   │   └── TouchInputController.swift              # Multi-touch normalized mapping, absolute mouse, landscape shortcut bar
│   └── LinkPulseApp/
│       ├── LinkPulseApp.swift                      # @main SwiftUI app entry, scenePhase & linkpulse://pair deep-link handler
│       ├── LinkPulseControllerStore.swift          # @MainActor state coordinator & media pipeline wiring
│       ├── DeviceListView.swift                    # Native NavigationSplitView trusted & LAN-discovered hosts
│       ├── DeviceDetailView.swift                  # Host SPKI details, quality/view-only/tools config, trust revocation
│       ├── LanPairingView.swift                    # QR URI / 6-digit trust code pairing with mandatory 64-hex SPKI check
│       ├── RemoteSessionView.swift                 # Full-screen streaming canvas, first-frame overlay & floating control bar
│       ├── DocumentTransferPicker.swift            # UIDocumentPickerViewController staging -> lp_ffi_file_transfer_enqueue_json
│       ├── ClipboardSyncSheet.swift                # System PasteButton clipboard push (<= 1 MiB) & remote clipboard viewer
│       └── RemoteTerminalView.swift                # Lightweight PTY terminal bound to lp_ffi_terminal_*
└── Tests/
    └── LinkPulseCoreTests/
        └── LinkPulseCoreTests.swift                # XCTest coverage for SPKI, QR URI, Annex-B, coordinates, recovery
```

---

## 3. Frozen C-ABI Binding Coverage

`Sources/LinkPulseCore/LinkPulseBridge.swift` binds **100%** of the 21 `lp_ffi_*` functions exported by `crates/linkpulse-ffi/include/linkpulse_ffi.h`:

- **ABI & Memory**: `lp_ffi_abi_version`, `lp_ffi_free_string` (called in `defer` on every returned JSON pointer), `lp_ffi_client_create`, `lp_ffi_client_destroy`, `lp_ffi_set_callbacks` (backed by a retained weak-owner `CallbackContext` unregistered and destroyed before release to prevent UAF).
- **Discovery, Auth & Pairing**: `lp_ffi_list_devices_json`, `lp_ffi_get_auth_state_json`, `lp_ffi_get_capabilities_json`, `lp_ffi_redeem_lan_pair_json` (enforcing full 64-hex SPKI before calling C-ABI), `lp_ffi_revoke_host`.
- **Session Control**: `lp_ffi_start_session_json`, `lp_ffi_stop_session`.
- **Hot-Path Input**: `lp_ffi_send_touch`, `lp_ffi_send_mouse_abs`, `lp_ffi_send_key`.
- **Host Tools**: `lp_ffi_clipboard_sync_text`, `lp_ffi_file_transfer_enqueue_json`, `lp_ffi_terminal_open_json`, `lp_ffi_terminal_write_b64`, `lp_ffi_terminal_resize`, `lp_ffi_terminal_close`.

---

## 4. macOS Native Build & Verification Commands

On a macOS host with Xcode 15+ and Rust iOS targets (`aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios`):

```bash
# 1. Build Rust static libraries & package LinkPulseFFI.xcframework
./apps/ios/Scripts/build_rust_ios.sh

# 2. Verify native iOS compilation via xcodebuild (mandatory macOS native gate)
cd apps/ios
xcodebuild -scheme LinkPulse -destination 'generic/platform=iOS' build CODE_SIGNING_ALLOWED=NO
```

---

## 5. Honest Verification Scope Disclosure (Windows Host)

- **Completed in this Windows development environment**:
  - Full native SwiftUI, `VideoToolbox`, `Metal`, `Network.framework`, `UIDocumentPickerViewController`, and `CLinkPulseFFI` source architecture.
  - Automated static verification confirming 100% 1:1 symbol alignment between every `lp_ffi_*` call in `apps/ios/` and the frozen header `crates/linkpulse-ffi/include/linkpulse_ffi.h`, zero microphone/unrelated permissions in `Info.plist`, and zero host-role or Windows driver references.
- **NOT executed in this Windows environment (pending macOS Runner & physical iOS device gates)**:
  - Native `xcodebuild -scheme LinkPulse -destination 'generic/platform=iOS' build CODE_SIGNING_ALLOWED=NO` compilation.
  - Physical iPhone/iPad end-to-end tests for VideoToolbox hardware decode, Metal zero-copy presentation latency, multi-touch input, Files app transfer, and Wi-Fi/5G handover recovery.
  - Pre-distribution GPLv3 legal review and sign-off required by [`docs/compliance/ios_gplv3_review.md`](../../docs/compliance/ios_gplv3_review.md).
