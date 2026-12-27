# LinkPulse iOS / iPadOS Client (Pure Controller)

> **Compliance Gate (`PRE_DISTRIBUTION_REVIEW_REQUIRED`)**:
> Before publishing or distributing any binary build of this iOS client to **any external store or channel** (Apple App Store, TestFlight, AltStore/sideloaded IPA, or Enterprise distribution), you **MUST** review and obtain explicit legal/licensing sign-off under [`docs/compliance/ios_gplv3_review.md`](../../docs/compliance/ios_gplv3_review.md). Do not bypass or assume FFI wrappers exempt the combined application from GPLv3 obligations.

---

## 1. Role & Scope

- **Role**: Strictly **Controller-Only** (`support_level: "controller_only_fallback"`). This iOS/iPadOS project **never** binds remote host ports, advertises mDNS host presence, or bundles any desktop capture engine or virtual display driver.
- **Native Stack**: SwiftUI (iOS 16+) + `VideoToolbox` (`VTDecompressionSession` zero-copy `CVPixelBuffer`) + `Metal` (`MTKView` + `CVMetalTextureCache` NV12/P010 shaders + `MTLDrawable.addPresentedHandler`) + `AudioToolbox` (playback-only Opus with `AudioQueueFreeBufferPool` callback-driven ownership) + `Network.framework` (`NWBrowser` / `NWPathMonitor`) + `UIDocumentPickerViewController` + frozen C-ABI `crates/linkpulse-ffi/include/linkpulse_ffi.h`.
- **SPKI Pinning Contract (`host_spki_sha256`)**: Session activation and SPKI-pinned reconnection decode the canonical `host_spki_sha256` field emitted by Rust and fail closed whenever it is missing, empty, malformed, or mismatched with the pinned host trust anchor.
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
├── project.yml                                     # XcodeGen app target spec (`LinkPulseiOS` -> links LinkPulse + LinkPulseFFI.xcframework)
├── Package.swift                                   # SwiftPM manifest (conditional .binaryTarget for Frameworks/LinkPulseFFI.xcframework)
├── App/
│   └── LinkPulseAppMain.swift                      # Concrete @main SwiftUI iOS application entry point for LinkPulseiOS target
├── CLinkPulseFFI/
│   └── module.modulemap                            # Source-only fallback exposing crates/linkpulse-ffi/include/linkpulse_ffi.h
├── LinkPulse/
│   └── Info.plist                                  # Local network, _linkpulse._udp Bonjour, orientations, URL scheme
├── Scripts/
│   └── build_rust_ios.sh                           # macOS script building Frameworks/LinkPulseFFI.xcframework from crates/linkpulse-ffi
├── Sources/
│   ├── LinkPulseCore/
│   │   ├── LinkPulseModels.swift                   # Protocol DTOs (`host_spki_sha256`), 64-hex SPKI validator, QR URI parser, seq dedup
│   │   ├── LinkPulseBridge.swift                   # 1:1 Swift wrapper over all 21 lp_ffi_* symbols (UAF-safe Unmanaged)
│   │   ├── LocalNetworkDiscovery.swift             # NWBrowser browsing _linkpulse._udp.local. (controller-only filter)
│   │   └── AppLifecycleRecovery.swift              # NWPathMonitor + scenePhase SPKI-pinned reconnect coordinator
│   ├── LinkPulseStreaming/
│   │   ├── VideoToolboxDecoder.swift               # Annex-B H.264/HEVC -> AVCC/HVCC + VTDecompressionSession + IDR recovery
│   │   ├── MetalRendererView.swift                 # MTKView zero-copy CVMetalTextureCache NV12/P010 + actual presented callback
│   │   ├── AudioToolboxOpusPlayer.swift            # Playback-only Opus AudioToolbox consumer with AudioQueueOutputCallback free-buffer pool
│   │   └── TouchInputController.swift              # Multi-touch normalized mapping, absolute mouse, landscape shortcut bar
│   └── LinkPulseApp/
│       ├── LinkPulseApp.swift                      # Public `LinkPulseRootView` root SwiftUI scene content
│       ├── LinkPulseControllerStore.swift          # @MainActor state coordinator, fail-closed SPKI check & media pipeline wiring
│       ├── DeviceListView.swift                    # Native NavigationSplitView trusted & LAN-discovered hosts
│       ├── DeviceDetailView.swift                  # Host SPKI details, quality/view-only/tools config, trust revocation
│       ├── LanPairingView.swift                    # QR URI / 6-digit trust code pairing with mandatory 64-hex SPKI check
│       ├── RemoteSessionView.swift                 # Full-screen streaming canvas, first-frame overlay & floating control bar
│       ├── DocumentTransferPicker.swift            # UIDocumentPickerViewController staging -> lp_ffi_file_transfer_enqueue_json
│       ├── ClipboardSyncSheet.swift                # System PasteButton clipboard push (<= 1 MiB) & remote clipboard viewer
│       └── RemoteTerminalView.swift                # Lightweight PTY terminal bound to lp_ffi_terminal_*
└── Tests/
    └── LinkPulseCoreTests/
        └── LinkPulseCoreTests.swift                # XCTest coverage for SPKI, host_spki_sha256, AudioQueue pool, QR URI, Annex-B, recovery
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

## 4. Reproducible macOS Xcode Build & Verification Commands

Xcode compilation and iOS simulator/device builds **MUST** be executed on a macOS host with Xcode 15+, Rust iOS targets (`aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios`), and `xcodegen` (`brew install xcodegen`):

```bash
# 1. Build Rust static libraries for iOS device & simulators (or run ./apps/ios/Scripts/build_rust_ios.sh)
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
cargo build --locked -p linkpulse-ffi --target aarch64-apple-ios --release
cargo build --locked -p linkpulse-ffi --target aarch64-apple-ios-sim --release
cargo build --locked -p linkpulse-ffi --target x86_64-apple-ios --release

# 2. Package Frameworks/LinkPulseFFI.xcframework with frozen C header + modulemap
./apps/ios/Scripts/build_rust_ios.sh
# Equivalent direct xcodebuild command (after lipo on simulator libs and staging module.modulemap):
# xcodebuild -create-xcframework \
#   -library target/aarch64-apple-ios/release/liblinkpulse_ffi.a -headers target/ios-ffi-headers \
#   -library target/ios-sim-universal/release/liblinkpulse_ffi.a -headers target/ios-ffi-headers \
#   -output apps/ios/Frameworks/LinkPulseFFI.xcframework

# 3. Generate LinkPulseiOS.xcodeproj from apps/ios/project.yml and build the runnable iOS app target
cd apps/ios
xcodegen generate
xcodebuild -project LinkPulseiOS.xcodeproj \
  -scheme LinkPulseiOS \
  -destination 'generic/platform=iOS' \
  build CODE_SIGNING_ALLOWED=NO

# 4. Run LinkPulseCoreTests on an iOS Simulator
xcodebuild -scheme LinkPulse -destination 'platform=iOS Simulator,name=iPhone 16' test
```

---

## 5. Honest Verification Scope Disclosure (Windows Host)

- **Completed in this Windows development environment**:
  - Concrete runnable iOS app specification (`apps/ios/project.yml` + `App/LinkPulseAppMain.swift`), conditional `.binaryTarget` XCFramework wiring in `Package.swift`, fail-closed `host_spki_sha256` verification, callback-owned `AudioQueueFreeBufferPool` fix, and full native SwiftUI/`VideoToolbox`/`Metal`/`Network.framework` source implementation.
  - Automated Rust C-ABI integration suite (`cargo test -p linkpulse-ffi --locked`) proving real TLS 1.3 + HTTP/2 `:48191` session negotiation, SPKI pinning, persistent controller identity, and real host tool roundtrips.
- **NOT executed in this Windows environment (MUST run on macOS Runner & physical iOS device)**:
  - `cargo build --target aarch64-apple-ios` / `xcodebuild -create-xcframework` / `xcodegen generate` / `xcodebuild -project LinkPulseiOS.xcodeproj -scheme LinkPulseiOS ...` compilation (Xcode and the Apple iOS SDK only exist on macOS).
  - XCTest execution of `LinkPulseCoreTests` on iOS Simulator.
  - Physical iPhone/iPad end-to-end validation for VideoToolbox hardware decode, Metal zero-copy presentation latency, AudioToolbox playback under load, multi-touch input, Files app transfer, and Wi-Fi/5G handover recovery.
  - Pre-distribution GPLv3 legal review and sign-off required by [`docs/compliance/ios_gplv3_review.md`](../../docs/compliance/ios_gplv3_review.md).
