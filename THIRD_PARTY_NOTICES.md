# Third-Party Notices and Open Source Licenses — 瞬连 LinkPulse

This document provides copyright notices, license terms, provenance, driver manifest disclosures,
and GNU GPL v3 Corresponding Source offers for **瞬连 LinkPulse** and all third-party / bundled
open-source components distributed in LinkPulse Windows and macOS installers (as well as FFI and
mobile client source trees governed by pre-distribution compliance review).

---

## 1. 瞬连 LinkPulse (Primary Application, Services & FFI)

- **Repository**: <https://github.com/fireworks-chen/linkpulse>
- **License**: GNU General Public License v3.0 or later (`GPL-3.0-or-later`), see bundled `LICENSE`.
- **Combined Distribution Notice**: Official LinkPulse all-in-one binary distributions bundle
  components licensed under `GPL-3.0-only` (the headless streaming engines derived from Apollo /
  Sunshine) and `GPL-3.0` (Windows-bundled FFmpeg 7.1.1 shared decoder libraries). Accordingly,
  each combined binary distribution as a whole is conveyed under the **GNU General Public License
  version 3 (`GPL-3.0`)**.
- **No Warranty**: Distributed WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE (GPL-3.0 §§15–16).

---

## 2. Bundled Headless Streaming Engines (GPL-3.0-only) & Corresponding Source Delivery

### 2.1 Windows Headless Streaming Engine (`linkpulse-engine.exe`)
- **Corresponding Source Repository**: <https://github.com/fireworks-chen/linkpulse-engine-win>
- **Upstream Projects**:
  - **Apollo** (<https://github.com/ClassicOldSong/Apollo>) — GNU General Public License v3.0 only (`GPL-3.0-only`)
  - **LizardByte / Sunshine** (<https://github.com/LizardByte/Sunshine>) — GNU General Public License v3.0 only (`GPL-3.0-only`)
- **Modifications**: De-shelled headless streaming engine adapted for LinkPulse Session 0 service
  supervision, loopback Bearer management API, and non-conflicting LinkPulse ports (`48184`/`48189`/`48191`/`48210`).

### 2.2 macOS Headless Streaming Engine (`linkpulse-mac-engine`)
- **Corresponding Source Repository**: <https://github.com/fireworks-chen/linkpulse-engine-mac>
- **Upstream Project**:
  - **LizardByte / Sunshine** (<https://github.com/LizardByte/Sunshine>) — GNU General Public License v3.0 only (`GPL-3.0-only`)
- **Modifications**: Apple Silicon (`arm64`, macOS 25+ / macOS 26 Tahoe) headless ScreenCaptureKit +
  VideoToolbox + Core Audio Process Tap host engine embedded inside `LinkPulse.app/Contents/MacOS/`.
  System audio capture uses native Core Audio Process Tap with **zero virtual audio drivers** and
  **zero microphone permission (`NSMicrophoneUsageDescription` is strictly forbidden)**.

### 2.3 Mandatory Corresponding Source Delivery, Provenance Contract & Written Offer (GNU GPL v3 §6)

LinkPulse maintains a machine-verifiable Corresponding Source contract in
[`docs/compliance/corresponding_source_manifest.json`](docs/compliance/corresponding_source_manifest.json)
and enforces a strict distinction between **in-repo verified sources** and **CI-bundled external
binary corresponding-source manifests**:

1. **In-Repo Verified Sources (Checked Directly Against This Repository)**:
   - **LinkPulse monorepo** (`GPL-3.0-or-later`): <https://github.com/fireworks-chen/linkpulse> —
     complete Rust/TypeScript source, `Cargo.lock`, `pnpm-lock.yaml`, NSIS/macOS packaging scripts,
     and CI workflow definitions are verified directly at the tagged commit SHA.
   - **`moonlight-common-c`** (`GPL-3.0-or-later`, vendored at `third_party/moonlight-common-c`):
     upstream base tree object SHA `5836567e1c5e3412bf6ded4ddd67658767b16172` with `1` minimal
     Windows clock-precision patch in `enet/win32.c` (replacing coarse 15.625 ms `GetTickCount()`
     with overflow-safe `QueryPerformanceCounter` in `enet_time_get()` / `enet_time_set()` /
     `enet_host_random_seed()` so Windows ENet RTT and RTO timers achieve true 1 ms resolution).
2. **CI-Bundled External Engines & Self-Built FFmpeg Corresponding-Source Manifests (Verified at Release Time)**:
   - External engine archives (`fireworks-chen/linkpulse-engine-win` derived from Apollo/Sunshine,
     `fireworks-chen/linkpulse-engine-mac` derived from Sunshine) are **not** stored as source trees
     inside this monorepo, and Windows FFmpeg 7.1.1 shared decoder libraries are **self-built
     directly in CI** from the SHA-256-verified official upstream `ffmpeg-7.1.1.tar.xz` source
     archive (eliminating unverified opaque third-party FFmpeg binaries).
   - Accordingly, this file does **not** claim static in-repo availability of external engine source
     trees; instead, every official GitHub Release workflow (`build-windows-allinone.yml` and
     `build-macos-allinone.yml`) MUST validate `docs/compliance/corresponding_source_manifest.json`,
     verify the external engine archive SHA-256 stamp (`engine-sha256-verified.stamp.json`), resolve
     and verify exact SHA-pinned corresponding-source artifacts — specifically `source_archive_url`
     (HTTP 200 reachability + computed `source_archive_sha256`), an exact declared **producer build
     recipe file** `recipe_file` selected exclusively from `producer_recipe_candidates` (immutable
     `/blob/<40-hex-commit-sha>/<file>` URL + `recipe_file_sha256`, with recipe content verified to
     contain the actual build/package commands for the distributed target binary; wildcard
     `.github/workflows/*.yml` matching, generic non-producer workflows such as `ci.yml`/`lint.yml`,
     bare directories, and unpinned `main`/`master` branch refs are strictly rejected), an exact
     patch-series SHA-256 manifest (`patch_series_sha256` + `patch-series-manifest-*.json` listing
     every patch file SHA-256 or an explicitly verified empty patch list), and on Windows the
     self-built FFmpeg producer recipe (`ffmpeg_producer_recipe_url` +
     `ffmpeg_producer_recipe_sha256`), mechanically verified `patches/ffmpeg/` patch declaration,
     bundled DLL SHA-256 digests, and binary-verified FFmpeg configure flags artifact
     (`ffmpeg_configure_flags_file` = `dist/ffmpeg-configure-flags.txt`, verifying `--enable-gpl`,
     `--enable-version3`, `--enable-shared`, and `--toolchain=msvc` directly from the compiled
     `ffmpeg.exe -buildconf` output and `FFMPEG-README.txt`) — and attach the resulting provenance
     and patch/recipe manifests to the GitHub Release before publication.
   - On Windows all-in-one builds (`build-windows-allinone.yml`), immediately after compiling the
     final NSIS installer (`makensis`) and before hashing or publishing, CI MUST extract the compiled
     `.exe` payload with `7z x`, run `scripts/verify-release.ps1 -StagingDir <extracted_dir> -StagingOnly`,
     and emit and attach `installer-payload-manifest.json` proving zero prohibited drivers
     (`ViGEmBus`, `VB-Cable`, `SteamStreaming*`, unexpected `.sys`/`.inf`/`.cat`) exist inside the
     final packaged binary.
   - GitHub Release creation and asset publishing are **hard-disabled** whenever either dev switch
     (`allow_missing_engine` or `allow_unverified_engine_sha`) is enabled — on both tag pushes and
     manual `workflow_dispatch` runs.
3. **Mandatory In-Package License, Notice & Manifest Bundling**: Every Windows installer, Windows
   host bundle, and macOS `.app`/`.dmg` bundle MUST include verbatim `LICENSE`,
   `THIRD_PARTY_NOTICES.md`, and `corresponding_source_manifest.json` (and on Windows all-in-one,
   `FFMPEG-LICENSE.txt`, `FFMPEG-README.txt`, and `CORRESPONDING-SOURCE-PROVENANCE.json`).
4. **Three-Year Written Offer (§6(b))**: For at least **three (3) years** from the date you
   received a LinkPulse binary distribution (and for as long as LinkPulse provides updates or
   support for that release), LinkPulse Contributors offer to provide any third party who possesses
   the object code with a complete machine-readable copy of the Corresponding Source for all
   GPL-covered software included in the distribution — either via network download at no charge or
   on a durable physical medium customarily used for software interchange for a charge no greater
   than the reasonable cost of physically performing source distribution. To exercise this offer,
   open an issue or source request at <https://github.com/fireworks-chen/linkpulse/issues> citing
   the installer version, commit SHA, and attached provenance artifact recorded in the release notes.

---

## 3. Moonlight Streaming Protocol Libraries (`moonlight-common-c`)

- **Component**: `moonlight-common-c` (vendored in `third_party/moonlight-common-c`)
- **Upstream Repository**: <https://github.com/moonlight-stream/moonlight-common-c>
- **License**: GNU General Public License v3.0 or later (`GPL-3.0-or-later`)
- **Pinned Upstream Base**: Git tree object SHA `5836567e1c5e3412bf6ded4ddd67658767b16172`.
- **Patch Hygiene**: `third_party/moonlight-common-c` carries `0` custom protocol/network patches
  and `1` targeted Win32 clock fix (`enet/win32.c`: `QueryPerformanceCounter` monotonic millisecond
  clock replacing coarse 15.625 ms `GetTickCount()`); all LinkPulse signaling, authentication,
  HTTP/2/TLS host-bus, and session orchestration live in Rust workspace crates.
- **Subcomponents included inside `moonlight-common-c`**:
  - **ENet** (custom Moonlight fork, `third_party/moonlight-common-c/enet`) — MIT License
  - **nanors** Reed-Solomon FEC (`third_party/moonlight-common-c/nanors`) — ISC / MIT License

---

## 4. FFmpeg 7.1.1 Shared Decoder Libraries (Windows Installer Only — Self-Built GPL-3.0)

The Windows all-in-one installer bundles shared libraries compiled directly by LinkPulse CI from the
official verified FFmpeg 7.1.1 source archive (`avcodec-61.dll`, `avutil-59.dll`,
`swresample-5.dll`, `swscale-8.dll`) to enable hardware D3D11VA H.264 / HEVC 8/10-bit / AV1 and
Opus decoding on clean Windows installations without relying on opaque third-party precompiled
binaries.

- **Version**: FFmpeg `7.1.1`
- **License**: **GNU General Public License v3.0 (`GPL-3.0`)** — compiled directly in CI with
  `--toolchain=msvc --enable-gpl --enable-version3 --enable-shared` and verbatim upstream
  `COPYING.GPLv3` packaged as `FFMPEG-LICENSE.txt` alongside the build-generated `FFMPEG-README.txt`.
- **Binary Producer Provenance (In-Repo Self-Built Workflow)**:
  - **Producer Mode**: `self_built_in_ci` (compiled directly from verified upstream source inside
    `.github/workflows/build-windows-allinone.yml` — zero opaque third-party FFmpeg binaries)
  - **Producer Recipe Path**: `.github/workflows/build-windows-allinone.yml`
  - **Pinned Producer Recipe URL (`ffmpeg_producer_recipe_url`)**:
    `https://github.com/fireworks-chen/linkpulse/blob/<release_commit_sha>/.github/workflows/build-windows-allinone.yml`
    (verified HTTP 200 and hashed into `ffmpeg_producer_recipe_sha256` at the exact release commit)
  - **Distributed DLL Integrity**: Every compiled DLL (`avcodec-61.dll`, `avutil-59.dll`,
    `swresample-5.dll`, `swscale-8.dll`) is SHA-256 hashed at build time and recorded in
    `bundled_dll_sha256s` inside `corresponding-source-provenance-windows.json` and
    `ffmpeg-configure-flags.txt`.
- **Corresponding Source Delivery Requirements (GPL-3.0 §6)**:
  - Official FFmpeg 7.1.1 source tarball (`source_archive_url`):
    <https://ffmpeg.org/releases/ffmpeg-7.1.1.tar.xz>
    - Pinned Source Archive SHA-256 (`source_archive_sha256`):
      `733984395e0dbbe5c046abda2dc49a5544e7e0e1e2366bba849222ae9e3a03b1`
  - Official FFmpeg Git repository (tag `n7.1.1`, commit `db69d06eeeab4f46da15030a80d539efb4503ca8`):
    <https://git.ffmpeg.org/ffmpeg.git>
  - Pinned upstream `configure` reference (`upstream_configure_url`):
    <https://github.com/FFmpeg/FFmpeg/blob/db69d06eeeab4f46da15030a80d539efb4503ca8/configure>
    - Pinned Upstream `configure` SHA-256 (`upstream_configure_sha256`):
      `e7c000ab52464fe5bf1e88b07ff2118875e79c056cd85ff0b877415f7d9deb54`
  - Mechanically verified patch series (`patch_source_directory`: `patches/ffmpeg`,
    `patch_series_sha256`): BEFORE invoking `./configure`, CI enumerates and SHA-256 hashes every
    `.patch`/`.diff` file in `patches/ffmpeg/` at the exact release commit SHA (verifying against
    `git ls-tree` and GitHub's git tree API so untracked or unverified patches fail closed), applies
    only those recorded patches (currently `0` patches -> canonical empty `patch_series_sha256`:
    `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`), and records the exact
    applied patch manifest into `patch-series-manifest-windows.json`.
  - Exact compiled-in configure flags artifact (`ffmpeg_configure_flags_file`):
    `ffmpeg-configure-flags.txt` (generated in CI directly from the freshly compiled
    `ffmpeg.exe -buildconf` binary output linked against the exact distributed DLLs and
    cross-verified against `FFMPEG-README.txt` for `--enable-gpl --enable-version3 --enable-shared --toolchain=msvc`,
    then attached to every Windows all-in-one GitHub Release).
  - CI release provenance gate (`docs/compliance/corresponding_source_manifest.json` &
    `build-windows-allinone.yml`): every published Windows all-in-one release verifies HTTP 200
    reachability and exact SHA-256 of `ffmpeg-7.1.1.tar.xz`, the pinned upstream `configure` script,
    and the pinned producer recipe `.github/workflows/build-windows-allinone.yml` at `${{ github.sha }}`,
    mechanically verifies the applied `patches/ffmpeg/` series, extracts and verifies the compiled-in
    configure flags and DLL SHA-256 digests, and attaches `corresponding-source-provenance-windows.json`,
    `patch-series-manifest-windows.json`, and `ffmpeg-configure-flags.txt` to the GitHub Release.
  - Because LinkPulse builds and redistributes these `GPL-3.0` FFmpeg binaries in its Windows
    installer, the FFmpeg 7.1.1 Corresponding Source and exact producer build recipe are also covered
    by LinkPulse's Section 2.3 three-year Written Offer alongside the pinned upstream archives above.
- **Compliance Notice**: LinkPulse dynamically loads these FFmpeg shared libraries at runtime and
  distributes the verbatim `COPYING.GPLv3` (`FFMPEG-LICENSE.txt`) and build-generated
  `FFMPEG-README.txt` alongside the DLLs.

---

## 5. Driver Manifest Audit: Optional Windows SudoVDA & Prohibited Third-Party Drivers

### 5.1 SudoVDA Virtual Display Driver & `nefconc.exe` (Windows Installer Only — Optional)
- **Platform Scope & Default State**: **Windows-only optional component (`Section /o` in
  `scripts/windows/installer.nsi`, unchecked by default)**. SudoVDA is NEVER bundled on macOS, iOS,
  or Android. Users who leave SudoVDA unchecked continue using physical displays normally.
- **SudoVDA Virtual Display Driver** (`SudoVDA.inf`, `SudoVDA.dll`, `sudovda.cat`, `sudovda.cer`)
  - **Upstream**: [ClassicOldSong/SudoVDA](https://github.com/ClassicOldSong/SudoVDA) / Apollo Virtual Display Driver
  - **License**: MIT License (and upstream virtual display driver attributions)
  - **Signing & Trust Disclosure (非微软签名 / Self-Signed)**: SudoVDA is signed by the upstream
    open-source SudoMaker **self-signed code-signing certificate (`CN=sudovda@su.mk`)** — it is
    **NOT Microsoft-signed (非微软签名) and NOT WHQL-certified**. It loads on Windows 11 with
    Secure Boot enabled (without Test Signing mode) because it is a user-mode UMDF 2.25
    (`IddCx0102`) display driver whose inbox kernel reflector (`WUDFRd.sys`) is Microsoft-signed.
  - **Integrity & Clean Uninstall**: The upstream SudoVDA files are bundled byte-for-byte unmodified
    to preserve their `CN=sudovda@su.mk` signature integrity. When (and only when) a user explicitly
    checks the optional `SEC_SUDOVDA` installer component, `LinkPulseService` verifies the
    `CN=sudovda@su.mk` certificate fingerprint before importing/registering the driver, and
    `Uninstall.exe` invokes `--cleanup-sudovda-cert` to remove imported certificates on uninstall.
- **nefconc (`nefconc.exe`)**
  - **Upstream**: [nefarius/nefcon](https://github.com/nefarius/nefcon)
  - **License**: BSD-3-Clause License

### 5.2 Strictly Prohibited Third-Party & Proprietary Drivers
LinkPulse **strictly prohibits bundling, downloading, silently installing, or embedding packaging
logic** for any of the following drivers across all platforms:
- **`ViGEmBus`** (virtual gamepad kernel driver) — **PROHIBITED**
- **`VB-Cable` / `VBCABLE`** (proprietary virtual audio cable driver) — **PROHIBITED**
- **Steam proprietary audio drivers** (`Steam Streaming Speakers`, `Steam Streaming Microphone`, or
  any Valve proprietary audio driver) — **PROHIBITED**
- Any other closed-source/proprietary kernel driver or virtual audio driver — **PROHIBITED**

---

## 6. Mobile / FFI Pre-Distribution GPLv3 Compliance Gate

LinkPulse includes a frozen Rust C-ABI FFI crate (`crates/linkpulse-ffi`, header
`crates/linkpulse-ffi/include/linkpulse_ffi.h`) and native mobile controller projects (`apps/ios`,
`apps/android`).

- **Mandatory Pre-Distribution Review**: See [`docs/compliance/ios_gplv3_review.md`](docs/compliance/ios_gplv3_review.md)
  (`PRE_DISTRIBUTION_REVIEW_REQUIRED`).
- **Combined Work Reality**: Linking `linkpulse-core` / `moonlight-common-c` (`GPL-3.0-or-later`)
  into a mobile application across a C-ABI or JNI FFI boundary creates a single Combined Work under
  GPLv3; an FFI layer does **not** exempt the application from GPLv3 §6/§7 obligations or resolve
  Apple App Store FairPlay DRM / further-restriction conflicts.
- **Distribution Hold**: **No binary distribution to any public app store or external channel**
  (including Apple App Store, TestFlight, AltStore/sideloaded IPA, Apple Enterprise/Ad-Hoc, Google
  Play, or GitHub Releases APK) is permitted until channel-by-channel compliance review and written
  sign-off is completed in accordance with `docs/compliance/ios_gplv3_review.md`.

---

## 7. Core Rust Open-Source Components (Wave 0–Wave 2 Audit)

All direct Rust dependencies used across the LinkPulse workspace (`Cargo.toml` / `Cargo.lock`) are
**permissive open-source licenses compatible with GNU GPL-3.0**. Transitive dependencies locked in
`Cargo.lock` have also been audited and consist exclusively of GPL-3.0-compatible permissive
licenses (MIT, Apache-2.0, ISC, BSD-2/3-Clause, Zlib, BSL-1.0, CDLA-Permissive-2.0, Unicode-3.0,
Unlicense, CC0-1.0, 0BSD) plus five transitive Tauri/CSS crates under `MPL-2.0` (compatible with
GPL-3.0 under MPL-2.0 §3.3), with zero GPL-2.0-only or proprietary dependencies.

### 7.1 TLS, Certificates, HTTP/2 Transport, Signaling & Host-Bus Crates (Wave 0–Wave 2)

| Component | SPDX License | Upstream |
| --- | --- | --- |
| `rustls` | `Apache-2.0 OR ISC OR MIT` | <https://github.com/rustls/rustls> |
| `tokio-rustls` | `MIT OR Apache-2.0` | <https://github.com/rustls/tokio-rustls> |
| `rustls-pemfile` | `Apache-2.0 OR ISC OR MIT` | <https://github.com/rustls/pemfile> |
| `rcgen` | `MIT OR Apache-2.0` | <https://github.com/rustls/rcgen> |
| `webpki-roots` | `CDLA-Permissive-2.0` | <https://github.com/rustls/webpki-roots> |
| `hyper` | `MIT` | <https://github.com/hyperium/hyper> |
| `hyper-util` | `MIT` | <https://github.com/hyperium/hyper-util> |
| `h2` | `MIT` | <https://github.com/hyperium/h2> |
| `http` | `MIT OR Apache-2.0` | <https://github.com/hyperium/http> |
| `http-body-util` | `MIT` | <https://github.com/hyperium/http-body> |
| `tokio-tungstenite` | `MIT` | <https://github.com/snapview/tokio-tungstenite> |

### 7.2 Host Tools & System Integration Crates (Wave 0–Wave 2)

| Component | SPDX License | Upstream |
| --- | --- | --- |
| `portable-pty` | `MIT` | <https://github.com/wez/wezterm> |
| `arboard` | `MIT OR Apache-2.0` | <https://github.com/1Password/arboard> |
| `windows`, `windows-core` | `MIT OR Apache-2.0` | <https://github.com/microsoft/windows-rs> |
| `windows-service` | `MIT OR Apache-2.0` | <https://github.com/mullvad/windows-service-rs> |
| `window-vibrancy` | `Apache-2.0 OR MIT` | <https://github.com/tauri-apps/tauri-plugin-vibrancy> |
| `mdns-sd` | `Apache-2.0 OR MIT` | <https://github.com/keepsimple1/mdns-sd> |
| `if-addrs` | `MIT OR BSD-3-Clause` | <https://github.com/messense/if-addrs> |
| `hostname` | `MIT` | <https://github.com/djc/hostname> |
| `mac_address` | `MIT OR Apache-2.0` | <https://github.com/repnop/mac_address> |

### 7.3 Desktop Runtime, Networking, Crypto, Storage & Core Utilities

| Component | SPDX License | Upstream |
| --- | --- | --- |
| Tauri (`tauri`, `tauri-build`, `tauri-plugin-single-instance`) | `Apache-2.0 OR MIT` | <https://github.com/tauri-apps/tauri> |
| Tokio (`tokio`) | `MIT` | <https://github.com/tokio-rs/tokio> |
| Axum & Tower HTTP (`axum`, `tower-http`) | `MIT` | <https://github.com/tokio-rs/axum> |
| Reqwest (`reqwest`) | `MIT OR Apache-2.0` | <https://github.com/seanmonstar/reqwest> |
| Ring (`ring`) | `Apache-2.0 AND ISC` | <https://github.com/briansmith/ring> |
| OpenSSL bindings (`openssl`, `openssl-sys`, vendored OpenSSL 3) | `Apache-2.0` / `MIT` | <https://github.com/rust-openssl/rust-openssl> / <https://github.com/openssl/openssl> |
| Cryptography & Auth (`argon2`, `sha2`) | `MIT OR Apache-2.0` | <https://github.com/RustCrypto> |
| JWT (`jsonwebtoken`) | `MIT` | <https://github.com/Keats/jsonwebtoken> |
| Rusqlite & bundled SQLite (`rusqlite`, `libsqlite3-sys`) | `MIT` / Public Domain | <https://github.com/rusqlite/rusqlite> |
| Mousiki pure-Rust Opus decoder (`mousiki`) | `MIT` | <https://github.com/cijiugechu/mousiki> |
| Serialization (`serde`, `serde_json`) | `MIT OR Apache-2.0` | <https://github.com/serde-rs/serde> |
| Async & Byte Buffers (`bytes`, `base64`, `futures-util`, `async-trait`) | `MIT` / `MIT OR Apache-2.0` | <https://crates.io> |
| Diagnostics & Build (`chrono`, `uuid`, `thiserror`, `tracing`, `tracing-subscriber`, `cc`) | `MIT` / `MIT OR Apache-2.0` | <https://crates.io> |

---

## 8. Core JavaScript / TypeScript Frontend & Test Components (Wave 0–Wave 2 Audit)

The LinkPulse desktop user interface (`apps/desktop`) depends exclusively on permissive open-source
frontend runtime and test packages (complete dependency graph recorded in `pnpm-lock.yaml`), all
compatible with `GPL-3.0`:

| Component | SPDX License | Upstream |
| --- | --- | --- |
| React & React DOM (`react`, `react-dom`) | `MIT` | <https://github.com/facebook/react> |
| Tauri JS API & CLI (`@tauri-apps/api`, `@tauri-apps/cli`) | `Apache-2.0 OR MIT` | <https://github.com/tauri-apps/tauri> |
| Darwin UI (`@pikoloo/darwin-ui`) | `MIT` | <https://github.com/surajmandalcell/darwin-ui> |
| Lucide Icons (`lucide-react`) | `ISC` | <https://github.com/lucide-icons/lucide> |
| Motion (`motion`) | `MIT` | <https://github.com/motiondivision/motion> |
| Material Symbols (`material-symbols`) | `Apache-2.0` | <https://github.com/marella/material-symbols> |
| `uqr` | `MIT` | <https://github.com/unjs/uqr> |
| Vitest (`vitest`, dev/test runner) | `MIT` | <https://github.com/vitest-dev/vitest> |
| Vite (`vite`), Tailwind CSS (`tailwindcss`, `@tailwindcss/forms`), PostCSS (`postcss`, `autoprefixer`) | `MIT` | Respective upstream projects |
| TypeScript (`typescript`) | `Apache-2.0` | <https://github.com/microsoft/TypeScript> |
