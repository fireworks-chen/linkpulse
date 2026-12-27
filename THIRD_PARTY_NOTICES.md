# Third-Party Notices and Open Source Licenses — 瞬连 LinkPulse

This document provides copyright notices, license terms, provenance, and GNU GPL v3
Corresponding Source offers for **瞬连 LinkPulse** and all third-party / bundled open-source
components distributed in LinkPulse Windows and macOS installers.

---

## 1. 瞬连 LinkPulse (Primary Application & Services)

- **Repository**: <https://github.com/fireworks-chen/linkpulse>
- **License**: GNU General Public License v3.0 or later (`GPL-3.0-or-later`), see bundled `LICENSE`.
- **Combined Distribution Notice**: Official LinkPulse all-in-one binary distributions bundle
  components licensed under `GPL-3.0-only` (such as the headless streaming engines derived from
  Apollo / Sunshine) and `GPLv3` (FFmpeg 7.1.1 shared decoder libraries). Accordingly, the combined
  binary distribution as a whole is conveyed under the **GNU General Public License version 3
  (GPL-3.0)**.
- **No Warranty**: Distributed WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE (GPL-3.0 §§15–16).

---

## 2. Bundled Headless Streaming Engines (GPL-3.0-only)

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
- **Modifications**: Apple Silicon (`arm64`, macOS 25+) headless ScreenCaptureKit + VideoToolbox +
  Core Audio Process Tap host engine embedded inside `LinkPulse.app/Contents/MacOS/`.

### 2.3 Written Offer for Corresponding Source (GNU GPL v3 §6)

In accordance with **GNU General Public License Version 3, Section 6(b) and Section 6(d)**:

1. **Free Network Download (§6(d))**: Complete machine-readable Corresponding Source for LinkPulse
   and its bundled GPL-covered streaming engines — matching every released commit and version tag,
   including build scripts and packaging definitions — is publicly available free of charge at:
   - LinkPulse monorepo: <https://github.com/fireworks-chen/linkpulse>
   - Windows engine source: <https://github.com/fireworks-chen/linkpulse-engine-win>
   - macOS engine source: <https://github.com/fireworks-chen/linkpulse-engine-mac>
2. **Three-Year Written Offer (§6(b))**: For at least **three (3) years** from the date you
   received a LinkPulse binary distribution (and for as long as LinkPulse provides updates or
   support for that release), LinkPulse Contributors offer to provide any third party who possesses
   the object code with a complete machine-readable copy of the Corresponding Source for all
   GPL-covered software included in the distribution — either via network download at no charge or
   on a durable physical medium customarily used for software interchange for a charge no greater
   than the reasonable cost of physically performing source distribution. To exercise this offer,
   open an issue or source request at <https://github.com/fireworks-chen/linkpulse/issues> citing
   the installer version and commit SHA shown in the release notes.

---

## 3. Moonlight Streaming Protocol Libraries (`moonlight-common-c`)

- **Component**: `moonlight-common-c` (bundled in `third_party/moonlight-common-c`)
- **Upstream Repository**: <https://github.com/moonlight-stream/moonlight-common-c>
- **License**: GNU General Public License v3.0 or later (`GPL-3.0-or-later`)
- **Subcomponents included inside `moonlight-common-c`**:
  - **ENet** (custom Moonlight fork, `third_party/moonlight-common-c/enet`) — MIT License
  - **nanors** Reed-Solomon FEC (`third_party/moonlight-common-c/nanors`) — ISC / MIT License

---

## 4. FFmpeg 7.1.1 Shared Decoder Libraries (Windows Installer Only)

The Windows all-in-one installer bundles unmodified precompiled shared libraries from FFmpeg 7.1.1
(`avcodec-61.dll`, `avutil-59.dll`, `swresample-5.dll`, `swscale-8.dll`) to enable hardware
D3D11VA HEVC 8/10-bit and AV1 decoding on clean Windows installations.

- **Version**: FFmpeg `7.1.1`
- **License**: **GNU General Public License v3.0 (`GPL-3.0`)** — compiled with
  `--enable-gpl --enable-version3` (and accompanying third-party codec licenses documented in the
  bundled `FFMPEG-README.txt` and `FFMPEG-LICENSE.txt`).
- **Binary Provenance & Pinned Integrity Checksum**:
  - Upstream build: GyanD `codexffmpeg` release `7.1.1`
    (<https://github.com/GyanD/codexffmpeg/releases/tag/7.1.1>)
  - Archive: `ffmpeg-7.1.1-full_build-shared.zip`
  - Pinned SHA-256: `9F28727E8B472A04C1D2E520AAA425DCA82721B995139B35710091130EA6E699`
- **Corresponding Source Acquisition**:
  - Official FFmpeg 7.1.1 source tarball: <https://ffmpeg.org/releases/ffmpeg-7.1.1.tar.xz>
  - Official FFmpeg Git repository (tag `n7.1.1`): <https://git.ffmpeg.org/ffmpeg.git>
  - GyanD build configuration, patches, and library source references:
    <https://github.com/GyanD/codexffmpeg> and the bundled `FFMPEG-README.txt` /
    `FFMPEG-LICENSE.txt` installed in the LinkPulse application directory.
- **Compliance Notice**: LinkPulse dynamically loads these FFmpeg shared libraries at runtime and
  distributes the verbatim `FFMPEG-LICENSE.txt` and `FFMPEG-README.txt` from the upstream GyanD
  archive alongside the DLLs.

---

## 5. SudoVDA Virtual Display Driver & `nefconc.exe` (Windows Installer Only)

- **SudoVDA Virtual Display Driver** (`SudoVDA.inf`, `SudoVDA.dll`, `sudovda.cat`)
  - **Upstream**: [ClassicOldSong/SudoVDA](https://github.com/ClassicOldSong/SudoVDA) / Apollo Virtual Display Driver
  - **License**: MIT License (and upstream virtual display driver attributions)
  - **Integrity**: Bundled byte-for-byte unmodified to preserve its Authenticode / WHQL signature.
- **nefconc (`nefconc.exe`)**
  - **Upstream**: [nefarius/nefcon](https://github.com/nefarius/nefcon)
  - **License**: BSD-3-Clause License

---

## 6. Core Rust Open-Source Components

LinkPulse desktop, host service, native player, and signaling server crates depend on open-source
Rust packages (complete dependency graph recorded in `Cargo.lock`), including:

| Component | License | Upstream |
| --- | --- | --- |
| Tauri (`tauri`, `tauri-build`, `tauri-plugin-single-instance`) | MIT OR Apache-2.0 | <https://github.com/tauri-apps/tauri> |
| Tokio (`tokio`) | MIT | <https://github.com/tokio-rs/tokio> |
| Axum (`axum`, `tower-http`) | MIT | <https://github.com/tokio-rs/axum> |
| Reqwest (`reqwest`) | MIT OR Apache-2.0 | <https://github.com/seanmonstar/reqwest> |
| Rustls (`rustls`, `tokio-rustls`, `webpki-roots`) | Apache-2.0 OR ISC OR MIT | <https://github.com/rustls/rustls> |
| Ring (`ring`) | ISC / OpenSSL / BoringSSL | <https://github.com/briansmith/ring> |
| OpenSSL (`openssl`, `openssl-sys` vendored OpenSSL 3) | Apache-2.0 | <https://github.com/openssl/openssl> |
| Serde (`serde`, `serde_json`) | MIT OR Apache-2.0 | <https://github.com/serde-rs/serde> |
| Windows bindings (`windows`, `windows-core`, `windows-service`) | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| Rusqlite & bundled SQLite (`rusqlite`, `libsqlite3-sys`) | MIT / Public Domain | <https://github.com/rusqlite/rusqlite> |
| mDNS-SD (`mdns-sd`) | MIT OR Apache-2.0 | <https://github.com/keepsimple1/mdns-sd> |
| Mousiki pure-Rust Opus decoder (`mousiki`) | MIT / BSD-3-Clause | <https://crates.io/crates/mousiki> |
| Cryptography & Auth (`argon2`, `jsonwebtoken`, `sha2`) | MIT OR Apache-2.0 | <https://github.com/RustCrypto> |
| Utilities (`chrono`, `uuid`, `thiserror`, `tracing`, `if-addrs`, `window-vibrancy`) | MIT OR Apache-2.0 | <https://crates.io> |

---

## 7. Core JavaScript / TypeScript Frontend Components

The LinkPulse desktop user interface (`apps/desktop`) uses open-source frontend packages (complete
dependency lockfile in `pnpm-lock.yaml`), including:

| Component | License | Upstream |
| --- | --- | --- |
| React & React DOM (`react`, `react-dom`) | MIT | <https://github.com/facebook/react> |
| `@tauri-apps/api` | MIT OR Apache-2.0 | <https://github.com/tauri-apps/tauri> |
| Motion (`motion`) | MIT | <https://github.com/motiondivision/motion> |
| Material Symbols (`material-symbols`) | Apache-2.0 | <https://github.com/google/material-design-icons> |
| `uqr` | MIT | <https://github.com/unjs/uqr> |
| Vite (`vite`), TypeScript (`typescript`), Tailwind CSS (`tailwindcss`) | MIT / Apache-2.0 | Respective upstream projects |
