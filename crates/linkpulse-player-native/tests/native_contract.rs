//! Wave 3 Cross-Platform Native Player Contract Regression Suite (`linkpulse-player-native`).
//!
//! Covers:
//! 1. `PlayerControlEvent::FirstFramePresented` and `NativePlayerConfig.on_file_drop` public API
//!    and lifecycle contracts (including real Win32 native window open/close invariants on Windows).
//! 2. Windows NV12 / P010 strict pixel-format whitelist (public `FramePixelFormat` exhaustive
//!    mapping, live D3D11 pipeline probe, and static verification of `validate_dxgi_video_format`,
//!    `validate_ffmpeg_pixel_format`, and `D3d11Renderer::prepare_d3d11_texture_srvs`) plus strict
//!    `S_OK` first-frame presentation determination (excluding `DXGI_STATUS_OCCLUDED` / `CLIPPED` /
//!    `MODE_CHANGED` / `S_FALSE`).
//! 3. HUD `Ctrl+Alt+Shift+Q/M/Z` text & keybinding consistency (`ESCAPE_SHORTCUT`,
//!    `MOUSE_LOCK_SHORTCUT`, `KeyStateTracker`, `HudRenderState`, `HudLayout`, `HudButton`).
//! 4. `WM_DROPFILES` UTF-16 path parsing (`parse_utf16_drop_path`,
//!    `parse_hdrop_double_nul_utf16_list`, `FileDropBackend`, plus static `DragAcceptFiles` /
//!    `DragQueryFileW` / `DragFinish` verification).
//! 5. Static cross-file contract verification across `native/macos_player.h`,
//!    `native/macos_player.m`, and `src/sys_macos.rs`: FFI constant parity, `LPPlayerCreateConfig`
//!    `on_file_drop` layout parity, `addPresentedHandler:` real GPU present gating, and
//!    `NSDraggingDestination` local file-drop contract.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use linkpulse_player_native::{
    active_backend, CodecPreference, ColorMode, NativePlayerConfig, NativePlayerError,
    NativePlayerWindow, NativeVideoCodec, PlayerControlEvent, PrivacyScreenMode, ResolutionMode,
    StreamQualityMode,
};
use uuid::Uuid;

fn production_source_without_tests(source: &str) -> &str {
    source.split("\n#[cfg(test)]").next().unwrap_or(source)
}

fn extract_function_block<'a>(src: &'a str, fn_marker: &str) -> &'a str {
    let start = src
        .find(fn_marker)
        .unwrap_or_else(|| panic!("expected `{fn_marker}` in source"));
    let body = &src[start..];
    let mut depth = 0usize;
    let mut saw_open = false;
    for (idx, ch) in body.char_indices() {
        match ch {
            '{' => {
                depth += 1;
                saw_open = true;
            }
            '}' => {
                if saw_open {
                    depth -= 1;
                    if depth == 0 {
                        return &body[..=idx];
                    }
                }
            }
            _ => {}
        }
    }
    panic!("unterminated function block for `{fn_marker}`");
}

fn parse_c_enum_value(src: &str, ident: &str) -> i64 {
    for line in src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(ident) {
            let rest = rest.trim_start();
            if let Some(after_eq) = rest.strip_prefix('=') {
                let token = after_eq
                    .trim_start()
                    .trim_end_matches(',')
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                if let Ok(v) = token.parse::<i64>() {
                    return v;
                }
            }
        }
    }
    panic!("failed to find C enum constant `{ident}`");
}

fn parse_rust_const_value(src: &str, ident: &str) -> i64 {
    let needle = format!("const {ident}:");
    for line in src.lines() {
        let trimmed = line.trim();
        if let Some(pos) = trimmed.find(&needle) {
            let after = &trimmed[pos + needle.len()..];
            if let Some((_, rhs)) = after.split_once('=') {
                let token = rhs
                    .trim()
                    .trim_end_matches(';')
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                if let Ok(v) = token.parse::<i64>() {
                    return v;
                }
            }
        }
    }
    panic!("failed to find Rust constant `{ident}`");
}

// ============================================================================
// 1. PlayerControlEvent::FirstFramePresented & NativePlayerConfig.on_file_drop
// ============================================================================

#[test]
fn player_control_event_and_native_player_config_contract() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<NativePlayerConfig>();
    assert_send_sync::<NativePlayerWindow>();

    // Exhaustive variant contract for PlayerControlEvent (locks FirstFramePresented, tool launches, & live stream controls).
    let variants = [
        PlayerControlEvent::Disconnect,
        PlayerControlEvent::CycleQuality,
        PlayerControlEvent::ToggleAudio(true),
        PlayerControlEvent::ToggleVirtualDisplay(true),
        PlayerControlEvent::ToggleViewOnly(false),
        PlayerControlEvent::SendCtrlAltDel,
        PlayerControlEvent::FirstFramePresented,
        PlayerControlEvent::WindowClosed,
        PlayerControlEvent::OpenFileTransfer,
        PlayerControlEvent::OpenTerminal,
        PlayerControlEvent::OpenPortForwarding,
        PlayerControlEvent::SetResolution {
            mode: ResolutionMode::FollowController,
            width: 2560,
            height: 1600,
            virtual_display: Some(true),
            fps: Some(120),
        },
        PlayerControlEvent::SetFps(120),
        PlayerControlEvent::SetQualityMode(StreamQualityMode::Original),
        PlayerControlEvent::SetBitrate {
            custom: true,
            bitrate_kbps: 80_000,
        },
        PlayerControlEvent::SetCodecPreference(CodecPreference::Hevc),
        PlayerControlEvent::SetColorMode(ColorMode::Hdr10),
        PlayerControlEvent::SetPrivacyMode(PrivacyScreenMode::CloseDisplay),
        PlayerControlEvent::SetHostMuted(true),
        PlayerControlEvent::SetAutoLockOnDisconnect(true),
    ];
    for (i, a) in variants.iter().enumerate() {
        for (j, b) in variants.iter().enumerate() {
            assert_eq!(i == j, a == b);
        }
    }
    // Exhaustive match guarantees FirstFramePresented, tool launchers, & live controls stay part of public contract.
    for ev in variants {
        match ev {
            PlayerControlEvent::Disconnect
            | PlayerControlEvent::CycleQuality
            | PlayerControlEvent::ToggleAudio(_)
            | PlayerControlEvent::ToggleVirtualDisplay(_)
            | PlayerControlEvent::ToggleViewOnly(_)
            | PlayerControlEvent::SendCtrlAltDel
            | PlayerControlEvent::FirstFramePresented
            | PlayerControlEvent::WindowClosed
            | PlayerControlEvent::OpenFileTransfer
            | PlayerControlEvent::OpenTerminal
            | PlayerControlEvent::OpenPortForwarding
            | PlayerControlEvent::SetResolution { .. }
            | PlayerControlEvent::SetFps(_)
            | PlayerControlEvent::SetQualityMode(_)
            | PlayerControlEvent::SetBitrate { .. }
            | PlayerControlEvent::SetCodecPreference(_)
            | PlayerControlEvent::SetColorMode(_)
            | PlayerControlEvent::SetPrivacyMode(_)
            | PlayerControlEvent::SetHostMuted(_)
            | PlayerControlEvent::SetAutoLockOnDisconnect(_) => {}
        }
    }

    // NativePlayerConfig.on_file_drop contract: supports None and Some(Arc<dyn Fn(Vec<PathBuf>) + Send + Sync>).
    let dropped: Arc<Mutex<Vec<Vec<PathBuf>>>> = Arc::new(Mutex::new(Vec::new()));
    let dropped_cb = Arc::clone(&dropped);
    let cfg = NativePlayerConfig {
        session_id: Uuid::new_v4(),
        device_name: "ContractTestHost".to_string(),
        width: 0,
        height: 1080,
        fps: 60,
        codec: NativeVideoCodec::H264,
        view_only: false,
        virtual_display: false,
        on_input: Arc::new(|_| {}),
        on_control: Arc::new(|_| {}),
        on_file_drop: Some(Arc::new(move |paths: Vec<PathBuf>| {
            dropped_cb.lock().unwrap().push(paths);
        })),
    };
    let cloned = cfg.clone();
    assert!(cloned.on_file_drop.is_some());
    if let Some(ref cb) = cloned.on_file_drop {
        cb(vec![PathBuf::from("demo.txt")]);
    }
    assert_eq!(*dropped.lock().unwrap(), vec![vec![PathBuf::from("demo.txt")]]);

    // Invalid zero dimensions fail immediately before allocating native GPU resources.
    assert!(matches!(
        NativePlayerWindow::open(cfg),
        Err(NativePlayerError::InvalidConfig(_))
    ));

    let _ = active_backend();
}

#[cfg(target_os = "windows")]
#[test]
fn windows_native_player_window_does_not_fire_first_frame_before_video_present() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ffp_hits = Arc::new(AtomicUsize::new(0));
    let ffp_cb = Arc::clone(&ffp_hits);
    let dropped = Arc::new(Mutex::new(Vec::<Vec<PathBuf>>::new()));
    let dropped_cb = Arc::clone(&dropped);

    let cfg = NativePlayerConfig {
        session_id: Uuid::new_v4(),
        device_name: "WinContractWindow".to_string(),
        width: 640,
        height: 360,
        fps: 60,
        codec: NativeVideoCodec::H264,
        view_only: true,
        virtual_display: false,
        on_input: Arc::new(|_| {}),
        on_control: Arc::new(move |ev| {
            if ev == PlayerControlEvent::FirstFramePresented {
                ffp_cb.fetch_add(1, Ordering::AcqRel);
            }
        }),
        on_file_drop: Some(Arc::new(move |paths| {
            dropped_cb.lock().unwrap().push(paths);
        })),
    };

    let window = NativePlayerWindow::open(cfg).expect("NativePlayerWindow::open on Windows");
    assert!(!window.is_closed());
    // Opening a window & updating telemetry without any real presented video frame MUST NOT
    // increment rendered_frame_count or spuriously fire FirstFramePresented.
    window.update_telemetry(8, 60, 640, 360);
    std::thread::sleep(std::time::Duration::from_millis(40));
    assert_eq!(window.rendered_frame_count(), Some(0));
    assert_eq!(ffp_hits.load(Ordering::Acquire), 0);

    window.close();
    assert!(window.is_closed());
    assert!(matches!(
        window.submit_video_annex_b(NativeVideoCodec::H264, true, &[0, 0, 0, 1, 0x65], 1000),
        Err(NativePlayerError::Closed)
    ));
    assert!(matches!(
        window.submit_opus_packet(&[0xEC, 0xFF, 0xFE]),
        Err(NativePlayerError::Closed)
    ));
}

// ============================================================================
// 2. Windows NV12 / P010 Strict Whitelist & Strict S_OK First-Frame Contract
// ============================================================================

#[cfg(target_os = "windows")]
#[test]
fn windows_nv12_p010_pixel_format_and_strict_s_ok_hresult_semantics() {
    use linkpulse_player_native::sys_windows::d3d11::{probe_d3d11_pipeline, FramePixelFormat};
    use windows::Win32::Foundation::{
        DXGI_STATUS_CLIPPED, DXGI_STATUS_MODE_CHANGED, DXGI_STATUS_OCCLUDED, E_FAIL, S_FALSE, S_OK,
    };
    use windows::Win32::Graphics::Dxgi::Common::{
        DXGI_FORMAT_NV12, DXGI_FORMAT_P010, DXGI_FORMAT_R16G16_UNORM, DXGI_FORMAT_R16_UNORM,
        DXGI_FORMAT_R8G8_UNORM, DXGI_FORMAT_R8_UNORM,
    };

    // 1. Exhaustive FramePixelFormat whitelist: ONLY NV12 (8-bit) and P010 (10-bit).
    for fmt in [FramePixelFormat::Nv12, FramePixelFormat::P010] {
        match fmt {
            FramePixelFormat::Nv12 => {
                assert_eq!(fmt.dxgi_surface_format(), DXGI_FORMAT_NV12);
                assert_eq!(fmt.y_srv_format(), DXGI_FORMAT_R8_UNORM);
                assert_eq!(fmt.uv_srv_format(), DXGI_FORMAT_R8G8_UNORM);
                assert_eq!(fmt.bytes_per_component(), 1);
            }
            FramePixelFormat::P010 => {
                assert_eq!(fmt.dxgi_surface_format(), DXGI_FORMAT_P010);
                assert_eq!(fmt.y_srv_format(), DXGI_FORMAT_R16_UNORM);
                assert_eq!(fmt.uv_srv_format(), DXGI_FORMAT_R16G16_UNORM);
                assert_eq!(fmt.bytes_per_component(), 2);
            }
        }
    }

    // 2. Live D3D11 + HLSL NV12/P010 shader compilation & device probe succeeds on Windows.
    probe_d3d11_pipeline().expect("D3D11 NV12/P010 shader pipeline probe must succeed");

    // 3. Demonstrate why strict `hr == S_OK` is required: non-displayed DXGI_STATUS_* and S_FALSE
    //    have `.is_ok() == true` yet `!= S_OK`!
    assert_eq!(S_OK, S_OK);
    for non_displayed in [
        DXGI_STATUS_OCCLUDED,
        DXGI_STATUS_CLIPPED,
        DXGI_STATUS_MODE_CHANGED,
        S_FALSE,
    ] {
        assert!(non_displayed.is_ok());
        assert_ne!(non_displayed, S_OK);
    }
    assert!(!E_FAIL.is_ok());
}

#[test]
fn windows_nv12_p010_whitelist_and_strict_s_ok_first_frame_source_contract() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));

    // 1. decoder_d3d11va.rs strict NV12/P010 DXGI & FFmpeg pixel format whitelists.
    let dec_src = std::fs::read_to_string(manifest.join("src/sys_windows/decoder_d3d11va.rs"))
        .expect("src/sys_windows/decoder_d3d11va.rs must exist");
    let dec_prod = production_source_without_tests(&dec_src);

    let validate_dxgi_fn = extract_function_block(dec_prod, "pub(crate) fn validate_dxgi_video_format(");
    assert!(validate_dxgi_fn.contains("DXGI_FORMAT_NV12 => Ok(FramePixelFormat::Nv12)"));
    assert!(validate_dxgi_fn.contains("DXGI_FORMAT_P010 => Ok(FramePixelFormat::P010)"));
    assert!(
        validate_dxgi_fn.contains("Err(NativePlayerError::VideoDecodeFailed("),
        "validate_dxgi_video_format must reject all non-NV12/P010 formats with VideoDecodeFailed"
    );
    // Both FFmpeg D3D11VA hardware path and Media Foundation H.264 MFT path MUST call it.
    let call_sites = dec_prod
        .match_indices("validate_dxgi_video_format(desc.Format)?")
        .count();
    assert!(
        call_sites >= 2,
        "both FFmpeg D3D11VA and Media Foundation MFT paths must enforce validate_dxgi_video_format(desc.Format)?, found {call_sites}"
    );

    let validate_ff_fn =
        extract_function_block(dec_prod, "pub(crate) fn validate_ffmpeg_pixel_format(");
    assert!(validate_ff_fn.contains("if pix_fmt < 0"));
    assert!(validate_ff_fn.contains("ClassifiedFfmpegPixelFormat::D3d11Hardware"));
    assert!(validate_ff_fn.contains("SupportedSwPixelFormat::Nv12"));
    assert!(validate_ff_fn.contains("SupportedSwPixelFormat::P010Le"));
    assert!(validate_ff_fn.contains("SupportedSwPixelFormat::Yuv420p"));
    assert!(validate_ff_fn.contains("SupportedSwPixelFormat::Yuv420p10Le"));
    assert!(validate_ff_fn.contains("Err(NativePlayerError::VideoDecodeFailed("));
    assert!(dec_prod.contains("validate_ffmpeg_pixel_format(f.format, self.api.pixel_format_ids())?"));

    // 2. d3d11.rs defense-in-depth NV12/P010 whitelist + strict S_OK first-frame judgment.
    let d3d_src = std::fs::read_to_string(manifest.join("src/sys_windows/d3d11.rs"))
        .expect("src/sys_windows/d3d11.rs must exist");
    let d3d_prod = production_source_without_tests(&d3d_src);

    let strict_ok_fn = extract_function_block(d3d_prod, "pub(crate) fn is_strict_present_ok(");
    assert!(
        strict_ok_fn.contains("hr == S_OK") && !strict_ok_fn.contains(".is_ok()"),
        "is_strict_present_ok MUST check strict `hr == S_OK` (not `.is_ok()`)"
    );

    let claim_fn =
        extract_function_block(d3d_prod, "pub(crate) fn try_claim_first_frame_presented(");
    assert!(claim_fn.contains("is_strict_present_ok(hr)"));
    assert!(claim_fn.contains("is_new_video_frame"));
    assert!(claim_fn.contains("video_drawn"));
    assert!(claim_fn.contains("first_frame_presented.swap(true, Ordering::AcqRel)"));

    let present_fn = extract_function_block(d3d_prod, "pub(crate) fn render_and_present(");
    assert!(
        present_fn.contains("is_strict_present_ok(hr) && is_new_video_frame && video_drawn"),
        "rendered_frames increment must require strict S_OK + new video frame + video drawn"
    );
    assert!(
        present_fn.contains("try_claim_first_frame_presented(")
            && present_fn.contains("PlayerControlEvent::FirstFramePresented"),
        "render_and_present must emit FirstFramePresented via try_claim_first_frame_presented"
    );
    assert!(
        !present_fn.contains("hr.is_ok()"),
        "render_and_present must NEVER use loose hr.is_ok() for presentation accounting"
    );

    let srv_fn = extract_function_block(d3d_prod, "unsafe fn prepare_d3d11_texture_srvs(");
    assert!(srv_fn.contains("DXGI_FORMAT_NV12 => FramePixelFormat::Nv12"));
    assert!(srv_fn.contains("DXGI_FORMAT_P010 => FramePixelFormat::P010"));
    assert!(srv_fn.contains("validated_format != frame.format"));
}

// ============================================================================
// 3. HUD Ctrl+Alt+Shift+Q/M/Z Text & Binding Consistency
// ============================================================================

#[cfg(target_os = "windows")]
#[test]
fn windows_hud_and_input_shortcut_labels_match_ctrl_alt_shift_q_m_z_bindings() {
    use linkpulse_player_native::sys_windows::{
        hud_d2d::{
            escape_shortcut_badge, mouse_lock_shortcut_badge, probe_d2d_hud_resources, HudButton,
            HudLayout, HudRenderState,
        },
        input_raw::{KeyStateTracker, ESCAPE_SHORTCUT, MOUSE_LOCK_SHORTCUT},
    };

    // 1. Canonical labels match exact bound VKs and modifiers.
    assert_eq!(ESCAPE_SHORTCUT.label, "Ctrl+Alt+Shift+Q");
    assert_eq!(ESCAPE_SHORTCUT.label, ESCAPE_SHORTCUT.format_from_bindings());
    assert_eq!(MOUSE_LOCK_SHORTCUT.label, "Ctrl+Alt+Shift+M/Z");
    assert_eq!(
        MOUSE_LOCK_SHORTCUT.label,
        MOUSE_LOCK_SHORTCUT.format_from_bindings()
    );

    // Disjoint keycodes between Escape (Q) and Mouse Lock (M/Z).
    for &vk in ESCAPE_SHORTCUT.vks {
        assert!(!MOUSE_LOCK_SHORTCUT.vks.contains(&vk));
    }

    // 2. KeyStateTracker verifies all three chords require Ctrl+Alt+Shift simultaneously.
    let mut tracker = KeyStateTracker::new();
    let _ = tracker.record_key(0xA2, false, true); // LCtrl
    let _ = tracker.record_key(0xA4, false, true); // LAlt
    // Without Shift, none of Q/M/Z may fire!
    assert!(!tracker.is_escape_chord(b'Q', true));
    assert!(!tracker.is_mouse_lock_chord(b'M', true));
    assert!(!tracker.is_mouse_lock_chord(b'Z', true));

    let _ = tracker.record_key(0xA0, false, true); // LShift
    assert!(tracker.is_escape_chord(b'Q', true));
    assert!(!tracker.is_escape_chord(b'Q', false));
    assert!(!tracker.is_mouse_lock_chord(b'Q', true));

    assert!(tracker.is_mouse_lock_chord(b'M', true));
    assert!(tracker.is_mouse_lock_chord(b'Z', true));
    assert!(!tracker.is_escape_chord(b'M', true));
    assert!(!tracker.is_escape_chord(b'Z', true));

    // Triggering chord releases held modifiers and suppresses trigger key UP once.
    let released = tracker.trigger_chord(b'M', true);
    assert_eq!(released.len(), 3);
    assert_eq!(tracker.pressed_count(), 0);
    assert!(tracker.take_suppressed_key_up(b'M'));
    assert!(!tracker.take_suppressed_key_up(b'M'));

    // 3. Direct2D HUD badge & telemetry string consistency.
    assert_eq!(escape_shortcut_badge(), "逃生(Ctrl+Alt+Shift+Q)");
    assert_eq!(mouse_lock_shortcut_badge(), "锁定(Ctrl+Alt+Shift+M/Z)");

    let mut hud = HudRenderState::new("Workstation".to_string(), 1920, 1080, 60, false);
    hud.rtt_ms = 11;
    assert!(!hud.telemetry_text().contains("锁定("));
    assert!(!hud.telemetry_text().contains("Ctrl+Alt+Shift+Q"));

    hud.mouse_locked = true;
    let locked_text = hud.telemetry_text();
    assert!(
        locked_text.contains("锁定(Ctrl+Alt+Shift+M/Z)"),
        "mouse-locked HUD text must display unified M/Z badge, got: {locked_text}"
    );
    assert!(
        !locked_text.contains("Ctrl+Alt+Shift+Q"),
        "mouse-locked HUD text must not conflate mouse lock with escape chord Q: {locked_text}"
    );

    // 4. Layout expands telemetry width when locked and hit-tests MouseLockToggle + Disconnect.
    let unlocked = HudLayout::compute(1280.0, false);
    let locked = HudLayout::compute(1280.0, true);
    assert!(
        (locked.telemetry_rect.right - locked.telemetry_rect.left)
            > (unlocked.telemetry_rect.right - unlocked.telemetry_rect.left) + 100.0
    );
    let mx = (locked.mouse_lock_btn.left + locked.mouse_lock_btn.right) * 0.5;
    let my = (locked.mouse_lock_btn.top + locked.mouse_lock_btn.bottom) * 0.5;
    assert_eq!(locked.hit_test_button(mx, my), Some(HudButton::MouseLockToggle));

    probe_d2d_hud_resources().expect("Direct2D/DirectWrite HUD resources must initialize");
}

// ============================================================================
// 4. WM_DROPFILES UTF-16 Parsing Contract
// ============================================================================

#[cfg(target_os = "windows")]
#[test]
fn windows_wm_dropfiles_utf16_parsing_handles_unicode_unc_extended_and_double_nul() {
    use linkpulse_player_native::sys_windows::window::{
        parse_hdrop_double_nul_utf16_list, parse_utf16_drop_path, FileDropBackend,
        NativeFileDropPayload,
    };

    let to_utf16_nul = |s: &str| -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    };

    // 1. Single UTF-16 path cases: ASCII, CJK + spaces + emoji surrogate pair, extended \\?\, UNC.
    assert_eq!(
        parse_utf16_drop_path(&to_utf16_nul(r"C:\Users\alice\report.pdf")),
        Some(PathBuf::from(r"C:\Users\alice\report.pdf"))
    );
    assert_eq!(
        parse_utf16_drop_path(&to_utf16_nul(r"D:\工作文档\季度 报告 📄.xlsx")),
        Some(PathBuf::from(r"D:\工作文档\季度 报告 📄.xlsx"))
    );
    assert_eq!(
        parse_utf16_drop_path(&to_utf16_nul(r"\\?\C:\very\long\path\archive.tar.zst")),
        Some(PathBuf::from(r"\\?\C:\very\long\path\archive.tar.zst"))
    );
    assert_eq!(
        parse_utf16_drop_path(&to_utf16_nul(r"\\fileserver\share\demo.bin")),
        Some(PathBuf::from(r"\\fileserver\share\demo.bin"))
    );

    // Embedded NUL stops at first NUL; empty / leading NUL return None.
    let mut embedded = r"C:\first.txt".encode_utf16().collect::<Vec<u16>>();
    embedded.push(0);
    embedded.extend("IGNORED".encode_utf16());
    assert_eq!(
        parse_utf16_drop_path(&embedded),
        Some(PathBuf::from(r"C:\first.txt"))
    );
    assert_eq!(parse_utf16_drop_path(&[]), None);
    assert_eq!(parse_utf16_drop_path(&[0]), None);
    assert_eq!(parse_utf16_drop_path(&[0, 0]), None);

    // Unpaired UTF-16 surrogate code unit is preserved losslessly via OsString::from_wide (no panic).
    let lone_surrogate: [u16; 5] = [b'C' as u16, b':' as u16, b'\\' as u16, 0xD800, 0];
    assert!(parse_utf16_drop_path(&lone_surrogate).is_some());

    // 2. Double-NUL terminated DROPFILES UTF-16 list stops at sentinel and ignores trailing bytes.
    let mut list: Vec<u16> = Vec::new();
    list.extend(r"C:\Temp\alpha.png".encode_utf16());
    list.push(0);
    list.extend(r"E:\资料\测试文件 2 🚀.zip".encode_utf16());
    list.push(0);
    list.push(0); // double-NUL sentinel
    list.extend(r"C:\MustBeIgnored.txt".encode_utf16());
    list.push(0);

    let parsed = parse_hdrop_double_nul_utf16_list(&list);
    assert_eq!(
        parsed,
        vec![
            PathBuf::from(r"C:\Temp\alpha.png"),
            PathBuf::from(r"E:\资料\测试文件 2 🚀.zip"),
        ]
    );
    assert!(parse_hdrop_double_nul_utf16_list(&[]).is_empty());
    assert!(parse_hdrop_double_nul_utf16_list(&[0, 0]).is_empty());

    // 3. Backend enum & normalized payload contract.
    assert_ne!(FileDropBackend::WmDropFiles, FileDropBackend::OleDropTarget);
    let payload = NativeFileDropPayload {
        paths: parsed.clone(),
        backend: FileDropBackend::WmDropFiles,
    };
    assert_eq!(payload.paths, parsed);
    assert_eq!(payload.backend, FileDropBackend::WmDropFiles);
}

#[test]
fn windows_wm_dropfiles_lifecycle_source_contract() {
    let win_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/sys_windows/window.rs"),
    )
    .expect("src/sys_windows/window.rs must exist");
    let prod = production_source_without_tests(&win_src);

    assert!(prod.contains("DragAcceptFiles(hwnd, true)"));
    assert!(prod.contains("DragAcceptFiles(self.hwnd, false)"));
    assert!(prod.contains("DragQueryFileW(hdrop, idx, buf)"));
    assert!(prod.contains("DragFinish(hdrop)"));
    assert!(prod.contains("WM_DROPFILES"));
    assert!(prod.contains("ScopeFinish"));
}

// ============================================================================
// 5. macos_player.h / macos_player.m / sys_macos.rs Static Contract Verification
// ============================================================================

#[test]
fn macos_ffi_constants_and_struct_layout_match_across_header_objc_and_rust() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let header = std::fs::read_to_string(manifest.join("native/macos_player.h"))
        .expect("native/macos_player.h must exist");
    let objc = std::fs::read_to_string(manifest.join("native/macos_player.m"))
        .expect("native/macos_player.m must exist");
    let rust_sys = std::fs::read_to_string(manifest.join("src/sys_macos.rs"))
        .expect("src/sys_macos.rs must exist");
    let rust_prod = production_source_without_tests(&rust_sys);

    // 1. Cross-verify EVERY shared FFI constant value between macos_player.h and sys_macos.rs.
    let shared_constants = [
        ("LP_CODEC_H264", 1),
        ("LP_CODEC_HEVC", 2),
        ("LP_CODEC_AV1", 3),
        ("LP_CONTROL_DISCONNECT", 1),
        ("LP_CONTROL_CYCLE_QUALITY", 2),
        ("LP_CONTROL_TOGGLE_AUDIO", 3),
        ("LP_CONTROL_TOGGLE_VIRTUAL_DISPLAY", 4),
        ("LP_CONTROL_WINDOW_CLOSED", 5),
        ("LP_CONTROL_TOGGLE_VIEW_ONLY", 6),
        ("LP_CONTROL_SEND_CTRL_ALT_DEL", 7),
        ("LP_CONTROL_FIRST_FRAME_PRESENTED", 8),
        ("LP_CONTROL_OPEN_FILE_TRANSFER", 9),
        ("LP_CONTROL_OPEN_TERMINAL", 10),
        ("LP_CONTROL_OPEN_PORT_FORWARDING", 11),
        ("LP_STREAM_ACTION_SET_RESOLUTION", 1),
        ("LP_STREAM_ACTION_SET_FPS", 2),
        ("LP_STREAM_ACTION_SET_QUALITY_MODE", 3),
        ("LP_STREAM_ACTION_SET_BITRATE", 4),
        ("LP_STREAM_ACTION_SET_CODEC_PREF", 5),
        ("LP_STREAM_ACTION_SET_COLOR_MODE", 6),
        ("LP_STREAM_ACTION_SET_PRIVACY_MODE", 7),
        ("LP_STREAM_ACTION_SET_HOST_MUTED", 8),
        ("LP_STREAM_ACTION_SET_AUTO_LOCK", 9),
        ("LP_SUBMIT_OK", 0),
        ("LP_SUBMIT_NEED_IDR", -1),
        ("LP_SUBMIT_INVALID_DATA", -2),
        ("LP_SUBMIT_CLOSED", -4),
        ("LP_INPUT_MOUSE_RELATIVE", 1),
        ("LP_INPUT_MOUSE_POSITION", 2),
        ("LP_INPUT_MOUSE_BUTTON", 3),
        ("LP_INPUT_SCROLL", 4),
        ("LP_INPUT_KEY", 5),
    ];

    for (name, expected) in shared_constants {
        let c_val = parse_c_enum_value(&header, name);
        let rs_val = parse_rust_const_value(rust_prod, name);
        assert_eq!(
            c_val, expected,
            "macos_player.h `{name}` expected {expected}, got {c_val}"
        );
        assert_eq!(
            rs_val, c_val,
            "sys_macos.rs `{name}` ({rs_val}) drifted from macos_player.h ({c_val})"
        );
    }
    assert_eq!(parse_c_enum_value(&header, "LP_SUBMIT_DECODER_ERROR"), -3);

    // 2. Verify LPFileDropCallback & LPPlayerCreateConfig field parity between header and Rust FFI.
    assert!(header.contains(
        "typedef void (*LPFileDropCallback)(void *user_data, const char *const *paths, size_t count);"
    ));
    assert!(rust_prod.contains(
        "type LPFileDropCallback = extern \"C\" fn(*mut c_void, *const *const c_char, usize);"
    ));

    let c_cfg = extract_function_block(&header, "typedef struct LPPlayerCreateConfig");
    let rs_cfg = extract_function_block(rust_prod, "struct LPPlayerCreateConfig");
    let expected_field_order = [
        "session_id",
        "device_name",
        "width",
        "height",
        "fps",
        "codec",
        "view_only",
        "virtual_display",
        "user_data",
        "on_input",
        "on_control",
        "on_file_drop",
        "on_destroy",
        "on_stream_control",
    ];
    let mut prev_c = 0usize;
    let mut prev_rs = 0usize;
    for field in expected_field_order {
        let c_pos = c_cfg
            .find(field)
            .unwrap_or_else(|| panic!("macos_player.h LPPlayerCreateConfig missing `{field}`"));
        let rs_pos = rs_cfg
            .find(field)
            .unwrap_or_else(|| panic!("sys_macos.rs LPPlayerCreateConfig missing `{field}`"));
        assert!(
            c_pos >= prev_c,
            "macos_player.h LPPlayerCreateConfig field `{field}` out of order"
        );
        assert!(
            rs_pos >= prev_rs,
            "sys_macos.rs LPPlayerCreateConfig field `{field}` out of order"
        );
        prev_c = c_pos;
        prev_rs = rs_pos;
    }

    // 3. Verify sys_macos.rs trampoline handling for FirstFramePresented & on_file_drop.
    let ctrl_trampoline = extract_function_block(rust_prod, "extern \"C\" fn on_control_trampoline(");
    assert!(ctrl_trampoline.contains("LP_CONTROL_FIRST_FRAME_PRESENTED"));
    assert!(ctrl_trampoline.contains("first_frame_emitted.swap(true, Ordering::AcqRel)"));
    assert!(ctrl_trampoline.contains("PlayerControlEvent::FirstFramePresented"));

    let drop_trampoline = extract_function_block(rust_prod, "extern \"C\" fn on_file_drop_trampoline(");
    assert!(drop_trampoline.contains("bridge.closed.load(Ordering::Acquire)"));
    assert!(drop_trampoline.contains("decode_dropped_paths(paths_ptr, count)"));
    assert!(drop_trampoline.contains("on_file_drop(paths)"));

    // 4. Verify macos_player.m `addPresentedHandler:` real GPU present contract.
    assert!(
        objc.contains("atomic_bool _firstFramePresentedNotified;"),
        "macos_player.m must guard FirstFramePresented with atomic one-shot latch"
    );
    assert!(
        objc.contains("respondsToSelector:@selector(addPresentedHandler:)"),
        "macos_player.m must probe addPresentedHandler: availability on MTLDrawable"
    );
    assert!(
        objc.contains("[drawable addPresentedHandler:^(id<MTLDrawable> presentedDrawable)"),
        "macos_player.m must emit FirstFramePresented from MTLDrawable addPresentedHandler:"
    );
    assert!(
        objc.contains("presentedDrawable.presentedTime > 0.0"),
        "macos_player.m must validate presentedTime > 0.0 inside addPresentedHandler:"
    );
    assert!(
        objc.contains("MTLCommandBufferStatusCompleted")
            && objc.contains("useCompletedHandlerFallback"),
        "macos_player.m fallback must require completed Metal command buffer when addPresentedHandler: is unavailable"
    );
    assert!(
        objc.contains("[strong emitControlEvent:LP_CONTROL_FIRST_FRAME_PRESENTED boolValue:YES]"),
        "macos_player.m must emit LP_CONTROL_FIRST_FRAME_PRESENTED upon real present"
    );
    assert!(
        objc.contains("atomic_exchange_explicit(&_firstFramePresentedNotified, true, memory_order_acq_rel)"),
        "macos_player.m emitControlEvent must atomically ensure FirstFramePresented fires at most once"
    );

    // 5. Verify macos_player.m `NSDraggingDestination` local file-drop contract.
    assert!(
        objc.contains("@interface LPMetalStreamView : NSView <NSDraggingDestination>"),
        "LPMetalStreamView must conform to NSDraggingDestination"
    );
    assert!(
        objc.contains("[self registerForDraggedTypes:@[NSPasteboardTypeFileURL]];"),
        "LPMetalStreamView must register NSPasteboardTypeFileURL"
    );
    assert!(
        objc.contains("[self unregisterDraggedTypes];"),
        "LPMetalStreamView must unregister drag types on teardown/detach"
    );
    for selector in [
        "- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender",
        "- (NSDragOperation)draggingUpdated:(id<NSDraggingInfo>)sender",
        "- (BOOL)prepareForDragOperation:(id<NSDraggingInfo>)sender",
        "- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender",
    ] {
        assert!(
            objc.contains(selector),
            "macos_player.m LPMetalStreamView missing NSDraggingDestination method `{selector}`"
        );
    }
    assert!(
        objc.contains("NSPasteboardURLReadingFileURLsOnlyKey: @YES"),
        "macos_player.m must restrict pasteboard drops strictly to local file URLs"
    );
    assert!(
        objc.contains("[url isFileReferenceURL] ? [url filePathURL] : url"),
        "macos_player.m must resolve Finder file reference URLs to POSIX paths"
    );
    assert!(
        objc.contains("- (BOOL)canAcceptFileDrop")
            && objc.contains("- (void)emitFileDropPaths:(NSArray<NSString *> *)paths")
            && objc.contains("_onFileDrop = config->on_file_drop;"),
        "macos_player.m must wire on_file_drop through canAcceptFileDrop + emitFileDropPaths:"
    );
}

// ============================================================================
// 6. Cross-Platform UU-Style Native Toolbar & Fullscreen Floating Ball Contract
// ============================================================================

#[test]
fn uu_native_toolbar_and_fullscreen_floating_ball_cross_platform_contract() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let objc = std::fs::read_to_string(manifest.join("native/macos_player.m"))
        .expect("native/macos_player.m must exist");
    let win_hud = std::fs::read_to_string(manifest.join("src/sys_windows/hud_d2d.rs"))
        .expect("src/sys_windows/hud_d2d.rs must exist");
    let win_wnd = std::fs::read_to_string(manifest.join("src/sys_windows/window.rs"))
        .expect("src/sys_windows/window.rs must exist");
    let win_input = std::fs::read_to_string(manifest.join("src/sys_windows/input_raw.rs"))
        .expect("src/sys_windows/input_raw.rs must exist");

    // 1. macOS 40pt fused titlebar + popovers + fullscreen edge-snapping 44x44 FloatingBall.
    for required in [
        "LP_TITLEBAR_HEIGHT_PT",
        "LP_FLOATING_BALL_SIZE_PT",
        "40.0",
        "44.0",
        "@interface LPDisplayTabView",
        "@interface LPConnectStateView",
        "@interface LPFloatingBallView",
        "@interface LPTitleBarContainerView",
        "NSWindowStyleMaskFullSizeContentView",
        "NSWindowToolbarStyleUnifiedCompact",
        "toggleSecurityPopover",
        "toggleVirtualDisplayPopover",
        "toggleStatsPopover",
        "LPBitrateSliderMenuView",
        "防窥模式",
        "被控静音",
        "自动锁屏",
        "跟随当前显示屏",
        "跟随被控端",
        "LP_CONTROL_OPEN_FILE_TRANSFER",
        "LP_CONTROL_OPEN_TERMINAL",
        "LP_CONTROL_OPEN_PORT_FORWARDING",
        "全屏状态隐藏悬浮球",
    ] {
        assert!(
            objc.contains(required),
            "macos_player.m missing UU-parity native chrome element `{required}`"
        );
    }

    // 2. Windows 40 DIP fused bar + custom frameless caption controls + popovers + fullscreen FloatingBall.
    let win_hud_prod = production_source_without_tests(&win_hud);
    let win_wnd_prod = production_source_without_tests(&win_wnd);
    let win_input_prod = production_source_without_tests(&win_input);
    for required in [
        "pub const UU_TOP_BAR_HEIGHT_DIP: f32 = 40.0;",
        "pub const FLOATING_BALL_SIZE_DIP: f32 = 44.0;",
        "SecurityShield",
        "DisplayTab",
        "VirtualDisplayToggle",
        "StatsPopover",
        "FloatingBall",
        "WindowMinimize",
        "WindowMaximize",
        "WindowClose",
        "pub struct FloatingBallLayout",
        "pub struct PopoverLayout",
        "HudPopoverKind::VirtualDisplay",
        "PopoverCyclePrivacyMode",
        "PopoverToggleHostMuted",
        "PopoverToggleAutoLock",
        "PopoverVdApply",
    ] {
        assert!(
            win_hud_prod.contains(required),
            "sys_windows/hud_d2d.rs missing `{required}`"
        );
    }
    for required in [
        "WM_NCCALCSIZE",
        "WM_NCHITTEST",
        "HTCAPTION",
        "DwmExtendFrameIntoClientArea",
        "WindowAction::MinimizeWindow",
        "WindowAction::ToggleMaximizeWindow",
        "MENU_CMD_TOGGLE_VIRTUAL_DISPLAY",
        "MENU_CMD_TOGGLE_HIDE_FLOATING_BALL",
        "MENU_CMD_OPEN_FILE_TRANSFER",
        "MENU_CMD_OPEN_TERMINAL",
        "MENU_CMD_OPEN_PORT_FORWARDING",
        "PlayerControlEvent::OpenFileTransfer",
        "PlayerControlEvent::OpenTerminal",
        "PlayerControlEvent::OpenPortForwarding",
        "WM_APP_TOGGLE_FULLSCREEN",
        "WM_APP_TOGGLE_FLOATING_BALL",
    ] {
        assert!(
            win_wnd_prod.contains(required),
            "sys_windows/window.rs missing `{required}`"
        );
    }
    assert!(win_input_prod.contains("pub const WM_APP_TOGGLE_FULLSCREEN"));
    assert!(win_input_prod.contains("pub const WM_APP_TOGGLE_FLOATING_BALL"));

    // 3. Zero VIP / 会员 / 限免 commercial clutter across both macOS and Windows UI labels.
    for (name, src) in [
        ("macos_player.m", objc.as_str()),
        ("sys_windows/hud_d2d.rs", win_hud_prod),
        ("sys_windows/window.rs", win_wnd_prod),
    ] {
        for forbidden in ["\"VIP", "限免\"", "会员\"", "超级会员", "开通会员"] {
            assert!(
                !src.contains(forbidden),
                "{name} must never contain commercial/VIP label `{forbidden}`"
            );
        }
    }
}
