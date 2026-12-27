use std::ffi::c_char;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use linkpulse_proto::{QualityPreset, VideoCodec};
use linkpulse_stream::apollo_http::{hex_decode, hex_encode};
use linkpulse_stream::ffi;
use linkpulse_stream::{
    parse_app_list_xml, parse_launch_response_xml, parse_server_info_xml, ApolloApp, ApolloClient,
    ClientIdentity, PairingCrypto, SpkiPinServerCertVerifier, StreamConfig, StreamError,
    DEFAULT_LAN_MTU_PACKET_SIZE, DEFAULT_REMOTE_MTU_PACKET_SIZE,
};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod, SslVerifyMode};
use openssl::x509::{X509NameBuilder, X509};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

fn temp_test_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "linkpulse-stream-test-{label}-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

// ============================================================================
// 1. moonlight-common-c FFI linkage & struct/reassembly verification
// ============================================================================

#[test]
fn moonlight_common_c_ffi_symbols_link_cleanly() {
    // Take concrete function pointers to every required symbol so the linker
    // must resolve all of them from our statically compiled moonlight-common-c
    // + bundled custom ENet + vendored OpenSSL archives.
    let _start: unsafe extern "C" fn(
        *mut ffi::ServerInformation,
        *mut ffi::StreamConfiguration,
        *mut ffi::ConnectionListenerCallbacks,
        *mut ffi::DecoderRendererCallbacks,
        *mut ffi::AudioRendererCallbacks,
        *mut std::ffi::c_void,
        std::ffi::c_int,
        *mut std::ffi::c_void,
        std::ffi::c_int,
    ) -> std::ffi::c_int = ffi::LiStartConnection;
    let _stop: unsafe extern "C" fn() = ffi::LiStopConnection;
    let _interrupt: unsafe extern "C" fn() = ffi::LiInterruptConnection;
    let _mouse_move: unsafe extern "C" fn(std::ffi::c_short, std::ffi::c_short) -> std::ffi::c_int =
        ffi::LiSendMouseMoveEvent;
    let _mouse_pos: unsafe extern "C" fn(
        std::ffi::c_short,
        std::ffi::c_short,
        std::ffi::c_short,
        std::ffi::c_short,
    ) -> std::ffi::c_int = ffi::LiSendMousePositionEvent;
    let _mouse_btn: unsafe extern "C" fn(c_char, std::ffi::c_int) -> std::ffi::c_int =
        ffi::LiSendMouseButtonEvent;
    let _scroll: unsafe extern "C" fn(std::ffi::c_short) -> std::ffi::c_int =
        ffi::LiSendHighResScrollEvent;
    let _hscroll: unsafe extern "C" fn(std::ffi::c_short) -> std::ffi::c_int =
        ffi::LiSendHighResHScrollEvent;
    let _kbd: unsafe extern "C" fn(std::ffi::c_short, c_char, c_char) -> std::ffi::c_int =
        ffi::LiSendKeyboardEvent;
    let _kbd2: unsafe extern "C" fn(
        std::ffi::c_short,
        c_char,
        c_char,
        c_char,
    ) -> std::ffi::c_int = ffi::LiSendKeyboardEvent2;
    let _log_cb: unsafe extern "C" fn(ffi::LiLogMessage) = ffi::LiSetLoggingCallback;
    let _rtp_video_stats: unsafe extern "C" fn(*mut ffi::RtpVideoStats) = ffi::LiGetRTPVideoStats;
    let _rtp_audio_stats: unsafe extern "C" fn(*mut ffi::RtpAudioStats) = ffi::LiGetRTPAudioStats;
    let _utf8: unsafe extern "C" fn(*const c_char, std::ffi::c_uint) -> std::ffi::c_int =
        ffi::LiSendUtf8TextEvent;
    let _touch: unsafe extern "C" fn(u8, u32, f32, f32, f32, f32, f32, u16) -> std::ffi::c_int =
        ffi::LiSendTouchEvent;
    let _pen: unsafe extern "C" fn(
        u8,
        u8,
        u8,
        f32,
        f32,
        f32,
        f32,
        f32,
        u16,
        u8,
    ) -> std::ffi::c_int = ffi::LiSendPenEvent;
    let _ctrl_arrival: unsafe extern "C" fn(u8, u16, u8, u32, u16) -> std::ffi::c_int =
        ffi::LiSendControllerArrivalEvent;
    let _multi_ctrl: unsafe extern "C" fn(
        u8,
        u16,
        std::ffi::c_int,
        std::ffi::c_uchar,
        std::ffi::c_uchar,
        std::ffi::c_short,
        std::ffi::c_short,
        std::ffi::c_short,
        std::ffi::c_short,
    ) -> std::ffi::c_int = ffi::LiSendMultiControllerEvent;
    let _host_ff: unsafe extern "C" fn() -> u32 = ffi::LiGetHostFeatureFlags;
    let _rtt: unsafe extern "C" fn(*mut u32, *mut u32) -> bool = ffi::LiGetEstimatedRttInfo;
    let _idr: unsafe extern "C" fn() = ffi::LiRequestIdrFrame;

    // Prevent optimizer from dropping the function pointers.
    assert_ne!(_start as usize, 0);
    assert_ne!(_stop as usize, 0);
    assert_ne!(_interrupt as usize, 0);
    assert_ne!(_mouse_move as usize, 0);
    assert_ne!(_mouse_pos as usize, 0);
    assert_ne!(_mouse_btn as usize, 0);
    assert_ne!(_scroll as usize, 0);
    assert_ne!(_hscroll as usize, 0);
    assert_ne!(_kbd as usize, 0);
    assert_ne!(_kbd2 as usize, 0);
    assert_ne!(_log_cb as usize, 0);
    assert_ne!(_rtp_video_stats as usize, 0);
    assert_ne!(_rtp_audio_stats as usize, 0);
    assert_ne!(_utf8 as usize, 0);
    assert_ne!(_touch as usize, 0);
    assert_ne!(_pen as usize, 0);
    assert_ne!(_ctrl_arrival as usize, 0);
    assert_ne!(_multi_ctrl as usize, 0);
    assert_ne!(_host_ff as usize, 0);
    assert_ne!(_rtt as usize, 0);
    assert_ne!(_idr as usize, 0);

    // Invoke safe side-effect-free C functions at runtime.
    assert_eq!(ffi::launch_url_query_parameters(), "&corever=1");
    assert_eq!(ffi::stage_name(ffi::STAGE_RTSP_HANDSHAKE), "RTSP handshake");
    assert_eq!(ffi::stage_name(ffi::STAGE_VIDEO_STREAM_START), "video stream establishment");

    let mut rtt = 999u32;
    let mut variance = 999u32;
    let connected = unsafe { ffi::LiGetEstimatedRttInfo(&mut rtt, &mut variance) };
    assert!(!connected, "expected LiGetEstimatedRttInfo to return false while disconnected");

    let t1 = unsafe { ffi::LiGetMicroseconds() };
    let t2 = unsafe { ffi::LiGetMicroseconds() };
    assert!(t2 >= t1);

    // Verify RTP stats C struct ABI layout and safe read-only invocation while disconnected.
    assert_eq!(std::mem::size_of::<ffi::RtpVideoStats>(), 8 * std::mem::size_of::<u32>());
    assert_eq!(std::mem::size_of::<ffi::RtpAudioStats>(), 8 * std::mem::size_of::<u32>());

    let mut vstats = ffi::RtpVideoStats {
        packet_count_video: 0xDEAD_BEEF,
        packet_count_fec: 0xDEAD_BEEF,
        packet_count_fec_recovered: 0xDEAD_BEEF,
        packet_count_fec_failed: 0xDEAD_BEEF,
        packet_count_oos: 0xDEAD_BEEF,
        packet_count_invalid: 0xDEAD_BEEF,
        packet_count_fec_invalid: 0xDEAD_BEEF,
        byte_count_received: 0xDEAD_BEEF,
    };
    let mut astats = ffi::RtpAudioStats {
        packet_count_audio: 0xDEAD_BEEF,
        packet_count_fec: 0xDEAD_BEEF,
        packet_count_fec_recovered: 0xDEAD_BEEF,
        packet_count_fec_failed: 0xDEAD_BEEF,
        packet_count_oos: 0xDEAD_BEEF,
        packet_count_invalid: 0xDEAD_BEEF,
        packet_count_fec_invalid: 0xDEAD_BEEF,
        byte_count_received: 0xDEAD_BEEF,
    };
    unsafe {
        ffi::LiGetRTPVideoStats(&mut vstats);
        ffi::LiGetRTPAudioStats(&mut astats);
    }
    assert_eq!(vstats, ffi::RtpVideoStats::default());
    assert_eq!(astats, ffi::RtpAudioStats::default());
}

#[test]
fn stream_config_maps_to_ffi_stream_configuration() {
    let mut cfg = StreamConfig::from_preset("192.168.1.88:47989".into(), QualityPreset::Original);
    cfg.hdr = true;
    cfg.chroma_444 = true;

    let rikey = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC,
        0xFE,
    ];
    let rikey_id = 0x1234_5678u32;

    let ffi_cfg = cfg.to_ffi_stream_configuration(&rikey, rikey_id);
    assert_eq!(ffi_cfg.width, 3840);
    assert_eq!(ffi_cfg.height, 2160);
    assert_eq!(ffi_cfg.fps, 120);
    assert_eq!(ffi_cfg.bitrate, 90_000);
    assert_eq!(ffi_cfg.packet_size, DEFAULT_LAN_MTU_PACKET_SIZE as std::ffi::c_int);
    assert_eq!(ffi_cfg.streaming_remotely, ffi::STREAM_CFG_LOCAL);
    assert_eq!(ffi_cfg.client_refresh_rate_x100, 12_000);
    assert_eq!(ffi_cfg.audio_configuration, ffi::AUDIO_CONFIGURATION_STEREO);
    assert_ne!(ffi_cfg.supported_video_formats & ffi::VIDEO_FORMAT_H265, 0);
    assert_ne!(ffi_cfg.supported_video_formats & ffi::VIDEO_FORMAT_H265_MAIN10, 0);
    assert_ne!(ffi_cfg.supported_video_formats & ffi::VIDEO_FORMAT_H265_REXT8_444, 0);
    assert_ne!(ffi_cfg.supported_video_formats & ffi::VIDEO_FORMAT_H264, 0);

    let key_bytes: Vec<u8> = ffi_cfg.remote_input_aes_key.iter().map(|&c| c as u8).collect();
    assert_eq!(key_bytes.as_slice(), &rikey);

    let iv_bytes: Vec<u8> = ffi_cfg.remote_input_aes_iv.iter().map(|&c| c as u8).collect();
    assert_eq!(&iv_bytes[0..4], &[0x12, 0x34, 0x56, 0x78]);
    assert_eq!(&iv_bytes[4..16], &[0u8; 12]);

    // Verify remote/tunnel transport switches STREAM_CFG_REMOTE + 1024 MTU + fractional FPS.
    let mut remote_cfg =
        StreamConfig::from_preset("10.144.0.2:48189".into(), QualityPreset::Balanced)
            .with_remote_route(true, None);
    remote_cfg.fractional_fps_x1000 = Some(59_940);
    let remote_ffi = remote_cfg.to_ffi_stream_configuration(&rikey, rikey_id);
    assert_eq!(remote_ffi.streaming_remotely, ffi::STREAM_CFG_REMOTE);
    assert_eq!(
        remote_ffi.packet_size,
        DEFAULT_REMOTE_MTU_PACKET_SIZE as std::ffi::c_int
    );
    assert_eq!(remote_ffi.fps, 60);
    assert_eq!(remote_ffi.client_refresh_rate_x100, 5994);

    // Setting `is_remote = true` directly without overriding default LAN MTU still drops to 1024.
    let mut direct_remote =
        StreamConfig::from_preset("10.144.0.2:48189".into(), QualityPreset::Smooth);
    direct_remote.is_remote = true;
    let direct_remote_ffi = direct_remote.to_ffi_stream_configuration(&rikey, rikey_id);
    assert_eq!(direct_remote_ffi.streaming_remotely, ffi::STREAM_CFG_REMOTE);
    assert_eq!(
        direct_remote_ffi.packet_size,
        DEFAULT_REMOTE_MTU_PACKET_SIZE as std::ffi::c_int
    );

    // Custom explicit MTU is honored.
    let mut custom_mtu =
        StreamConfig::from_preset("192.168.1.88:48189".into(), QualityPreset::Smooth);
    custom_mtu.mtu_packet_size = 1280;
    let custom_mtu_ffi = custom_mtu.to_ffi_stream_configuration(&rikey, rikey_id);
    assert_eq!(custom_mtu_ffi.streaming_remotely, ffi::STREAM_CFG_LOCAL);
    assert_eq!(custom_mtu_ffi.packet_size, 1280);
}

#[test]
fn decode_unit_lentry_chain_reassembles_contiguous_annex_b() {
    let mut vps = vec![0x00u8, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0C];
    let mut sps = vec![0x00u8, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01];
    let mut pps = vec![0x00u8, 0x00, 0x00, 0x01, 0x44, 0x01];
    let mut idr = vec![0x00u8, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAA, 0xBB, 0xCC];

    let mut e4 = ffi::LEntry {
        next: std::ptr::null_mut(),
        data: idr.as_mut_ptr() as *mut c_char,
        length: idr.len() as std::ffi::c_int,
        buffer_type: ffi::BUFFER_TYPE_PICDATA,
    };
    let mut e3 = ffi::LEntry {
        next: &mut e4,
        data: pps.as_mut_ptr() as *mut c_char,
        length: pps.len() as std::ffi::c_int,
        buffer_type: ffi::BUFFER_TYPE_PPS,
    };
    let mut e2 = ffi::LEntry {
        next: &mut e3,
        data: sps.as_mut_ptr() as *mut c_char,
        length: sps.len() as std::ffi::c_int,
        buffer_type: ffi::BUFFER_TYPE_SPS,
    };
    let mut e1 = ffi::LEntry {
        next: &mut e2,
        data: vps.as_mut_ptr() as *mut c_char,
        length: vps.len() as std::ffi::c_int,
        buffer_type: ffi::BUFFER_TYPE_VPS,
    };

    let total_len = vps.len() + sps.len() + pps.len() + idr.len();
    let du = ffi::DecodeUnit {
        frame_number: 1,
        frame_type: ffi::FRAME_TYPE_IDR,
        frame_host_processing_latency: 15,
        receive_time_us: 1000,
        enqueue_time_us: 1200,
        presentation_time_us: 16_666,
        rtp_timestamp: 90_000,
        full_length: total_len as std::ffi::c_int,
        buffer_list: &mut e1,
        hdr_active: false,
        colorspace: ffi::COLORSPACE_REC_709 as u8,
    };

    let mut out = Vec::new();
    let written = unsafe { linkpulse_stream::session::reassemble_decode_unit_into(&du, &mut out) };
    assert_eq!(written, total_len);

    let mut expected = Vec::new();
    expected.extend_from_slice(&vps);
    expected.extend_from_slice(&sps);
    expected.extend_from_slice(&pps);
    expected.extend_from_slice(&idr);
    assert_eq!(out, expected);
}

// ============================================================================
// 2. ClientIdentity generation, reload, validation, and mTLS helpers
// ============================================================================

#[test]
fn client_identity_generates_persists_and_reloads_stably() {
    let dir = temp_test_dir("identity");

    let first = ClientIdentity::load_or_generate(&dir).expect("generate ClientIdentity");
    assert_eq!(first.unique_id().len(), 16);
    assert!(first.unique_id().bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(first.cert_pem().contains("BEGIN CERTIFICATE"));
    assert!(first.key_pem().contains("BEGIN PRIVATE KEY"));

    // Verify RSA-2048 key and self-signed certificate validity.
    let key = first.private_key().expect("parse private key");
    assert_eq!(key.bits(), 2048);
    let cert = first.cert_x509().expect("parse x509 cert");
    assert!(cert.verify(&key).expect("verify self-signed cert"));
    assert!(!first.cert_signature_bytes().expect("cert sig").is_empty());

    // Verify reqwest mTLS Identity helper and PKCS#12 helper both succeed.
    let _reqwest_id = first
        .reqwest_identity()
        .expect("build reqwest::Identity for rustls mTLS");
    let p12_der = first.pkcs12_der("test-pass").expect("build PKCS12 DER");
    let parsed_p12 = Pkcs12::from_der(&p12_der)
        .expect("parse PKCS12 DER")
        .parse2("test-pass")
        .expect("decrypt PKCS12");
    assert!(parsed_p12.cert.is_some());
    assert!(parsed_p12.pkey.is_some());

    // Reload from the same directory: must match byte-for-byte.
    let reloaded = ClientIdentity::load_or_generate(&dir).expect("reload ClientIdentity");
    assert_eq!(first.unique_id(), reloaded.unique_id());
    assert_eq!(first.cert_pem(), reloaded.cert_pem());
    assert_eq!(first.key_pem(), reloaded.key_pem());

    // Corrupt cert file and verify recovery preserves unique_id while regenerating valid pair.
    std::fs::write(dir.join("client_cert.pem"), "not a valid pem").expect("corrupt cert");
    let recovered = ClientIdentity::load_or_generate(&dir).expect("recover ClientIdentity");
    assert_eq!(recovered.unique_id(), first.unique_id());
    assert_ne!(recovered.cert_pem(), first.cert_pem());
    assert!(recovered.reqwest_identity().is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn client_identity_rejects_mismatched_keypair_and_bad_unique_id() {
    let a = ClientIdentity::generate_ephemeral().expect("gen a");
    let b = ClientIdentity::generate_ephemeral().expect("gen b");

    let mismatch = ClientIdentity::from_pem(
        a.unique_id().to_string(),
        a.cert_pem().to_string(),
        b.key_pem().to_string(),
    );
    assert!(matches!(mismatch, Err(StreamError::Identity(_))));

    let bad_uid = ClientIdentity::from_pem(
        "too-short".into(),
        a.cert_pem().to_string(),
        a.key_pem().to_string(),
    );
    assert!(matches!(bad_uid, Err(StreamError::Identity(_))));
}

#[test]
fn client_identity_rsa_oaep_sha256_encrypt_decrypt_roundtrip() {
    let recipient = ClientIdentity::generate_ephemeral().expect("recipient identity");
    let other = ClientIdentity::generate_ephemeral().expect("other identity");

    let spki_from_id = recipient.spki_sha256().expect("client spki");
    let spki_from_pem =
        ApolloClient::server_spki_sha256_from_pem(recipient.cert_pem()).expect("spki from pem");
    assert_eq!(spki_from_id, spki_from_pem);
    assert!(spki_from_id.starts_with("spki-"));
    assert_eq!(spki_from_id.len(), 5 + 64);

    let otp_envelope_json = br#"{"pin":"4829","passphrase":"one-time-lan-secret-99"}"#;

    // Encrypt using X.509 certificate PEM and decrypt with matching private key.
    let ct1 = ClientIdentity::encrypt_with_public_key_pem(recipient.cert_pem(), otp_envelope_json)
        .expect("RSA-OAEP encrypt with cert PEM");
    let ct2 = ClientIdentity::encrypt_with_public_key_pem(recipient.cert_pem(), otp_envelope_json)
        .expect("RSA-OAEP second encrypt");
    // OAEP is randomized, so two ciphertexts of the same plaintext must differ.
    assert_ne!(ct1, ct2);
    assert_eq!(ct1.len(), 256); // RSA-2048 modulus size

    let pt1 = recipient
        .decrypt_with_private_key(&ct1)
        .expect("decrypt ct1");
    assert_eq!(pt1.as_slice(), otp_envelope_json);

    // Encrypt using raw SPKI `BEGIN PUBLIC KEY` PEM as well.
    let pubkey_pem = String::from_utf8(
        recipient
            .cert_x509()
            .unwrap()
            .public_key()
            .unwrap()
            .public_key_to_pem()
            .unwrap(),
    )
    .unwrap();
    let ct_pub = ClientIdentity::encrypt_with_public_key_pem(&pubkey_pem, otp_envelope_json)
        .expect("RSA-OAEP encrypt with PUBLIC KEY PEM");
    let pt_pub = recipient
        .decrypt_with_private_key(&ct_pub)
        .expect("decrypt ct_pub");
    assert_eq!(pt_pub.as_slice(), otp_envelope_json);

    // Wrong private key must fail decryption.
    assert!(other.decrypt_with_private_key(&ct1).is_err());

    // Tampered ciphertext must fail OAEP integrity check.
    let mut tampered = ct1.clone();
    tampered[0] ^= 0x01;
    assert!(recipient.decrypt_with_private_key(&tampered).is_err());

    // Empty ciphertext must be rejected cleanly.
    assert!(recipient.decrypt_with_private_key(&[]).is_err());
}

// ============================================================================
// 3. XML parsing of Apollo /serverinfo, /applist, /launch, /resume
// ============================================================================

#[test]
fn parse_apollo_serverinfo_xml_fields() {
    let xml = r#"<?xml version="1.0" encoding="utf-16"?>
<root status_code="200">
  <hostname>WORKSTATION-RTX</hostname>
  <appversion>7.1.431.-1</appversion>
  <GfeVersion>3.23.0.74</GfeVersion>
  <uniqueid>9F8E7D6C5B4A3210</uniqueid>
  <HttpsPort>47984</HttpsPort>
  <ExternalPort>47989</ExternalPort>
  <MaxLumaPixelsHEVC>1869449984</MaxLumaPixelsHEVC>
  <mac>AA:BB:CC:DD:EE:FF</mac>
  <LocalIP>192.168.1.88</LocalIP>
  <ServerCodecModeSupport>197377</ServerCodecModeSupport>
  <PairStatus>1</PairStatus>
  <currentgame>881448767</currentgame>
  <state>SUNSHINE_SERVER_BUSY</state>
</root>"#;

    let info = parse_server_info_xml(xml).expect("parse /serverinfo XML");
    assert_eq!(info.hostname, "WORKSTATION-RTX");
    assert_eq!(info.appversion, "7.1.431.-1");
    assert_eq!(info.gfeversion, "3.23.0.74");
    assert_eq!(info.unique_id, "9F8E7D6C5B4A3210");
    assert_eq!(info.https_port, 47984);
    assert_eq!(info.external_port, Some(47989));
    assert_eq!(info.mac, "AA:BB:CC:DD:EE:FF");
    assert_eq!(info.local_ip, "192.168.1.88");
    assert_eq!(info.server_codec_mode_support, 197_377);
    assert!(info.pair_status);
    assert_eq!(info.current_game, 881_448_767);
    assert_eq!(info.state, "SUNSHINE_SERVER_BUSY");
    assert_eq!(info.max_luma_pixels_hevc, Some(1_869_449_984));
    assert_eq!(info.permission, None);
    assert_eq!(info.virtual_display_capable, None);
    assert_eq!(info.virtual_display_driver_ready, None);
    assert_eq!(info.current_game_uuid, None);
}

#[test]
fn parse_apollo_serverinfo_extended_fields() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<root status_code="200">
  <hostname>APOLLO-WIN11</hostname>
  <appversion>7.1.431.-1</appversion>
  <HttpsPort>48184</HttpsPort>
  <PairStatus>1</PairStatus>
  <Permission>117964799</Permission>
  <VirtualDisplayCapable>true</VirtualDisplayCapable>
  <VirtualDisplayDriverReady>false</VirtualDisplayDriverReady>
  <currentgame>881448767</currentgame>
  <currentgameuuid>9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d</currentgameuuid>
  <state>SUNSHINE_SERVER_BUSY</state>
</root>"#;

    let info = parse_server_info_xml(xml).expect("parse extended /serverinfo");
    assert_eq!(info.https_port, 48184);
    assert_eq!(info.permission, Some(117_964_799));
    assert_eq!(info.virtual_display_capable, Some(true));
    assert_eq!(info.virtual_display_driver_ready, Some(false));
    assert_eq!(
        info.current_game_uuid.as_deref(),
        Some("9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d")
    );

    // Numeric 1/0 booleans, hex Permission, and empty currentgameuuid.
    let xml_num = r#"<root status_code="200">
  <hostname>APOLLO-NUM</hostname>
  <appversion>7.1.431.-1</appversion>
  <Permission>0x03000000</Permission>
  <VirtualDisplayCapable>1</VirtualDisplayCapable>
  <VirtualDisplayDriverReady>0</VirtualDisplayDriverReady>
  <currentgameuuid></currentgameuuid>
</root>"#;
    let info_num = parse_server_info_xml(xml_num).expect("parse numeric /serverinfo");
    assert_eq!(info_num.permission, Some(0x0300_0000));
    assert_eq!(info_num.virtual_display_capable, Some(true));
    assert_eq!(info_num.virtual_display_driver_ready, Some(false));
    assert_eq!(info_num.current_game_uuid, None);
}

#[test]
fn parse_apollo_applist_and_desktop_selection() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<root status_code="200">
  <App>
    <IsHdrSupported>1</IsHdrSupported>
    <AppTitle>Steam Big Picture &amp; Games</AppTitle>
    <ID>1001</ID>
  </App>
  <App>
    <IsHdrSupported>1</IsHdrSupported>
    <AppTitle>Desktop</AppTitle>
    <ID>881448767</ID>
  </App>
</root>"#;

    let apps = parse_app_list_xml(xml).expect("parse /applist");
    assert_eq!(apps.len(), 2);
    assert_eq!(apps[0].id, 1001);
    assert_eq!(apps[0].title, "Steam Big Picture & Games");
    assert!(apps[0].hdr_supported);
    assert_eq!(apps[1].id, 881_448_767);
    assert_eq!(apps[1].title, "Desktop");

    assert_eq!(ApolloClient::select_desktop_app_id(&apps), Some(881_448_767));

    // Chinese "桌面" preference
    let cn_apps = vec![
        ApolloApp {
            id: 10,
            title: "Cyberpunk 2077".into(),
            hdr_supported: true,
        },
        ApolloApp {
            id: 20,
            title: "桌面".into(),
            hdr_supported: true,
        },
    ];
    assert_eq!(ApolloClient::select_desktop_app_id(&cn_apps), Some(20));

    // Fallback to first app when no Desktop / 桌面 exists
    let fallback_apps = vec![
        ApolloApp {
            id: 42,
            title: "Blender".into(),
            hdr_supported: false,
        },
        ApolloApp {
            id: 99,
            title: "VS Code".into(),
            hdr_supported: false,
        },
    ];
    assert_eq!(ApolloClient::select_desktop_app_id(&fallback_apps), Some(42));
    assert_eq!(ApolloClient::select_desktop_app_id(&[]), None);
}

#[test]
fn parse_launch_resume_and_error_xml() {
    let launch_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<root status_code="200">
  <gamesession>1</gamesession>
  <sessionUrl0>rtsp://192.168.1.88:48010</sessionUrl0>
</root>"#;
    let launch = parse_launch_response_xml(launch_xml, false).expect("parse /launch");
    assert_eq!(launch.session_url, "rtsp://192.168.1.88:48010");
    assert!(!launch.resumed);

    let resume_xml = r#"<root status_code="200"><resume>1</resume><sessionUrl0>rtsp://192.168.1.88:48010</sessionUrl0></root>"#;
    let resume = parse_launch_response_xml(resume_xml, true).expect("parse /resume");
    assert_eq!(resume.session_url, "rtsp://192.168.1.88:48010");
    assert!(resume.resumed);

    let err_xml = r#"<root status_code="401" status_message="Unauthorized"/>"#;
    let err = parse_server_info_xml(err_xml).unwrap_err();
    assert!(matches!(err, StreamError::RemoteError { code: 401, .. }));

    // Verify URL construction includes Apollo virtual display & corever=1
    let id = ClientIdentity::generate_ephemeral().expect("id");
    let client = ApolloClient::with_default_ports("192.168.1.88", id).expect("client");
    let mut cfg = StreamConfig::from_preset("192.168.1.88".into(), QualityPreset::Balanced);
    cfg.codec = VideoCodec::Hevc;
    cfg.virtual_display = true;
    let rikey = [0xABu8; 16];
    let url = client.build_launch_or_resume_url("/launch", 881_448_767, &cfg, &rikey, 12345);
    assert!(url.starts_with("https://192.168.1.88:47984/launch?"));
    assert!(url.contains("appid=881448767"));
    assert!(url.contains("mode=2560x1440x60"));
    assert!(url.contains("virtualDisplay=1"));
    assert!(url.contains("surroundAudioInfo=196610"));
    assert!(url.contains("rikey=abababababababababababababababab"));
    assert!(url.contains("rikeyid=12345"));
    assert!(url.ends_with("&corever=1"));
}

#[test]
fn launch_and_resume_url_includes_apollo_extensions() {
    let id = ClientIdentity::generate_ephemeral().expect("id");
    let client = ApolloClient::new("192.168.1.88", 48189, 48184, id).expect("client");
    let rikey = [0x11u8; 16];

    let mut cfg = StreamConfig::from_preset("192.168.1.88".into(), QualityPreset::Balanced);
    cfg.virtual_display = true;
    cfg.scale_factor = Some(150);
    cfg.app_uuid = Some("desktop-uuid-abc".into());
    cfg.fractional_fps_x1000 = Some(59_940);

    let launch_url =
        client.build_launch_or_resume_url("/launch", 881_448_767, &cfg, &rikey, 4242);
    assert!(launch_url.starts_with("https://192.168.1.88:48184/launch?"));
    assert!(launch_url.contains("appid=881448767"));
    assert!(launch_url.contains("appuuid=desktop-uuid-abc"));
    assert!(launch_url.contains("mode=2560x1440x59940"));
    assert!(launch_url.contains("virtualDisplay=1"));
    assert!(launch_url.contains("scaleFactor=150"));
    assert!(launch_url.ends_with("&corever=1"));

    // Verify scaleFactor clamping (100..=300) and omitting virtualDisplay when false.
    cfg.scale_factor = Some(50);
    cfg.virtual_display = false;
    let clamped_low = client.build_launch_or_resume_url("/resume", 881_448_767, &cfg, &rikey, 1);
    assert!(clamped_low.starts_with("https://192.168.1.88:48184/resume?"));
    assert!(clamped_low.contains("scaleFactor=100"));
    assert!(!clamped_low.contains("virtualDisplay="));

    cfg.scale_factor = Some(450);
    let clamped_high = client.build_launch_or_resume_url("/launch", 881_448_767, &cfg, &rikey, 1);
    assert!(clamped_high.contains("scaleFactor=300"));
}

#[test]
fn pair_with_otp_hash_vector_matches_apollo_nvhttp() {
    // Matches ClassicOldSong/Apollo src/nvhttp.cpp:
    // util::hex(crypto::hash(one_time_pin + salt + otp_passphrase), true) (uppercase SHA-256 hex)
    let actual = PairingCrypto::compute_otp_auth_hash(
        "1234",
        "00112233445566778899aabbccddeeff",
        "linkpulse-otp-secret",
    )
    .expect("compute otpauth hash");
    assert_eq!(
        actual,
        "31A9F37C728BBB4B3120043019A06AD0F6A6895C3034A967E5376177CD1809B6"
    );
    assert_eq!(actual.len(), 64);
    assert!(actual
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')));

    let diff_pin = PairingCrypto::compute_otp_auth_hash(
        "1235",
        "00112233445566778899aabbccddeeff",
        "linkpulse-otp-secret",
    )
    .expect("compute diff pin");
    assert_ne!(actual, diff_pin);

    let diff_pass = PairingCrypto::compute_otp_auth_hash(
        "1234",
        "00112233445566778899aabbccddeeff",
        "wrong-pass",
    )
    .expect("compute diff pass");
    assert_ne!(actual, diff_pass);
}

// ============================================================================
// 4. GameStream pairing crypto verification
// ============================================================================

#[test]
fn gamestream_pairing_crypto_helpers_roundtrip_and_verify() {
    let pin = PairingCrypto::generate_pin().expect("generate pin");
    assert_eq!(pin.len(), 4);
    assert!(pin.bytes().all(|b| b.is_ascii_digit()));

    // AES key derivation + AES-128-ECB no-padding round-trip
    let salt = [0x11u8; 16];
    let aes_key = PairingCrypto::derive_aes_key(&salt, "4829").expect("derive aes key");
    let aes_key_wrong = PairingCrypto::derive_aes_key(&salt, "0000").expect("derive wrong key");
    assert_ne!(aes_key, aes_key_wrong);

    let plaintext = [0x42u8; 48];
    let ciphertext = PairingCrypto::aes_128_ecb_encrypt(&aes_key, &plaintext).expect("encrypt");
    assert_eq!(ciphertext.len(), 48);
    assert_ne!(ciphertext.as_slice(), &plaintext);
    let decrypted = PairingCrypto::aes_128_ecb_decrypt(&aes_key, &ciphertext).expect("decrypt");
    assert_eq!(decrypted.as_slice(), &plaintext);

    // Non-block-aligned input must be rejected.
    assert!(PairingCrypto::aes_128_ecb_encrypt(&aes_key, &[1, 2, 3]).is_err());

    // RSA-SHA256 signing & X.509 signature verification + challenge hash
    let id = ClientIdentity::generate_ephemeral().expect("identity");
    let key = id.private_key().expect("key");
    let cert = id.cert_x509().expect("cert");
    let secret = PairingCrypto::random_bytes::<16>().expect("secret");
    let sig = PairingCrypto::sign_sha256(&key, &secret).expect("sign");
    assert!(PairingCrypto::verify_cert_signature(&cert, &secret, &sig).expect("verify"));

    let mut tampered = secret;
    tampered[0] ^= 0xFF;
    assert!(!PairingCrypto::verify_cert_signature(&cert, &tampered, &sig).expect("verify tampered"));

    let challenge = [0x77u8; 16];
    let cert_sig = PairingCrypto::x509_signature_bytes(&cert);
    let h1 = PairingCrypto::compute_challenge_hash(&challenge, &cert_sig, &secret).expect("hash 1");
    let h2 = PairingCrypto::compute_challenge_hash(&challenge, &cert_sig, &secret).expect("hash 2");
    assert_eq!(h1, h2);

    // rikey + rikey_id helper
    let (_, rikey_id) = PairingCrypto::generate_rikey_and_id().expect("rikey");
    assert!(rikey_id > 0 && rikey_id <= i32::MAX as u32);
    let iv = PairingCrypto::rikey_id_to_aes_iv(0x0102_0304);
    assert_eq!(&iv[0..4], &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(&iv[4..16], &[0u8; 12]);
}

// ============================================================================
// 5. Full end-to-end HTTP + mTLS HTTPS mock Apollo pairing & session test
// ============================================================================

struct MockApolloState {
    server_cert_pem: String,
    server_cert: X509,
    server_key: PKey<openssl::pkey::Private>,
    pin_submitted: Option<String>,
    otp_ticket: Option<(String, String)>, // (pin, passphrase)
    aes_key: Option<[u8; 16]>,
    client_cert: Option<X509>,
    server_challenge: [u8; 16],
    server_secret: [u8; 16],
    paired_client_pem: Option<String>,
    clipboard_text: String,
    current_game: u32,
    unpair_count: usize,
    launch_count: usize,
    resume_count: usize,
}

fn generate_mock_server_cert() -> (String, X509, PKey<openssl::pkey::Private>) {
    let rsa = Rsa::generate(2048).expect("server rsa");
    let pkey = PKey::from_rsa(rsa).expect("server pkey");
    let mut name = X509NameBuilder::new().expect("name builder");
    name.append_entry_by_text("CN", "Mock Apollo Host")
        .expect("cn");
    let name = name.build();
    let serial = BigNum::from_u32(42)
        .expect("bn")
        .to_asn1_integer()
        .expect("serial");
    let nb = Asn1Time::days_from_now(0).expect("nb");
    let na = Asn1Time::days_from_now(365).expect("na");

    let mut b = X509::builder().expect("builder");
    b.set_version(2).expect("v");
    b.set_serial_number(&serial).expect("s");
    b.set_subject_name(&name).expect("subj");
    b.set_issuer_name(&name).expect("iss");
    b.set_not_before(&nb).expect("nb");
    b.set_not_after(&na).expect("na");
    b.set_pubkey(&pkey).expect("pk");
    b.sign(&pkey, MessageDigest::sha256()).expect("sign");
    let cert = b.build();
    let pem = String::from_utf8(cert.to_pem().expect("pem")).expect("utf8");
    (pem, cert, pkey)
}

fn parse_query_params(target: &str) -> (&str, std::collections::HashMap<String, String>) {
    let mut map = std::collections::HashMap::new();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    (path, map)
}

fn handle_mock_request(
    method: &str,
    is_https: bool,
    peer_cert_pem: Option<String>,
    target: &str,
    req_body: &str,
    state_arc: &Arc<(Mutex<MockApolloState>, std::sync::Condvar)>,
    https_port: u16,
) -> (u16, &'static str, String) {
    let (path, q) = parse_query_params(target);
    let (lock, cvar) = &**state_arc;

    match path {
        "/serverinfo" => {
            let st = lock.lock().unwrap();
            let paired = if is_https {
                match (&st.paired_client_pem, &peer_cert_pem) {
                    (Some(expected), Some(actual)) if expected == actual => 1,
                    _ => 0,
                }
            } else {
                0
            };
            let body = format!(
                r#"<?xml version="1.0" encoding="utf-8"?><root status_code="200"><hostname>MOCK-APOLLO</hostname><appversion>7.1.431.-1</appversion><GfeVersion>3.23.0.74</GfeVersion><HttpsPort>{https_port}</HttpsPort><ServerCodecModeSupport>197377</ServerCodecModeSupport><PairStatus>{paired}</PairStatus><Permission>117964799</Permission><VirtualDisplayCapable>true</VirtualDisplayCapable><VirtualDisplayDriverReady>true</VirtualDisplayDriverReady><currentgame>{}</currentgame><mac>AA:BB:CC:DD:EE:01</mac></root>"#,
                st.current_game
            );
            (200, "application/xml", body)
        }
        "/pair" if !is_https => {
            if q.get("phrase").map(|s| s.as_str()) == Some("getservercert") {
                let salt_str = q.get("salt").unwrap();
                let salt = hex_decode(salt_str).unwrap();
                let client_cert_bytes = hex_decode(q.get("clientcert").unwrap()).unwrap();
                let client_cert = X509::from_pem(&client_cert_bytes).unwrap();

                let mut st = lock.lock().unwrap();
                if let Some(otpauth) = q.get("otpauth") {
                    let effective_pin = if let Some((ref otp_pin, ref otp_pass)) = st.otp_ticket {
                        let expected_hash =
                            PairingCrypto::compute_otp_auth_hash(otp_pin, salt_str, otp_pass)
                                .unwrap();
                        if &expected_hash == otpauth {
                            let pin = otp_pin.clone();
                            st.otp_ticket = None; // one-time use
                            pin
                        } else {
                            // Mirror Apollo nvhttp.cpp: wrong otpauth derives key from random pin.
                            "9876543210abcdef".to_string()
                        }
                    } else {
                        return (
                            200,
                            "application/xml",
                            r#"<root status_code="503" status_message="OTP auth not available."/>"#
                                .into(),
                        );
                    };
                    st.aes_key = Some(PairingCrypto::derive_aes_key(&salt, &effective_pin).unwrap());
                    st.client_cert = Some(client_cert);
                    let plaincert_hex = hex_encode(st.server_cert_pem.as_bytes());
                    return (
                        200,
                        "application/xml",
                        format!(r#"<root status_code="200"><paired>1</paired><plaincert>{plaincert_hex}</plaincert></root>"#),
                    );
                }

                // Block until PIN is submitted (mirrors real Apollo `/api/pin` flow).
                while st.pin_submitted.is_none() {
                    let (guard, timeout) = cvar.wait_timeout(st, Duration::from_secs(5)).unwrap();
                    st = guard;
                    if timeout.timed_out() {
                        return (
                            200,
                            "application/xml",
                            r#"<root status_code="200"><paired>0</paired></root>"#.into(),
                        );
                    }
                }
                let pin = st.pin_submitted.clone().unwrap();
                st.aes_key = Some(PairingCrypto::derive_aes_key(&salt, &pin).unwrap());
                st.client_cert = Some(client_cert);
                let plaincert_hex = hex_encode(st.server_cert_pem.as_bytes());
                (
                    200,
                    "application/xml",
                    format!(r#"<root status_code="200"><paired>1</paired><plaincert>{plaincert_hex}</plaincert></root>"#),
                )
            } else if let Some(ch_hex) = q.get("clientchallenge") {
                let st = lock.lock().unwrap();
                let aes_key = st.aes_key.unwrap();
                let enc_ch = hex_decode(ch_hex).unwrap();
                let client_ch = PairingCrypto::aes_128_ecb_decrypt(&aes_key, &enc_ch).unwrap();
                let server_sig = PairingCrypto::x509_signature_bytes(&st.server_cert);
                let server_hash = PairingCrypto::compute_challenge_hash(
                    &client_ch,
                    &server_sig,
                    &st.server_secret,
                )
                .unwrap();
                let mut resp_plain = Vec::with_capacity(48);
                resp_plain.extend_from_slice(&server_hash);
                resp_plain.extend_from_slice(&st.server_challenge);
                let resp_enc = PairingCrypto::aes_128_ecb_encrypt(&aes_key, &resp_plain).unwrap();
                let resp_hex = hex_encode(&resp_enc);
                (
                    200,
                    "application/xml",
                    format!(r#"<root status_code="200"><paired>1</paired><challengeresponse>{resp_hex}</challengeresponse></root>"#),
                )
            } else if let Some(_scr_hex) = q.get("serverchallengeresp") {
                let st = lock.lock().unwrap();
                let sig = PairingCrypto::sign_sha256(&st.server_key, &st.server_secret).unwrap();
                let mut ps = Vec::with_capacity(16 + sig.len());
                ps.extend_from_slice(&st.server_secret);
                ps.extend_from_slice(&sig);
                let ps_hex = hex_encode(&ps);
                (
                    200,
                    "application/xml",
                    format!(r#"<root status_code="200"><paired>1</paired><pairingsecret>{ps_hex}</pairingsecret></root>"#),
                )
            } else if let Some(cps_hex) = q.get("clientpairingsecret") {
                let mut st = lock.lock().unwrap();
                let cps = hex_decode(cps_hex).unwrap();
                let client_secret = &cps[0..16];
                let client_sig = &cps[16..];
                let client_cert = st.client_cert.as_ref().unwrap();
                assert!(PairingCrypto::verify_cert_signature(
                    client_cert,
                    client_secret,
                    client_sig
                )
                .unwrap());
                let pem = String::from_utf8(client_cert.to_pem().unwrap()).unwrap();
                st.paired_client_pem = Some(pem);
                (
                    200,
                    "application/xml",
                    r#"<root status_code="200"><paired>1</paired></root>"#.into(),
                )
            } else {
                (
                    200,
                    "application/xml",
                    r#"<root status_code="400" status_message="Bad pair request"/>"#.into(),
                )
            }
        }
        "/pair" if is_https => {
            let st = lock.lock().unwrap();
            assert_eq!(q.get("phrase").map(|s| s.as_str()), Some("pairchallenge"));
            assert_eq!(
                st.paired_client_pem.as_deref(),
                peer_cert_pem.as_deref(),
                "mTLS peer cert must match paired client cert"
            );
            (
                200,
                "application/xml",
                r#"<root status_code="200"><paired>1</paired></root>"#.into(),
            )
        }
        "/unpair" => {
            let mut st = lock.lock().unwrap();
            st.unpair_count += 1;
            (200, "application/xml", r#"<root status_code="200"/>"#.into())
        }
        "/applist" if is_https => {
            let st = lock.lock().unwrap();
            assert_eq!(st.paired_client_pem.as_deref(), peer_cert_pem.as_deref());
            (
                200,
                "application/xml",
                r#"<root status_code="200"><App><ID>101</ID><AppTitle>Steam</AppTitle><IsHdrSupported>1</IsHdrSupported></App><App><ID>881448767</ID><AppTitle>Desktop</AppTitle><IsHdrSupported>1</IsHdrSupported></App></root>"#.into(),
            )
        }
        "/launch" if is_https => {
            let mut st = lock.lock().unwrap();
            st.launch_count += 1;
            st.current_game = q.get("appid").unwrap().parse().unwrap();
            assert_eq!(q.get("virtualDisplay").map(|s| s.as_str()), Some("1"));
            assert_eq!(q.get("corever").map(|s| s.as_str()), Some("1"));
            (
                200,
                "application/xml",
                r#"<root status_code="200"><gamesession>1</gamesession><sessionUrl0>rtsp://127.0.0.1:48010</sessionUrl0></root>"#.into(),
            )
        }
        "/resume" if is_https => {
            let mut st = lock.lock().unwrap();
            st.resume_count += 1;
            (
                200,
                "application/xml",
                r#"<root status_code="200"><resume>1</resume><sessionUrl0>rtsp://127.0.0.1:48010</sessionUrl0></root>"#.into(),
            )
        }
        "/cancel" if is_https => {
            let mut st = lock.lock().unwrap();
            st.current_game = 0;
            (
                200,
                "application/xml",
                r#"<root status_code="200"><cancel>1</cancel></root>"#.into(),
            )
        }
        "/actions/clipboard" if is_https => {
            let mut st = lock.lock().unwrap();
            if st.paired_client_pem.as_deref() != peer_cert_pem.as_deref() {
                return (401, "text/plain", "Unauthorized".into());
            }
            if q.get("type").map(|s| s.as_str()) != Some("text") {
                return (400, "text/plain", "Unsupported clipboard type".into());
            }
            match method {
                "GET" => (200, "text/plain; charset=utf-8", st.clipboard_text.clone()),
                "POST" => {
                    st.clipboard_text = req_body.to_string();
                    (200, "text/plain; charset=utf-8", String::new())
                }
                _ => (405, "text/plain", "Method not allowed".into()),
            }
        }
        _ => (
            404,
            "application/xml",
            r#"<root status_code="404" status_message="Not found"/>"#.into(),
        ),
    }
}

fn read_http_request<R: Read>(stream: &mut R) -> Option<(String, String, String)> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).ok()? == 0 {
        return None;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut content_length = 0usize;
    let mut line = String::new();
    while reader.read_line(&mut line).is_ok() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
        line.clear();
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    let body_str = String::from_utf8(body).unwrap_or_default();
    Some((method, target, body_str))
}

fn spawn_mock_apollo_servers(
    state: Arc<(Mutex<MockApolloState>, std::sync::Condvar)>,
) -> (u16, u16) {
    let http_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock HTTP");
    let https_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock HTTPS");
    let http_port = http_listener.local_addr().unwrap().port();
    let https_port = https_listener.local_addr().unwrap().port();

    // Build OpenSSL TLS acceptor requesting mTLS client cert (accepting self-signed client certs).
    let (server_cert, server_key) = {
        let st = state.0.lock().unwrap();
        (st.server_cert.clone(), st.server_key.clone())
    };
    let mut acceptor_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor_builder.set_private_key(&server_key).unwrap();
    acceptor_builder.set_certificate(&server_cert).unwrap();
    acceptor_builder.set_verify_callback(SslVerifyMode::PEER, |_, _| true);
    let acceptor = Arc::new(acceptor_builder.build());

    // Plain HTTP server thread
    let http_state = Arc::clone(&state);
    std::thread::spawn(move || {
        for mut stream in http_listener.incoming().flatten() {
            let st = Arc::clone(&http_state);
            std::thread::spawn(move || {
                if let Some((method, target, req_body)) = read_http_request(&mut stream) {
                    let (status, content_type, body) = handle_mock_request(
                        &method,
                        false,
                        None,
                        &target,
                        &req_body,
                        &st,
                        https_port,
                    );
                    let reason = if status == 200 { "OK" } else { "Error" };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            });
        }
    });

    // mTLS HTTPS server thread
    let https_state = Arc::clone(&state);
    std::thread::spawn(move || {
        for stream in https_listener.incoming().flatten() {
            let st = Arc::clone(&https_state);
            let acc = Arc::clone(&acceptor);
            std::thread::spawn(move || {
                if let Ok(mut tls) = acc.accept(stream) {
                    let peer_pem = tls
                        .ssl()
                        .peer_certificate()
                        .and_then(|c| c.to_pem().ok())
                        .and_then(|b| String::from_utf8(b).ok());
                    let Some((method, target, req_body)) = read_http_request(&mut tls) else {
                        return;
                    };
                    let (status, content_type, body) = handle_mock_request(
                        &method,
                        true,
                        peer_pem,
                        &target,
                        &req_body,
                        &st,
                        https_port,
                    );
                    let reason = if status == 200 { "OK" } else { "Error" };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = tls.write_all(resp.as_bytes());
                    let _ = tls.flush();
                }
            });
        }
    });

    (http_port, https_port)
}

fn new_mock_state(
    server_cert_pem: String,
    server_cert: X509,
    server_key: PKey<openssl::pkey::Private>,
) -> Arc<(Mutex<MockApolloState>, std::sync::Condvar)> {
    Arc::new((
        Mutex::new(MockApolloState {
            server_cert_pem,
            server_cert,
            server_key,
            pin_submitted: None,
            otp_ticket: None,
            aes_key: None,
            client_cert: None,
            server_challenge: [0xA5u8; 16],
            server_secret: [0x5Au8; 16],
            paired_client_pem: None,
            clipboard_text: String::new(),
            current_game: 0,
            unpair_count: 0,
            launch_count: 0,
            resume_count: 0,
        }),
        std::sync::Condvar::new(),
    ))
}

#[tokio::test]
async fn spki_pin_rejects_mismatched_cert() {
    let (cert_a_pem, cert_a, key_a) = generate_mock_server_cert();
    let (cert_b_pem, cert_b, _key_b) = generate_mock_server_cert();

    let spki_a = ApolloClient::server_spki_sha256_from_pem(&cert_a_pem).expect("spki_a");
    let spki_b = ApolloClient::server_spki_sha256_from_pem(&cert_b_pem).expect("spki_b");
    assert_ne!(spki_a, spki_b);
    assert!(spki_a.starts_with("spki-"));
    assert_eq!(spki_a.len(), 5 + 64);

    // 1. Direct unit test on SpkiPinServerCertVerifier.
    assert!(SpkiPinServerCertVerifier::new("not-a-valid-spki").is_err());
    assert!(SpkiPinServerCertVerifier::new("spki-1234").is_err());

    let verifier = SpkiPinServerCertVerifier::new(&spki_a).expect("valid verifier");
    let cert_a_der = CertificateDer::from(cert_a.to_der().expect("cert_a der"));
    let cert_b_der = CertificateDer::from(cert_b.to_der().expect("cert_b der"));
    let garbage_der = CertificateDer::from(vec![0xFFu8, 0x00, 0x01]);
    let server_name = ServerName::try_from("127.0.0.1").expect("server name");
    let now = UnixTime::since_unix_epoch(Duration::from_secs(1_700_000_000));

    assert!(
        verifier
            .verify_server_cert(&cert_a_der, &[], &server_name, &[], now)
            .is_ok(),
        "matching cert DER must be accepted"
    );
    assert!(
        verifier
            .verify_server_cert(&cert_b_der, &[], &server_name, &[], now)
            .is_err(),
        "mismatched cert DER must be rejected"
    );
    assert!(
        verifier
            .verify_server_cert(&garbage_der, &[], &server_name, &[], now)
            .is_err(),
        "malformed cert DER must be rejected"
    );

    // 2. Live TLS handshake enforcement against mock OpenSSL HTTPS server serving cert_a.
    let state = new_mock_state(cert_a_pem.clone(), cert_a, key_a);
    let (http_port, https_port) = spawn_mock_apollo_servers(Arc::clone(&state));
    let identity = ClientIdentity::generate_ephemeral().expect("identity");

    // Unpinned client must refuse trusted HTTPS requests.
    let unpinned = ApolloClient::new("127.0.0.1", http_port, https_port, identity.clone())
        .expect("unpinned client");
    let unpinned_err = unpinned.server_info_https().await.unwrap_err();
    assert!(
        matches!(unpinned_err, StreamError::CertificatePinRequired),
        "expected CertificatePinRequired, got {unpinned_err:?}"
    );

    // Explicit unpaired probe captures live SPKI without mutating pin state.
    let (probed_spki, probed_pem) = unpinned
        .probe_unpaired_server_spki()
        .await
        .expect("probe unpaired server spki");
    assert_eq!(probed_spki, spki_a);
    assert_eq!(
        ApolloClient::server_spki_sha256_from_pem(&probed_pem).unwrap(),
        spki_a
    );
    assert_eq!(unpinned.pinned_server_spki(), None);

    // Client pinned to spki_a must succeed over mTLS HTTPS.
    let pinned_ok = ApolloClient::new("127.0.0.1", http_port, https_port, identity.clone())
        .expect("pinned_ok client")
        .with_pinned_server_spki(&spki_a);
    let info = pinned_ok
        .server_info_https()
        .await
        .expect("pinned_ok HTTPS /serverinfo should succeed");
    assert_eq!(info.hostname, "MOCK-APOLLO");

    // Client pinned to spki_b (different server key) must reject the TLS handshake.
    let pinned_wrong = ApolloClient::new("127.0.0.1", http_port, https_port, identity)
        .expect("pinned_wrong client")
        .with_pinned_server_spki(&spki_b);
    let mismatch_err = pinned_wrong
        .server_info_https()
        .await
        .expect_err("mismatched SPKI pin must reject TLS handshake");
    assert!(
        matches!(
            mismatch_err,
            StreamError::CertificatePinMismatch { .. } | StreamError::Http(_)
        ),
        "expected CertificatePinMismatch or TLS error, got {mismatch_err:?}"
    );
}

#[tokio::test]
async fn apollo_client_full_mtls_pairing_and_session_lifecycle() {
    let (server_cert_pem, server_cert, server_key) = generate_mock_server_cert();
    let expected_spki =
        ApolloClient::server_spki_sha256_from_pem(&server_cert_pem).expect("expected spki");
    let state = new_mock_state(server_cert_pem.clone(), server_cert, server_key);

    let (http_port, https_port) = spawn_mock_apollo_servers(Arc::clone(&state));
    let identity = ClientIdentity::generate_ephemeral().expect("ephemeral client identity");
    let client = ApolloClient::new("127.0.0.1", http_port, https_port, identity)
        .expect("ApolloClient::new")
        .with_pin_dispatch_delay(Duration::from_millis(20));

    // Before pairing, PairStatus is false (HTTPS unpinned falls back to HTTP /serverinfo).
    let before = client.server_info().await.expect("server_info before pair");
    assert!(!before.pair_status);
    assert_eq!(before.hostname, "MOCK-APOLLO");

    // Run full 4-step HTTP pairing + SPKI-pinned mTLS HTTPS pairchallenge.
    let pin_state = Arc::clone(&state);
    let pair_res = client
        .pair_with_pin_callback(move |pin| async move {
            let (lock, cvar) = &*pin_state;
            let mut st = lock.lock().unwrap();
            st.pin_submitted = Some(pin);
            cvar.notify_all();
            Ok::<(), String>(())
        })
        .await
        .expect("pairing should succeed");
    assert_eq!(pair_res.pin.len(), 4);
    assert_eq!(pair_res.server_cert_pem, server_cert_pem);
    assert_eq!(pair_res.server_spki_sha256, expected_spki);
    assert_eq!(client.pinned_server_spki().as_deref(), Some(expected_spki.as_str()));

    // After pairing, pinned HTTPS mTLS /serverinfo reports PairStatus = true.
    let after = client.server_info().await.expect("server_info after pair");
    assert!(after.pair_status);
    assert_eq!(after.permission, Some(117_964_799));
    assert_eq!(after.virtual_display_capable, Some(true));
    assert_eq!(after.virtual_display_driver_ready, Some(true));

    // Query /applist and select Desktop app over pinned mTLS.
    let desktop_id = client
        .find_desktop_app_id()
        .await
        .expect("find_desktop_app_id")
        .expect("Desktop app present");
    assert_eq!(desktop_id, 881_448_767);

    // First call -> /launch, second call with same app running -> /resume.
    let cfg = StreamConfig::from_preset("127.0.0.1".into(), QualityPreset::Balanced);
    let (rikey, rikey_id) = PairingCrypto::generate_rikey_and_id().expect("rikey");
    let launch_res = client
        .launch_or_resume(desktop_id, &cfg, &rikey, rikey_id)
        .await
        .expect("launch");
    assert!(!launch_res.resumed);
    assert_eq!(launch_res.session_url, "rtsp://127.0.0.1:48010");

    let resume_res = client
        .launch_or_resume(desktop_id, &cfg, &rikey, rikey_id)
        .await
        .expect("resume");
    assert!(resume_res.resumed);

    assert!(client.cancel_session().await.expect("cancel"));
    let st = state.0.lock().unwrap();
    assert_eq!(st.launch_count, 1);
    assert_eq!(st.resume_count, 1);
    assert_eq!(st.current_game, 0);
}

#[tokio::test]
async fn apollo_client_detects_wrong_pin_and_triggers_unpair() {
    let (server_cert_pem, server_cert, server_key) = generate_mock_server_cert();
    let state = new_mock_state(server_cert_pem, server_cert, server_key);

    let (http_port, https_port) = spawn_mock_apollo_servers(Arc::clone(&state));
    let identity = ClientIdentity::generate_ephemeral().expect("identity");
    let client = ApolloClient::new("127.0.0.1", http_port, https_port, identity)
        .expect("client")
        .with_pin_dispatch_delay(Duration::from_millis(20));

    let pin_state = Arc::clone(&state);
    let err = client
        .pair_with_pin_callback(move |pin| async move {
            // Submit a deliberately different PIN on the mock host.
            let wrong = if pin == "0000" { "9999" } else { "0000" };
            let (lock, cvar) = &*pin_state;
            let mut st = lock.lock().unwrap();
            st.pin_submitted = Some(wrong.to_string());
            cvar.notify_all();
            Ok::<(), String>(())
        })
        .await
        .unwrap_err();

    assert!(
        matches!(err, StreamError::IncorrectPin),
        "expected IncorrectPin, got {err:?}"
    );
    let st = state.0.lock().unwrap();
    assert!(
        st.unpair_count >= 1,
        "expected /unpair cleanup after failed pairing"
    );
}

#[tokio::test]
async fn apollo_client_pair_with_otp_and_clipboard_mtls_roundtrip() {
    let (server_cert_pem, server_cert, server_key) = generate_mock_server_cert();
    let expected_spki =
        ApolloClient::server_spki_sha256_from_pem(&server_cert_pem).expect("expected spki");
    let state = new_mock_state(server_cert_pem.clone(), server_cert, server_key);
    let (http_port, https_port) = spawn_mock_apollo_servers(Arc::clone(&state));

    // 1. Mismatched expected SPKI prefix must abort OTP pairing and invoke /unpair.
    {
        let mut st = state.0.lock().unwrap();
        st.otp_ticket = Some(("4829".into(), "lan-otp-pass-1".into()));
    }
    let bad_prefix = if expected_spki.starts_with("spki-0000") {
        "spki-ffff"
    } else {
        "spki-0000"
    };
    let identity_mismatch = ClientIdentity::generate_ephemeral().expect("identity");
    let client_mismatch = ApolloClient::new("127.0.0.1", http_port, https_port, identity_mismatch)
        .expect("client");
    let mismatch_err = client_mismatch
        .pair_with_otp("4829", "lan-otp-pass-1", Some(bad_prefix))
        .await
        .unwrap_err();
    assert!(
        matches!(mismatch_err, StreamError::CertificatePinMismatch { .. }),
        "expected CertificatePinMismatch, got {mismatch_err:?}"
    );
    assert!(state.0.lock().unwrap().unpair_count >= 1);

    // 2. Wrong OTP passphrase fails with IncorrectPin (mirroring Apollo random-pin fallback).
    {
        let mut st = state.0.lock().unwrap();
        st.otp_ticket = Some(("4829".into(), "real-passphrase".into()));
    }
    let identity_wrong_pass = ClientIdentity::generate_ephemeral().expect("identity");
    let client_wrong_pass =
        ApolloClient::new("127.0.0.1", http_port, https_port, identity_wrong_pass)
            .expect("client");
    let wrong_pass_err = client_wrong_pass
        .pair_with_otp("4829", "wrong-passphrase", None)
        .await
        .unwrap_err();
    assert!(
        matches!(wrong_pass_err, StreamError::IncorrectPin),
        "expected IncorrectPin on wrong OTP passphrase, got {wrong_pass_err:?}"
    );

    // 3. Valid OTP pairing with matching SPKI prefix succeeds, pins SPKI, and unlocks clipboard mTLS.
    {
        let mut st = state.0.lock().unwrap();
        st.otp_ticket = Some(("7391".into(), "secret-otp-passphrase-2026".into()));
    }
    let spki_prefix = &expected_spki[..17]; // "spki-" + 12 hex chars
    let identity = ClientIdentity::generate_ephemeral().expect("identity");
    let client = ApolloClient::new("127.0.0.1", http_port, https_port, identity).expect("client");
    let pair_res = client
        .pair_with_otp("7391", "secret-otp-passphrase-2026", Some(spki_prefix))
        .await
        .expect("OTP pairing should succeed");
    assert_eq!(pair_res.pin, "7391");
    assert_eq!(pair_res.server_cert_pem, server_cert_pem);
    assert_eq!(pair_res.server_spki_sha256, expected_spki);
    assert_eq!(
        client.pinned_server_spki().as_deref(),
        Some(expected_spki.as_str())
    );

    // Clipboard roundtrip over strictly pinned mTLS HTTPS.
    let sample_text = "LinkPulse 瞬连 clipboard sync ✓";
    client
        .set_clipboard_text(sample_text)
        .await
        .expect("set_clipboard_text");
    let read_back = client
        .get_clipboard_text()
        .await
        .expect("get_clipboard_text");
    assert_eq!(read_back, sample_text);
}

// ============================================================================
// 6. P0 secret-store key injection, full SPKI verification & Limelight C log bridge
// ============================================================================

#[test]
fn client_identity_secret_store_avoids_plaintext_disk_and_cleans_legacy_key() {
    use std::collections::HashMap;
    use linkpulse_stream::identity::{KeyMaterialStore, CLIENT_PRIVATE_KEY_SECRET_ID};

    struct VaultMock(Mutex<HashMap<String, Vec<u8>>>);
    impl KeyMaterialStore for VaultMock {
        fn read_secret(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
            Ok(self.0.lock().unwrap().get(key).cloned())
        }
        fn write_secret(&self, key: &str, value: &[u8]) -> Result<(), String> {
            self.0
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_vec());
            Ok(())
        }
    }

    // 1. New identity via secret store never writes `client_key.pem`.
    let fresh_dir = temp_test_dir("vault-fresh");
    let vault = VaultMock(Mutex::new(HashMap::new()));
    let id = ClientIdentity::load_or_generate_with_key_store(&fresh_dir, &vault)
        .expect("generate via KeyMaterialStore");
    assert!(!ClientIdentity::has_legacy_plaintext_key(&fresh_dir));
    assert!(fresh_dir.join("client_cert.pem").exists());
    assert!(fresh_dir.join("unique_id").exists());
    assert!(vault
        .read_secret(CLIENT_PRIVATE_KEY_SECRET_ID)
        .unwrap()
        .is_some());

    // Reload returns exact same identity & SPKI.
    let reloaded = ClientIdentity::load_or_generate_with_key_store(&fresh_dir, &vault)
        .expect("reload via KeyMaterialStore");
    assert_eq!(reloaded.spki_sha256().unwrap(), id.spki_sha256().unwrap());
    assert_eq!(reloaded.key_pem(), id.key_pem());

    // 2. Legacy plaintext migration: preserves exact SPKI and deletes `client_key.pem`,
    //    and preserves legacy file if vault write fails.
    let legacy_dir = temp_test_dir("vault-legacy");
    let legacy = ClientIdentity::load_or_generate(&legacy_dir).expect("create legacy plaintext");
    assert!(ClientIdentity::has_legacy_plaintext_key(&legacy_dir));

    let failed_migrate = ClientIdentity::load_or_generate_with_secret_store(
        &legacy_dir,
        || Ok::<Option<Vec<u8>>, String>(None),
        |_| Err::<(), String>("vault unavailable".into()),
    );
    assert!(matches!(failed_migrate, Err(StreamError::Identity(_))));
    assert!(
        ClientIdentity::has_legacy_plaintext_key(&legacy_dir),
        "legacy key must NOT be deleted when vault migration write fails"
    );

    let migrate_vault = VaultMock(Mutex::new(HashMap::new()));
    let migrated = ClientIdentity::load_or_generate_with_key_store(&legacy_dir, &migrate_vault)
        .expect("migrate legacy plaintext key into vault");
    assert_eq!(migrated.unique_id(), legacy.unique_id());
    assert_eq!(migrated.cert_pem(), legacy.cert_pem());
    assert_eq!(migrated.key_pem(), legacy.key_pem());
    assert!(!ClientIdentity::has_legacy_plaintext_key(&legacy_dir));

    // 3. Leftover plaintext `client_key.pem` alongside an already-vaulted key is cleaned up on load.
    std::fs::write(
        ClientIdentity::legacy_plaintext_key_path(&legacy_dir),
        migrated.key_pem(),
    )
    .expect("recreate lingering plaintext key");
    assert!(ClientIdentity::has_legacy_plaintext_key(&legacy_dir));
    let cleaned = ClientIdentity::load_or_generate_with_key_store(&legacy_dir, &migrate_vault)
        .expect("load vaulted identity and clean lingering plaintext key");
    assert_eq!(cleaned.spki_sha256().unwrap(), legacy.spki_sha256().unwrap());
    assert!(!ClientIdentity::has_legacy_plaintext_key(&legacy_dir));

    let _ = std::fs::remove_dir_all(&fresh_dir);
    let _ = std::fs::remove_dir_all(&legacy_dir);
}

#[tokio::test]
async fn full_spki_verification_and_strict_pairing_reject_truncated_or_mismatched_pins() {
    use linkpulse_stream::apollo_http::{
        normalize_spki_sha256, verify_full_spki_sha256, verify_server_cert_der_spki,
        verify_server_cert_pem_spki,
    };

    let (server_cert_pem, server_cert, server_key) = generate_mock_server_cert();
    let (other_cert_pem, _other_cert, _other_key) = generate_mock_server_cert();
    let expected_spki =
        ApolloClient::server_spki_sha256_from_pem(&server_cert_pem).expect("expected spki");
    let other_spki =
        ApolloClient::server_spki_sha256_from_pem(&other_cert_pem).expect("other spki");
    assert_ne!(expected_spki, other_spki);

    // 1. Canonicalization & full 256-bit SPKI verification helpers.
    assert_eq!(
        normalize_spki_sha256(&format!("  {}  ", expected_spki.to_ascii_uppercase())).unwrap(),
        expected_spki
    );
    assert!(matches!(
        normalize_spki_sha256(&expected_spki[..17]),
        Err(StreamError::InvalidArgument(_))
    ));
    verify_full_spki_sha256(&expected_spki, &expected_spki.to_ascii_uppercase())
        .expect("identical full SPKI must verify");
    assert!(matches!(
        verify_full_spki_sha256(&expected_spki, &expected_spki[..17]),
        Err(StreamError::InvalidArgument(_))
    ));
    assert!(matches!(
        verify_full_spki_sha256(&expected_spki, &other_spki),
        Err(StreamError::CertificatePinMismatch { .. })
    ));

    // PEM & DER verification + trailing-byte DER smuggling rejection.
    assert_eq!(
        verify_server_cert_pem_spki(&server_cert_pem, &expected_spki).unwrap(),
        expected_spki
    );
    let cert_der = server_cert.to_der().expect("server cert der");
    assert_eq!(
        verify_server_cert_der_spki(&cert_der, &expected_spki).unwrap(),
        expected_spki
    );
    let mut smuggled_der = cert_der.clone();
    smuggled_der.push(0x00);
    assert!(matches!(
        verify_server_cert_der_spki(&smuggled_der, &expected_spki),
        Err(StreamError::Crypto(_))
    ));

    // Validating builder rejects truncated pins upfront.
    let id = ClientIdentity::generate_ephemeral().expect("id");
    assert!(matches!(
        ApolloClient::with_default_ports("127.0.0.1", id.clone())
            .unwrap()
            .try_with_pinned_server_spki(&expected_spki[..17]),
        Err(StreamError::InvalidArgument(_))
    ));

    // 2. Strict OTP and PIN pairing against mock Apollo host.
    let state = new_mock_state(server_cert_pem.clone(), server_cert, server_key);
    let (http_port, https_port) = spawn_mock_apollo_servers(Arc::clone(&state));

    // Truncated prefix MUST be rejected by `pair_with_otp_strict` BEFORE touching network.
    let client_strict = ApolloClient::new("127.0.0.1", http_port, https_port, id.clone())
        .expect("client_strict");
    assert!(matches!(
        client_strict
            .pair_with_otp_strict("7391", "secret-pass", &expected_spki[..17])
            .await,
        Err(StreamError::InvalidArgument(_))
    ));
    assert_eq!(state.0.lock().unwrap().unpair_count, 0);

    // Mismatched full SPKI MUST fail with CertificatePinMismatch and call /unpair.
    {
        let mut st = state.0.lock().unwrap();
        st.otp_ticket = Some(("7391".into(), "secret-pass-strict".into()));
    }
    let mismatch_err = client_strict
        .pair_with_otp_strict("7391", "secret-pass-strict", &other_spki)
        .await
        .unwrap_err();
    assert!(matches!(
        mismatch_err,
        StreamError::CertificatePinMismatch { ref expected, ref actual }
            if expected == &other_spki && actual == &expected_spki
    ));
    assert!(state.0.lock().unwrap().unpair_count >= 1);

    // Exact full 64-hex SPKI succeeds and pins the client.
    {
        let mut st = state.0.lock().unwrap();
        st.otp_ticket = Some(("7391".into(), "secret-pass-strict-ok".into()));
    }
    let ok_pair = client_strict
        .pair_with_otp_strict("7391", "secret-pass-strict-ok", &expected_spki)
        .await
        .expect("pair_with_otp_strict must succeed on exact full SPKI");
    assert_eq!(ok_pair.server_spki_sha256, expected_spki);
    assert_eq!(
        client_strict.pinned_server_spki().as_deref(),
        Some(expected_spki.as_str())
    );

    // Strict PIN callback pairing rejects truncated SPKI upfront and succeeds on exact full SPKI.
    let id_pin = ClientIdentity::generate_ephemeral().expect("id_pin");
    let client_pin = ApolloClient::new("127.0.0.1", http_port, https_port, id_pin)
        .expect("client_pin")
        .with_pin_dispatch_delay(Duration::from_millis(20));
    assert!(matches!(
        client_pin
            .pair_with_pin_callback_strict(&expected_spki[..17], |_| async {
                Ok::<(), String>(())
            })
            .await,
        Err(StreamError::InvalidArgument(_))
    ));

    let pin_state = Arc::clone(&state);
    let pin_pair = client_pin
        .pair_with_pin_callback_strict(&expected_spki, move |pin| async move {
            let (lock, cvar) = &*pin_state;
            let mut st = lock.lock().unwrap();
            st.pin_submitted = Some(pin);
            cvar.notify_all();
            Ok::<(), String>(())
        })
        .await
        .expect("pair_with_pin_callback_strict should succeed");
    assert_eq!(pin_pair.server_spki_sha256, expected_spki);
}

#[test]
fn moonlight_common_c_limelog_bridges_end_to_end_into_tracing() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use linkpulse_stream::session::{
        install_moonlight_tracing_logger, is_moonlight_tracing_logger_installed,
    };
    use linkpulse_stream::{MoonlightSession, ServerInfo, VideoFrameSink, VideoFrameType, DR_OK};
    use tracing::field::{Field, Visit};
    use tracing::{Event, Id, Level, Metadata, Subscriber};

    struct NoopSink;
    impl VideoFrameSink for NoopSink {
        fn submit_decode_unit(&self, _: i32, _: VideoFrameType, _: &[u8], _: u64) -> i32 {
            DR_OK
        }
    }

    struct CaptureSub {
        logs: Arc<Mutex<Vec<(Level, String, String)>>>,
        next_id: AtomicUsize,
    }
    struct MsgVis(String);
    impl Visit for MsgVis {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            if field.name() == "message" {
                self.0 = value.to_string();
            }
        }
    }
    impl Subscriber for CaptureSub {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> Id {
            Id::from_u64((self.next_id.fetch_add(1, Ordering::Relaxed) + 1) as u64)
        }
        fn record(&self, _: &Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut v = MsgVis(String::new());
            event.record(&mut v);
            self.logs.lock().unwrap().push((
                *event.metadata().level(),
                event.metadata().target().to_string(),
                v.0,
            ));
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    install_moonlight_tracing_logger().expect("install logging bridge");
    assert!(is_moonlight_tracing_logger_installed());
    // Idempotent second call must also succeed.
    install_moonlight_tracing_logger().expect("idempotent logging bridge install");

    let logs = Arc::new(Mutex::new(Vec::new()));
    let sub = CaptureSub {
        logs: Arc::clone(&logs),
        next_id: AtomicUsize::new(0),
    };

    // Trigger a genuine `Limelog("Unsupported server version: %s\n", ...)` inside
    // `third_party/moonlight-common-c/src/Connection.c` without opening sockets or threads.
    let bad_server = ServerInfo {
        hostname: "OLD-HOST".into(),
        appversion: "1.0.0.0".into(),
        gfeversion: "1.0.0.0".into(),
        unique_id: "0123456789ABCDEF".into(),
        mac: "00:00:00:00:00:00".into(),
        local_ip: "127.0.0.1".into(),
        https_port: 48184,
        external_port: None,
        pair_status: true,
        current_game: 0,
        state: "IDLE".into(),
        server_codec_mode_support: ffi::SCM_H264,
        max_luma_pixels_hevc: None,
        permission: None,
        virtual_display_capable: None,
        virtual_display_driver_ready: None,
        current_game_uuid: None,
    };
    let cfg = StreamConfig::from_preset("127.0.0.1".into(), QualityPreset::Smooth);
    let err = tracing::subscriber::with_default(sub, || {
        MoonlightSession::start(
            &bad_server,
            None,
            &cfg,
            [0x11u8; 16],
            1,
            Arc::new(NoopSink),
            None,
            None,
        )
    })
    .err()
    .expect("unsupported server version must fail LiStartConnection");
    assert!(matches!(err, StreamError::ConnectionFailed(_)));

    let recorded = logs.lock().unwrap();
    assert!(
        recorded.iter().any(|(lvl, target, msg)| {
            *lvl == Level::WARN
                && target == "moonlight_common_c"
                && msg.contains("Unsupported server version: 1.0.0.0")
        }),
        "expected real C Limelog message bridged to tracing, got: {:?}",
        *recorded
    );
}
