use std::ffi::c_char;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use linkpulse_proto::{QualityPreset, VideoCodec};
use linkpulse_stream::apollo_http::{hex_decode, hex_encode};
use linkpulse_stream::ffi;
use linkpulse_stream::{
    parse_app_list_xml, parse_launch_response_xml, parse_server_info_xml, ApolloApp, ApolloClient,
    ClientIdentity, PairingCrypto, StreamConfig, StreamError,
};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod, SslVerifyMode};
use openssl::x509::{X509NameBuilder, X509};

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
    assert_eq!(ffi_cfg.streaming_remotely, ffi::STREAM_CFG_LOCAL);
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
    aes_key: Option<[u8; 16]>,
    client_cert: Option<X509>,
    server_challenge: [u8; 16],
    server_secret: [u8; 16],
    paired_client_pem: Option<String>,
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
    is_https: bool,
    peer_cert_pem: Option<String>,
    target: &str,
    state_arc: &Arc<(Mutex<MockApolloState>, std::sync::Condvar)>,
    https_port: u16,
) -> String {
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
            format!(
                r#"<?xml version="1.0" encoding="utf-8"?><root status_code="200"><hostname>MOCK-APOLLO</hostname><appversion>7.1.431.-1</appversion><GfeVersion>3.23.0.74</GfeVersion><HttpsPort>{https_port}</HttpsPort><ServerCodecModeSupport>197377</ServerCodecModeSupport><PairStatus>{paired}</PairStatus><currentgame>{}</currentgame><mac>AA:BB:CC:DD:EE:01</mac></root>"#,
                st.current_game
            )
        }
        "/pair" if !is_https => {
            if q.get("phrase").map(|s| s.as_str()) == Some("getservercert") {
                let salt = hex_decode(q.get("salt").unwrap()).unwrap();
                let client_cert_bytes = hex_decode(q.get("clientcert").unwrap()).unwrap();
                let client_cert = X509::from_pem(&client_cert_bytes).unwrap();

                // Block until PIN is submitted (mirrors real Apollo `/api/pin` flow).
                let mut st = lock.lock().unwrap();
                while st.pin_submitted.is_none() {
                    let (guard, timeout) = cvar.wait_timeout(st, Duration::from_secs(5)).unwrap();
                    st = guard;
                    if timeout.timed_out() {
                        return r#"<root status_code="200"><paired>0</paired></root>"#.into();
                    }
                }
                let pin = st.pin_submitted.clone().unwrap();
                st.aes_key = Some(PairingCrypto::derive_aes_key(&salt, &pin).unwrap());
                st.client_cert = Some(client_cert);
                let plaincert_hex = hex_encode(st.server_cert_pem.as_bytes());
                format!(r#"<root status_code="200"><paired>1</paired><plaincert>{plaincert_hex}</plaincert></root>"#)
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
                format!(r#"<root status_code="200"><paired>1</paired><challengeresponse>{resp_hex}</challengeresponse></root>"#)
            } else if let Some(_scr_hex) = q.get("serverchallengeresp") {
                let st = lock.lock().unwrap();
                let sig = PairingCrypto::sign_sha256(&st.server_key, &st.server_secret).unwrap();
                let mut ps = Vec::with_capacity(16 + sig.len());
                ps.extend_from_slice(&st.server_secret);
                ps.extend_from_slice(&sig);
                let ps_hex = hex_encode(&ps);
                format!(r#"<root status_code="200"><paired>1</paired><pairingsecret>{ps_hex}</pairingsecret></root>"#)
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
                r#"<root status_code="200"><paired>1</paired></root>"#.into()
            } else {
                r#"<root status_code="400" status_message="Bad pair request"/>"#.into()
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
            r#"<root status_code="200"><paired>1</paired></root>"#.into()
        }
        "/unpair" => {
            let mut st = lock.lock().unwrap();
            st.unpair_count += 1;
            r#"<root status_code="200"/>"#.into()
        }
        "/applist" if is_https => {
            let st = lock.lock().unwrap();
            assert_eq!(st.paired_client_pem.as_deref(), peer_cert_pem.as_deref());
            r#"<root status_code="200"><App><ID>101</ID><AppTitle>Steam</AppTitle><IsHdrSupported>1</IsHdrSupported></App><App><ID>881448767</ID><AppTitle>Desktop</AppTitle><IsHdrSupported>1</IsHdrSupported></App></root>"#.into()
        }
        "/launch" if is_https => {
            let mut st = lock.lock().unwrap();
            st.launch_count += 1;
            st.current_game = q.get("appid").unwrap().parse().unwrap();
            assert_eq!(q.get("virtualDisplay").map(|s| s.as_str()), Some("1"));
            assert_eq!(q.get("corever").map(|s| s.as_str()), Some("1"));
            r#"<root status_code="200"><gamesession>1</gamesession><sessionUrl0>rtsp://127.0.0.1:48010</sessionUrl0></root>"#.into()
        }
        "/resume" if is_https => {
            let mut st = lock.lock().unwrap();
            st.resume_count += 1;
            r#"<root status_code="200"><resume>1</resume><sessionUrl0>rtsp://127.0.0.1:48010</sessionUrl0></root>"#.into()
        }
        "/cancel" if is_https => {
            let mut st = lock.lock().unwrap();
            st.current_game = 0;
            r#"<root status_code="200"><cancel>1</cancel></root>"#.into()
        }
        _ => r#"<root status_code="404" status_message="Not found"/>"#.into(),
    }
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
        for stream in http_listener.incoming().flatten() {
            let st = Arc::clone(&http_state);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(&stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).is_ok() {
                    // Drain headers
                    let mut line = String::new();
                    while reader.read_line(&mut line).is_ok() && line.trim() != "" {
                        line.clear();
                    }
                    let target = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let body = handle_mock_request(false, None, target, &st, https_port);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let mut w = &stream;
                    let _ = w.write_all(resp.as_bytes());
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
                    let mut req_line = String::new();
                    {
                        let mut reader = BufReader::new(&mut tls);
                        if reader.read_line(&mut req_line).is_err() {
                            return;
                        }
                        let mut line = String::new();
                        while reader.read_line(&mut line).is_ok() && line.trim() != "" {
                            line.clear();
                        }
                    }
                    let target = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let body = handle_mock_request(true, peer_pem, target, &st, https_port);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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

#[tokio::test]
async fn apollo_client_full_mtls_pairing_and_session_lifecycle() {
    let (server_cert_pem, server_cert, server_key) = generate_mock_server_cert();
    let state = Arc::new((
        Mutex::new(MockApolloState {
            server_cert_pem: server_cert_pem.clone(),
            server_cert,
            server_key,
            pin_submitted: None,
            aes_key: None,
            client_cert: None,
            server_challenge: [0xA5u8; 16],
            server_secret: [0x5Au8; 16],
            paired_client_pem: None,
            current_game: 0,
            unpair_count: 0,
            launch_count: 0,
            resume_count: 0,
        }),
        std::sync::Condvar::new(),
    ));

    let (http_port, https_port) = spawn_mock_apollo_servers(Arc::clone(&state));
    let identity = ClientIdentity::generate_ephemeral().expect("ephemeral client identity");
    let client = ApolloClient::new("127.0.0.1", http_port, https_port, identity)
        .expect("ApolloClient::new")
        .with_pin_dispatch_delay(Duration::from_millis(20));

    // Before pairing, PairStatus is false.
    let before = client.server_info().await.expect("server_info before pair");
    assert!(!before.pair_status);
    assert_eq!(before.hostname, "MOCK-APOLLO");

    // Run full 4-step HTTP pairing + mTLS HTTPS pairchallenge.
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

    // After pairing, HTTPS mTLS /serverinfo reports PairStatus = true.
    let after = client.server_info().await.expect("server_info after pair");
    assert!(after.pair_status);

    // Query /applist and select Desktop app over mTLS.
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
    let state = Arc::new((
        Mutex::new(MockApolloState {
            server_cert_pem,
            server_cert,
            server_key,
            pin_submitted: None,
            aes_key: None,
            client_cert: None,
            server_challenge: [0x33u8; 16],
            server_secret: [0xCCu8; 16],
            paired_client_pem: None,
            current_game: 0,
            unpair_count: 0,
            launch_count: 0,
            resume_count: 0,
        }),
        std::sync::Condvar::new(),
    ));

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

    assert!(matches!(err, StreamError::IncorrectPin), "expected IncorrectPin, got {err:?}");
    let st = state.0.lock().unwrap();
    assert!(st.unpair_count >= 1, "expected /unpair cleanup after failed pairing");
}
