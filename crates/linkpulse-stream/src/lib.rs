//! Rust FFI bridge wrapping `moonlight-common-c` (with its bundled custom ENet submodule)
//! and full Apollo / Sunshine / GameStream HTTP + mTLS session & pairing client.
//!
//! Architecture lock (GPL-3.0):
//! - Always link against `moonlight-common-c`'s bundled custom ENet, never system `libenet`.
//! - Decoded video NALUs / audio Opus frames are delivered directly to platform hardware
//!   decoders (VideoToolbox/Metal, D3D11VA/NVDEC, MediaCodec) with zero copy through WebView.

pub mod apollo_http;
pub mod ffi;
pub mod identity;
pub mod otp_cipher;
pub mod session;

use thiserror::Error;

pub use apollo_http::{
    parse_app_list_xml, parse_launch_response_xml, parse_server_info_xml,
    server_spki_sha256_from_der, server_spki_sha256_from_pem, ApolloApp, ApolloClient,
    LaunchResponse, PairingCrypto, PairingResult, ServerInfo, SpkiPinServerCertVerifier,
    DEFAULT_APOLLO_HTTPS_PORT, DEFAULT_APOLLO_HTTP_PORT,
};
pub use identity::ClientIdentity;
pub use otp_cipher::{
    RsaOaepEnvelopeCipher, SealedOtpCiphertext, ZeroizingBytes, RSA_OAEP_HYBRID_OTP_ALG,
};
pub use session::{
    AudioSampleSink, ConnectionEventListener, MoonlightSession, OpusAudioConfig, PaddedAccessUnit,
    StreamConfig, StreamTelemetry, VideoDecodeUnitMeta, VideoDeliveryMode, VideoFrameSink,
    VideoFrameType, VideoSetupInfo, AV_INPUT_BUFFER_PADDING_BYTES, DEFAULT_LAN_MTU_PACKET_SIZE,
    DEFAULT_REMOTE_MTU_PACKET_SIZE, DR_NEED_IDR, DR_OK,
};

#[derive(Debug, Error)]
pub enum StreamError {
    #[error("stream backend not initialized yet")]
    NotImplemented,
    #[error("connection failed: {0}")]
    ConnectionFailed(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("client identity error: {0}")]
    Identity(String),
    #[error("cryptography error: {0}")]
    Crypto(String),
    #[error("HTTP/mTLS transport error: {0}")]
    Http(String),
    #[error("TLS certificate SPKI pin is required for trusted HTTPS requests")]
    CertificatePinRequired,
    #[error("TLS server certificate SPKI pin mismatch (expected {expected}, actual {actual})")]
    CertificatePinMismatch { expected: String, actual: String },
    #[error("XML parse error: {0}")]
    XmlParse(String),
    #[error("pairing failed: {0}")]
    PairingFailed(String),
    #[error("host already has a pairing session in progress")]
    PairingAlreadyInProgress,
    #[error("incorrect pairing PIN")]
    IncorrectPin,
    #[error("a moonlight-common-c session is already active in this process")]
    SessionAlreadyActive,
    #[error("no active moonlight-common-c session")]
    SessionNotActive,
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("feature not supported by remote host: {0}")]
    Unsupported(String),
    #[error("remote host error (status_code={code}): {message}")]
    RemoteError { code: i32, message: String },
}
