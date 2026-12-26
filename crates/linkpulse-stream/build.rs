use std::env;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(
        env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set"),
    );
    let ml_root = strip_windows_verbatim_prefix(
        manifest_dir
            .join("../../third_party/moonlight-common-c")
            .canonicalize()
            .expect("failed to locate third_party/moonlight-common-c"),
    );

    let target_family = env::var("CARGO_CFG_TARGET_FAMILY").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let is_windows = target_family == "windows";
    let is_msvc = is_windows && target_env == "msvc";

    let openssl_include = env::var_os("DEP_OPENSSL_INCLUDE")
        .map(PathBuf::from)
        .expect("DEP_OPENSSL_INCLUDE not set; openssl-sys must be a direct dependency");

    emit_rerun_directives(&ml_root);

    // 1. Compile moonlight-common-c core + nanors FEC sources.
    //    Pairing.c (which requires <expat.h>) is intentionally omitted because LinkPulse
    //    implements the full GameStream / Apollo pairing handshake directly in Rust using
    //    vendored OpenSSL, ensuring identical zero-dependency builds across macOS, Linux,
    //    and Windows.
    let mut ml_build = cc::Build::new();
    ml_build
        .warnings(false)
        .include(ml_root.join("src"))
        .include(ml_root.join("enet/include"))
        .include(ml_root.join("nanors"))
        .include(ml_root.join("nanors/deps"))
        .include(ml_root.join("nanors/deps/obl"))
        .include(&openssl_include)
        .define("NDEBUG", None);

    if is_msvc {
        ml_build.flag_if_supported("/std:c11");
        ml_build.flag_if_supported("/experimental:c11atomics");
    } else {
        ml_build.flag_if_supported("-std=c11");
    }

    if !is_windows {
        ml_build.define("HAS_SOCKLEN_T", Some("1"));
    }

    let ml_sources = [
        "src/AudioStream.c",
        "src/ByteBuffer.c",
        "src/Connection.c",
        "src/ConnectionTester.c",
        "src/ControlStream.c",
        "src/FakeCallbacks.c",
        "src/InputStream.c",
        "src/LinkedBlockingQueue.c",
        "src/Misc.c",
        "src/Platform.c",
        "src/PlatformCrypto.c",
        "src/PlatformSockets.c",
        "src/RecorderCallbacks.c",
        "src/RtpAudioQueue.c",
        "src/RtpVideoQueue.c",
        "src/RtspConnection.c",
        "src/RtspParser.c",
        "src/SdpGenerator.c",
        "src/SimpleStun.c",
        "src/VideoDepacketizer.c",
        "src/VideoFormats.c",
        "src/VideoStream.c",
        "nanors/rs.c",
        "nanors/deps/obl/oblas_common.c",
        "nanors/deps/obl/oblas_lite.c",
    ];

    for rel in &ml_sources {
        ml_build.file(ml_root.join(rel));
    }

    // Compile moonlight-common-c BEFORE enet so Unix static linkers resolve
    // moonlight_common_c -> moonlight_enet -> openssl cleanly.
    ml_build.compile("moonlight_common_c");

    // 2. Compile moonlight-common-c's bundled custom ENet (NEVER link system libenet).
    let mut enet_build = cc::Build::new();
    enet_build
        .warnings(false)
        .include(ml_root.join("enet/include"));

    if is_msvc {
        enet_build.flag_if_supported("/std:c11");
        enet_build.define("HAS_QOS_FLOWID", Some("1"));
        enet_build.define("HAS_PQOS_FLOWID", Some("1"));
    } else {
        enet_build.flag_if_supported("-std=c11");
    }

    let enet_common_sources = [
        "enet/callbacks.c",
        "enet/compress.c",
        "enet/host.c",
        "enet/list.c",
        "enet/packet.c",
        "enet/peer.c",
        "enet/protocol.c",
    ];
    for rel in &enet_common_sources {
        enet_build.file(ml_root.join(rel));
    }

    if is_windows {
        enet_build.file(ml_root.join("enet/win32.c"));
    } else {
        enet_build
            .define("HAS_FCNTL", Some("1"))
            .define("HAS_IOCTL", Some("1"))
            .define("HAS_POLL", Some("1"))
            .define("HAS_GETADDRINFO", Some("1"))
            .define("HAS_GETNAMEINFO", Some("1"))
            .define("HAS_INET_PTON", Some("1"))
            .define("HAS_INET_NTOP", Some("1"))
            .define("HAS_MSGHDR_FLAGS", Some("1"))
            .define("HAS_SOCKLEN_T", Some("1"))
            .file(ml_root.join("enet/unix.c"));
    }

    enet_build.compile("moonlight_enet");

    if is_windows {
        println!("cargo:rustc-link-lib=ws2_32");
        println!("cargo:rustc-link-lib=winmm");
    }
}

fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                return PathBuf::from(stripped);
            }
        }
    }
    path
}

fn emit_rerun_directives(ml_root: &Path) {
    println!("cargo:rerun-if-changed=build.rs");
    for subdir in ["src", "enet", "nanors"] {
        let dir = ml_root.join(subdir);
        if dir.exists() {
            println!("cargo:rerun-if-changed={}", dir.display());
        }
    }
}
