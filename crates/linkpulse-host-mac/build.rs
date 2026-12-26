fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=native/mac_host_bridge.h");
    println!("cargo:rerun-if-changed=native/mac_host_bridge.m");

    #[cfg(target_os = "macos")]
    {
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
            cc::Build::new()
                .file("native/mac_host_bridge.m")
                .include("native")
                .flag("-fobjc-arc")
                .flag("-fmodules")
                .flag("-Wall")
                .flag("-Wextra")
                .flag("-Wno-unused-parameter")
                .compile("linkpulse_mac_host_bridge");

            for framework in [
                "Foundation",
                "CoreGraphics",
                "ApplicationServices",
                "AppKit",
                "IOKit",
                "Security",
            ] {
                println!("cargo:rustc-link-lib=framework={framework}");
            }
        }
    }
}
