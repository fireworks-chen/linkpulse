pub fn build() {
    println!("cargo:rerun-if-changed=native/macos_player.h");
    println!("cargo:rerun-if-changed=native/macos_player.m");

    cc::Build::new()
        .file("native/macos_player.m")
        .include("native")
        .flag("-fobjc-arc")
        .flag("-fmodules")
        .flag("-Wall")
        .flag("-Wextra")
        .flag("-Wno-unused-parameter")
        .compile("linkpulse_macos_player");

    for framework in [
        "AppKit",
        "Metal",
        "MetalKit",
        "QuartzCore",
        "VideoToolbox",
        "CoreMedia",
        "CoreVideo",
        "AudioToolbox",
        "CoreAudio",
        "CoreGraphics",
        "Foundation",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
