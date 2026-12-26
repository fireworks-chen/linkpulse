mod build_macos;
mod build_windows;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build_macos.rs");
    println!("cargo:rerun-if-changed=build_windows.rs");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    match target_os.as_str() {
        "macos" => build_macos::build(),
        "windows" => build_windows::build(),
        _ => {}
    }
}
