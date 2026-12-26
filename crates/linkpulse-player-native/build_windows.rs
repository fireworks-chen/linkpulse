use std::path::Path;

pub fn build() {
    let shader_path = Path::new("shaders/nv12_p010.hlsl");
    println!("cargo:rerun-if-changed={}", shader_path.display());

    if !shader_path.exists() {
        panic!(
            "missing required Windows D3D11 HLSL shader at {}",
            shader_path.display()
        );
    }
}
