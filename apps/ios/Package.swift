// swift-tools-version: 5.9
// LinkPulse iOS / iPadOS Pure Controller Package (I22).
//
// Rust FFI XCFramework linkage:
// - On macOS, run `./apps/ios/Scripts/build_rust_ios.sh` to compile `crates/linkpulse-ffi` for
//   `aarch64-apple-ios`, `aarch64-apple-ios-sim`, and `x86_64-apple-ios` and package
//   `Frameworks/LinkPulseFFI.xcframework` with the frozen header
//   `../../crates/linkpulse-ffi/include/linkpulse_ffi.h` + `module.modulemap`.
// - When `Frameworks/LinkPulseFFI.xcframework` is present, this manifest binds `CLinkPulseFFI`
//   directly as a `.binaryTarget` so `LinkPulseiOS` (generated from `apps/ios/project.yml`)
//   links `liblinkpulse_ffi.a` automatically without manual linker flags.
// - In source-only checkouts prior to running the macOS build script, it falls back to the
//   `.systemLibrary` modulemap at `CLinkPulseFFI/module.modulemap`.
import Foundation
import PackageDescription

let xcframeworkRelativePath = "Frameworks/LinkPulseFFI.xcframework"
let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let hasBuiltXcframework = FileManager.default.fileExists(
    atPath: packageDir.appendingPathComponent(xcframeworkRelativePath).path
)

let ffiTarget: Target = hasBuiltXcframework
    ? .binaryTarget(
        name: "CLinkPulseFFI",
        path: xcframeworkRelativePath
    )
    : .systemLibrary(
        name: "CLinkPulseFFI",
        path: "CLinkPulseFFI"
    )

let package = Package(
    name: "LinkPulse",
    defaultLocalization: "en",
    platforms: [
        .iOS(.v16)
    ],
    products: [
        .library(
            name: "LinkPulse",
            targets: ["LinkPulseApp", "LinkPulseStreaming", "LinkPulseCore"]
        ),
        .library(
            name: "LinkPulseCore",
            targets: ["LinkPulseCore"]
        ),
        .library(
            name: "LinkPulseStreaming",
            targets: ["LinkPulseStreaming"]
        )
    ],
    targets: [
        ffiTarget,
        .target(
            name: "LinkPulseCore",
            dependencies: [
                "CLinkPulseFFI"
            ],
            path: "Sources/LinkPulseCore",
            linkerSettings: [
                .linkedFramework("Network"),
                .linkedFramework("Foundation")
            ]
        ),
        .target(
            name: "LinkPulseStreaming",
            dependencies: [
                "LinkPulseCore"
            ],
            path: "Sources/LinkPulseStreaming",
            linkerSettings: [
                .linkedFramework("VideoToolbox"),
                .linkedFramework("CoreMedia"),
                .linkedFramework("CoreVideo"),
                .linkedFramework("Metal"),
                .linkedFramework("MetalKit"),
                .linkedFramework("QuartzCore"),
                .linkedFramework("AudioToolbox"),
                .linkedFramework("AVFoundation"),
                .linkedFramework("UIKit")
            ]
        ),
        .target(
            name: "LinkPulseApp",
            dependencies: [
                "LinkPulseCore",
                "LinkPulseStreaming"
            ],
            path: "Sources/LinkPulseApp",
            linkerSettings: [
                .linkedFramework("SwiftUI"),
                .linkedFramework("UIKit"),
                .linkedFramework("UniformTypeIdentifiers")
            ]
        ),
        .testTarget(
            name: "LinkPulseCoreTests",
            dependencies: [
                "LinkPulseCore",
                "LinkPulseStreaming"
            ],
            path: "Tests/LinkPulseCoreTests"
        )
    ]
)
