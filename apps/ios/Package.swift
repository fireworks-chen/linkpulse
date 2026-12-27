// swift-tools-version: 5.9
// LinkPulse iOS / iPadOS Pure Controller Package.
// CLinkPulseFFI binds the frozen header at ../../crates/linkpulse-ffi/include/linkpulse_ffi.h
// via CLinkPulseFFI/module.modulemap.
import PackageDescription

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
        .systemLibrary(
            name: "CLinkPulseFFI",
            path: "CLinkPulseFFI"
        ),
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
