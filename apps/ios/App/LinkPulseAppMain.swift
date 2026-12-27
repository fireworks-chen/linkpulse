import SwiftUI
import LinkPulseApp

/// Concrete `@main` iOS / iPadOS application entry point for the XcodeGen `LinkPulseiOS` target
/// (`apps/ios/project.yml`). Links the Rust `LinkPulseFFI.xcframework` static library via the
/// local `LinkPulse` Swift package (`CLinkPulseFFI` -> `crates/linkpulse-ffi/include/linkpulse_ffi.h`).
@main
struct LinkPulseAppMain: App {
    var body: some Scene {
        WindowGroup {
            LinkPulseRootView()
        }
    }
}
