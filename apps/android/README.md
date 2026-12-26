# LinkPulse Android Client (Phase 4)

- **Role**: Controller only (主控端，不做被控)
- **Stack**: Kotlin + Jetpack Compose + `MediaCodec` (`KEY_LOW_LATENCY`) bound directly to `SurfaceView` + `linkpulse-ffi` (UniFFI Kotlin bindings)
- **Locked Visual Reference**: Stitch `MobileDevices` (390×844) & `MobileRemoteSession` (844×390 landscape)
