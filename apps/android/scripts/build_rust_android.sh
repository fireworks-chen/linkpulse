#!/usr/bin/env bash
# Cross-compiles `crates/linkpulse-ffi` for Android ABIs into `apps/android/app/src/main/jniLibs/`.
# Requires Rust targets (`aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`),
# `cargo-ndk`, and Android NDK (`ANDROID_NDK_HOME`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
OUT_DIR="${REPO_ROOT}/apps/android/app/src/main/jniLibs"

mkdir -p "${OUT_DIR}"

cargo ndk \
  --platform 29 \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  -o "${OUT_DIR}" \
  build --manifest-path "${REPO_ROOT}/Cargo.toml" -p linkpulse-ffi --release

echo "Built liblinkpulse_ffi.so into ${OUT_DIR}"
