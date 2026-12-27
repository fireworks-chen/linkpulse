#!/usr/bin/env bash
# Builds the Rust `linkpulse-ffi` static library for iOS device and simulator targets
# and packages `LinkPulseFFI.xcframework` against the frozen C-ABI header:
#   crates/linkpulse-ffi/include/linkpulse_ffi.h
#
# NOTE: Must be executed on macOS with Xcode Command Line Tools and Rust iOS targets installed.
# COMPLIANCE GATE: See docs/compliance/ios_gplv3_review.md before any external distribution.

set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: build_rust_ios.sh must be run on macOS (Darwin) with Xcode installed." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${IOS_DIR}/../.." && pwd)"
HEADER_DIR="${REPO_ROOT}/crates/linkpulse-ffi/include"
HEADER_FILE="${HEADER_DIR}/linkpulse_ffi.h"
OUT_DIR="${IOS_DIR}/Frameworks"
XCFRAMEWORK_PATH="${OUT_DIR}/LinkPulseFFI.xcframework"
SIM_FAT_DIR="${REPO_ROOT}/target/ios-sim-universal/release"
STAGED_HEADERS_DIR="${REPO_ROOT}/target/ios-ffi-headers"

if [[ ! -f "${HEADER_FILE}" ]]; then
  echo "error: missing frozen FFI header at ${HEADER_FILE}" >&2
  exit 1
fi

PROFILE="${LINKPULSE_RUST_PROFILE:-release}"
CARGO_PROFILE_FLAG="--release"
PROFILE_SUBDIR="release"
if [[ "${PROFILE}" == "debug" ]]; then
  CARGO_PROFILE_FLAG=""
  PROFILE_SUBDIR="debug"
fi

echo "==> Checking required Rust iOS targets..."
TARGETS=(
  "aarch64-apple-ios"
  "aarch64-apple-ios-sim"
  "x86_64-apple-ios"
)

for target in "${TARGETS[@]}"; do
  if ! rustup target list --installed | grep -qx "${target}"; then
    echo "    Installing missing target: ${target}"
    rustup target add "${target}"
  fi
done

export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.0}"

echo "==> Building crates/linkpulse-ffi (${PROFILE}) for iOS device & simulators..."
pushd "${REPO_ROOT}" >/dev/null
for target in "${TARGETS[@]}"; do
  echo "    cargo build --locked -p linkpulse-ffi --target ${target} ${CARGO_PROFILE_FLAG}"
  # shellcheck disable=SC2086
  cargo build --locked -p linkpulse-ffi --target "${target}" ${CARGO_PROFILE_FLAG}
done
popd >/dev/null

DEVICE_LIB="${REPO_ROOT}/target/aarch64-apple-ios/${PROFILE_SUBDIR}/liblinkpulse_ffi.a"
SIM_ARM64_LIB="${REPO_ROOT}/target/aarch64-apple-ios-sim/${PROFILE_SUBDIR}/liblinkpulse_ffi.a"
SIM_X86_LIB="${REPO_ROOT}/target/x86_64-apple-ios/${PROFILE_SUBDIR}/liblinkpulse_ffi.a"

mkdir -p "${SIM_FAT_DIR}" "${OUT_DIR}"
SIM_UNIVERSAL_LIB="${SIM_FAT_DIR}/liblinkpulse_ffi.a"

echo "==> Creating universal iOS simulator static library with lipo..."
lipo -create "${SIM_ARM64_LIB}" "${SIM_X86_LIB}" -output "${SIM_UNIVERSAL_LIB}"

echo "==> Staging frozen C header + CLinkPulseFFI modulemap for XCFramework..."
rm -rf "${STAGED_HEADERS_DIR}"
mkdir -p "${STAGED_HEADERS_DIR}"
cp "${HEADER_FILE}" "${STAGED_HEADERS_DIR}/linkpulse_ffi.h"
cat > "${STAGED_HEADERS_DIR}/module.modulemap" <<'EOF'
module CLinkPulseFFI {
    header "linkpulse_ffi.h"
    export *
}
EOF

echo "==> Packaging ${XCFRAMEWORK_PATH}..."
rm -rf "${XCFRAMEWORK_PATH}"
xcodebuild -create-xcframework \
  -library "${DEVICE_LIB}" -headers "${STAGED_HEADERS_DIR}" \
  -library "${SIM_UNIVERSAL_LIB}" -headers "${STAGED_HEADERS_DIR}" \
  -output "${XCFRAMEWORK_PATH}"

echo "==> Done: ${XCFRAMEWORK_PATH}"
echo "Next verification commands on macOS:"
echo "  cd \"${IOS_DIR}\" && xcodegen generate"
echo "  cd \"${IOS_DIR}\" && xcodebuild -project LinkPulseiOS.xcodeproj -scheme LinkPulseiOS -destination 'generic/platform=iOS' build CODE_SIGNING_ALLOWED=NO"
