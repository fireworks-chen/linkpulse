#!/usr/bin/env bash
set -euo pipefail

# LinkPulse macOS (Apple Silicon M1+ / arm64, macOS 25+) Single-.app Inside-Out Sign, DMG & Notarization Script
#
# Environment variables:
#   APP_PATH                    Path to built .app bundle (auto-detected if unset)
#   ENGINE_BIN                  Path to arm64 linkpulse-mac-engine Mach-O binary (optional if ALLOW_MISSING_ENGINE=1)
#   ALLOW_MISSING_ENGINE        Set to "1" to allow dev smoke packaging without linkpulse-mac-engine
#   ENTITLEMENTS_PATH           Default: apps/desktop/src-tauri/Entitlements.mac.plist
#   OUT_DMG                     Default: dist/LinkPulse-macOS-arm64.dmg
#   PACKAGING_STATUS_FILE       Optional path to write key=value signing/notarization status
#   APPLE_SIGNING_IDENTITY      Developer ID Application identity (if empty, uses ad-hoc "-" signing)
#   APPLE_NOTARY_KEY_PATH       Optional App Store Connect API .p8 key path for notarytool
#   APPLE_NOTARY_KEY_ID         Optional App Store Connect API Key ID
#   APPLE_NOTARY_ISSUER         Optional App Store Connect API Issuer ID
#   APPLE_ID                    Optional Apple ID (alternative to API key)
#   APPLE_APP_SPECIFIC_PASSWORD Optional App-Specific Password
#   APPLE_TEAM_ID               Optional Apple Developer Team ID

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENTITLEMENTS_PATH="${ENTITLEMENTS_PATH:-$ROOT_DIR/apps/desktop/src-tauri/Entitlements.mac.plist}"
OUT_DMG="${OUT_DMG:-$ROOT_DIR/dist/LinkPulse-macOS-arm64.dmg}"
ALLOW_MISSING_ENGINE="${ALLOW_MISSING_ENGINE:-0}"
APPLE_SIGNING_IDENTITY="${APPLE_SIGNING_IDENTITY:-}"
PACKAGING_STATUS_FILE="${PACKAGING_STATUS_FILE:-}"

emit_status() {
    local sign_status="$1"
    local notarization_status="$2"
    local sign_mode_label="$3"

    if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
        {
            echo "sign_status=${sign_status}"
            echo "notarization_status=${notarization_status}"
            echo "sign_mode_label=${sign_mode_label}"
        } >> "$GITHUB_OUTPUT"
    fi

    if [[ -n "$PACKAGING_STATUS_FILE" ]]; then
        mkdir -p "$(dirname "$PACKAGING_STATUS_FILE")"
        cat > "$PACKAGING_STATUS_FILE" <<EOF
SIGN_STATUS=${sign_status}
NOTARIZATION_STATUS=${notarization_status}
SIGN_MODE_LABEL=${sign_mode_label}
EOF
    fi
}

if [[ -z "${APP_PATH:-}" ]]; then
    for candidate in \
        "$ROOT_DIR/target/aarch64-apple-darwin/release/bundle/macos/"*.app \
        "$ROOT_DIR/target/release/bundle/macos/"*.app \
        "$ROOT_DIR/apps/desktop/src-tauri/target/aarch64-apple-darwin/release/bundle/macos/"*.app \
        "$ROOT_DIR/apps/desktop/src-tauri/target/release/bundle/macos/"*.app
    do
        if [[ -d "$candidate" ]]; then
            APP_PATH="$candidate"
            break
        fi
    done
fi

if [[ -z "${APP_PATH:-}" || ! -d "$APP_PATH" ]]; then
    echo "ERROR: Could not locate built macOS .app bundle. Set APP_PATH explicitly." >&2
    exit 1
fi

if [[ ! -f "$ENTITLEMENTS_PATH" ]]; then
    echo "ERROR: Entitlements plist not found: $ENTITLEMENTS_PATH" >&2
    exit 1
fi

echo "==> Packaging LinkPulse macOS 25+ / Apple Silicon (M1+, arm64) .app bundle: $APP_PATH"

# 1. Embed arm64 headless host engine directly in Contents/MacOS/ (no nested .app so TCC shares one identity).
ENGINE_DEST="$APP_PATH/Contents/MacOS/linkpulse-mac-engine"
if [[ -n "${ENGINE_BIN:-}" && -f "$ENGINE_BIN" ]]; then
    echo "==> Verifying bundled arm64 engine (macOS 25+ / Apple Silicon M1+): $ENGINE_BIN"
    if ! file "$ENGINE_BIN" | grep -q "arm64"; then
        echo "ERROR: $ENGINE_BIN is not an arm64 Mach-O binary:" >&2
        file "$ENGINE_BIN" >&2
        exit 1
    fi

    DYLIBS="$(otool -L "$ENGINE_BIN")"
    echo "$DYLIBS"
    if echo "$DYLIBS" | grep -E '(/opt/homebrew/|/usr/local/)' >/dev/null; then
        echo "ERROR: linkpulse-mac-engine links non-system Homebrew/usr/local libraries!" >&2
        exit 1
    fi

    cp -f "$ENGINE_BIN" "$ENGINE_DEST"
    chmod 755 "$ENGINE_DEST"
    echo "==> Embedded linkpulse-mac-engine -> $ENGINE_DEST"
elif [[ "$ALLOW_MISSING_ENGINE" == "1" ]]; then
    echo "WARNING: ENGINE_BIN not provided and ALLOW_MISSING_ENGINE=1; building controller-only smoke bundle."
else
    echo "ERROR: ENGINE_BIN is required and missing: ${ENGINE_BIN:-<unset>}" >&2
    exit 1
fi

# 2. Bundle GPL-3.0 LICENSE & THIRD_PARTY_NOTICES.md inside Resources and validate Info.plist hygiene.
mkdir -p "$APP_PATH/Contents/Resources"
if [[ -f "$ROOT_DIR/LICENSE" ]]; then
    cp -f "$ROOT_DIR/LICENSE" "$APP_PATH/Contents/Resources/LICENSE"
else
    echo "ERROR: Repository LICENSE file not found at $ROOT_DIR/LICENSE" >&2
    exit 1
fi

if [[ -f "$ROOT_DIR/THIRD_PARTY_NOTICES.md" ]]; then
    cp -f "$ROOT_DIR/THIRD_PARTY_NOTICES.md" "$APP_PATH/Contents/Resources/THIRD_PARTY_NOTICES.md"
else
    echo "ERROR: Required THIRD_PARTY_NOTICES.md not found at $ROOT_DIR/THIRD_PARTY_NOTICES.md" >&2
    exit 1
fi

INFO_PLIST="$APP_PATH/Contents/Info.plist"
MAIN_EXEC_NAME=""
if [[ -f "$INFO_PLIST" ]]; then
    MAIN_EXEC_NAME="$(/usr/libexec/PlistBuddy -c "Print :CFBundleExecutable" "$INFO_PLIST" 2>/dev/null || true)"
    if /usr/libexec/PlistBuddy -c "Print :NSMicrophoneUsageDescription" "$INFO_PLIST" >/dev/null 2>&1; then
        echo "ERROR: Info.plist MUST NOT declare NSMicrophoneUsageDescription!" >&2
        exit 1
    fi
    if ! /usr/libexec/PlistBuddy -c "Print :NSBonjourServices" "$INFO_PLIST" 2>/dev/null | grep -q "_linkpulse._udp"; then
        echo "WARNING: Info.plist missing _linkpulse._udp in NSBonjourServices" >&2
    fi
fi

# 3. Strict inside-out code signing (dylibs/so -> nested bundles/frameworks -> linkpulse-mac-engine -> main .app).
# NEVER pass `--deep` when signing: `--deep` re-signs inner binaries and corrupts their entitlements/CDHash.
sign_inside_out() {
    local is_dev_id="$1"
    local -a base_args=()
    if [[ "$is_dev_id" == "1" ]]; then
        base_args=(--force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY")
    else
        base_args=(--force --sign -)
    fi

    # 3a. Innermost dynamic libraries first (depth-first)
    if [[ -d "$APP_PATH/Contents/Frameworks" ]]; then
        while IFS= read -r -d '' dylib; do
            echo "    Signing nested library: $dylib"
            codesign "${base_args[@]}" "$dylib"
        done < <(find "$APP_PATH/Contents/Frameworks" -depth -type f \( -name "*.dylib" -o -name "*.so" \) -print0)

        # 3b. Nested helper bundles / frameworks after their inner dylibs
        while IFS= read -r -d '' bundle; do
            echo "    Signing nested bundle/framework: $bundle"
            codesign "${base_args[@]}" "$bundle"
        done < <(find "$APP_PATH/Contents/Frameworks" -depth -type d \( -name "*.framework" -o -name "*.xpc" -o -name "*.app" \) -print0)
    fi

    # 3c. Embedded headless host engine (with hardened runtime + entitlements for Developer ID)
    if [[ -f "$ENGINE_DEST" ]]; then
        echo "    Signing embedded host engine: $ENGINE_DEST"
        if [[ "$is_dev_id" == "1" ]]; then
            codesign "${base_args[@]}" --entitlements "$ENTITLEMENTS_PATH" "$ENGINE_DEST"
        else
            codesign "${base_args[@]}" "$ENGINE_DEST"
        fi
    fi

    # 3d. Any other auxiliary executables inside Contents/MacOS/ (excluding main bundle executable and engine)
    while IFS= read -r -d '' aux_bin; do
        local aux_name
        aux_name="$(basename "$aux_bin")"
        if [[ "$aux_name" == "linkpulse-mac-engine" ]]; then
            continue
        fi
        if [[ -n "$MAIN_EXEC_NAME" && "$aux_name" == "$MAIN_EXEC_NAME" ]]; then
            continue
        fi
        echo "    Signing auxiliary executable: $aux_bin"
        codesign "${base_args[@]}" "$aux_bin"
    done < <(find "$APP_PATH/Contents/MacOS" -maxdepth 1 -type f -perm -100 -print0)

    # 3e. Outer .app bundle LAST (strictly WITHOUT --deep so inner CDHashes remain intact)
    echo "    Signing outer .app bundle (no --deep): $APP_PATH"
    if [[ "$is_dev_id" == "1" ]]; then
        codesign "${base_args[@]}" --entitlements "$ENTITLEMENTS_PATH" "$APP_PATH"
    else
        codesign "${base_args[@]}" "$APP_PATH"
    fi
}

SIGN_STATUS="ad-hoc"
NOTARIZATION_STATUS="skipped"
SIGN_MODE_LABEL="Ad-hoc (Development — Unnotarized)"

if [[ -n "$APPLE_SIGNING_IDENTITY" ]]; then
    echo "==> Signing inside-out with Developer ID: $APPLE_SIGNING_IDENTITY"
    sign_inside_out "1"
    SIGN_STATUS="developer-id"
    SIGN_MODE_LABEL="Developer ID (Notarization Skipped — Unnotarized)"
else
    echo "==> No APPLE_SIGNING_IDENTITY provided; applying inside-out ad-hoc development signature"
    sign_inside_out "0"
fi

echo "==> Verifying inner engine and outer .app code signatures"
if [[ -f "$ENGINE_DEST" ]]; then
    codesign --verify --strict --verbose=2 "$ENGINE_DEST"
fi
codesign --verify --deep --strict --verbose=2 "$APP_PATH"

# 4. Build compressed DMG image.
mkdir -p "$(dirname "$OUT_DMG")"
rm -f "$OUT_DMG"
DMG_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/linkpulse-dmg-stage.XXXXXX")"
trap 'rm -rf "$DMG_STAGE"' EXIT

APP_BASENAME="$(basename "$APP_PATH")"
cp -R "$APP_PATH" "$DMG_STAGE/$APP_BASENAME"
ln -s /Applications "$DMG_STAGE/Applications"

echo "==> Creating DMG: $OUT_DMG"
hdiutil create \
    -volname "瞬连 LinkPulse" \
    -srcfolder "$DMG_STAGE" \
    -ov \
    -format UDZO \
    "$OUT_DMG"

if [[ -n "$APPLE_SIGNING_IDENTITY" ]]; then
    echo "==> Signing DMG with Developer ID"
    codesign --force --timestamp --sign "$APPLE_SIGNING_IDENTITY" "$OUT_DMG"
fi

# 5. Optional Apple Notarization + Stapling (runs ONLY when Developer ID + notary credentials are present).
# Failures during notarytool or stapler fail the build; skipped notarization NEVER reports "Notarized".
if [[ -n "$APPLE_SIGNING_IDENTITY" ]]; then
    if [[ -n "${APPLE_NOTARY_KEY_PATH:-}" && -n "${APPLE_NOTARY_KEY_ID:-}" && -n "${APPLE_NOTARY_ISSUER:-}" ]]; then
        echo "==> Submitting DMG to Apple Notary Service (API Key)"
        xcrun notarytool submit "$OUT_DMG" \
            --key "$APPLE_NOTARY_KEY_PATH" \
            --key-id "$APPLE_NOTARY_KEY_ID" \
            --issuer "$APPLE_NOTARY_ISSUER" \
            --wait
        echo "==> Stapling notarization ticket"
        xcrun stapler staple "$OUT_DMG"
        xcrun stapler validate "$OUT_DMG"
        NOTARIZATION_STATUS="notarized-and-stapled"
        SIGN_MODE_LABEL="Developer ID + Notarized & Stapled"
    elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" && -n "${APPLE_TEAM_ID:-}" ]]; then
        echo "==> Submitting DMG to Apple Notary Service (Apple ID)"
        xcrun notarytool submit "$OUT_DMG" \
            --apple-id "$APPLE_ID" \
            --password "$APPLE_APP_SPECIFIC_PASSWORD" \
            --team-id "$APPLE_TEAM_ID" \
            --wait
        echo "==> Stapling notarization ticket"
        xcrun stapler staple "$OUT_DMG"
        xcrun stapler validate "$OUT_DMG"
        NOTARIZATION_STATUS="notarized-and-stapled"
        SIGN_MODE_LABEL="Developer ID + Notarized & Stapled"
    else
        echo "==> Developer ID signed, skipping notarytool (no notary credentials configured)."
        NOTARIZATION_STATUS="skipped"
        SIGN_MODE_LABEL="Developer ID (Notarization Skipped — Unnotarized)"
    fi
else
    echo "==> Ad-hoc signed development DMG ready (skipping Apple notarization)."
    NOTARIZATION_STATUS="skipped"
    SIGN_MODE_LABEL="Ad-hoc (Development — Unnotarized)"
fi

emit_status "$SIGN_STATUS" "$NOTARIZATION_STATUS" "$SIGN_MODE_LABEL"

echo "==> Packaging status: sign_status=${SIGN_STATUS}, notarization_status=${NOTARIZATION_STATUS}, label='${SIGN_MODE_LABEL}'"
echo "==> Final artifact checksum:"
ls -lh "$OUT_DMG"
shasum -a 256 "$OUT_DMG"
