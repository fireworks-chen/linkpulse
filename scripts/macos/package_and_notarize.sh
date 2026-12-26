#!/usr/bin/env bash
set -euo pipefail

# LinkPulse macOS (Apple Silicon arm64) Single-.app Inside-Out Sign, DMG & Notarization Script
#
# Environment variables:
#   APP_PATH                    Path to built .app bundle (auto-detected if unset)
#   ENGINE_BIN                  Path to arm64 linkpulse-mac-engine Mach-O binary (optional if ALLOW_MISSING_ENGINE=1)
#   ALLOW_MISSING_ENGINE        Set to "1" to allow dev smoke packaging without linkpulse-mac-engine
#   ENTITLEMENTS_PATH           Default: apps/desktop/src-tauri/Entitlements.mac.plist
#   OUT_DMG                     Default: dist/LinkPulse-macOS-arm64.dmg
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

echo "==> Packaging macOS .app bundle: $APP_PATH"

# 1. Embed arm64 headless host engine directly in Contents/MacOS/ (no nested .app so TCC shares one identity).
ENGINE_DEST="$APP_PATH/Contents/MacOS/linkpulse-mac-engine"
if [[ -n "${ENGINE_BIN:-}" && -f "$ENGINE_BIN" ]]; then
    echo "==> Verifying bundled arm64 engine: $ENGINE_BIN"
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

# 2. Bundle GPL-3.0 LICENSE inside Resources and validate Info.plist hygiene.
if [[ -f "$ROOT_DIR/LICENSE" ]]; then
    mkdir -p "$APP_PATH/Contents/Resources"
    cp -f "$ROOT_DIR/LICENSE" "$APP_PATH/Contents/Resources/LICENSE"
fi

INFO_PLIST="$APP_PATH/Contents/Info.plist"
if [[ -f "$INFO_PLIST" ]]; then
    if /usr/libexec/PlistBuddy -c "Print :NSMicrophoneUsageDescription" "$INFO_PLIST" >/dev/null 2>&1; then
        echo "ERROR: Info.plist MUST NOT declare NSMicrophoneUsageDescription!" >&2
        exit 1
    fi
    if ! /usr/libexec/PlistBuddy -c "Print :NSBonjourServices" "$INFO_PLIST" 2>/dev/null | grep -q "_linkpulse._udp"; then
        echo "WARNING: Info.plist missing _linkpulse._udp in NSBonjourServices" >&2
    fi
fi

# 3. Inside-out code signing (Frameworks/dylibs -> linkpulse-mac-engine -> main .app).
if [[ -n "$APPLE_SIGNING_IDENTITY" ]]; then
    echo "==> Signing inside-out with Developer ID: $APPLE_SIGNING_IDENTITY"
    SIGN_ARGS=(--force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY")

    if [[ -d "$APP_PATH/Contents/Frameworks" ]]; then
        while IFS= read -r -d '' nested; do
            echo "    Signing nested binary: $nested"
            codesign "${SIGN_ARGS[@]}" "$nested"
        done < <(find "$APP_PATH/Contents/Frameworks" \( -name "*.dylib" -o -name "*.framework" \) -print0)
    fi

    if [[ -f "$ENGINE_DEST" ]]; then
        echo "    Signing embedded host engine: $ENGINE_DEST"
        codesign "${SIGN_ARGS[@]}" --entitlements "$ENTITLEMENTS_PATH" "$ENGINE_DEST"
    fi

    echo "    Signing main .app bundle: $APP_PATH"
    codesign "${SIGN_ARGS[@]}" --entitlements "$ENTITLEMENTS_PATH" "$APP_PATH"
else
    echo "==> No APPLE_SIGNING_IDENTITY provided; applying ad-hoc development signature"
    if [[ -f "$ENGINE_DEST" ]]; then
        codesign --force --sign - "$ENGINE_DEST"
    fi
    codesign --force --deep --sign - "$APP_PATH"
fi

echo "==> Verifying .app code signature"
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

# 5. Optional Apple Notarization + Stapling (runs when Developer ID + notary credentials are present).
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
    else
        echo "==> Developer ID signed, skipping notarytool (no notary credentials configured)."
    fi
else
    echo "==> Ad-hoc signed development DMG ready (skipping Apple notarization)."
fi

echo "==> Final artifact checksum:"
ls -lh "$OUT_DMG"
shasum -a 256 "$OUT_DMG"
