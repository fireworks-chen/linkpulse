#!/usr/bin/env bash
set -euo pipefail

# LinkPulse macOS (Apple Silicon M1+ / arm64, macOS 25+) Single-.app Inside-Out Sign, DMG & Notarization Script
#
# Environment variables:
#   APP_PATH                    Path to built .app bundle (auto-detected if unset)
#   ENGINE_BIN                  Path to arm64 linkpulse-mac-engine Mach-O binary (optional if ALLOW_MISSING_ENGINE=1 in dev)
#   ENGINE_BIN_SHA256           Expected 64-hex SHA-256 of ENGINE_BIN (or provide ENGINE_SHA256_FILE / sidecar .sha256 / SHA256SUMS.txt)
#   ENGINE_SHA256_FILE          Optional explicit path to .sha256 or SHA256SUMS.txt file verifying ENGINE_BIN
#   ALLOW_MISSING_ENGINE        Set to "1" to allow dev smoke packaging without linkpulse-mac-engine (FORBIDDEN in formal release)
#   ALLOW_UNVERIFIED_ENGINE_SHA Dev-only switch: allow ad-hoc dev packaging when engine .sha256 is missing (FORBIDDEN in formal release; mismatch ALWAYS fails)
#   FORMAL_RELEASE              Set to "1" to enforce formal release gates (auto-enabled on tag builds or Developer ID signing)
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
ALLOW_UNVERIFIED_ENGINE_SHA="${ALLOW_UNVERIFIED_ENGINE_SHA:-0}"
SKIP_ENGINE_SHA_CHECK="${SKIP_ENGINE_SHA_CHECK:-0}"
ENGINE_BIN_SHA256="${ENGINE_BIN_SHA256:-}"
ENGINE_SHA256_FILE="${ENGINE_SHA256_FILE:-}"
APPLE_SIGNING_IDENTITY="${APPLE_SIGNING_IDENTITY:-}"
PACKAGING_STATUS_FILE="${PACKAGING_STATUS_FILE:-}"

# Formal release detection: tag builds, Developer ID signed builds, or explicit FORMAL_RELEASE/RELEASE_BUILD=1.
IS_FORMAL_RELEASE=0
if [[ "${FORMAL_RELEASE:-0}" == "1" || "${RELEASE_BUILD:-0}" == "1" || -n "$APPLE_SIGNING_IDENTITY" || "${GITHUB_REF_TYPE:-}" == "tag" || "${GITHUB_REF:-}" == refs/tags/* ]]; then
    IS_FORMAL_RELEASE=1
fi

is_truthy() {
    case "$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')" in
        1|true|yes|on) return 0 ;;
        *) return 1 ;;
    esac
}

if [[ "$IS_FORMAL_RELEASE" == "1" ]]; then
    if is_truthy "$ALLOW_UNVERIFIED_ENGINE_SHA" || is_truthy "$SKIP_ENGINE_SHA_CHECK"; then
        echo "ERROR: Formal release builds MUST NOT skip engine SHA-256 verification (ALLOW_UNVERIFIED_ENGINE_SHA / SKIP_ENGINE_SHA_CHECK is forbidden)!" >&2
        exit 1
    fi
    if is_truthy "$ALLOW_MISSING_ENGINE"; then
        echo "ERROR: Formal release builds MUST bundle a verified arm64 linkpulse-mac-engine binary (ALLOW_MISSING_ENGINE=1 is dev-only)!" >&2
        exit 1
    fi
fi

verify_engine_sha256() {
    local bin_path="$1"
    local actual_sha
    actual_sha="$(shasum -a 256 "$bin_path" | awk '{print tolower($1)}')"

    # 1. Explicit expected binary SHA-256 env var
    if [[ -n "$ENGINE_BIN_SHA256" ]]; then
        local expected_sha
        expected_sha="$(printf '%s' "$ENGINE_BIN_SHA256" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
        if [[ "$actual_sha" != "$expected_sha" ]]; then
            echo "ERROR: SHA-256 mismatch for $bin_path! expected=$expected_sha actual=$actual_sha" >&2
            exit 1
        fi
        echo "==> Verified linkpulse-mac-engine SHA-256 via ENGINE_BIN_SHA256: $actual_sha"
        return 0
    fi

    # 2. Explicit checksum file (ENGINE_SHA256_FILE) or direct binary sidecar (<bin>.sha256 / SHA256SUMS.txt)
    local bin_dir bin_name
    bin_dir="$(dirname "$bin_path")"
    bin_name="$(basename "$bin_path")"
    local candidate_sum=""
    if [[ -n "$ENGINE_SHA256_FILE" ]]; then
        if [[ ! -f "$ENGINE_SHA256_FILE" ]]; then
            echo "ERROR: ENGINE_SHA256_FILE does not exist: $ENGINE_SHA256_FILE" >&2
            exit 1
        fi
        candidate_sum="$ENGINE_SHA256_FILE"
    elif [[ -f "${bin_path}.sha256" ]]; then
        candidate_sum="${bin_path}.sha256"
    elif [[ -f "${bin_dir}/SHA256SUMS.txt" ]] && grep -q "$bin_name" "${bin_dir}/SHA256SUMS.txt"; then
        candidate_sum="${bin_dir}/SHA256SUMS.txt"
    fi

    if [[ -n "$candidate_sum" ]]; then
        local expected_line expected_sha line_count
        expected_line="$(grep -E "(^|[[:space:]]|\*?)${bin_name}([[:space:]]|$)" "$candidate_sum" | head -n 1 || true)"
        if [[ -z "$expected_line" ]]; then
            line_count="$(grep -c '[^[:space:]]' "$candidate_sum" || true)"
            if [[ "$line_count" -eq 1 ]]; then
                expected_line="$(grep -m 1 '[^[:space:]]' "$candidate_sum")"
            else
                echo "ERROR: Checksum file $candidate_sum does not contain an entry for $bin_name!" >&2
                exit 1
            fi
        fi
        expected_sha="$(printf '%s' "$expected_line" | awk '{print tolower($1)}')"
        if [[ ! "$expected_sha" =~ ^[0-9a-f]{64}$ ]]; then
            echo "ERROR: Invalid SHA-256 checksum format in $candidate_sum" >&2
            exit 1
        fi
        if [[ "$actual_sha" != "$expected_sha" ]]; then
            echo "ERROR: SHA-256 mismatch for $bin_path against $candidate_sum! expected=$expected_sha actual=$actual_sha" >&2
            exit 1
        fi
        echo "==> Verified linkpulse-mac-engine SHA-256 via $candidate_sum: $actual_sha"
        return 0
    fi

    # 3. Verified release tarball sidecar (used by build-macos-allinone.yml in dist/mac-engine)
    local archive_dir=""
    for dir_candidate in "$bin_dir" "$ROOT_DIR/dist/mac-engine"; do
        if [[ -f "$dir_candidate/linkpulse-mac-engine-arm64.tar.gz" ]]; then
            archive_dir="$dir_candidate"
            break
        fi
    done

    if [[ -n "$archive_dir" ]]; then
        local archive_verified=0
        if [[ -f "$archive_dir/linkpulse-mac-engine-arm64.tar.gz.sha256" ]]; then
            (cd "$archive_dir" && shasum -a 256 -c "linkpulse-mac-engine-arm64.tar.gz.sha256")
            archive_verified=1
        elif [[ -f "$archive_dir/SHA256SUMS.txt" ]] && grep -q "linkpulse-mac-engine-arm64.tar.gz" "$archive_dir/SHA256SUMS.txt"; then
            (cd "$archive_dir" && grep "linkpulse-mac-engine-arm64.tar.gz" SHA256SUMS.txt | shasum -a 256 -c -)
            archive_verified=1
        fi

        if [[ "$archive_verified" == "1" ]]; then
            local tar_member extracted_sha
            tar_member="$(tar -tzf "$archive_dir/linkpulse-mac-engine-arm64.tar.gz" | grep -E '(^|/)linkpulse-mac-engine$' | head -n 1 || true)"
            if [[ -z "$tar_member" ]]; then
                echo "ERROR: Verified archive $archive_dir/linkpulse-mac-engine-arm64.tar.gz does not contain linkpulse-mac-engine!" >&2
                exit 1
            fi
            extracted_sha="$(tar -xOzf "$archive_dir/linkpulse-mac-engine-arm64.tar.gz" "$tar_member" | shasum -a 256 | awk '{print tolower($1)}')"
            if [[ "$actual_sha" != "$extracted_sha" ]]; then
                echo "ERROR: $bin_path SHA-256 ($actual_sha) does not match verified archive member $tar_member ($extracted_sha)!" >&2
                exit 1
            fi
            echo "==> Verified linkpulse-mac-engine SHA-256 against verified release tarball ($archive_dir): $actual_sha"
            return 0
        fi
    fi

    # 4. No checksum source available -> fail closed in formal releases and by default in dev.
    if [[ "$IS_FORMAL_RELEASE" == "1" ]]; then
        echo "ERROR: Missing engine SHA-256 checksum for formal release build! Provide ENGINE_BIN_SHA256, ENGINE_SHA256_FILE, or verified .sha256 / SHA256SUMS.txt sidecar." >&2
        exit 1
    fi

    if is_truthy "$ALLOW_UNVERIFIED_ENGINE_SHA"; then
        echo "WARNING: No SHA-256 checksum file found for $bin_path (sha256=$actual_sha); continuing ONLY because dev-only ALLOW_UNVERIFIED_ENGINE_SHA=1 was set on a non-formal ad-hoc build." >&2
        return 0
    fi

    echo "ERROR: Missing SHA-256 checksum for $bin_path! Formal releases require verified SHA-256 (for local ad-hoc dev builds only, pass ALLOW_UNVERIFIED_ENGINE_SHA=1)." >&2
    exit 1
}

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
    echo "==> Verifying bundled arm64 engine (macOS 25+ / macOS 26 Tahoe / Apple Silicon M1+): $ENGINE_BIN"
    verify_engine_sha256 "$ENGINE_BIN"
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
if [[ ! -f "$INFO_PLIST" ]]; then
    echo "ERROR: Required macOS bundle Info.plist not found: $INFO_PLIST" >&2
    exit 1
fi

MAIN_EXEC_NAME="$(/usr/libexec/PlistBuddy -c "Print :CFBundleExecutable" "$INFO_PLIST" 2>/dev/null || true)"
if /usr/libexec/PlistBuddy -c "Print :NSMicrophoneUsageDescription" "$INFO_PLIST" >/dev/null 2>&1 || grep -q "NSMicrophoneUsageDescription" "$INFO_PLIST"; then
    echo "ERROR: Info.plist MUST NOT declare NSMicrophoneUsageDescription!" >&2
    exit 1
fi
if grep -Eq "com\.apple\.security\.device\.(audio-input|microphone)" "$ENTITLEMENTS_PATH"; then
    echo "ERROR: Entitlements plist MUST NOT request microphone/audio-input entitlements ($ENTITLEMENTS_PATH)!" >&2
    exit 1
fi
MIN_SYS_VER="$(/usr/libexec/PlistBuddy -c "Print :LSMinimumSystemVersion" "$INFO_PLIST" 2>/dev/null || true)"
if [[ -z "$MIN_SYS_VER" ]]; then
    echo "ERROR: Info.plist missing LSMinimumSystemVersion (must align with tauri.macos.conf.json 25.0 / macOS 26 Tahoe baseline)!" >&2
    exit 1
fi
MIN_SYS_MAJOR="${MIN_SYS_VER%%.*}"
if [[ ! "$MIN_SYS_MAJOR" =~ ^[0-9]+$ || "$MIN_SYS_MAJOR" -lt 25 ]]; then
    echo "ERROR: Info.plist LSMinimumSystemVersion='$MIN_SYS_VER' is below required 25.0 (macOS 26 Tahoe / Darwin 25 baseline)!" >&2
    exit 1
fi
if ! /usr/libexec/PlistBuddy -c "Print :NSBonjourServices" "$INFO_PLIST" 2>/dev/null | grep -q "_linkpulse._udp"; then
    echo "WARNING: Info.plist missing _linkpulse._udp in NSBonjourServices" >&2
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
(cd "$(dirname "$OUT_DMG")" && shasum -a 256 "$(basename "$OUT_DMG")" | tee "$(basename "$OUT_DMG").sha256" && shasum -a 256 -c "$(basename "$OUT_DMG").sha256")
