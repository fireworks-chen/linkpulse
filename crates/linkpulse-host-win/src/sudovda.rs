//! Idempotent SudoVDA virtual display driver detection and hardened Win32 `Crypt32`
//! certificate / `nefconc.exe` installation & uninstall cleanup helpers.
//!
//! Hard rules (`Plan 02` & `P0-6`):
//! - NEVER modify a single byte of `SudoVDA.inf`, `SudoVDA.dll`, or `sudovda.cat` (preserves
//!   the original `CN=sudovda@su.mk` self-signed open-source Authenticode catalog integrity).
//! - NEVER silently import an unknown or unverified certificate into `LocalMachine\Root` or
//!   `LocalMachine\TrustedPublisher`: every candidate certificate MUST pass DER/X.509 validation
//!   and explicit SHA-256 fingerprint pinning and/or Authenticode catalog signer verification
//!   against `sudovda.cat` / `SudoVDA.dll`.
//! - Record any certificate imported by LinkPulse into a manifest file so uninstallation can
//!   cleanly remove only the certificate(s) LinkPulse installed, and roll back partial store
//!   imports on error.

use std::{
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{config::non_empty_env, engine_proc::default_engine_data_dir, WinHostError};

/// Root-enumerated PnP hardware ID registered by the SudoVDA virtual display driver.
pub const SUDOVDA_HARDWARE_ID: &str = r"root\sudomaker\sudovda";
/// Windows Display adapter class GUID (`4D36E968-E325-11CE-BFC1-08002BE10318`).
pub const DISPLAY_CLASS_GUID: &str = "4D36E968-E325-11CE-BFC1-08002BE10318";

pub const SUDOVDA_INF_NAME: &str = "SudoVDA.inf";
pub const SUDOVDA_DLL_NAME: &str = "SudoVDA.dll";
pub const SUDOVDA_CAT_NAME: &str = "sudovda.cat";
pub const SUDOVDA_CER_NAME: &str = "sudovda.cer";
pub const SUDOVDA_CER_SHA256_NAME: &str = "sudovda.cer.sha256";
pub const SUDOVDA_NEFCONC_NAME: &str = "nefconc.exe";
pub const ENV_SUDOVDA_CERT_SHA256: &str = "LINKPULSE_SUDOVDA_CERT_SHA256";
pub const IMPORTED_CERT_MANIFEST_NAME: &str = "sudovda_imported_cert.json";

const EXPECTED_SUDOVDA_PUBLISHER_TOKENS: &[&str] = &["sudomaker", "sudovda", "apollo"];

/// Persisted record of a SudoVDA certificate imported by LinkPulse, used during uninstall cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedCertManifest {
    pub sha256: String,
    pub subject: String,
    pub stores: Vec<String>,
}

/// Verification summary for a candidate SudoVDA signing certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SudoVdaCertVerification {
    pub sha256: String,
    pub subject: String,
    pub issuer: String,
    pub self_signed: bool,
    pub matched_expected_sha256: bool,
    pub matched_driver_catalog_signer: bool,
}

/// Outcome of uninstall-time SudoVDA certificate cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SudoVdaCertCleanupOutcome {
    pub sha256: Option<String>,
    pub removed_from_stores: Vec<String>,
    pub manifest_removed: bool,
}

/// Real-time status of the SudoVDA virtual display driver on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SudoVdaStatus {
    pub installed: bool,
    pub hardware_id_matched: Option<String>,
    pub driver_dir: Option<PathBuf>,
    pub detail: String,
}

/// Result of calling [`install_sudovda_idempotent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SudoVdaInstallOutcome {
    /// `root\sudomaker\sudovda` was already present; no system changes were made.
    AlreadyInstalled { hardware_id: String },
    /// Driver certificate imported (via `Crypt32`) and device node + INF installed cleanly.
    Installed {
        driver_dir: PathBuf,
        certificate_imported: bool,
    },
}

/// Discovers the bundled unmodified SudoVDA driver directory (`drivers\sudovda`).
pub fn discover_sudovda_driver_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(dir) = explicit {
        if !dir.as_os_str().is_empty() {
            candidates.push(dir.to_path_buf());
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("core").join("drivers").join("sudovda"));
            candidates.push(parent.join("drivers").join("sudovda"));
        }
    }
    candidates.push(PathBuf::from(
        r"C:\Program Files\LinkPulse\core\drivers\sudovda",
    ));
    if let Some(pf) = non_empty_env("ProgramFiles") {
        candidates.push(
            PathBuf::from(pf)
                .join("LinkPulse")
                .join("core")
                .join("drivers")
                .join("sudovda"),
        );
    }

    candidates
        .into_iter()
        .find(|dir| dir.join(SUDOVDA_INF_NAME).is_file())
}

/// Idempotently probes Windows SetupAPI for the presence of `root\sudomaker\sudovda`.
pub fn detect_sudovda_driver() -> SudoVdaStatus {
    let driver_dir = discover_sudovda_driver_dir(None);

    #[cfg(target_os = "windows")]
    {
        match detect_sudovda_via_setupapi() {
            Ok(Some(matched)) => SudoVdaStatus {
                installed: true,
                hardware_id_matched: Some(matched.clone()),
                driver_dir,
                detail: format!("已检测到 SudoVDA 虚拟显示器驱动 ({matched})"),
            },
            Ok(None) => SudoVdaStatus {
                installed: false,
                hardware_id_matched: None,
                driver_dir,
                detail: "未检测到 SudoVDA 虚拟显示器驱动 (root\\sudomaker\\sudovda)".to_string(),
            },
            Err(err) => SudoVdaStatus {
                installed: false,
                hardware_id_matched: None,
                driver_dir,
                detail: format!("SetupAPI 检测 SudoVDA 失败: {err}"),
            },
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        SudoVdaStatus {
            installed: false,
            hardware_id_matched: None,
            driver_dir,
            detail: "非 Windows 平台不支持 SudoVDA 虚拟显示器驱动".to_string(),
        }
    }
}

#[cfg(target_os = "windows")]
fn detect_sudovda_via_setupapi() -> Result<Option<String>, WinHostError> {
    use windows::core::PCWSTR;
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
        SetupDiGetDeviceRegistryPropertyW, DIGCF_ALLCLASSES, DIGCF_PRESENT, HDEVINFO,
        SPDRP_HARDWAREID, SP_DEVINFO_DATA,
    };

    let dev_info = unsafe {
        SetupDiGetClassDevsW(None, PCWSTR::null(), None, DIGCF_PRESENT | DIGCF_ALLCLASSES)
    }
    .map_err(|err| WinHostError::ServiceError(format!("SetupDiGetClassDevsW failed: {err}")))?;

    struct DevInfoGuard(HDEVINFO);
    impl Drop for DevInfoGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }
    let _guard = DevInfoGuard(dev_info);

    let mut index = 0u32;
    loop {
        let mut dev_data = SP_DEVINFO_DATA {
            cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        if unsafe { SetupDiEnumDeviceInfo(dev_info, index, &mut dev_data) }.is_err() {
            break;
        }
        index += 1;

        let mut required_bytes = 0u32;
        let _ = unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                dev_info,
                &dev_data,
                SPDRP_HARDWAREID,
                None,
                None,
                Some(&mut required_bytes),
            )
        };
        if required_bytes == 0 {
            continue;
        }

        let mut buf = vec![0u8; required_bytes as usize];
        if unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                dev_info,
                &dev_data,
                SPDRP_HARDWAREID,
                None,
                Some(buf.as_mut_slice()),
                None,
            )
        }
        .is_ok()
        {
            let hwids = parse_multi_sz_utf16(&buf);
            if let Some(matched) = matches_sudovda_hardware_id(&hwids) {
                return Ok(Some(matched));
            }
        }
    }

    Ok(None)
}

/// Imports a DER-encoded X.509 certificate into `LocalMachine\<store_name>` (e.g. `"Root"` or
/// `"TrustedPublisher"`) directly via Win32 `Crypt32` API (avoiding `certutil.exe` LOLBin heuristics).
#[cfg(target_os = "windows")]
pub fn import_cert_to_local_machine_store(
    der_bytes: &[u8],
    store_name: &str,
) -> Result<(), WinHostError> {
    use std::ffi::c_void;
    use windows::Win32::Security::Cryptography::{
        CertAddEncodedCertificateToStore, CertCloseStore, CertOpenStore, CERT_OPEN_STORE_FLAGS,
        CERT_QUERY_ENCODING_TYPE, CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_PROV_SYSTEM_W,
        CERT_SYSTEM_STORE_LOCAL_MACHINE, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    if der_bytes.is_empty() {
        return Err(WinHostError::InvalidCertificate(
            "证书内容为空，无法导入系统证书库".to_string(),
        ));
    }

    let store_wide: Vec<u16> = store_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            CERT_QUERY_ENCODING_TYPE(0),
            None,
            CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_LOCAL_MACHINE),
            Some(store_wide.as_ptr() as *const c_void),
        )
    }
    .map_err(|err| {
        WinHostError::ServiceError(format!(
            "CertOpenStore(LocalMachine\\{store_name}) 失败（需要管理员权限）: {err}"
        ))
    })?;

    struct CertStoreGuard(HCERTSTORE);
    impl Drop for CertStoreGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CertCloseStore(Some(self.0), 0);
            }
        }
    }
    let _guard = CertStoreGuard(store);

    unsafe {
        CertAddEncodedCertificateToStore(
            Some(store),
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der_bytes,
            CERT_STORE_ADD_REPLACE_EXISTING,
            None,
        )
    }
    .map_err(|err| {
        WinHostError::ServiceError(format!(
            "CertAddEncodedCertificateToStore(LocalMachine\\{store_name}) 失败: {err}"
        ))
    })?;

    Ok(())
}

/// Non-Windows stub for Win32 `Crypt32` certificate import.
#[cfg(not(target_os = "windows"))]
pub fn import_cert_to_local_machine_store(
    _der_bytes: &[u8],
    _store_name: &str,
) -> Result<(), WinHostError> {
    Err(WinHostError::UnsupportedPlatform)
}

/// Computes the lowercase 64-character SHA-256 hex thumbprint of DER-encoded certificate bytes.
pub fn cert_sha256_hex(der_bytes: &[u8]) -> String {
    let digest = Sha256::digest(der_bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Normalizes and validates a 64-hex-char SHA-256 fingerprint (tolerating whitespace, `:`, and `-`).
pub fn normalize_sha256_hex(raw: &str) -> Result<String, WinHostError> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':' && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.len() != 64 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(WinHostError::InvalidCertificate(format!(
            "无效的 SHA-256 证书指纹格式（需为 64 位十六进制）: '{}'",
            raw.trim()
        )));
    }
    Ok(cleaned)
}

/// Parses a `sudovda.cer.sha256` sidecar file (`<64-hex>  sudovda.cer` or `<64-hex>`).
pub fn parse_sha256_sidecar_file(path: &Path) -> Result<String, WinHostError> {
    let raw = fs::read_to_string(path).map_err(|err| {
        WinHostError::InvalidCertificate(format!(
            "读取 SudoVDA 证书校验文件失败 ({}): {err}",
            path.display()
        ))
    })?;
    let first_token = raw
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .and_then(|line| line.split_whitespace().next())
        .ok_or_else(|| {
            WinHostError::InvalidCertificate(format!(
                "SudoVDA 证书校验文件为空 ({})",
                path.display()
            ))
        })?;
    normalize_sha256_hex(first_token)
}

/// Validates ASN.1 DER outer SEQUENCE framing so corrupted or truncated bytes are rejected before
/// touching any OS certificate API.
pub fn validate_der_certificate_framing(der_bytes: &[u8]) -> Result<(), WinHostError> {
    if der_bytes.len() < 4 || der_bytes[0] != 0x30 {
        return Err(WinHostError::InvalidCertificate(
            "证书不是合法的 ASN.1 DER SEQUENCE 结构".to_string(),
        ));
    }
    let len_byte = der_bytes[1];
    let (header_len, content_len) = if len_byte & 0x80 == 0 {
        (2usize, len_byte as usize)
    } else {
        let count = (len_byte & 0x7F) as usize;
        if count == 0 || count > 4 || der_bytes.len() < 2 + count {
            return Err(WinHostError::InvalidCertificate(
                "证书 ASN.1 DER 长度字段无效".to_string(),
            ));
        }
        let mut len = 0usize;
        for &b in &der_bytes[2..2 + count] {
            len = (len << 8) | (b as usize);
        }
        (2 + count, len)
    };
    if header_len.saturating_add(content_len) != der_bytes.len() {
        return Err(WinHostError::InvalidCertificate(format!(
            "证书 ASN.1 DER 长度与文件实际大小不匹配 (header+content={}, actual={})",
            header_len.saturating_add(content_len),
            der_bytes.len()
        )));
    }
    Ok(())
}

/// Verifies that `der_bytes` is structurally valid and matches `expected_sha256`.
pub fn verify_cert_sha256(der_bytes: &[u8], expected_sha256: &str) -> Result<String, WinHostError> {
    validate_der_certificate_framing(der_bytes)?;
    let expected = normalize_sha256_hex(expected_sha256)?;
    let actual = cert_sha256_hex(der_bytes);
    if actual != expected {
        return Err(WinHostError::InvalidCertificate(format!(
            "SudoVDA 证书 SHA-256 指纹不匹配，拒绝导入！expected={expected}, actual={actual}"
        )));
    }
    Ok(actual)
}

fn resolve_expected_cert_sha256(
    cert_path: &Path,
    explicit_sha256: Option<&str>,
) -> Result<Option<String>, WinHostError> {
    if let Some(raw) = explicit_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(normalize_sha256_hex(raw)?));
    }
    if let Some(env_val) = non_empty_env(ENV_SUDOVDA_CERT_SHA256) {
        return Ok(Some(normalize_sha256_hex(&env_val)?));
    }
    let sidecar = cert_path
        .parent()
        .map(|p| p.join(SUDOVDA_CER_SHA256_NAME))
        .unwrap_or_else(|| PathBuf::from(SUDOVDA_CER_SHA256_NAME));
    if sidecar.is_file() {
        return Ok(Some(parse_sha256_sidecar_file(&sidecar)?));
    }
    Ok(None)
}

fn publisher_matches_sudovda(subject: &str) -> bool {
    let lower = subject.to_ascii_lowercase();
    EXPECTED_SUDOVDA_PUBLISHER_TOKENS
        .iter()
        .any(|token| lower.contains(token))
}

#[cfg(target_os = "windows")]
fn inspect_x509_der_windows(der_bytes: &[u8]) -> Result<(String, String, bool), WinHostError> {
    use windows::Win32::Security::Cryptography::{
        CertCreateCertificateContext, CertFreeCertificateContext, CertGetNameStringW,
        CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE, PKCS_7_ASN_ENCODING,
        X509_ASN_ENCODING,
    };

    let ctx = unsafe {
        CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, der_bytes)
    };
    if ctx.is_null() {
        return Err(WinHostError::InvalidCertificate(
            "Windows Crypt32 无法解析该 X.509 证书（证书损坏或格式非法）".to_string(),
        ));
    }

    struct CertCtxGuard(*const windows::Win32::Security::Cryptography::CERT_CONTEXT);
    impl Drop for CertCtxGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CertFreeCertificateContext(Some(self.0));
                }
            }
        }
    }
    let _guard = CertCtxGuard(ctx);

    let read_name = |flags: u32| -> String {
        let len = unsafe {
            CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags, None, None)
        };
        if len <= 1 {
            return String::new();
        }
        let mut buf = vec![0u16; len as usize];
        let written = unsafe {
            CertGetNameStringW(
                ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                flags,
                None,
                Some(buf.as_mut_slice()),
            )
        };
        if written <= 1 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..(written as usize - 1)])
    };

    let subject = read_name(0);
    let issuer = read_name(CERT_NAME_ISSUER_FLAG);

    let info = unsafe { &*(*ctx).pCertInfo };
    let subj_blob = unsafe {
        std::slice::from_raw_parts(info.Subject.pbData, info.Subject.cbData as usize)
    };
    let iss_blob = unsafe {
        std::slice::from_raw_parts(info.Issuer.pbData, info.Issuer.cbData as usize)
    };
    let self_signed = !subj_blob.is_empty() && subj_blob == iss_blob;

    Ok((subject, issuer, self_signed))
}

/// Extracts SHA-256 thumbprints of all certificates embedded in an Authenticode-signed file
/// (e.g. `sudovda.cat` or `SudoVDA.dll`) via Win32 `CryptQueryObject`.
#[cfg(target_os = "windows")]
fn extract_embedded_authenticode_cert_sha256s(file_path: &Path) -> Result<Vec<String>, WinHostError> {
    use std::ffi::c_void;
    use windows::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CryptQueryObject,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_CONTENT_TYPE_FLAGS, CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE,
        HCERTSTORE,
    };

    let wide: Vec<u16> = file_path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut store = HCERTSTORE::default();
    unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide.as_ptr() as *const c_void,
            CERT_QUERY_CONTENT_TYPE_FLAGS(
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED.0
                    | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED.0,
            ),
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            None,
            None,
            None,
            Some(&mut store),
            None,
            None,
        )
    }
    .map_err(|err| {
        WinHostError::InvalidCertificate(format!(
            "读取驱动签名证书链失败 ({}): {err}",
            file_path.display()
        ))
    })?;

    struct StoreGuard(HCERTSTORE);
    impl Drop for StoreGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CertCloseStore(Some(self.0), 0);
                }
            }
        }
    }
    let _guard = StoreGuard(store);

    let mut hashes = Vec::new();
    let mut prev: *const windows::Win32::Security::Cryptography::CERT_CONTEXT = std::ptr::null();
    loop {
        let next = unsafe { CertEnumCertificatesInStore(store, Some(prev)) };
        if next.is_null() {
            break;
        }
        let encoded = unsafe {
            std::slice::from_raw_parts((*next).pbCertEncoded, (*next).cbCertEncoded as usize)
        };
        hashes.push(cert_sha256_hex(encoded));
        prev = next;
    }

    Ok(hashes)
}

/// Verifies a candidate SudoVDA certificate BEFORE importing it into Windows machine stores.
///
/// Refuses to import unknown/unverified certificates:
/// 1. Validates ASN.1 DER structure (and full X.509 parsing via `Crypt32` on Windows).
/// 2. If an explicit SHA-256 pin (`explicit_sha256`, `LINKPULSE_SUDOVDA_CERT_SHA256`, or sibling
///    `sudovda.cer.sha256`) exists, enforces an exact SHA-256 match.
/// 3. On Windows, if `driver_dir` contains `sudovda.cat` / `SudoVDA.dll`, verifies that the
///    candidate certificate actually appears in the driver's embedded Authenticode PKCS#7 chain.
/// 4. Fails closed if neither an explicit SHA-256 pin nor a verified catalog-signer + recognized
///    SudoVDA/SudoMaker publisher identity succeeded.
pub fn verify_sudovda_certificate(
    cert_path: &Path,
    driver_dir: Option<&Path>,
    explicit_sha256: Option<&str>,
) -> Result<(Vec<u8>, SudoVdaCertVerification), WinHostError> {
    let raw = fs::read(cert_path).map_err(|err| {
        WinHostError::InvalidCertificate(format!(
            "读取 SudoVDA 证书文件失败 ({}): {err}",
            cert_path.display()
        ))
    })?;
    let der = cert_bytes_to_der(&raw)?;
    validate_der_certificate_framing(&der)?;

    let actual_sha256 = cert_sha256_hex(&der);
    let expected_pin = resolve_expected_cert_sha256(cert_path, explicit_sha256)?;
    let matched_expected_sha256 = match expected_pin {
        Some(ref expected) => {
            if actual_sha256 != *expected {
                return Err(WinHostError::InvalidCertificate(format!(
                    "SudoVDA 证书 SHA-256 指纹校验失败，拒绝导入 ({}): expected={expected}, actual={actual_sha256}",
                    cert_path.display()
                )));
            }
            true
        }
        None => false,
    };

    #[cfg(target_os = "windows")]
    let (subject, issuer, self_signed, matched_driver_catalog_signer) = {
        let (subject, issuer, self_signed) = inspect_x509_der_windows(&der)?;
        let search_dir = driver_dir.or_else(|| cert_path.parent());
        let mut catalog_hashes = Vec::new();
        let mut checked_any_signed_file = false;
        if let Some(dir) = search_dir {
            for signed_name in [SUDOVDA_CAT_NAME, SUDOVDA_DLL_NAME] {
                let candidate = dir.join(signed_name);
                if candidate.is_file() {
                    checked_any_signed_file = true;
                    if let Ok(hashes) = extract_embedded_authenticode_cert_sha256s(&candidate) {
                        catalog_hashes.extend(hashes);
                    }
                }
            }
        }
        let matched_catalog = catalog_hashes.iter().any(|h| h == &actual_sha256);
        if checked_any_signed_file && !matched_catalog {
            return Err(WinHostError::InvalidCertificate(format!(
                "拒绝导入未知证书 ({}, sha256={actual_sha256}, subject='{subject}')：该证书不在 SudoVDA 驱动签名链 (sudovda.cat / SudoVDA.dll) 中",
                cert_path.display()
            )));
        }
        (subject, issuer, self_signed, matched_catalog)
    };

    #[cfg(not(target_os = "windows"))]
    let (subject, issuer, self_signed, matched_driver_catalog_signer) = {
        let _ = driver_dir;
        (String::new(), String::new(), true, false)
    };

    // Never silently import an unpinned certificate unless it is BOTH present in the signed
    // driver's Authenticode catalog chain AND carries a recognized SudoVDA/SudoMaker subject.
    if !matched_expected_sha256
        && !(matched_driver_catalog_signer && publisher_matches_sudovda(&subject))
    {
        return Err(WinHostError::InvalidCertificate(format!(
            "拒绝静默导入未固定指纹的未知证书 ({}, sha256={actual_sha256}, subject='{subject}')：请提供 {SUDOVDA_CER_SHA256_NAME}、--cert-sha256 或环境变量 {ENV_SUDOVDA_CERT_SHA256} 校验指纹",
            cert_path.display()
        )));
    }

    Ok((
        der,
        SudoVdaCertVerification {
            sha256: actual_sha256,
            subject,
            issuer,
            self_signed,
            matched_expected_sha256,
            matched_driver_catalog_signer,
        },
    ))
}

/// Removes every certificate matching `sha256_hex` from `LocalMachine\<store_name>` via Win32 `Crypt32`.
/// Returns `Ok(true)` if at least one matching certificate was deleted.
#[cfg(target_os = "windows")]
pub fn remove_cert_by_sha256_from_local_machine_store(
    sha256_hex: &str,
    store_name: &str,
) -> Result<bool, WinHostError> {
    use std::ffi::c_void;
    use windows::Win32::Security::Cryptography::{
        CertCloseStore, CertDeleteCertificateFromStore, CertDuplicateCertificateContext,
        CertEnumCertificatesInStore, CertOpenStore, CERT_OPEN_STORE_FLAGS,
        CERT_QUERY_ENCODING_TYPE, CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_LOCAL_MACHINE,
        HCERTSTORE,
    };

    let target = normalize_sha256_hex(sha256_hex)?;
    let store_wide: Vec<u16> = store_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            CERT_QUERY_ENCODING_TYPE(0),
            None,
            CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_LOCAL_MACHINE),
            Some(store_wide.as_ptr() as *const c_void),
        )
    }
    .map_err(|err| {
        WinHostError::ServiceError(format!(
            "CertOpenStore(LocalMachine\\{store_name}) 失败（清理证书需要管理员权限）: {err}"
        ))
    })?;

    struct CertStoreGuard(HCERTSTORE);
    impl Drop for CertStoreGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CertCloseStore(Some(self.0), 0);
            }
        }
    }
    let _guard = CertStoreGuard(store);

    let mut removed = false;
    let mut prev: *const windows::Win32::Security::Cryptography::CERT_CONTEXT = std::ptr::null();
    loop {
        let next = unsafe { CertEnumCertificatesInStore(store, Some(prev)) };
        if next.is_null() {
            break;
        }
        let encoded = unsafe {
            std::slice::from_raw_parts((*next).pbCertEncoded, (*next).cbCertEncoded as usize)
        };
        if cert_sha256_hex(encoded) == target {
            // Duplicate context so CertDeleteCertificateFromStore frees the duplicate while
            // CertEnumCertificatesInStore continues cleanly from `next`.
            let dup = unsafe { CertDuplicateCertificateContext(Some(next)) };
            if !dup.is_null() {
                unsafe { CertDeleteCertificateFromStore(dup) }.map_err(|err| {
                    WinHostError::ServiceError(format!(
                        "从 LocalMachine\\{store_name} 删除证书 (sha256={target}) 失败: {err}"
                    ))
                })?;
                removed = true;
            }
        }
        prev = next;
    }

    Ok(removed)
}

/// Non-Windows stub for Win32 `Crypt32` certificate removal.
#[cfg(not(target_os = "windows"))]
pub fn remove_cert_by_sha256_from_local_machine_store(
    _sha256_hex: &str,
    _store_name: &str,
) -> Result<bool, WinHostError> {
    Err(WinHostError::UnsupportedPlatform)
}

fn imported_cert_manifest_path(manifest_dir: &Path) -> PathBuf {
    manifest_dir.join(IMPORTED_CERT_MANIFEST_NAME)
}

fn write_imported_cert_manifest(
    manifest_dir: &Path,
    manifest: &ImportedCertManifest,
) -> Result<(), WinHostError> {
    fs::create_dir_all(manifest_dir).map_err(|err| {
        WinHostError::ServiceError(format!(
            "创建 SudoVDA 证书清单目录失败 ({}): {err}",
            manifest_dir.display()
        ))
    })?;
    let path = imported_cert_manifest_path(manifest_dir);
    let raw = serde_json::to_string_pretty(manifest).map_err(|err| {
        WinHostError::ServiceError(format!("序列化 SudoVDA 证书清单失败: {err}"))
    })?;
    fs::write(&path, raw).map_err(|err| {
        WinHostError::ServiceError(format!(
            "写入 SudoVDA 证书清单失败 ({}): {err}",
            path.display()
        ))
    })
}

/// Reads and validates a `.cer` / `.crt` file (requiring explicit SHA-256 pin or verified
/// SudoVDA driver catalog match) and imports it into `LocalMachine\TrustedPublisher` (and
/// `LocalMachine\Root` only if self-signed) via Win32 `Crypt32`, with rollback on partial failure.
pub fn import_cert_file_to_local_machine_stores(cert_path: &Path) -> Result<(), WinHostError> {
    let _ = import_verified_cert_file_to_local_machine_stores(
        cert_path,
        cert_path.parent(),
        None,
        Some(&default_engine_data_dir()),
    )?;
    Ok(())
}

/// Verified certificate import with optional explicit SHA-256 pin, driver directory catalog check,
/// rollback on partial failure, and uninstall manifest recording.
pub fn import_verified_cert_file_to_local_machine_stores(
    cert_path: &Path,
    driver_dir: Option<&Path>,
    explicit_sha256: Option<&str>,
    manifest_dir: Option<&Path>,
) -> Result<SudoVdaCertVerification, WinHostError> {
    let (der, verification) = verify_sudovda_certificate(cert_path, driver_dir, explicit_sha256)?;

    let mut imported_stores = Vec::new();
    import_cert_to_local_machine_store(&der, "TrustedPublisher")?;
    imported_stores.push("TrustedPublisher".to_string());

    if verification.self_signed {
        if let Err(err) = import_cert_to_local_machine_store(&der, "Root") {
            // Roll back TrustedPublisher so we never leave half-imported certificate state.
            let _ = remove_cert_by_sha256_from_local_machine_store(
                &verification.sha256,
                "TrustedPublisher",
            );
            return Err(err);
        }
        imported_stores.push("Root".to_string());
    }

    if let Some(dir) = manifest_dir {
        let manifest = ImportedCertManifest {
            sha256: verification.sha256.clone(),
            subject: verification.subject.clone(),
            stores: imported_stores,
        };
        if let Err(err) = write_imported_cert_manifest(dir, &manifest) {
            tracing::warn!(error = %err, "Failed to record imported SudoVDA cert manifest");
        }
    }

    Ok(verification)
}

/// Cleans up SudoVDA certificate(s) previously imported by LinkPulse (using either the recorded
/// manifest in `manifest_dir` or an explicit SHA-256 fingerprint).
pub fn cleanup_imported_sudovda_cert(
    manifest_dir: &Path,
    explicit_sha256: Option<&str>,
) -> Result<SudoVdaCertCleanupOutcome, WinHostError> {
    let manifest_path = imported_cert_manifest_path(manifest_dir);
    let manifest_opt: Option<ImportedCertManifest> = if manifest_path.is_file() {
        let raw = fs::read_to_string(&manifest_path).map_err(|err| {
            WinHostError::ServiceError(format!(
                "读取 SudoVDA 证书清理清单失败 ({}): {err}",
                manifest_path.display()
            ))
        })?;
        Some(serde_json::from_str(&raw).map_err(|err| {
            WinHostError::InvalidCertificate(format!(
                "解析 SudoVDA 证书清理清单失败 ({}): {err}",
                manifest_path.display()
            ))
        })?)
    } else {
        None
    };

    let (target_sha, stores) = if let Some(raw_sha) = explicit_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        (
            normalize_sha256_hex(raw_sha)?,
            vec!["TrustedPublisher".to_string(), "Root".to_string()],
        )
    } else if let Some(ref m) = manifest_opt {
        let stores = if m.stores.is_empty() {
            vec!["TrustedPublisher".to_string(), "Root".to_string()]
        } else {
            m.stores.clone()
        };
        (normalize_sha256_hex(&m.sha256)?, stores)
    } else {
        return Ok(SudoVdaCertCleanupOutcome {
            sha256: None,
            removed_from_stores: Vec::new(),
            manifest_removed: false,
        });
    };

    let mut removed_from_stores = Vec::new();
    for store in &stores {
        if remove_cert_by_sha256_from_local_machine_store(&target_sha, store)? {
            removed_from_stores.push(store.clone());
        }
    }

    let manifest_removed = if manifest_path.is_file() {
        fs::remove_file(&manifest_path).is_ok()
    } else {
        false
    };

    Ok(SudoVdaCertCleanupOutcome {
        sha256: Some(target_sha),
        removed_from_stores,
        manifest_removed,
    })
}

/// Idempotently registers the SudoVDA virtual display driver from `driver_dir`.
///
/// 1. Checks `root\sudomaker\sudovda` via SetupAPI; if already present (and `force == false`),
///    returns [`SudoVdaInstallOutcome::AlreadyInstalled`] immediately.
/// 2. If `sudovda.cer` is bundled, verifies its SHA-256 fingerprint and/or Authenticode catalog
///    membership against `sudovda.cat` / `SudoVDA.dll` before importing via native Win32 `Crypt32`
///    (never invoking `certutil.exe` and never silently importing unknown certificates).
/// 3. Silently invokes `nefconc.exe` to create the root-enumerated Display device node and
///    install the unmodified `SudoVDA.inf`.
pub fn install_sudovda_idempotent(
    driver_dir: &Path,
    force: bool,
) -> Result<SudoVdaInstallOutcome, WinHostError> {
    install_sudovda_idempotent_with_cert_pin(driver_dir, force, None)
}

/// Same as [`install_sudovda_idempotent`], accepting an explicit SHA-256 pin for `sudovda.cer`.
pub fn install_sudovda_idempotent_with_cert_pin(
    driver_dir: &Path,
    force: bool,
    expected_cert_sha256: Option<&str>,
) -> Result<SudoVdaInstallOutcome, WinHostError> {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (driver_dir, force, expected_cert_sha256);
        return Err(WinHostError::UnsupportedPlatform);
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        if !force {
            let current = detect_sudovda_driver();
            if current.installed {
                return Ok(SudoVdaInstallOutcome::AlreadyInstalled {
                    hardware_id: current
                        .hardware_id_matched
                        .unwrap_or_else(|| SUDOVDA_HARDWARE_ID.to_string()),
                });
            }
        }

        let inf_path = driver_dir.join(SUDOVDA_INF_NAME);
        let dll_path = driver_dir.join(SUDOVDA_DLL_NAME);
        let cat_path = driver_dir.join(SUDOVDA_CAT_NAME);
        let nefconc_path = driver_dir.join(SUDOVDA_NEFCONC_NAME);

        for (label, path) in [
            (SUDOVDA_INF_NAME, &inf_path),
            (SUDOVDA_DLL_NAME, &dll_path),
            (SUDOVDA_CAT_NAME, &cat_path),
            (SUDOVDA_NEFCONC_NAME, &nefconc_path),
        ] {
            if !path.is_file() {
                return Err(WinHostError::ServiceError(format!(
                    "SudoVDA 驱动包缺少必要文件 {label}: {}",
                    path.display()
                )));
            }
        }

        // Verify & import signing certificate via Crypt32 if bundled (never silently import unknown certs).
        let cer_path = driver_dir.join(SUDOVDA_CER_NAME);
        let certificate_imported = if cer_path.is_file() {
            let verified = import_verified_cert_file_to_local_machine_stores(
                &cer_path,
                Some(driver_dir),
                expected_cert_sha256,
                Some(&default_engine_data_dir()),
            )?;
            tracing::info!(
                sha256 = %verified.sha256,
                subject = %verified.subject,
                "Verified and imported SudoVDA driver certificate via Crypt32"
            );
            true
        } else {
            false
        };

        if force {
            let _ = Command::new(&nefconc_path)
                .current_dir(driver_dir)
                .args([
                    "--remove-device-node",
                    "--hardware-id",
                    SUDOVDA_HARDWARE_ID,
                    "--class-guid",
                    DISPLAY_CLASS_GUID,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }

        let create_out = Command::new(&nefconc_path)
            .current_dir(driver_dir)
            .args([
                "--create-device-node",
                "--class-name",
                "Display",
                "--class-guid",
                DISPLAY_CLASS_GUID,
                "--hardware-id",
                SUDOVDA_HARDWARE_ID,
            ])
            .stdin(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|err| {
                WinHostError::ServiceError(format!("执行 nefconc.exe 创建虚拟屏节点失败: {err}"))
            })?;

        if !create_out.status.success() {
            let stderr = String::from_utf8_lossy(&create_out.stderr);
            let stdout = String::from_utf8_lossy(&create_out.stdout);
            return Err(WinHostError::ServiceError(format!(
                "nefconc --create-device-node 失败 (exit {:?}): {} {}",
                create_out.status.code(),
                stdout.trim(),
                stderr.trim()
            )));
        }

        let install_out = Command::new(&nefconc_path)
            .current_dir(driver_dir)
            .args(["--install-driver", "--inf-path", SUDOVDA_INF_NAME])
            .stdin(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|err| {
                WinHostError::ServiceError(format!("执行 nefconc.exe 安装 SudoVDA.inf 失败: {err}"))
            })?;

        if !install_out.status.success() {
            let stderr = String::from_utf8_lossy(&install_out.stderr);
            let stdout = String::from_utf8_lossy(&install_out.stdout);
            return Err(WinHostError::ServiceError(format!(
                "nefconc --install-driver 失败 (exit {:?}): {} {}",
                install_out.status.code(),
                stdout.trim(),
                stderr.trim()
            )));
        }

        Ok(SudoVdaInstallOutcome::Installed {
            driver_dir: driver_dir.to_path_buf(),
            certificate_imported,
        })
    }
}

/// Parses a Windows `REG_MULTI_SZ` UTF-16LE byte buffer into non-empty Rust strings.
pub fn parse_multi_sz_utf16(bytes: &[u8]) -> Vec<String> {
    let u16s: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let mut out = Vec::new();
    for segment in u16s.split(|&w| w == 0) {
        if segment.is_empty() {
            continue;
        }
        let s = String::from_utf16_lossy(segment).trim().to_string();
        if !s.is_empty() {
            out.push(s);
        }
    }
    out
}

/// Returns the first hardware ID matching `root\sudomaker\sudovda` (case-insensitive).
pub fn matches_sudovda_hardware_id(hwids: &[String]) -> Option<String> {
    hwids.iter().find_map(|id| {
        let lower = id.trim().to_ascii_lowercase();
        if lower == SUDOVDA_HARDWARE_ID || lower.contains(SUDOVDA_HARDWARE_ID) {
            Some(id.trim().to_string())
        } else {
            None
        }
    })
}

/// Converts raw `.cer` bytes (either DER or ASCII PEM `-----BEGIN CERTIFICATE-----`) into DER bytes.
pub fn cert_bytes_to_der(raw: &[u8]) -> Result<Vec<u8>, WinHostError> {
    if raw.is_empty() {
        return Err(WinHostError::InvalidCertificate(
            "证书文件为空".to_string(),
        ));
    }

    if let Ok(text) = std::str::from_utf8(raw) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            let mut in_block = false;
            let mut b64 = Vec::new();
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed == "-----BEGIN CERTIFICATE-----" {
                    in_block = true;
                    continue;
                }
                if trimmed == "-----END CERTIFICATE-----" {
                    break;
                }
                if in_block && !trimmed.is_empty() {
                    b64.extend_from_slice(trimmed.as_bytes());
                }
            }
            if b64.is_empty() {
                return Err(WinHostError::InvalidCertificate(
                    "PEM 证书块内容为空".to_string(),
                ));
            }
            return decode_base64(&b64);
        }
    }

    // Raw DER X.509 certificates always start with ASN.1 SEQUENCE tag 0x30.
    if raw[0] != 0x30 {
        return Err(WinHostError::InvalidCertificate(
            "无法识别证书格式：既不是 PEM 也不是 ASN.1 DER (0x30)".to_string(),
        ));
    }
    Ok(raw.to_vec())
}

fn decode_base64(input: &[u8]) -> Result<Vec<u8>, WinHostError> {
    let filtered: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if filtered.is_empty() || filtered.len() % 4 != 0 {
        return Err(WinHostError::InvalidCertificate(
            "PEM Base64 长度无效".to_string(),
        ));
    }

    let val = |b: u8| -> Result<u8, WinHostError> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            other => Err(WinHostError::InvalidCertificate(format!(
                "无效 Base64 字符: 0x{other:02x}"
            ))),
        }
    };

    let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
    for (idx, chunk) in filtered.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == filtered.len();
        let v0 = val(chunk[0])?;
        let v1 = val(chunk[1])?;
        if chunk[2] == b'=' {
            if chunk[3] != b'=' || !is_last {
                return Err(WinHostError::InvalidCertificate(
                    "PEM Base64 padding 位置无效".to_string(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(WinHostError::InvalidCertificate(
                    "PEM Base64 padding 位置无效".to_string(),
                ));
            }
            let v2 = val(chunk[2])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
        } else {
            let v2 = val(chunk[2])?;
            let v3 = val(chunk[3])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
            out.push(((v2 & 0x03) << 6) | v3);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_utf16_multi_sz_and_matches_sudovda_hardware_id() {
        let mut bytes = Vec::new();
        for entry in [r"PCI\VEN_10DE&DEV_2684", r"ROOT\SUDOMAKER\SUDOVDA"] {
            for w in entry.encode_utf16() {
                bytes.extend_from_slice(&w.to_le_bytes());
            }
            bytes.extend_from_slice(&0u16.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes());

        let parsed = parse_multi_sz_utf16(&bytes);
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            matches_sudovda_hardware_id(&parsed).as_deref(),
            Some(r"ROOT\SUDOMAKER\SUDOVDA")
        );
        assert_eq!(
            matches_sudovda_hardware_id(&[r"PCI\VEN_10DE&DEV_2684".to_string()]),
            None
        );
    }

    #[test]
    fn cert_bytes_to_der_supports_raw_der_and_pem() {
        let der = vec![0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00];
        assert_eq!(cert_bytes_to_der(&der).expect("raw der"), der);

        // Base64 of [0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00] = "MAUCAQEFAA=="
        let pem = b"-----BEGIN CERTIFICATE-----\r\nMAUCAQEFAA==\r\n-----END CERTIFICATE-----\r\n";
        assert_eq!(cert_bytes_to_der(pem).expect("pem der"), der);

        assert!(cert_bytes_to_der(b"not a cert").is_err());
    }

    #[test]
    fn cert_fingerprint_and_der_framing_reject_unknown_or_mismatched_certs() {
        let valid_der = vec![0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00];
        let expected = cert_sha256_hex(&valid_der);
        assert_eq!(expected.len(), 64);

        // Exact match (with uppercase / colons normalized) succeeds.
        let colon_formatted = expected
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap().to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(
            verify_cert_sha256(&valid_der, &colon_formatted).expect("matching sha256"),
            expected
        );

        // Wrong fingerprint MUST fail.
        let wrong = "0".repeat(64);
        assert!(verify_cert_sha256(&valid_der, &wrong).is_err());

        // Truncated DER length MUST fail.
        let bad_der = vec![0x30, 0x10, 0x02, 0x01, 0x01];
        assert!(validate_der_certificate_framing(&bad_der).is_err());

        // Unpinned unknown cert file MUST be rejected (never silently imported).
        let dir = std::env::temp_dir().join(format!("lp-sudovda-cert-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let cer_path = dir.join(SUDOVDA_CER_NAME);
        fs::write(&cer_path, &valid_der).unwrap();
        let err = verify_sudovda_certificate(&cer_path, Some(&dir), None)
            .expect_err("unpinned unknown cert must be rejected");
        assert!(matches!(err, WinHostError::InvalidCertificate(_)));

        // Cleanup with no manifest returns empty no-op outcome safely.
        let cleanup = cleanup_imported_sudovda_cert(&dir, None).expect("noop cleanup");
        assert!(cleanup.sha256.is_none());
        assert!(cleanup.removed_from_stores.is_empty());
        assert!(!cleanup.manifest_removed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_installer_nsi_accurately_describes_self_signed_optional_sudovda() {
        let installer_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("scripts")
            .join("windows")
            .join("installer.nsi");
        let raw = fs::read_to_string(&installer_path)
            .expect("read scripts/windows/installer.nsi");

        assert!(
            !raw.contains("微软签名"),
            "installer.nsi must NOT misstate SudoVDA as Microsoft-signed (微软签名)"
        );
        assert!(
            !raw.to_ascii_uppercase().contains("WHQL"),
            "installer.nsi must NOT contain WHQL misstatements"
        );
        assert!(
            raw.contains("CN=sudovda@su.mk"),
            "installer.nsi must transparently disclose CN=sudovda@su.mk self-signed certificate"
        );
        let sec_line = raw
            .lines()
            .find(|line| line.contains("SEC_SUDOVDA") && line.trim_start().starts_with("Section"))
            .expect("installer.nsi must define SEC_SUDOVDA section");
        assert!(
            sec_line.trim_start().starts_with("Section /o "),
            "SEC_SUDOVDA must be unchecked by default (`Section /o`), got: {sec_line}"
        );
    }
}
