//! Idempotent SudoVDA virtual display driver detection and silent Win32 `Crypt32`
//! certificate / `nefconc.exe` installation helpers.
//!
//! Hard rule (`Plan 02`): NEVER modify a single byte of `SudoVDA.inf`, `SudoVDA.dll`,
//! or `sudovda.cat` (Microsoft WHQL / Authenticode signature integrity).

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{config::non_empty_env, WinHostError};

/// Root-enumerated PnP hardware ID registered by the SudoVDA virtual display driver.
pub const SUDOVDA_HARDWARE_ID: &str = r"root\sudomaker\sudovda";
/// Windows Display adapter class GUID (`4D36E968-E325-11CE-BFC1-08002BE10318`).
pub const DISPLAY_CLASS_GUID: &str = "4D36E968-E325-11CE-BFC1-08002BE10318";

pub const SUDOVDA_INF_NAME: &str = "SudoVDA.inf";
pub const SUDOVDA_DLL_NAME: &str = "SudoVDA.dll";
pub const SUDOVDA_CAT_NAME: &str = "sudovda.cat";
pub const SUDOVDA_CER_NAME: &str = "sudovda.cer";
pub const SUDOVDA_NEFCONC_NAME: &str = "nefconc.exe";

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

/// Reads a `.cer` / `.crt` file (raw DER or PEM) and imports it into both
/// `LocalMachine\Root` and `LocalMachine\TrustedPublisher` via Win32 `Crypt32`.
pub fn import_cert_file_to_local_machine_stores(cert_path: &Path) -> Result<(), WinHostError> {
    let raw = fs::read(cert_path).map_err(|err| {
        WinHostError::InvalidCertificate(format!(
            "读取 SudoVDA 证书文件失败 ({}): {err}",
            cert_path.display()
        ))
    })?;
    let der = cert_bytes_to_der(&raw)?;
    import_cert_to_local_machine_store(&der, "Root")?;
    import_cert_to_local_machine_store(&der, "TrustedPublisher")?;
    Ok(())
}

/// Idempotently registers the SudoVDA virtual display driver from `driver_dir`.
///
/// 1. Checks `root\sudomaker\sudovda` via SetupAPI; if already present (and `force == false`),
///    returns [`SudoVdaInstallOutcome::AlreadyInstalled`] immediately.
/// 2. Imports `sudovda.cer` into `LocalMachine\Root` and `LocalMachine\TrustedPublisher` using
///    native Win32 `Crypt32` calls (never invoking `certutil.exe`).
/// 3. Silently invokes `nefconc.exe` to create the root-enumerated Display device node and
///    install the unmodified `SudoVDA.inf`.
pub fn install_sudovda_idempotent(
    driver_dir: &Path,
    force: bool,
) -> Result<SudoVdaInstallOutcome, WinHostError> {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (driver_dir, force);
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

        // Import signing certificate into Root and TrustedPublisher via Crypt32 if bundled.
        let cer_path = driver_dir.join(SUDOVDA_CER_NAME);
        let certificate_imported = if cer_path.is_file() {
            import_cert_file_to_local_machine_stores(&cer_path)?;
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
                    in_block = false;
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
}
