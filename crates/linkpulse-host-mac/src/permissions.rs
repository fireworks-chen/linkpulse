//! macOS P0 / P1 / P2 permission state machine, Sequoia/Tahoe SCK monthly recheck
//! handling (`-3801` / `-3817`), A4 audio degradation, and P1 -> P0 live hot-upgrade polling.

use std::time::Duration;

use linkpulse_proto::{
    AudioCaptureMode, HostDegradationCode, HostSupportLevel, PermissionKind,
};
use serde::{Deserialize, Serialize};

/// ScreenCaptureKit error code: user declined or revoked capture permission.
pub const SCK_ERROR_USER_DECLINED: i32 = -3801;

/// ScreenCaptureKit error code: Sequoia/Tahoe monthly re-confirmation required.
pub const SCK_ERROR_MONTHLY_RECHECK: i32 = -3817;

/// Default polling interval while running in P1 (view-only) waiting for Accessibility grant.
pub const DEFAULT_ACCESSIBILITY_POLL_INTERVAL: Duration = Duration::from_millis(1500);

/// Instantaneous snapshot of macOS privacy grants (read without prompting the user).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionSnapshot {
    pub screen_recording: bool,
    pub accessibility: bool,
}

/// Three-tier permission state machine for Apple Silicon macOS hosting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PermissionTier {
    /// Both Screen Recording and Accessibility granted: full remote control.
    P0FullControl,
    /// Screen Recording granted, Accessibility missing: engine starts in view-only mode
    /// (`view_only_enforced = true`) and hot-upgrades to full control once granted.
    P1ViewOnly,
    /// Screen Recording missing: engine launch is blocked until Screen Recording is granted.
    P2Blocked,
}

impl PermissionSnapshot {
    pub const fn tier(&self) -> PermissionTier {
        if !self.screen_recording {
            PermissionTier::P2Blocked
        } else if !self.accessibility {
            PermissionTier::P1ViewOnly
        } else {
            PermissionTier::P0FullControl
        }
    }

    pub fn missing_permissions(&self) -> Vec<PermissionKind> {
        let mut missing = Vec::new();
        if !self.screen_recording {
            missing.push(PermissionKind::ScreenRecording);
        }
        if !self.accessibility {
            missing.push(PermissionKind::Accessibility);
        }
        missing
    }
}

/// Runtime capture health reported by the loopback macOS streaming engine (`/internal/health`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureHealthSnapshot {
    #[serde(default)]
    pub last_sc_error_code: Option<i32>,
    #[serde(default)]
    pub audio_degraded: bool,
    #[serde(default)]
    pub audio_state: Option<String>,
    #[serde(default)]
    pub view_only_enforced: bool,
    #[serde(default)]
    pub active_sessions: u32,
}

impl CaptureHealthSnapshot {
    /// Returns `true` if ScreenCaptureKit reported a Sequoia/Tahoe monthly recheck error (`-3801`/`-3817`).
    pub fn requires_sck_monthly_recheck(&self) -> bool {
        is_sck_monthly_recheck_error(self.last_sc_error_code)
    }

    /// Returns `true` if Core Audio Process Tap failed/muted and fell back to A4 muted video-only streaming.
    pub fn is_audio_degraded(&self) -> bool {
        if self.audio_degraded {
            return true;
        }
        matches!(
            self.audio_state.as_deref(),
            Some(
                "degraded"
                    | "unavailable"
                    | "unavailable_muted"
                    | "muted_degraded"
                    | "failed"
                    | "permission_denied"
            )
        )
    }
}

/// Checks whether a ScreenCaptureKit error code requires the macOS 15/26 monthly permission re-confirm.
pub const fn is_sck_monthly_recheck_error(code: Option<i32>) -> bool {
    matches!(code, Some(SCK_ERROR_USER_DECLINED) | Some(SCK_ERROR_MONTHLY_RECHECK))
}

/// Evaluated host runtime policy combining permission tier + live engine capture health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionEvaluation {
    pub tier: PermissionTier,
    pub can_start_engine: bool,
    pub enforce_view_only: bool,
    pub support_level: HostSupportLevel,
    pub audio_mode: AudioCaptureMode,
    pub degradation: Option<HostDegradationCode>,
    pub missing_permissions: Vec<PermissionKind>,
    pub summary: String,
}

/// Evaluates the P0 / P1 / P2 permission state machine alongside optional live engine health.
///
/// When `allow_remote == false`, returns an idle non-intrusive state (zero prompts, zero nagging).
pub fn evaluate_permissions(
    allow_remote: bool,
    perms: PermissionSnapshot,
    health: Option<&CaptureHealthSnapshot>,
) -> PermissionEvaluation {
    let tier = perms.tier();
    let mut missing = perms.missing_permissions();

    if !allow_remote {
        return PermissionEvaluation {
            tier,
            can_start_engine: false,
            enforce_view_only: false,
            support_level: HostSupportLevel::FullHost,
            audio_mode: AudioCaptureMode::Disabled,
            degradation: None,
            missing_permissions: Vec::new(),
            summary: "本机仅处于主控模式（未开启允许被远程，零权限打扰、零后台引擎）".to_string(),
        };
    }

    // P2: Missing Screen Recording -> block engine start immediately.
    if tier == PermissionTier::P2Blocked {
        return PermissionEvaluation {
            tier,
            can_start_engine: false,
            enforce_view_only: true,
            support_level: HostSupportLevel::FullHost,
            audio_mode: AudioCaptureMode::Disabled,
            degradation: Some(HostDegradationCode::PermissionScreenRecording),
            missing_permissions: missing,
            summary: "缺少「屏幕与系统录音」权限，请在系统设置中授权瞬连 LinkPulse 后开启被控"
                .to_string(),
        };
    }

    let sck_recheck = health
        .map(CaptureHealthSnapshot::requires_sck_monthly_recheck)
        .unwrap_or(false);
    let audio_degraded = health
        .map(CaptureHealthSnapshot::is_audio_degraded)
        .unwrap_or(false);

    let audio_mode = if audio_degraded {
        if !missing.contains(&PermissionKind::SystemAudio) {
            missing.push(PermissionKind::SystemAudio);
        }
        AudioCaptureMode::UnavailableMuted
    } else {
        AudioCaptureMode::CoreAudioProcessTap
    };

    // SCK monthly re-confirmation (-3801 / -3817) takes precedence over P1/audio degradations.
    if sck_recheck {
        let enforce_view_only = tier == PermissionTier::P1ViewOnly;
        return PermissionEvaluation {
            tier,
            can_start_engine: true,
            enforce_view_only,
            support_level: if enforce_view_only {
                HostSupportLevel::ViewOnlyHost
            } else {
                HostSupportLevel::FullHost
            },
            audio_mode,
            degradation: Some(HostDegradationCode::SckMonthlyRecheckRequired),
            missing_permissions: missing,
            summary: "macOS 定期屏幕录制复检中断了画面采集，请点击系统弹窗「允许继续」或前往设置恢复"
                .to_string(),
        };
    }

    // P1: Screen Recording OK, Accessibility missing -> run engine with view_only_enforced = true.
    if tier == PermissionTier::P1ViewOnly {
        let summary = if audio_degraded {
            "当前为仅观看模式（缺少「辅助功能」权限，授权后将不断流自动升级控制；系统音频暂降级静音）"
                .to_string()
        } else {
            "当前为仅观看模式（缺少「辅助功能」权限，前往系统设置勾选后将不断流自动升级完整控制）"
                .to_string()
        };
        return PermissionEvaluation {
            tier,
            can_start_engine: true,
            enforce_view_only: true,
            support_level: HostSupportLevel::ViewOnlyHost,
            audio_mode,
            degradation: Some(HostDegradationCode::PermissionAccessibility),
            missing_permissions: missing,
            summary,
        };
    }

    // P0: Both Screen Recording & Accessibility granted.
    // A4 audio degradation keeps video streaming normally without blocking!
    if audio_degraded {
        return PermissionEvaluation {
            tier: PermissionTier::P0FullControl,
            can_start_engine: true,
            enforce_view_only: false,
            support_level: HostSupportLevel::FullHost,
            audio_mode: AudioCaptureMode::UnavailableMuted,
            degradation: Some(HostDegradationCode::AudioCaptureDegraded),
            missing_permissions: missing,
            summary: "画面与键鼠控制正常，系统音频采集不可用已自动静音保活（可在系统设置修复系统录音权限）"
                .to_string(),
        };
    }

    PermissionEvaluation {
        tier: PermissionTier::P0FullControl,
        can_start_engine: true,
        enforce_view_only: false,
        support_level: HostSupportLevel::FullHost,
        audio_mode: AudioCaptureMode::CoreAudioProcessTap,
        degradation: None,
        missing_permissions: Vec::new(),
        summary: "macOS 被控就绪（ScreenCaptureKit + VideoToolbox + Core Audio Process Tap）"
            .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_mode_never_reports_degradation_or_starts_engine() {
        let eval = evaluate_permissions(
            false,
            PermissionSnapshot {
                screen_recording: false,
                accessibility: false,
            },
            None,
        );
        assert!(!eval.can_start_engine);
        assert_eq!(eval.degradation, None);
        assert!(eval.missing_permissions.is_empty());
        assert_eq!(eval.audio_mode, AudioCaptureMode::Disabled);
    }

    #[test]
    fn p2_blocks_engine_and_reports_screen_recording() {
        let eval = evaluate_permissions(
            true,
            PermissionSnapshot {
                screen_recording: false,
                accessibility: false,
            },
            None,
        );
        assert_eq!(eval.tier, PermissionTier::P2Blocked);
        assert!(!eval.can_start_engine);
        assert_eq!(
            eval.degradation,
            Some(HostDegradationCode::PermissionScreenRecording)
        );
        assert!(eval
            .missing_permissions
            .contains(&PermissionKind::ScreenRecording));
        assert!(eval
            .missing_permissions
            .contains(&PermissionKind::Accessibility));
    }

    #[test]
    fn p1_starts_engine_view_only_and_reports_accessibility() {
        let eval = evaluate_permissions(
            true,
            PermissionSnapshot {
                screen_recording: true,
                accessibility: false,
            },
            None,
        );
        assert_eq!(eval.tier, PermissionTier::P1ViewOnly);
        assert!(eval.can_start_engine);
        assert!(eval.enforce_view_only);
        assert_eq!(eval.support_level, HostSupportLevel::ViewOnlyHost);
        assert_eq!(
            eval.degradation,
            Some(HostDegradationCode::PermissionAccessibility)
        );
        assert_eq!(eval.missing_permissions, vec![PermissionKind::Accessibility]);
    }

    #[test]
    fn p0_full_control_and_a4_audio_degradation_keeps_video_alive() {
        let healthy = evaluate_permissions(
            true,
            PermissionSnapshot {
                screen_recording: true,
                accessibility: true,
            },
            None,
        );
        assert_eq!(healthy.tier, PermissionTier::P0FullControl);
        assert!(healthy.can_start_engine);
        assert!(!healthy.enforce_view_only);
        assert_eq!(healthy.support_level, HostSupportLevel::FullHost);
        assert_eq!(healthy.audio_mode, AudioCaptureMode::CoreAudioProcessTap);
        assert_eq!(healthy.degradation, None);

        // A4 fallback: audio capture fails -> UnavailableMuted + AudioCaptureDegraded, video stays active!
        let degraded_health = CaptureHealthSnapshot {
            audio_degraded: true,
            audio_state: Some("unavailable_muted".to_string()),
            ..Default::default()
        };
        let a4 = evaluate_permissions(
            true,
            PermissionSnapshot {
                screen_recording: true,
                accessibility: true,
            },
            Some(&degraded_health),
        );
        assert!(a4.can_start_engine);
        assert!(!a4.enforce_view_only);
        assert_eq!(a4.support_level, HostSupportLevel::FullHost);
        assert_eq!(a4.audio_mode, AudioCaptureMode::UnavailableMuted);
        assert_eq!(
            a4.degradation,
            Some(HostDegradationCode::AudioCaptureDegraded)
        );
    }

    #[test]
    fn sck_monthly_recheck_errors_are_surfaced() {
        for code in [SCK_ERROR_USER_DECLINED, SCK_ERROR_MONTHLY_RECHECK] {
            let health = CaptureHealthSnapshot {
                last_sc_error_code: Some(code),
                ..Default::default()
            };
            let eval = evaluate_permissions(
                true,
                PermissionSnapshot {
                    screen_recording: true,
                    accessibility: true,
                },
                Some(&health),
            );
            assert_eq!(
                eval.degradation,
                Some(HostDegradationCode::SckMonthlyRecheckRequired)
            );
        }
    }
}
