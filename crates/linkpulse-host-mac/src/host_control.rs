//! Unified [`linkpulse_core::HostControlContract`] (v1) controller for macOS (Apple Silicon M1+
//! & macOS 25/26+).
//!
//! Integrates:
//! - Hardware/OS gate (`gate.rs`): Intel, Rosetta 2 (`sysctl.proc_translated=1`), or macOS < 25 ->
//!   `ControllerOnlyFallback` + `UnsupportedHardwareOrOs`
//! - P0/P1/P2 permissions (`permissions.rs`): P2 blocks engine, P1 launches view-only and polls
//!   every 1.5s to hot-upgrade to full control via `/internal/input-mode {"view_only_enforced":false}`,
//!   then continues lightweight P0 monitoring (`5s`) for revocation, crashes, and SCK/audio health
//! - Display guard (`display_guard.rs`): lock screen -> `ScreenLocked` (with unlock auto-recovery
//!   via `com.apple.screenIsUnlocked` distributed notification + lightweight lock-state poll),
//!   clamshell wake (up to 1.5s non-blocking poll) -> optional soft-reflected `CGVirtualDisplay` ->
//!   `NoActiveDisplay`, acquiring `PreventUserIdleDisplaySleep` only after engine startup succeeds
//! - Engine supervisor (`supervisor.rs`): lazy spawn of `Contents/MacOS/linkpulse-mac-engine`,
//!   fail-closed `/internal/input-mode`, `allow_remote = false` disconnects active sessions BEFORE
//!   stopping engine, full `/internal/*` API.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use linkpulse_core::{HostControlContract, HostControlError};
use linkpulse_proto::{
    AudioCaptureMode, EngineOtpTicket, HostDegradationCode, HostRuntimeStatus, HostSupportLevel,
    LinkPulsePermission, PairedEngineClient, PermissionKind, HOST_CONTRACT_VERSION,
};
use tokio::sync::{mpsc, watch, Mutex};

use crate::display_guard::{DisplayGuard, DisplayGuardState};
use crate::gate::{
    build_apple_silicon_capabilities_with_display, evaluate_with_adapter, HostGateDecision,
};
use crate::native_bridge::{LiveMacPlatformAdapter, MacPlatformAdapter};
use crate::permissions::{
    evaluate_permissions, request_permission_with_adapter, CaptureHealthSnapshot, PermissionTier,
    DEFAULT_ACCESSIBILITY_POLL_INTERVAL, DEFAULT_P0_HEALTH_POLL_INTERVAL,
};
use crate::supervisor::{EngineSpawner, EngineSupervisor};

/// Default fallback polling interval for screen lock/unlock detection alongside
/// native `com.apple.screenIsLocked` / `com.apple.screenIsUnlocked` distributed notifications.
pub const DEFAULT_SCREEN_LOCK_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Callback invoked whenever background state transitions occur (e.g. P1 -> P0 hot upgrade
/// or automatic recovery after macOS screen unlock).
pub type HostStatusCallback = Arc<dyn Fn(HostRuntimeStatus) + Send + Sync>;

/// Configuration for [`MacHostController`].
#[derive(Clone)]
pub struct MacHostConfig {
    pub data_dir: PathBuf,
    pub engine_bin_override: Option<PathBuf>,
    pub min_major_override: Option<u32>,
    pub accessibility_poll_interval: Duration,
    pub p0_monitor_interval: Duration,
    pub screen_lock_poll_interval: Duration,
    pub enable_virtual_display: bool,
    pub on_status_change: Option<HostStatusCallback>,
}

impl MacHostConfig {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            data_dir: data_dir.as_ref().to_path_buf(),
            engine_bin_override: None,
            min_major_override: None,
            accessibility_poll_interval: DEFAULT_ACCESSIBILITY_POLL_INTERVAL,
            p0_monitor_interval: DEFAULT_P0_HEALTH_POLL_INTERVAL,
            screen_lock_poll_interval: DEFAULT_SCREEN_LOCK_POLL_INTERVAL,
            enable_virtual_display: false,
            on_status_change: None,
        }
    }

    pub fn with_engine_bin(mut self, bin: PathBuf) -> Self {
        self.engine_bin_override = Some(bin);
        self
    }

    pub fn with_min_major_override(mut self, min_major: u32) -> Self {
        self.min_major_override = Some(min_major);
        self
    }

    pub fn with_accessibility_poll_interval(mut self, interval: Duration) -> Self {
        self.accessibility_poll_interval = interval;
        self
    }

    pub fn with_p0_monitor_interval(mut self, interval: Duration) -> Self {
        self.p0_monitor_interval = interval;
        self
    }

    pub fn with_screen_lock_poll_interval(mut self, interval: Duration) -> Self {
        self.screen_lock_poll_interval = interval;
        self
    }

    pub fn with_virtual_display_opt_in(mut self, enabled: bool) -> Self {
        self.enable_virtual_display = enabled;
        self
    }

    pub fn with_status_callback(mut self, callback: HostStatusCallback) -> Self {
        self.on_status_change = Some(callback);
        self
    }
}

struct RuntimeState {
    allow_remote: bool,
    paused_for_screen_lock: bool,
    last_health: Option<CaptureHealthSnapshot>,
    engine_upgrade_required: Option<String>,
    isolated_after_revoke_failure: Option<String>,
    watcher_cancel: Option<watch::Sender<bool>>,
    lock_watcher_cancel: Option<watch::Sender<bool>>,
}

struct MacHostInner {
    config: MacHostConfig,
    adapter: Arc<dyn MacPlatformAdapter>,
    display_guard: DisplayGuard,
    supervisor: EngineSupervisor,
    op_lock: Mutex<()>,
    state: Mutex<RuntimeState>,
}

/// Production macOS [`HostControlContract`] (v1) controller.
pub struct MacHostController {
    inner: Arc<MacHostInner>,
}

impl MacHostController {
    /// Creates a production macOS host controller backed by `native/mac_host_bridge.m`
    /// and the bundled `Contents/MacOS/linkpulse-mac-engine` binary.
    pub fn new(config: MacHostConfig) -> Self {
        let adapter: Arc<dyn MacPlatformAdapter> = Arc::new(LiveMacPlatformAdapter);
        let display_guard = DisplayGuard::new(Arc::clone(&adapter), config.enable_virtual_display);
        let supervisor =
            EngineSupervisor::new(config.data_dir.clone(), config.engine_bin_override.clone());
        Self {
            inner: Arc::new(MacHostInner {
                config,
                adapter,
                display_guard,
                supervisor,
                op_lock: Mutex::new(()),
                state: Mutex::new(RuntimeState {
                    allow_remote: false,
                    paused_for_screen_lock: false,
                    last_health: None,
                    engine_upgrade_required: None,
                    isolated_after_revoke_failure: None,
                    watcher_cancel: None,
                    lock_watcher_cancel: None,
                }),
            }),
        }
    }

    /// Creates a host controller with injectable platform probe and engine spawner
    /// (used for deterministic cross-platform unit & integration tests).
    pub fn with_adapters(
        config: MacHostConfig,
        adapter: Arc<dyn MacPlatformAdapter>,
        spawner: Arc<dyn EngineSpawner>,
    ) -> Self {
        let display_guard = DisplayGuard::new(Arc::clone(&adapter), config.enable_virtual_display);
        let supervisor = EngineSupervisor::with_spawner(config.data_dir.clone(), spawner);
        Self {
            inner: Arc::new(MacHostInner {
                config,
                adapter,
                display_guard,
                supervisor,
                op_lock: Mutex::new(()),
                state: Mutex::new(RuntimeState {
                    allow_remote: false,
                    paused_for_screen_lock: false,
                    last_health: None,
                    engine_upgrade_required: None,
                    isolated_after_revoke_failure: None,
                    watcher_cancel: None,
                    lock_watcher_cancel: None,
                }),
            }),
        }
    }

    /// Triggers the interactive macOS TCC permission request for `kind`
    /// (`lp_mac_request_screen_capture` / `lp_mac_request_accessibility`).
    pub fn request_permission(&self, kind: PermissionKind) -> bool {
        request_permission_with_adapter(self.inner.adapter.as_ref(), kind)
    }

    fn evaluate_gate(&self) -> HostGateDecision {
        evaluate_with_adapter(
            self.inner.adapter.as_ref(),
            self.inner.config.min_major_override,
        )
    }

    async fn reconcile_allow_remote(&self, allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
        let (status, watch_lock_initial) =
            reconcile_allow_remote_inner(&self.inner, allow, false).await?;
        if let Some(initial_locked) = watch_lock_initial {
            ensure_screen_lock_watcher_running_inner(&self.inner, initial_locked).await;
        }
        Ok(status)
    }

    async fn require_running_client(
        &self,
    ) -> Result<crate::supervisor::LoopbackEngineClient, HostControlError> {
        if !self.evaluate_gate().is_eligible() {
            return Err(HostControlError::Unsupported);
        }
        match self.inner.supervisor.active_client().await {
            Some((client, _)) => Ok(client),
            None => Err(HostControlError::EngineNotRunning),
        }
    }
}

fn emit_status_inner(inner: &MacHostInner, status: &HostRuntimeStatus) {
    if let Some(cb) = &inner.config.on_status_change {
        cb(status.clone());
    }
}

async fn stop_runtime_monitor_inner(inner: &MacHostInner) {
    let mut st = inner.state.lock().await;
    if let Some(tx) = st.watcher_cancel.take() {
        let _ = tx.send(true);
    }
}

async fn stop_screen_lock_watcher_inner(inner: &MacHostInner) {
    let mut st = inner.state.lock().await;
    if let Some(tx) = st.lock_watcher_cancel.take() {
        let _ = tx.send(true);
    }
}

/// Starts the continuous background runtime monitor for BOTH P1 (fast 1.5s Accessibility
/// hot-upgrade polling) and P0 (lightweight 5s polling for Screen Recording revocation,
/// Accessibility revocation, engine crashes, and SCK/audio capture health transitions).
async fn ensure_runtime_monitor_running_inner(inner: &Arc<MacHostInner>, initial_view_only: bool) {
    let mut st = inner.state.lock().await;
    if let Some(prev) = st.watcher_cancel.take() {
        let _ = prev.send(true);
    }
    let (tx, mut rx) = watch::channel(false);
    st.watcher_cancel = Some(tx);
    drop(st);

    let weak_inner = Arc::downgrade(inner);
    let p1_interval = inner.config.accessibility_poll_interval;
    let p0_interval = inner.config.p0_monitor_interval;
    tokio::spawn(async move {
        let mut in_p1 = initial_view_only;
        let mut consecutive_health_failures: u32 = 0;

        loop {
            let wait_dur = if in_p1 { p1_interval } else { p0_interval };
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(wait_dur) => {
                    if *rx.borrow() {
                        break;
                    }
                    let Some(inner) = weak_inner.upgrade() else {
                        break;
                    };
                    let perms = inner.adapter.preflight_permissions();

                    // 1. Runtime Screen Recording revocation (works in both P1 and P0).
                    if !perms.screen_recording {
                        let _op = inner.op_lock.lock().await;
                        if *rx.borrow() || !inner.state.lock().await.allow_remote {
                            break;
                        }
                        tracing::warn!(
                            "macOS Screen Recording revoked at runtime: stopping engine cleanly"
                        );
                        stop_screen_lock_watcher_inner(&inner).await;
                        inner.supervisor.stop_engine().await;
                        inner.display_guard.release();
                        {
                            let mut st = inner.state.lock().await;
                            st.paused_for_screen_lock = false;
                            st.last_health = None;
                        }
                        let status = build_live_status(&inner, true, None).await;
                        if !*rx.borrow() {
                            inner.state.lock().await.watcher_cancel = None;
                        }
                        drop(_op);
                        emit_status_inner(&inner, &status);
                        break;
                    }

                    // 2. Check engine process liveness (detects unexpected child crash/exit).
                    let Some((client, _)) = inner.supervisor.active_client().await else {
                        let _op = inner.op_lock.lock().await;
                        if *rx.borrow() || !inner.state.lock().await.allow_remote {
                            break;
                        }
                        if inner.supervisor.active_client().await.is_none() {
                            tracing::warn!(
                                "macOS host engine exited unexpectedly; releasing display guard and reporting EngineNotRunning"
                            );
                            stop_screen_lock_watcher_inner(&inner).await;
                            inner.display_guard.release();
                            {
                                let mut st = inner.state.lock().await;
                                st.paused_for_screen_lock = false;
                                st.last_health = None;
                            }
                            let status = build_live_status(&inner, true, None).await;
                            if !*rx.borrow() {
                                inner.state.lock().await.watcher_cancel = None;
                            }
                            drop(_op);
                            emit_status_inner(&inner, &status);
                            break;
                        }
                        continue;
                    };

                    // 3. P1 -> P0 live hot-upgrade (with mandatory read-back verification; stays alive in P0 monitor).
                    if in_p1 && perms.accessibility {
                        let _op = inner.op_lock.lock().await;
                        if *rx.borrow() || !inner.state.lock().await.allow_remote {
                            break;
                        }
                        if let Some((live_client, _)) = inner.supervisor.active_client().await {
                            match live_client.set_input_mode_verified(false).await {
                                Ok(verified_health) => {
                                    tracing::info!(
                                        "macOS Accessibility granted: hot-upgraded engine from P1 view-only to P0 full control with verified read-back (continuing lightweight P0 monitor)"
                                    );
                                    in_p1 = false;
                                    consecutive_health_failures = 0;
                                    let health = Some(verified_health.to_capture_health());
                                    inner.state.lock().await.last_health = health.clone();
                                    let status = build_live_status(&inner, true, health).await;
                                    drop(_op);
                                    emit_status_inner(&inner, &status);
                                    continue;
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        error = %err,
                                        "failed to hot-upgrade/verify /internal/input-mode; will retry on next poll"
                                    );
                                }
                            }
                        } else {
                            stop_screen_lock_watcher_inner(&inner).await;
                            inner.display_guard.release();
                            {
                                let mut st = inner.state.lock().await;
                                st.paused_for_screen_lock = false;
                                st.last_health = None;
                            }
                            let status = build_live_status(&inner, true, None).await;
                            if !*rx.borrow() {
                                inner.state.lock().await.watcher_cancel = None;
                            }
                            drop(_op);
                            emit_status_inner(&inner, &status);
                            break;
                        }
                    }

                    // 4. P0 -> P1 runtime Accessibility revocation downgrade (fail-closed on IPC or read-back mismatch).
                    if !in_p1 && !perms.accessibility {
                        let _op = inner.op_lock.lock().await;
                        if *rx.borrow() || !inner.state.lock().await.allow_remote {
                            break;
                        }
                        if let Some((live_client, _)) = inner.supervisor.active_client().await {
                            match live_client.set_input_mode_verified(true).await {
                                Ok(verified_health) => {
                                    tracing::warn!(
                                        "macOS Accessibility revoked at runtime: downgraded engine to P1 view-only (read-back verified)"
                                    );
                                    in_p1 = true;
                                    let health = Some(verified_health.to_capture_health());
                                    inner.state.lock().await.last_health = health.clone();
                                    let status = build_live_status(&inner, true, health).await;
                                    drop(_op);
                                    emit_status_inner(&inner, &status);
                                    continue;
                                }
                                Err(err) => {
                                    tracing::error!(
                                        error = %err,
                                        "failed to enforce/verify P1 view-only after runtime Accessibility revocation; stopping engine fail-closed"
                                    );
                                    stop_screen_lock_watcher_inner(&inner).await;
                                    inner.supervisor.stop_engine().await;
                                    inner.display_guard.release();
                                    {
                                        let mut st = inner.state.lock().await;
                                        st.paused_for_screen_lock = false;
                                        st.last_health = None;
                                    }
                                    let status = build_live_status(&inner, true, None).await;
                                    if !*rx.borrow() {
                                        inner.state.lock().await.watcher_cancel = None;
                                    }
                                    drop(_op);
                                    emit_status_inner(&inner, &status);
                                    break;
                                }
                            }
                        }
                    }

                    // 5. Lightweight periodic engine health probe (detects crashes, view-only drift, SCK -3801/-3817, A4 audio).
                    match client.health().await {
                        Ok(resp) => {
                            consecutive_health_failures = 0;
                            let mut snap = resp.to_capture_health();

                            // Fail-closed guard: while in P1 (Accessibility missing), if the engine
                            // ever drifts out of view_only_enforced=true, immediately re-enforce with
                            // read-back verification or stop the engine fail-closed.
                            if in_p1 && !perms.accessibility && !snap.view_only_enforced {
                                let _op = inner.op_lock.lock().await;
                                if *rx.borrow() || !inner.state.lock().await.allow_remote {
                                    break;
                                }
                                if let Some((live_client, _)) = inner.supervisor.active_client().await {
                                    match live_client.set_input_mode_verified(true).await {
                                        Ok(verified) => {
                                            snap = verified.to_capture_health();
                                        }
                                        Err(err) => {
                                            tracing::error!(
                                                error = %err,
                                                "P1 view-only drift detected and re-enforcement read-back failed; stopping engine fail-closed"
                                            );
                                            stop_screen_lock_watcher_inner(&inner).await;
                                            inner.supervisor.stop_engine().await;
                                            inner.display_guard.release();
                                            {
                                                let mut st = inner.state.lock().await;
                                                st.paused_for_screen_lock = false;
                                                st.last_health = None;
                                            }
                                            let status = build_live_status(&inner, true, None).await;
                                            if !*rx.borrow() {
                                                inner.state.lock().await.watcher_cancel = None;
                                            }
                                            drop(_op);
                                            emit_status_inner(&inner, &status);
                                            break;
                                        }
                                    }
                                }
                            }

                            let changed = {
                                let mut st = inner.state.lock().await;
                                let prev = st.last_health.as_ref();
                                let is_diff = prev
                                    .map(|p| {
                                        p.last_sc_error_code != snap.last_sc_error_code
                                            || p.audio_degraded != snap.audio_degraded
                                            || p.audio_state != snap.audio_state
                                            || p.view_only_enforced != snap.view_only_enforced
                                            || p.active_sessions != snap.active_sessions
                                    })
                                    .unwrap_or(snap.active_sessions > 0);
                                st.last_health = Some(snap.clone());
                                is_diff
                            };
                            if changed {
                                let _op = inner.op_lock.lock().await;
                                if *rx.borrow() || !inner.state.lock().await.allow_remote {
                                    break;
                                }
                                let status = build_live_status(&inner, true, Some(snap)).await;
                                drop(_op);
                                emit_status_inner(&inner, &status);
                            }
                        }
                        Err(err) => {
                            consecutive_health_failures =
                                consecutive_health_failures.saturating_add(1);
                            let exited = inner.supervisor.active_client().await.is_none();
                            if exited || consecutive_health_failures >= 2 {
                                let _op = inner.op_lock.lock().await;
                                if *rx.borrow() || !inner.state.lock().await.allow_remote {
                                    break;
                                }
                                tracing::warn!(
                                    error = %err,
                                    consecutive_health_failures,
                                    "macOS host engine health check failed repeatedly; tearing down and releasing display guard"
                                );
                                stop_screen_lock_watcher_inner(&inner).await;
                                inner.supervisor.stop_engine().await;
                                inner.display_guard.release();
                                {
                                    let mut st = inner.state.lock().await;
                                    st.paused_for_screen_lock = false;
                                    st.last_health = None;
                                }
                                let status = build_live_status(&inner, true, None).await;
                                if !*rx.borrow() {
                                    inner.state.lock().await.watcher_cancel = None;
                                }
                                drop(_op);
                                emit_status_inner(&inner, &status);
                                break;
                            }
                        }
                    }
                }
            }
        }
    });
}

async fn ensure_screen_lock_watcher_running_inner(inner: &Arc<MacHostInner>, initial_locked: bool) {
    let mut st = inner.state.lock().await;
    if st.lock_watcher_cancel.is_some() {
        return;
    }
    let (tx, mut rx) = watch::channel(false);
    st.lock_watcher_cancel = Some(tx);
    drop(st);

    let weak_inner = Arc::downgrade(inner);
    let interval = inner.config.screen_lock_poll_interval;
    let (evt_tx, mut evt_rx) = mpsc::unbounded_channel::<bool>();
    let _native_observer = inner.adapter.subscribe_screen_lock_events(evt_tx);

    tokio::spawn(async move {
        // Keep the native NSDistributedNotificationCenter observer alive for this task's lifetime.
        let _observer_guard = _native_observer;
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await;
        let mut last_locked = initial_locked;

        loop {
            let triggered_by_event = tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow() {
                        break;
                    }
                    continue;
                }
                maybe_locked = evt_rx.recv() => {
                    match maybe_locked {
                        Some(event_locked) => Some(event_locked),
                        None => continue,
                    }
                }
                _ = ticker.tick() => {
                    if *rx.borrow() {
                        break;
                    }
                    None
                }
            };

            let Some(inner) = weak_inner.upgrade() else {
                break;
            };

            if let Some(false) = triggered_by_event {
                // `com.apple.screenIsUnlocked` can occasionally arrive a few dozen milliseconds
                // before `CGSSessionScreenIsLocked` flips to `false`; wait briefly if needed.
                for _ in 0..5 {
                    if !inner.adapter.is_screen_locked() {
                        break;
                    }
                    tokio::select! {
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                return;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                }
            }

            let now_locked = inner.adapter.is_screen_locked();
            let (allow_remote, paused_for_lock) = {
                let st = inner.state.lock().await;
                (st.allow_remote, st.paused_for_screen_lock)
            };
            if !allow_remote {
                break;
            }

            let should_reconcile = if let Some(event_locked) = triggered_by_event {
                if event_locked {
                    now_locked && !paused_for_lock
                } else {
                    !now_locked && (last_locked || paused_for_lock)
                }
            } else {
                now_locked != last_locked || (!now_locked && paused_for_lock)
            };

            last_locked = now_locked;

            if should_reconcile {
                tracing::info!(
                    now_locked,
                    paused_for_lock,
                    "macOS screen lock state changed; reconciling remote host engine"
                );
                let _ = reconcile_allow_remote_inner(&inner, true, true).await;
            }
        }
    });
}

async fn reconcile_allow_remote_inner(
    inner: &Arc<MacHostInner>,
    allow: bool,
    require_currently_allowed: bool,
) -> Result<(HostRuntimeStatus, Option<bool>), HostControlError> {
    let _op = inner.op_lock.lock().await;

    if require_currently_allowed && !inner.state.lock().await.allow_remote {
        return Ok((build_live_status(inner, false, None).await, None));
    }

    let gate = evaluate_with_adapter(inner.adapter.as_ref(), inner.config.min_major_override);
    if !gate.is_eligible() {
        stop_runtime_monitor_inner(inner).await;
        stop_screen_lock_watcher_inner(inner).await;
        inner.supervisor.stop_engine().await;
        inner.display_guard.release();
        {
            let mut st = inner.state.lock().await;
            st.allow_remote = false;
            st.paused_for_screen_lock = false;
            st.last_health = None;
            st.engine_upgrade_required = None;
            st.isolated_after_revoke_failure = None;
        }
        let status = gate.to_fallback_status();
        drop(_op);
        emit_status_inner(inner, &status);
        return Ok((status, None));
    }

    if !allow {
        stop_runtime_monitor_inner(inner).await;
        stop_screen_lock_watcher_inner(inner).await;
        // Plan 00 §4.2 hard constraint: disconnect active sessions BEFORE stopping engine.
        inner.supervisor.stop_engine().await;
        inner.display_guard.release();
        {
            let mut st = inner.state.lock().await;
            st.allow_remote = false;
            st.paused_for_screen_lock = false;
            st.last_health = None;
            st.engine_upgrade_required = None;
            st.isolated_after_revoke_failure = None;
        }
        let status = build_live_status(inner, false, None).await;
        drop(_op);
        emit_status_inner(inner, &status);
        return Ok((status, None));
    }

    {
        let mut st = inner.state.lock().await;
        st.allow_remote = true;
        st.engine_upgrade_required = None;
        st.isolated_after_revoke_failure = None;
    }

    // Step 1: Check P0 / P1 / P2 permission tier without popping OS dialogs.
    let perms = inner.adapter.preflight_permissions();
    if perms.tier() == PermissionTier::P2Blocked {
        stop_runtime_monitor_inner(inner).await;
        stop_screen_lock_watcher_inner(inner).await;
        inner.supervisor.stop_engine().await;
        inner.display_guard.release();
        inner.state.lock().await.paused_for_screen_lock = false;
        let status = build_live_status(inner, true, None).await;
        drop(_op);
        emit_status_inner(inner, &status);
        return Ok((status, None));
    }

    // Step 2: Check lock screen passively and verify bundled engine binary BEFORE acquiring
    // any power assertion or creating virtual displays so missing binaries never leak assertions.
    if inner.adapter.is_screen_locked() {
        stop_runtime_monitor_inner(inner).await;
        inner.supervisor.stop_engine().await;
        inner.display_guard.release();
        inner.state.lock().await.paused_for_screen_lock = true;
        let status = build_live_status_with_display(
            inner,
            true,
            None,
            DisplayGuardState::ScreenLocked,
        )
        .await;
        drop(_op);
        emit_status_inner(inner, &status);
        // Keep watching for `com.apple.screenIsUnlocked` / unlock transition to auto-recover!
        return Ok((status, Some(true)));
    }

    if !inner.supervisor.is_installed() {
        stop_runtime_monitor_inner(inner).await;
        stop_screen_lock_watcher_inner(inner).await;
        inner.supervisor.stop_engine().await;
        inner.display_guard.release();
        inner.state.lock().await.paused_for_screen_lock = false;
        let display_state = inner.display_guard.inspect();
        let status = build_live_status_with_display(inner, true, None, display_state).await;
        drop(_op);
        emit_status_inner(inner, &status);
        return Ok((status, None));
    }

    // Step 3: Prepare active display asynchronously (wake up to 1.5s + optional CGVirtualDisplay)
    // WITHOUT acquiring PreventUserIdleDisplaySleep until the engine starts & configures cleanly.
    let display_state = inner.display_guard.prepare_display_ready_async().await;
    if !display_state.is_ready() {
        stop_runtime_monitor_inner(inner).await;
        inner.supervisor.stop_engine().await;
        inner.display_guard.release();
        let watch_lock_initial = if display_state == DisplayGuardState::ScreenLocked {
            inner.state.lock().await.paused_for_screen_lock = true;
            Some(true)
        } else {
            inner.state.lock().await.paused_for_screen_lock = false;
            None
        };
        let status = build_live_status_with_display(inner, true, None, display_state).await;
        drop(_op);
        emit_status_inner(inner, &status);
        return Ok((status, watch_lock_initial));
    }

    inner.state.lock().await.paused_for_screen_lock = false;

    // Step 4: Start the bundled engine; release any virtual display / wake assertion immediately on failure.
    let (client, _handshake) = match inner.supervisor.ensure_started().await {
        Ok(started) => started,
        Err(err) => {
            tracing::warn!(error = %err, "failed to start linkpulse-mac-engine");
            stop_runtime_monitor_inner(inner).await;
            inner.display_guard.release();
            let is_upgrade_required = crate::supervisor::is_engine_upgrade_required_error(&err);
            {
                let mut st = inner.state.lock().await;
                st.last_health = None;
                st.engine_upgrade_required = if is_upgrade_required {
                    Some(err.to_string())
                } else {
                    None
                };
            }
            let mut status =
                build_live_status_with_display(inner, true, None, display_state).await;
            if is_upgrade_required {
                status.degradation = Some(HostDegradationCode::EngineUpgradeRequired);
                status.summary = format!(
                    "macOS 被控引擎版本过旧（不支持安全的 stdin/0600 令牌通道，已禁止环境变量回退），请升级被控引擎: {err}"
                );
            } else {
                status.degradation = Some(HostDegradationCode::EngineNotRunning);
                status.summary = format!("macOS 被控引擎启动失败: {err}");
            }
            drop(_op);
            emit_status_inner(inner, &status);
            return Ok((status, None));
        }
    };

    // Step 5: If clamshell fallback created an experimental virtual display, inform the engine.
    // Fail-closed: if the engine rejects the virtual display target, stop the engine and release
    // the virtual display instead of silently capturing a nonexistent/wrong display.
    if let DisplayGuardState::Ready {
        used_virtual_display: true,
        virtual_display_id: Some(vd_id),
        ..
    } = display_state
    {
        if let Err(err) = client.set_display_target(vd_id).await {
            tracing::error!(
                error = %err,
                display_id = vd_id,
                "failed to apply virtual display target; stopping engine fail-closed"
            );
            stop_runtime_monitor_inner(inner).await;
            stop_screen_lock_watcher_inner(inner).await;
            inner.supervisor.stop_engine().await;
            inner.display_guard.release();
            {
                let mut st = inner.state.lock().await;
                st.paused_for_screen_lock = false;
                st.last_health = None;
            }
            let mut status =
                build_live_status_with_display(inner, true, None, display_state).await;
            status.view_only_enforced = false;
            status.degradation = Some(HostDegradationCode::NoActiveDisplay);
            status.summary = format!("无法将 macOS 虚拟显示器 ({vd_id}) 绑定至被控引擎，已安全停止引擎: {err}");
            drop(_op);
            emit_status_inner(inner, &status);
            return Err(HostControlError::Ipc(format!(
                "failed to apply virtual display target ({vd_id}): {err}"
            )));
        }
    }

    // Step 6: Enforce P1 view-only mode or P0 full control on the engine WITH mandatory
    // `/internal/health` read-back verification.
    // Fail-closed: NEVER swallow `/internal/input-mode` write or read-back mismatch errors —
    // stop the engine, release display guard, emit truthful status, and return Err.
    let enforce_view_only = perms.tier() == PermissionTier::P1ViewOnly;
    let verified_health = match client.set_input_mode_verified(enforce_view_only).await {
        Ok(h) => h,
        Err(err) => {
            tracing::error!(
                error = %err,
                enforce_view_only,
                "failed to sync/verify /internal/input-mode; stopping engine fail-closed"
            );
            stop_runtime_monitor_inner(inner).await;
            stop_screen_lock_watcher_inner(inner).await;
            inner.supervisor.stop_engine().await;
            inner.display_guard.release();
            {
                let mut st = inner.state.lock().await;
                st.paused_for_screen_lock = false;
                st.last_health = None;
            }
            let mut status =
                build_live_status_with_display(inner, true, None, display_state).await;
            status.view_only_enforced = false;
            status.degradation = Some(HostDegradationCode::EngineNotRunning);
            status.summary = format!("无法同步或核验 macOS 被控引擎输入权限模式，已安全停止引擎: {err}");
            drop(_op);
            emit_status_inner(inner, &status);
            return Err(HostControlError::Ipc(format!(
                "failed to sync/verify /internal/input-mode (view_only_enforced={enforce_view_only}): {err}"
            )));
        }
    };

    // Step 7: Engine is installed, running, and input mode read-back is confirmed — NOW acquire
    // the PreventUserIdleDisplaySleep assertion and keep continuous runtime monitoring active.
    inner.display_guard.acquire_sleep_assertion();
    ensure_runtime_monitor_running_inner(inner, enforce_view_only).await;

    // Step 8: Surface SCK -3801/-3817 or A4 audio degradation from the freshly verified health snapshot.
    let health = Some(verified_health.to_capture_health());
    inner.state.lock().await.last_health = health.clone();

    let status = build_live_status_with_display(inner, true, health, display_state).await;
    drop(_op);
    emit_status_inner(inner, &status);
    // Monitor future screen lock/unlock transitions while remote hosting is active.
    Ok((status, Some(false)))
}

async fn build_live_status(
    inner: &MacHostInner,
    allow_remote: bool,
    health_override: Option<CaptureHealthSnapshot>,
) -> HostRuntimeStatus {
    let display_state = if allow_remote {
        inner.display_guard.inspect()
    } else {
        DisplayGuardState::Ready {
            active_displays: inner.adapter.active_display_count(),
            woke_display: false,
            used_virtual_display: false,
            virtual_display_id: inner.display_guard.active_virtual_display_id(),
        }
    };
    build_live_status_with_display(inner, allow_remote, health_override, display_state).await
}

async fn build_live_status_with_display(
    inner: &MacHostInner,
    allow_remote: bool,
    health_override: Option<CaptureHealthSnapshot>,
    display_state: DisplayGuardState,
) -> HostRuntimeStatus {
    let (engine_upgrade_required, isolated_after_revoke_failure) = {
        let st = inner.state.lock().await;
        (
            st.engine_upgrade_required.clone(),
            st.isolated_after_revoke_failure.clone(),
        )
    };

    let gate = evaluate_with_adapter(inner.adapter.as_ref(), inner.config.min_major_override);
    if !gate.is_eligible() {
        let mut status = gate.to_fallback_status();
        if let Some(reason) = isolated_after_revoke_failure {
            status.degradation = Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure);
            status.summary = format!(
                "底层 macOS 被控引擎撤权失败，已触发 Fail-Closed 安全隔离并终止引擎: {reason}"
            );
        }
        return status;
    }

    let hw = gate.hardware_info();
    let perms = inner.adapter.preflight_permissions();
    let engine_installed = inner.supervisor.is_installed();
    let active = inner.supervisor.active_client().await;
    let engine_running = active.is_some();
    let host_spki_sha256 = active
        .as_ref()
        .map(|(_, hs)| hs.spki_sha256.clone())
        .filter(|s| !s.trim().is_empty());

    let health = match health_override {
        Some(h) => Some(h),
        None => {
            if let Some((client, _)) = active {
                match client.health().await {
                    Ok(resp) => {
                        let snap = resp.to_capture_health();
                        inner.state.lock().await.last_health = Some(snap.clone());
                        Some(snap)
                    }
                    Err(_) => inner.state.lock().await.last_health.clone(),
                }
            } else {
                None
            }
        }
    };

    let perm_eval = evaluate_permissions(allow_remote, perms, health.as_ref());
    let vd_cap = inner.display_guard.virtual_display_capability();
    let display_mode = inner.adapter.probe_main_display_mode();
    let low_power_mode_enabled = inner.adapter.is_low_power_mode_enabled();

    if !allow_remote {
        let capabilities = build_apple_silicon_capabilities_with_display(
            hw,
            display_mode,
            HostSupportLevel::FullHost,
            AudioCaptureMode::Disabled,
            vd_cap,
        );
        let (degradation, summary) = match isolated_after_revoke_failure {
            Some(reason) => (
                Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure),
                format!(
                    "底层 macOS 被控引擎撤权失败，已触发 Fail-Closed 安全隔离并终止引擎: {reason}"
                ),
            ),
            None => (None, perm_eval.summary),
        };
        return HostRuntimeStatus {
            contract_version: HOST_CONTRACT_VERSION,
            support_level: HostSupportLevel::FullHost,
            allow_remote: false,
            engine_installed,
            engine_running: false,
            view_only_enforced: false,
            low_power_mode_enabled,
            active_sessions: 0,
            host_spki_sha256: None,
            degradation,
            missing_permissions: Vec::new(),
            capabilities,
            summary,
            updated_at: Utc::now(),
        };
    }

    // Priority order for allow_remote == true:
    // 1. P2 Screen Recording missing
    // 2. Display guard (ScreenLocked / NoActiveDisplay)
    // 3. Bundled engine binary missing
    // 4. EngineUpgradeRequired / SCK monthly recheck / P1 Accessibility / A4 Audio degradation / EngineNotRunning
    let (degradation, summary, support_level, audio_mode) =
        if perm_eval.tier == PermissionTier::P2Blocked {
            (
                Some(HostDegradationCode::PermissionScreenRecording),
                perm_eval.summary,
                perm_eval.support_level,
                AudioCaptureMode::Disabled,
            )
        } else if let Some(disp_deg) = display_state.degradation_code() {
            let disp_summary = match disp_deg {
                HostDegradationCode::ScreenLocked => {
                    "本机当前处于锁屏状态，解锁后即可恢复远程画面采集".to_string()
                }
                HostDegradationCode::NoActiveDisplay => {
                    "当前无活跃显示器（可能处于合盖状态），请打开屏幕或连接显示器后重试".to_string()
                }
                _ => perm_eval.summary,
            };
            (
                Some(disp_deg),
                disp_summary,
                perm_eval.support_level,
                AudioCaptureMode::Disabled,
            )
        } else if !engine_installed {
            (
                Some(HostDegradationCode::EngineMissing),
                "未找到内置 macOS 被控引擎（Contents/MacOS/linkpulse-mac-engine），请重新安装瞬连"
                    .to_string(),
                perm_eval.support_level,
                AudioCaptureMode::Disabled,
            )
        } else if !engine_running {
            if let Some(reason) = engine_upgrade_required {
                (
                    Some(HostDegradationCode::EngineUpgradeRequired),
                    format!(
                        "macOS 被控引擎版本过旧（不支持安全的 stdin/0600 令牌通道，已禁止环境变量回退），请升级被控引擎: {reason}"
                    ),
                    perm_eval.support_level,
                    AudioCaptureMode::Disabled,
                )
            } else {
                (
                    Some(HostDegradationCode::EngineNotRunning),
                    "macOS 被控引擎尚未运行，请重试开启「允许本机被远程」".to_string(),
                    perm_eval.support_level,
                    AudioCaptureMode::Disabled,
                )
            }
        } else {
            (
                perm_eval.degradation,
                perm_eval.summary,
                perm_eval.support_level,
                perm_eval.audio_mode,
            )
        };

    let active_sessions = health.as_ref().map(|h| h.active_sessions).unwrap_or(0);
    // Reflect the engine's actual confirmed `view_only_enforced` state rather than assuming
    // `/internal/input-mode` took effect when the engine is stopped or unreachable.
    let view_only_enforced = if engine_running {
        health
            .as_ref()
            .map(|h| h.view_only_enforced)
            .unwrap_or(false)
    } else {
        false
    };

    let mut capabilities = build_apple_silicon_capabilities_with_display(
        hw,
        display_mode,
        support_level,
        audio_mode,
        vd_cap,
    );
    capabilities.media_spki_sha256 = host_spki_sha256.clone();

    HostRuntimeStatus {
        contract_version: HOST_CONTRACT_VERSION,
        support_level,
        allow_remote: true,
        engine_installed,
        engine_running,
        view_only_enforced,
        low_power_mode_enabled,
        active_sessions,
        host_spki_sha256,
        degradation,
        missing_permissions: perm_eval.missing_permissions,
        capabilities,
        summary,
        updated_at: Utc::now(),
    }
}

#[async_trait]
impl HostControlContract for MacHostController {
    async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
        let allow_remote = self.inner.state.lock().await.allow_remote;
        Ok(build_live_status(&self.inner, allow_remote, None).await)
    }

    async fn probe(&self, allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
        self.reconcile_allow_remote(allow_remote).await
    }

    async fn set_allow_remote(&self, allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
        self.reconcile_allow_remote(allow).await
    }

    async fn issue_engine_otp(
        &self,
        client_name: &str,
    ) -> Result<EngineOtpTicket, HostControlError> {
        let client = self.require_running_client().await?;
        client.issue_otp(client_name).await
    }

    async fn submit_engine_pin(
        &self,
        pin: &str,
        client_name: &str,
    ) -> Result<(), HostControlError> {
        let client = self.require_running_client().await?;
        client.submit_pin(pin, client_name).await
    }

    async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
        if !self.evaluate_gate().is_eligible() {
            return Ok(Vec::new());
        }
        let Some((client, _)) = self.inner.supervisor.active_client().await else {
            return Ok(Vec::new());
        };
        client.list_clients().await
    }

    async fn update_client_permission(
        &self,
        uuid: &str,
        perm: LinkPulsePermission,
        always_vdisp: bool,
    ) -> Result<(), HostControlError> {
        let trimmed = uuid.trim();
        if trimmed.is_empty() {
            return Err(HostControlError::InvalidRequest(
                "client uuid must not be empty".to_string(),
            ));
        }
        let client = self.require_running_client().await?;
        client
            .update_client_permission(trimmed, perm, always_vdisp)
            .await?;

        // Mandatory live read-back verification: never trust a blind write-only call.
        let verified = self.verify_client_permission(trimmed, perm).await?;
        if !verified {
            return Err(HostControlError::Ipc(format!(
                "update_client_permission read-back verification failed for client {trimmed}: expected perm bits 0x{:08x} (view_only={})",
                perm.to_apollo_bits(),
                perm.is_view_only()
            )));
        }
        Ok(())
    }

    async fn verify_client_permission(
        &self,
        uuid: &str,
        expected: LinkPulsePermission,
    ) -> Result<bool, HostControlError> {
        let trimmed = uuid.trim();
        if trimmed.is_empty() {
            return Err(HostControlError::InvalidRequest(
                "client uuid must not be empty".to_string(),
            ));
        }
        let client = self.require_running_client().await?;
        client.verify_client_permission(trimmed, expected).await
    }

    async fn isolate_engine(&self, reason: &str) -> Result<HostRuntimeStatus, HostControlError> {
        let _op = self.inner.op_lock.lock().await;
        let clean_reason = if reason.trim().is_empty() {
            "revoke_client failed on underlying macOS engine".to_string()
        } else {
            reason.trim().to_string()
        };

        tracing::error!(
            reason = %clean_reason,
            "isolating macOS host engine fail-closed (EngineIsolatedAfterRevokeFailure)"
        );
        stop_runtime_monitor_inner(&self.inner).await;
        stop_screen_lock_watcher_inner(&self.inner).await;
        self.inner.supervisor.isolate_engine().await;
        self.inner.display_guard.release();
        {
            let mut st = self.inner.state.lock().await;
            st.allow_remote = false;
            st.paused_for_screen_lock = false;
            st.last_health = None;
            st.engine_upgrade_required = None;
            st.isolated_after_revoke_failure = Some(clean_reason);
        }

        let status = build_live_status(&self.inner, false, None).await;
        drop(_op);
        emit_status_inner(&self.inner, &status);
        Ok(status)
    }

    async fn revoke_client(&self, uuid: &str) -> Result<(), HostControlError> {
        let trimmed = uuid.trim();
        if trimmed.is_empty() {
            return Err(HostControlError::InvalidRequest(
                "client uuid must not be empty".to_string(),
            ));
        }
        let client = self.require_running_client().await?;

        if let Err(err) = client.revoke_client(trimmed).await {
            let reason = format!("revoke_client({trimmed}) failed on macOS engine: {err}");
            let _ = self.isolate_engine(&reason).await;
            return Err(err);
        }

        // Read-back verification: confirm the revoked client is genuinely absent from the
        // engine's live paired-client list; otherwise isolate the engine fail-closed.
        match client.list_clients().await {
            Ok(clients) if !clients.iter().any(|c| c.uuid.eq_ignore_ascii_case(trimmed)) => Ok(()),
            Ok(_) => {
                let reason = format!(
                    "revoke_client({trimmed}) read-back mismatch: client still present in macOS engine"
                );
                let _ = self.isolate_engine(&reason).await;
                Err(HostControlError::Ipc(reason))
            }
            Err(err) => {
                let reason = format!(
                    "revoke_client({trimmed}) post-revoke verification failed: {err}"
                );
                let _ = self.isolate_engine(&reason).await;
                Err(HostControlError::Ipc(reason))
            }
        }
    }

    async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), HostControlError> {
        let client = self.require_running_client().await?;
        client.disconnect_session(uuid).await
    }

    async fn send_sas(&self) -> Result<(), HostControlError> {
        // Plan 00 §4.2: Windows Session 0 injects Ctrl+Alt+Del; macOS returns Unsupported.
        Err(HostControlError::Unsupported)
    }

    async fn open_permission_settings(&self, kind: PermissionKind) -> Result<(), HostControlError> {
        // Trigger the matching macOS TCC request API first when missing so the app is registered
        // inside System Settings -> Privacy & Security before opening the deep-link pane.
        let _ = request_permission_with_adapter(self.inner.adapter.as_ref(), kind);
        if self.inner.adapter.open_permission_settings(kind) {
            Ok(())
        } else {
            Err(HostControlError::Internal(format!(
                "failed to open macOS privacy settings pane for {kind:?}"
            )))
        }
    }

    async fn shutdown(&self) -> Result<(), HostControlError> {
        let _op = self.inner.op_lock.lock().await;
        stop_runtime_monitor_inner(&self.inner).await;
        stop_screen_lock_watcher_inner(&self.inner).await;
        self.inner.supervisor.stop_engine().await;
        self.inner.display_guard.release();
        let mut st = self.inner.state.lock().await;
        st.allow_remote = false;
        st.paused_for_screen_lock = false;
        st.last_health = None;
        st.engine_upgrade_required = None;
        st.isolated_after_revoke_failure = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::Mutex as StdMutex;

    use axum::{
        extract::State,
        http::{header::AUTHORIZATION, HeaderMap, StatusCode},
        routing::{get, post},
        Json, Router,
    };
    use linkpulse_proto::{
        EngineReadyHandshake, PermissionPreset, DEFAULT_LINKPULSE_HTTPS_PORT,
        DEFAULT_LINKPULSE_HTTP_PORT,
    };
    use serde_json::{json, Value};
    use uuid::Uuid;

    use super::*;
    use crate::gate::{HardwareOsInfo, MainDisplayMode};
    use crate::native_bridge::{NativeScreenLockObserver, NativeVirtualDisplay};
    use crate::permissions::{
        PermissionSnapshot, SCK_ERROR_MONTHLY_RECHECK, SCK_ERROR_USER_DECLINED,
    };
    use crate::supervisor::SpawnedEngine;

    // ------------------------------------------------------------------------
    // Controllable Mock Platform Adapter
    // ------------------------------------------------------------------------

    struct MockMacAdapter {
        hw: StdMutex<HardwareOsInfo>,
        display_mode: StdMutex<Option<MainDisplayMode>>,
        screen_recording: AtomicBool,
        accessibility: AtomicBool,
        screen_locked: AtomicBool,
        low_power_mode: AtomicBool,
        active_displays: AtomicU32,
        wake_brings_display: AtomicBool,
        vd_available: AtomicBool,
        vd_succeeds: AtomicBool,
        opened_panes: StdMutex<Vec<PermissionKind>>,
        lock_event_tx: StdMutex<Option<mpsc::UnboundedSender<bool>>>,
        req_sc_calls: AtomicU32,
        req_ax_calls: AtomicU32,
        assertions_created: AtomicU32,
        assertions_released: AtomicU32,
    }

    impl MockMacAdapter {
        fn apple_silicon_26() -> Self {
            Self {
                hw: StdMutex::new(HardwareOsInfo {
                    arch: "arm64".to_string(),
                    is_arm64: true,
                    is_rosetta: false,
                    os_major: 26,
                    os_minor: 0,
                    os_patch: 0,
                    chip_brand: Some("Apple M4 Max".to_string()),
                }),
                display_mode: StdMutex::new(Some(MainDisplayMode {
                    pixel_width: 3456,
                    pixel_height: 2234,
                    refresh_hz: 120,
                })),
                screen_recording: AtomicBool::new(true),
                accessibility: AtomicBool::new(true),
                screen_locked: AtomicBool::new(false),
                low_power_mode: AtomicBool::new(false),
                active_displays: AtomicU32::new(1),
                wake_brings_display: AtomicBool::new(false),
                vd_available: AtomicBool::new(false),
                vd_succeeds: AtomicBool::new(false),
                opened_panes: StdMutex::new(Vec::new()),
                lock_event_tx: StdMutex::new(None),
                req_sc_calls: AtomicU32::new(0),
                req_ax_calls: AtomicU32::new(0),
                assertions_created: AtomicU32::new(0),
                assertions_released: AtomicU32::new(0),
            }
        }

        fn emit_lock_notification(&self, locked: bool) {
            if let Some(tx) = self.lock_event_tx.lock().unwrap().as_ref() {
                let _ = tx.send(locked);
            }
        }
    }

    impl MacPlatformAdapter for MockMacAdapter {
        fn probe_system_info(&self) -> HardwareOsInfo {
            self.hw.lock().unwrap().clone()
        }
        fn probe_main_display_mode(&self) -> Option<MainDisplayMode> {
            *self.display_mode.lock().unwrap()
        }
        fn preflight_permissions(&self) -> PermissionSnapshot {
            PermissionSnapshot {
                screen_recording: self.screen_recording.load(Ordering::Acquire),
                accessibility: self.accessibility.load(Ordering::Acquire),
            }
        }
        fn request_screen_capture(&self) -> bool {
            self.req_sc_calls.fetch_add(1, Ordering::SeqCst);
            self.screen_recording.load(Ordering::Acquire)
        }
        fn request_accessibility(&self) -> bool {
            self.req_ax_calls.fetch_add(1, Ordering::SeqCst);
            self.accessibility.load(Ordering::Acquire)
        }
        fn open_permission_settings(&self, kind: PermissionKind) -> bool {
            self.opened_panes.lock().unwrap().push(kind);
            true
        }
        fn is_screen_locked(&self) -> bool {
            self.screen_locked.load(Ordering::Acquire)
        }
        fn is_low_power_mode_enabled(&self) -> bool {
            self.low_power_mode.load(Ordering::Acquire)
        }
        fn active_display_count(&self) -> u32 {
            self.active_displays.load(Ordering::Acquire)
        }
        fn wake_display(&self) -> bool {
            if self.wake_brings_display.load(Ordering::Acquire) {
                self.active_displays.store(1, Ordering::Release);
            }
            true
        }
        fn create_display_sleep_assertion(&self, _reason: &str) -> u32 {
            self.assertions_created.fetch_add(1, Ordering::SeqCst) + 101
        }
        fn release_power_assertion(&self, _assertion_id: u32) {
            self.assertions_released.fetch_add(1, Ordering::SeqCst);
        }
        fn subscribe_screen_lock_events(
            &self,
            tx: mpsc::UnboundedSender<bool>,
        ) -> Option<NativeScreenLockObserver> {
            *self.lock_event_tx.lock().unwrap() = Some(tx);
            Some(NativeScreenLockObserver::mock())
        }
        fn virtual_display_available(&self) -> bool {
            self.vd_available.load(Ordering::Acquire)
        }
        fn create_virtual_display(
            &self,
            _w: u32,
            _h: u32,
            _fps: u32,
            _hidpi: bool,
        ) -> Option<NativeVirtualDisplay> {
            if self.vd_succeeds.load(Ordering::Acquire) {
                Some(NativeVirtualDisplay::mock(99))
            } else {
                None
            }
        }
    }

    // ------------------------------------------------------------------------
    // Real Loopback Axum Mock Engine (runs on Windows & macOS!)
    // ------------------------------------------------------------------------

    struct MockEngineState {
        expected_token: StdMutex<String>,
        call_log: StdMutex<Vec<String>>,
        view_only_enforced: AtomicBool,
        fail_input_mode: AtomicBool,
        ignore_input_mode_update: AtomicBool,
        ignore_permission_update: AtomicBool,
        fail_revoke: AtomicBool,
        silent_noop_revoke: AtomicBool,
        fail_health: AtomicBool,
        fail_display_target: AtomicBool,
        active_sessions: AtomicU32,
        last_sc_error_code: StdMutex<Option<i32>>,
        audio_degraded: AtomicBool,
        audio_state: StdMutex<Option<String>>,
        display_target: AtomicU32,
        clients: StdMutex<HashMap<String, PairedEngineClient>>,
        clients_list_raw_override: StdMutex<Option<Value>>,
        submitted_pins: StdMutex<Vec<(String, String)>>,
    }

    impl MockEngineState {
        fn new() -> Self {
            Self {
                expected_token: StdMutex::new(String::new()),
                call_log: StdMutex::new(Vec::new()),
                view_only_enforced: AtomicBool::new(false),
                fail_input_mode: AtomicBool::new(false),
                ignore_input_mode_update: AtomicBool::new(false),
                ignore_permission_update: AtomicBool::new(false),
                fail_revoke: AtomicBool::new(false),
                silent_noop_revoke: AtomicBool::new(false),
                fail_health: AtomicBool::new(false),
                fail_display_target: AtomicBool::new(false),
                active_sessions: AtomicU32::new(1),
                last_sc_error_code: StdMutex::new(None),
                audio_degraded: AtomicBool::new(false),
                audio_state: StdMutex::new(Some("active".to_string())),
                display_target: AtomicU32::new(0),
                clients: StdMutex::new(HashMap::new()),
                clients_list_raw_override: StdMutex::new(None),
                submitted_pins: StdMutex::new(Vec::new()),
            }
        }

        fn record(&self, entry: impl Into<String>) {
            self.call_log.lock().unwrap().push(entry.into());
        }
    }

    fn verify_bearer(headers: &HeaderMap, state: &MockEngineState) -> Result<(), StatusCode> {
        let expected = state.expected_token.lock().unwrap().clone();
        let got = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if got == format!("Bearer {expected}") {
            Ok(())
        } else {
            Err(StatusCode::UNAUTHORIZED)
        }
    }

    async fn mock_health(
        State(st): State<Arc<MockEngineState>>,
        headers: HeaderMap,
    ) -> Result<Json<Value>, StatusCode> {
        verify_bearer(&headers, &st)?;
        if st.fail_health.load(Ordering::Acquire) {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        let sc_err = *st.last_sc_error_code.lock().unwrap();
        let audio_state = st.audio_state.lock().unwrap().clone();
        Ok(Json(json!({
            "ok": true,
            "active_sessions": st.active_sessions.load(Ordering::Acquire),
            "view_only_enforced": st.view_only_enforced.load(Ordering::Acquire),
            "last_sc_error_code": sc_err,
            "audio_degraded": st.audio_degraded.load(Ordering::Acquire),
            "audio_state": audio_state,
            "spki_sha256": "spki-1111111111111111111111111111111111111111111111111111111111111111"
        })))
    }

    async fn mock_otp(
        State(st): State<Arc<MockEngineState>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Result<Json<Value>, StatusCode> {
        verify_bearer(&headers, &st)?;
        let name = body
            .get("client_name")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        st.record(format!("otp:{name}"));
        Ok(Json(json!({
            "pin": "4829",
            "passphrase": "mock-otp-passphrase-180s",
            "ttl_seconds": 180
        })))
    }

    async fn mock_pin(
        State(st): State<Arc<MockEngineState>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Result<Json<Value>, StatusCode> {
        verify_bearer(&headers, &st)?;
        let pin = body.get("pin").and_then(|v| v.as_str()).unwrap_or("");
        let name = body.get("client_name").and_then(|v| v.as_str()).unwrap_or("");
        st.submitted_pins
            .lock()
            .unwrap()
            .push((pin.to_string(), name.to_string()));
        st.record(format!("pin:{pin}:{name}"));
        Ok(Json(json!({ "ok": true })))
    }

    async fn mock_clients_list(
        State(st): State<Arc<MockEngineState>>,
        headers: HeaderMap,
    ) -> Result<Json<Value>, StatusCode> {
        verify_bearer(&headers, &st)?;
        if let Some(raw) = st.clients_list_raw_override.lock().unwrap().clone() {
            return Ok(Json(raw));
        }
        let clients: Vec<PairedEngineClient> = st.clients.lock().unwrap().values().cloned().collect();
        Ok(Json(json!({ "clients": clients })))
    }

    async fn mock_clients_update(
        State(st): State<Arc<MockEngineState>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Result<Json<Value>, StatusCode> {
        verify_bearer(&headers, &st)?;
        let uuid = body
            .get("uuid")
            .and_then(|v| v.as_str())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let perm_bits = body
            .get("perm")
            .and_then(|v| v.as_u64())
            .ok_or(StatusCode::BAD_REQUEST)? as u32;
        let always_vd = body
            .get("always_use_virtual_display")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let mut clients = st.clients.lock().unwrap();
        let Some(entry) = clients.get_mut(uuid) else {
            return Err(StatusCode::NOT_FOUND);
        };
        if !st.ignore_permission_update.load(Ordering::Acquire) {
            entry.permission = LinkPulsePermission::from_apollo_bits(perm_bits);
            entry.always_use_virtual_display = always_vd;
        }
        st.record(format!("update_perm:{uuid}:{perm_bits}:{always_vd}"));
        Ok(Json(json!({ "ok": true })))
    }

    async fn mock_clients_revoke(
        State(st): State<Arc<MockEngineState>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Result<Json<Value>, StatusCode> {
        verify_bearer(&headers, &st)?;
        if st.fail_revoke.load(Ordering::Acquire) {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        let uuid = body
            .get("uuid")
            .and_then(|v| v.as_str())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let mut clients = st.clients.lock().unwrap();
        if st.silent_noop_revoke.load(Ordering::Acquire) {
            if !clients.contains_key(uuid) {
                return Err(StatusCode::NOT_FOUND);
            }
            st.record(format!("revoke_noop:{uuid}"));
            return Ok(Json(json!({ "ok": true })));
        }
        if clients.remove(uuid).is_none() {
            return Err(StatusCode::NOT_FOUND);
        }
        st.record(format!("revoke:{uuid}"));
        Ok(Json(json!({ "ok": true })))
    }

    async fn mock_input_mode(
        State(st): State<Arc<MockEngineState>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Result<Json<Value>, StatusCode> {
        verify_bearer(&headers, &st)?;
        if st.fail_input_mode.load(Ordering::Acquire) {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        let vo = body
            .get("view_only_enforced")
            .and_then(|v| v.as_bool())
            .ok_or(StatusCode::BAD_REQUEST)?;
        if !st.ignore_input_mode_update.load(Ordering::Acquire) {
            st.view_only_enforced.store(vo, Ordering::Release);
        }
        st.record(format!("input_mode:{vo}"));
        Ok(Json(json!({ "view_only_enforced": vo })))
    }

    async fn mock_display_target(
        State(st): State<Arc<MockEngineState>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Result<Json<Value>, StatusCode> {
        verify_bearer(&headers, &st)?;
        if st.fail_display_target.load(Ordering::Acquire) {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        let display_id = body
            .get("display_id")
            .and_then(|v| v.as_u64())
            .ok_or(StatusCode::BAD_REQUEST)? as u32;
        st.display_target.store(display_id, Ordering::Release);
        st.record(format!("display_target:{display_id}"));
        Ok(Json(json!({ "ok": true })))
    }

    async fn mock_disconnect(
        State(st): State<Arc<MockEngineState>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Result<Json<Value>, StatusCode> {
        verify_bearer(&headers, &st)?;
        let uuid = body.get("uuid").and_then(|v| v.as_str());
        st.active_sessions.store(0, Ordering::Release);
        match uuid {
            Some(id) => st.record(format!("disconnect:{id}")),
            None => st.record("disconnect:all"),
        }
        Ok(Json(json!({ "ok": true })))
    }

    async fn mock_shutdown(
        State(st): State<Arc<MockEngineState>>,
        headers: HeaderMap,
        Json(_body): Json<Value>,
    ) -> Result<Json<Value>, StatusCode> {
        verify_bearer(&headers, &st)?;
        st.record("shutdown");
        Ok(Json(json!({ "ok": true })))
    }

    struct MockLoopbackEngineSpawner {
        installed: AtomicBool,
        fail_spawn: AtomicBool,
        fail_upgrade_required: AtomicBool,
        state: Arc<MockEngineState>,
        spawn_count: AtomicU32,
    }

    impl MockLoopbackEngineSpawner {
        fn new() -> Self {
            Self {
                installed: AtomicBool::new(true),
                fail_spawn: AtomicBool::new(false),
                fail_upgrade_required: AtomicBool::new(false),
                state: Arc::new(MockEngineState::new()),
                spawn_count: AtomicU32::new(0),
            }
        }
    }

    #[async_trait]
    impl EngineSpawner for MockLoopbackEngineSpawner {
        fn is_installed(&self) -> bool {
            self.installed.load(Ordering::Acquire)
        }

        async fn spawn(
            &self,
            token: &str,
            _data_dir: &Path,
        ) -> Result<SpawnedEngine, HostControlError> {
            self.spawn_count.fetch_add(1, Ordering::SeqCst);
            if self.fail_upgrade_required.load(Ordering::Acquire) {
                return Err(crate::supervisor::engine_upgrade_required_error(
                    "legacy binary rejected hardened stdin/0600 token handoff (401)",
                ));
            }
            if self.fail_spawn.load(Ordering::Acquire) {
                return Err(HostControlError::Unavailable(
                    "simulated engine crash on startup".to_string(),
                ));
            }
            *self.state.expected_token.lock().unwrap() = token.to_string();

            let app = Router::new()
                .route("/internal/health", get(mock_health))
                .route("/internal/otp", post(mock_otp))
                .route("/internal/pin", post(mock_pin))
                .route("/internal/clients/list", get(mock_clients_list))
                .route("/internal/clients/update_permission", post(mock_clients_update))
                .route("/internal/clients/revoke", post(mock_clients_revoke))
                .route("/internal/input-mode", post(mock_input_mode))
                .route("/internal/display-target", post(mock_display_target))
                .route("/internal/session/disconnect", post(mock_disconnect))
                .route("/internal/shutdown", post(mock_shutdown))
                .with_state(Arc::clone(&self.state));

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|err| HostControlError::Internal(err.to_string()))?;
            let port = listener
                .local_addr()
                .map_err(|err| HostControlError::Internal(err.to_string()))?
                .port();

            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            Ok(SpawnedEngine {
                handshake: EngineReadyHandshake {
                    port,
                    pid: 99999,
                    http_port: DEFAULT_LINKPULSE_HTTP_PORT,
                    https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
                    spki_sha256:
                        "spki-1111111111111111111111111111111111111111111111111111111111111111"
                            .to_string(),
                },
                child: None,
                stdin_keepalive: None,
            })
        }
    }

    fn temp_data_dir() -> PathBuf {
        std::env::temp_dir().join(format!("lp-mac-ctrl-test-{}", Uuid::new_v4()))
    }

    #[tokio::test]
    async fn gate_fallback_intel_or_old_macos_never_spawns_engine() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        adapter.hw.lock().unwrap().os_major = 14;
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        let ctrl = MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()),
            adapter.clone(),
            spawner.clone(),
        );

        let st = ctrl.set_allow_remote(true).await.expect("fallback ok");
        assert_eq!(st.contract_version, HOST_CONTRACT_VERSION);
        assert_eq!(st.support_level, HostSupportLevel::ControllerOnlyFallback);
        assert_eq!(
            st.degradation,
            Some(HostDegradationCode::UnsupportedHardwareOrOs)
        );
        assert!(!st.engine_running);
        assert_eq!(spawner.spawn_count.load(Ordering::SeqCst), 0);
        assert!(matches!(ctrl.send_sas().await, Err(HostControlError::Unsupported)));
        assert!(matches!(
            ctrl.issue_engine_otp("iPhone").await,
            Err(HostControlError::Unsupported)
        ));
    }

    #[tokio::test]
    async fn p2_to_p1_to_p0_hot_upgrade_without_restarting_engine() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        adapter.screen_recording.store(false, Ordering::Release);
        adapter.accessibility.store(false, Ordering::Release);

        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        let events: Arc<StdMutex<Vec<HostRuntimeStatus>>> = Arc::new(StdMutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);

        let config = MacHostConfig::new(temp_data_dir())
            .with_accessibility_poll_interval(Duration::from_millis(25))
            .with_status_callback(Arc::new(move |st| {
                events_cb.lock().unwrap().push(st);
            }));

        let ctrl = MacHostController::with_adapters(config, adapter.clone(), spawner.clone());

        // Phase 1 (P2): Missing Screen Recording blocks engine start.
        let p2 = ctrl.set_allow_remote(true).await.expect("p2 status");
        assert!(!p2.engine_running);
        assert_eq!(
            p2.degradation,
            Some(HostDegradationCode::PermissionScreenRecording)
        );
        assert_eq!(spawner.spawn_count.load(Ordering::SeqCst), 0);

        // Phase 2 (P1): Screen Recording granted, Accessibility still missing -> engine starts
        // and receives /internal/input-mode {"view_only_enforced": true}.
        adapter.screen_recording.store(true, Ordering::Release);
        let p1 = ctrl.probe(true).await.expect("p1 status");
        assert!(p1.engine_running);
        assert!(p1.view_only_enforced);
        assert_eq!(p1.support_level, HostSupportLevel::ViewOnlyHost);
        assert_eq!(
            p1.degradation,
            Some(HostDegradationCode::PermissionAccessibility)
        );
        assert_eq!(spawner.spawn_count.load(Ordering::SeqCst), 1);
        assert!(spawner.state.view_only_enforced.load(Ordering::Acquire));

        // Phase 3 (P0): User grants Accessibility in System Settings -> background poller
        // hot-upgrades /internal/input-mode to false WITHOUT restarting the engine!
        adapter.accessibility.store(true, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if !spawner.state.view_only_enforced.load(Ordering::Acquire) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("watcher should hot-upgrade P1 -> P0");

        let p0 = ctrl.status().await.expect("p0 status");
        assert!(p0.engine_running);
        assert!(!p0.view_only_enforced);
        assert_eq!(p0.support_level, HostSupportLevel::FullHost);
        assert_eq!(p0.degradation, None);
        // Engine must NOT have been restarted!
        assert_eq!(spawner.spawn_count.load(Ordering::SeqCst), 1);

        let log = spawner.state.call_log.lock().unwrap().clone();
        assert!(log.iter().any(|e| e == "input_mode:true"));
        assert!(log.iter().any(|e| e == "input_mode:false"));
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.support_level == HostSupportLevel::FullHost && !s.view_only_enforced),
            "status callback should receive hot-upgraded P0 status"
        );

        ctrl.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn full_internal_api_and_allow_remote_false_disconnects_before_shutdown() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        spawner.state.clients.lock().unwrap().insert(
            "client-uuid-2".to_string(),
            PairedEngineClient {
                uuid: "client-uuid-2".to_string(),
                name: "iPad Pro".to_string(),
                permission: LinkPulsePermission::view_only(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: None,
                paired_at: None,
            },
        );

        let ctrl: Arc<dyn HostControlContract> = Arc::new(MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()),
            adapter.clone(),
            spawner.clone(),
        ));

        let started = ctrl.set_allow_remote(true).await.expect("enable");
        assert!(started.engine_running);
        assert_eq!(started.support_level, HostSupportLevel::FullHost);
        assert!(started
            .host_spki_sha256
            .as_deref()
            .unwrap_or("")
            .starts_with("spki-"));

        // OTP + PIN + clients list + update_permission + revoke + disconnect + send_sas + open_settings
        let otp = ctrl.issue_engine_otp("MacBook Air").await.expect("issue otp");
        assert_eq!(otp.pin, "4829");
        assert_eq!(otp.passphrase, "mock-otp-passphrase-180s");
        assert!(otp.host_spki_sha256.is_some());

        ctrl.submit_engine_pin("1234", "Windows Desktop")
            .await
            .expect("submit pin");
        assert_eq!(
            *spawner.state.submitted_pins.lock().unwrap(),
            vec![("1234".to_string(), "Windows Desktop".to_string())]
        );

        let clients = ctrl.list_clients().await.expect("list clients");
        assert_eq!(clients.len(), 1);
        assert!(clients[0].permission.is_view_only());

        ctrl.update_client_permission(
            "client-uuid-2",
            LinkPulsePermission::from_preset(PermissionPreset::FullControl),
            true,
        )
        .await
        .expect("promote permission");

        let updated = ctrl.list_clients().await.expect("list after promote");
        assert_eq!(updated[0].permission.preset(), PermissionPreset::FullControl);
        assert!(updated[0].always_use_virtual_display);

        ctrl.disconnect_session(Some("client-uuid-2"))
            .await
            .expect("disconnect specific");
        ctrl.revoke_client("client-uuid-2")
            .await
            .expect("revoke client");
        assert!(ctrl.list_clients().await.expect("empty list").is_empty());

        assert!(matches!(
            ctrl.send_sas().await,
            Err(HostControlError::Unsupported)
        ));

        ctrl.open_permission_settings(PermissionKind::ScreenRecording)
            .await
            .expect("open privacy pane");
        assert_eq!(
            *adapter.opened_panes.lock().unwrap(),
            vec![PermissionKind::ScreenRecording]
        );

        // Turn off allow_remote -> MUST disconnect all sessions BEFORE calling /internal/shutdown.
        spawner.state.call_log.lock().unwrap().clear();
        let stopped = ctrl.set_allow_remote(false).await.expect("disable");
        assert!(!stopped.allow_remote);
        assert!(!stopped.engine_running);

        let log = spawner.state.call_log.lock().unwrap().clone();
        let disc_idx = log
            .iter()
            .position(|e| e == "disconnect:all")
            .expect("must call disconnect all");
        let shut_idx = log
            .iter()
            .position(|e| e == "shutdown")
            .expect("must call shutdown");
        assert!(
            disc_idx < shut_idx,
            "disconnect MUST happen before shutdown, got {log:?}"
        );
    }

    #[tokio::test]
    async fn a4_audio_degradation_and_sck_monthly_recheck_do_not_crash_video() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        spawner.state.audio_degraded.store(true, Ordering::Release);
        *spawner.state.audio_state.lock().unwrap() = Some("unavailable_muted".to_string());

        let ctrl = MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()),
            adapter.clone(),
            spawner.clone(),
        );

        // A4: video stays running even when Core Audio Process Tap fails.
        let a4 = ctrl.set_allow_remote(true).await.expect("a4 status");
        assert!(a4.engine_running);
        assert_eq!(a4.support_level, HostSupportLevel::FullHost);
        assert_eq!(a4.capabilities.audio_capture, AudioCaptureMode::UnavailableMuted);
        assert_eq!(
            a4.degradation,
            Some(HostDegradationCode::AudioCaptureDegraded)
        );

        // SCK monthly recheck (-3801 and -3817)
        for code in [SCK_ERROR_USER_DECLINED, SCK_ERROR_MONTHLY_RECHECK] {
            *spawner.state.last_sc_error_code.lock().unwrap() = Some(code);
            let sck = ctrl.status().await.expect("sck status");
            assert_eq!(
                sck.degradation,
                Some(HostDegradationCode::SckMonthlyRecheckRequired)
            );
        }

        ctrl.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn screen_locked_and_clamshell_no_active_display_codes() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        let ctrl = MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()).with_virtual_display_opt_in(true),
            adapter.clone(),
            spawner.clone(),
        );

        // Case 1: Screen locked -> ScreenLocked, engine not started.
        adapter.screen_locked.store(true, Ordering::Release);
        let locked = ctrl.set_allow_remote(true).await.expect("locked status");
        assert!(!locked.engine_running);
        assert_eq!(locked.degradation, Some(HostDegradationCode::ScreenLocked));

        // Case 2: Unlocked, clamshell 0 displays, wake fails, VD unavailable -> NoActiveDisplay.
        adapter.screen_locked.store(false, Ordering::Release);
        adapter.active_displays.store(0, Ordering::Release);
        let no_disp = ctrl.set_allow_remote(true).await.expect("no display");
        assert!(!no_disp.engine_running);
        assert_eq!(
            no_disp.degradation,
            Some(HostDegradationCode::NoActiveDisplay)
        );

        // Case 3: Clamshell 0 displays + opt-in virtual display available -> starts engine & targets VD!
        let vd_adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        vd_adapter.active_displays.store(0, Ordering::Release);
        vd_adapter.vd_available.store(true, Ordering::Release);
        vd_adapter.vd_succeeds.store(true, Ordering::Release);
        let vd_spawner = Arc::new(MockLoopbackEngineSpawner::new());
        let vd_ctrl = MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()).with_virtual_display_opt_in(true),
            vd_adapter,
            vd_spawner.clone(),
        );
        let vd_ok = vd_ctrl.set_allow_remote(true).await.expect("vd fallback ok");
        assert!(vd_ok.engine_running);
        assert_eq!(vd_ok.degradation, None);
        assert_eq!(vd_spawner.state.display_target.load(Ordering::Acquire), 99);

        vd_ctrl.shutdown().await.expect("vd shutdown");
        ctrl.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn loopback_client_rejects_wrong_bearer_token() {
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        let valid_token = crate::supervisor::generate_core_token();
        let spawned = spawner
            .spawn(&valid_token, &temp_data_dir())
            .await
            .expect("spawn mock engine");

        let bad_client = crate::supervisor::LoopbackEngineClient::new(
            spawned.handshake.port,
            "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            None,
        )
        .expect("build bad client");

        let err = bad_client
            .health()
            .await
            .expect_err("wrong bearer token must return 401 IPC error");
        assert!(matches!(err, HostControlError::Ipc(_)));

        let good_client = crate::supervisor::LoopbackEngineClient::new(
            spawned.handshake.port,
            valid_token,
            Some(spawned.handshake.spki_sha256),
        )
        .expect("build good client");
        assert!(good_client.health().await.expect("valid bearer ok").ok);
    }

    #[tokio::test]
    async fn screen_lock_then_unlock_auto_recovers_engine_via_poll() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        adapter.screen_locked.store(true, Ordering::Release);
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        let events: Arc<StdMutex<Vec<HostRuntimeStatus>>> = Arc::new(StdMutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);

        let config = MacHostConfig::new(temp_data_dir())
            .with_screen_lock_poll_interval(Duration::from_millis(25))
            .with_status_callback(Arc::new(move |st| {
                events_cb.lock().unwrap().push(st);
            }));
        let ctrl = MacHostController::with_adapters(config, adapter.clone(), spawner.clone());

        // Start while locked -> paused with ScreenLocked, zero spawns.
        let locked = ctrl.set_allow_remote(true).await.expect("locked status");
        assert!(!locked.engine_running);
        assert_eq!(locked.degradation, Some(HostDegradationCode::ScreenLocked));
        assert_eq!(spawner.spawn_count.load(Ordering::SeqCst), 0);

        // Unlock screen -> background watcher automatically reconciles and starts engine!
        adapter.screen_locked.store(false, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if spawner.spawn_count.load(Ordering::SeqCst) == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("watcher must auto-recover engine after unlock");

        let recovered = ctrl.status().await.expect("recovered status");
        assert!(recovered.engine_running);
        assert_eq!(recovered.degradation, None);

        // Lock again while running -> watcher pauses engine cleanly.
        adapter.screen_locked.store(true, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(st) = ctrl.status().await {
                    if !st.engine_running && st.degradation == Some(HostDegradationCode::ScreenLocked)
                    {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("watcher must pause engine when screen locks");

        // Unlock a second time -> watcher restores engine standby automatically!
        adapter.screen_locked.store(false, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if spawner.spawn_count.load(Ordering::SeqCst) == 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("watcher must auto-recover engine after second unlock");

        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.engine_running && s.degradation.is_none()),
            "status callback must observe auto-recovered status"
        );

        ctrl.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn screen_unlock_distributed_notification_recovers_immediately() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        adapter.screen_locked.store(true, Ordering::Release);
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());

        // Very long poll interval proves recovery came from the push notification, not polling.
        let config = MacHostConfig::new(temp_data_dir())
            .with_screen_lock_poll_interval(Duration::from_secs(60));
        let ctrl = MacHostController::with_adapters(config, adapter.clone(), spawner.clone());

        let locked = ctrl.set_allow_remote(true).await.expect("locked status");
        assert_eq!(locked.degradation, Some(HostDegradationCode::ScreenLocked));
        assert_eq!(spawner.spawn_count.load(Ordering::SeqCst), 0);

        // Simulate `com.apple.screenIsUnlocked` distributed notification.
        adapter.screen_locked.store(false, Ordering::Release);
        adapter.emit_lock_notification(false);

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if spawner.spawn_count.load(Ordering::SeqCst) == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("screenIsUnlocked notification must recover engine immediately");

        let recovered = ctrl.status().await.expect("recovered status");
        assert!(recovered.engine_running);
        assert_eq!(recovered.degradation, None);

        ctrl.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn capabilities_report_probed_main_display_resolution_and_refresh_rate() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        *adapter.display_mode.lock().unwrap() = Some(MainDisplayMode {
            pixel_width: 2560,
            pixel_height: 1664,
            refresh_hz: 60,
        });
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        let ctrl = MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()),
            adapter.clone(),
            spawner,
        );

        let st = ctrl.set_allow_remote(true).await.expect("enable");
        assert_eq!(st.capabilities.max_width, 2560);
        assert_eq!(st.capabilities.max_height, 1664);
        assert_eq!(st.capabilities.max_fps, 60);

        ctrl.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn input_mode_sync_failure_returns_error_and_does_not_claim_view_only_enforced() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        // P1 mode: Screen Recording granted, Accessibility missing -> must enforce view_only=true.
        adapter.screen_recording.store(true, Ordering::Release);
        adapter.accessibility.store(false, Ordering::Release);

        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        spawner.state.fail_input_mode.store(true, Ordering::Release);

        let events: Arc<StdMutex<Vec<HostRuntimeStatus>>> = Arc::new(StdMutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let config = MacHostConfig::new(temp_data_dir()).with_status_callback(Arc::new(move |st| {
            events_cb.lock().unwrap().push(st);
        }));

        let ctrl = MacHostController::with_adapters(config, adapter.clone(), spawner.clone());

        let err = ctrl
            .set_allow_remote(true)
            .await
            .expect_err("/internal/input-mode failure must return an explicit error");
        assert!(matches!(err, HostControlError::Ipc(_)));

        // Fail-closed: engine was stopped, no sleep assertion leaked, and reported status
        // MUST NOT claim view_only_enforced == true.
        let last_status = events.lock().unwrap().last().cloned().expect("emitted status");
        assert!(!last_status.engine_running);
        assert!(!last_status.view_only_enforced);
        assert_eq!(
            last_status.degradation,
            Some(HostDegradationCode::EngineNotRunning)
        );
        assert_eq!(
            adapter.assertions_created.load(Ordering::SeqCst),
            adapter.assertions_released.load(Ordering::SeqCst),
            "display sleep assertion must not leak on input-mode failure"
        );
        assert_eq!(adapter.assertions_created.load(Ordering::SeqCst), 0);

        let live = ctrl.status().await.expect("status");
        assert!(!live.engine_running);
        assert!(!live.view_only_enforced);
    }

    #[tokio::test]
    async fn engine_missing_or_start_failure_never_leaks_display_sleep_assertion() {
        // Case 1: Bundled engine binary missing -> zero sleep assertions created.
        let adapter1 = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner1 = Arc::new(MockLoopbackEngineSpawner::new());
        spawner1.installed.store(false, Ordering::Release);
        let ctrl1 = MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()),
            adapter1.clone(),
            spawner1.clone(),
        );
        let st1 = ctrl1.set_allow_remote(true).await.expect("missing status");
        assert!(!st1.engine_running);
        assert_eq!(st1.degradation, Some(HostDegradationCode::EngineMissing));
        assert_eq!(adapter1.assertions_created.load(Ordering::SeqCst), 0);
        assert_eq!(adapter1.assertions_released.load(Ordering::SeqCst), 0);

        // Case 2: Engine binary installed, clamshell virtual display created, then spawn fails ->
        // zero sleep assertions created and virtual display is released cleanly.
        let adapter2 = Arc::new(MockMacAdapter::apple_silicon_26());
        adapter2.active_displays.store(0, Ordering::Release);
        adapter2.vd_available.store(true, Ordering::Release);
        adapter2.vd_succeeds.store(true, Ordering::Release);
        let spawner2 = Arc::new(MockLoopbackEngineSpawner::new());
        spawner2.fail_spawn.store(true, Ordering::Release);
        let ctrl2 = MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()).with_virtual_display_opt_in(true),
            adapter2.clone(),
            spawner2.clone(),
        );
        let st2 = ctrl2.set_allow_remote(true).await.expect("start failed status");
        assert!(!st2.engine_running);
        assert_eq!(
            st2.degradation,
            Some(HostDegradationCode::EngineNotRunning)
        );
        assert_eq!(adapter2.assertions_created.load(Ordering::SeqCst), 0);
        assert_eq!(adapter2.assertions_released.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn p0_continuous_monitor_detects_screen_recording_revocation_and_engine_crash() {
        // Subtest A: After starting in P0, revoking Screen Recording stops engine & releases assertion.
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        let events: Arc<StdMutex<Vec<HostRuntimeStatus>>> = Arc::new(StdMutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);

        let config = MacHostConfig::new(temp_data_dir())
            .with_accessibility_poll_interval(Duration::from_millis(20))
            .with_p0_monitor_interval(Duration::from_millis(20))
            .with_status_callback(Arc::new(move |st| {
                events_cb.lock().unwrap().push(st);
            }));

        let ctrl = MacHostController::with_adapters(config, adapter.clone(), spawner.clone());
        let started = ctrl.set_allow_remote(true).await.expect("start p0");
        assert!(started.engine_running);
        assert_eq!(adapter.assertions_created.load(Ordering::SeqCst), 1);

        // Revoke Screen Recording at runtime while in P0.
        adapter.screen_recording.store(false, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if events.lock().unwrap().iter().any(|s| {
                    !s.engine_running
                        && s.degradation == Some(HostDegradationCode::PermissionScreenRecording)
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("P0 monitor should detect runtime Screen Recording revocation");

        assert_eq!(
            adapter.assertions_released.load(Ordering::SeqCst),
            1,
            "display sleep assertion must be released on runtime revocation"
        );
        ctrl.shutdown().await.expect("shutdown a");

        // Subtest B: After starting in P0, simulated engine health crash triggers teardown & status callback.
        let adapter2 = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner2 = Arc::new(MockLoopbackEngineSpawner::new());
        let events2: Arc<StdMutex<Vec<HostRuntimeStatus>>> = Arc::new(StdMutex::new(Vec::new()));
        let events2_cb = Arc::clone(&events2);

        let config2 = MacHostConfig::new(temp_data_dir())
            .with_accessibility_poll_interval(Duration::from_millis(20))
            .with_p0_monitor_interval(Duration::from_millis(20))
            .with_status_callback(Arc::new(move |st| {
                events2_cb.lock().unwrap().push(st);
            }));

        let ctrl2 = MacHostController::with_adapters(config2, adapter2.clone(), spawner2.clone());
        let started2 = ctrl2.set_allow_remote(true).await.expect("start p0 b");
        assert!(started2.engine_running);
        assert_eq!(adapter2.assertions_created.load(Ordering::SeqCst), 1);

        spawner2.state.fail_health.store(true, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if events2.lock().unwrap().iter().any(|s| {
                    !s.engine_running
                        && s.degradation == Some(HostDegradationCode::EngineNotRunning)
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("P0 monitor should detect engine crash/health failure");

        assert_eq!(
            adapter2.assertions_released.load(Ordering::SeqCst),
            1,
            "display sleep assertion must be released when engine crashes"
        );
        ctrl2.shutdown().await.expect("shutdown b");
    }

    #[tokio::test]
    async fn open_permission_settings_triggers_missing_tcc_requests_first() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        adapter.screen_recording.store(false, Ordering::Release);
        adapter.accessibility.store(false, Ordering::Release);
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        let ctrl = MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()),
            adapter.clone(),
            spawner,
        );

        ctrl.open_permission_settings(PermissionKind::ScreenRecording)
            .await
            .expect("open sc");
        assert_eq!(adapter.req_sc_calls.load(Ordering::SeqCst), 1);
        assert_eq!(adapter.req_ax_calls.load(Ordering::SeqCst), 0);

        ctrl.open_permission_settings(PermissionKind::Accessibility)
            .await
            .expect("open ax");
        assert_eq!(adapter.req_ax_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            *adapter.opened_panes.lock().unwrap(),
            vec![
                PermissionKind::ScreenRecording,
                PermissionKind::Accessibility
            ]
        );
    }

    #[tokio::test]
    async fn engine_upgrade_required_surfaces_degradation_code_and_persists_in_status() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        spawner.fail_upgrade_required.store(true, Ordering::Release);

        let events: Arc<StdMutex<Vec<HostRuntimeStatus>>> = Arc::new(StdMutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let ctrl = MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()).with_status_callback(Arc::new(move |st| {
                events_cb.lock().unwrap().push(st);
            })),
            adapter.clone(),
            spawner.clone(),
        );

        let st = ctrl
            .set_allow_remote(true)
            .await
            .expect("upgrade required returns structured degradation status");
        assert!(!st.engine_running);
        assert_eq!(
            st.degradation,
            Some(HostDegradationCode::EngineUpgradeRequired)
        );
        assert_eq!(adapter.assertions_created.load(Ordering::SeqCst), 0);

        // Subsequent status() must preserve EngineUpgradeRequired rather than masking as EngineNotRunning.
        let polled = ctrl.status().await.expect("status after upgrade required");
        assert!(!polled.engine_running);
        assert_eq!(
            polled.degradation,
            Some(HostDegradationCode::EngineUpgradeRequired)
        );
        assert!(events
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.degradation == Some(HostDegradationCode::EngineUpgradeRequired)));

        // Disabling remote hosting clears the upgrade degradation.
        let off = ctrl.set_allow_remote(false).await.expect("disable");
        assert_eq!(off.degradation, None);
    }

    #[tokio::test]
    async fn input_mode_readback_mismatch_stops_engine_fail_closed() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        adapter.screen_recording.store(true, Ordering::Release);
        adapter.accessibility.store(false, Ordering::Release);

        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        // Engine accepts POST /internal/input-mode with HTTP 200 but ignores it so /internal/health
        // still reports view_only_enforced == false!
        spawner
            .state
            .ignore_input_mode_update
            .store(true, Ordering::Release);

        let ctrl = MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()),
            adapter.clone(),
            spawner.clone(),
        );

        let err = ctrl
            .set_allow_remote(true)
            .await
            .expect_err("view-only read-back mismatch must fail closed");
        assert!(matches!(err, HostControlError::Ipc(ref msg) if msg.contains("read-back mismatch")));

        let st = ctrl.status().await.expect("status after readback failure");
        assert!(!st.engine_running);
        assert!(!st.view_only_enforced);
        assert_eq!(st.degradation, Some(HostDegradationCode::EngineNotRunning));
        assert_eq!(adapter.assertions_created.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn update_client_permission_and_verify_client_permission_enforce_live_readback() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        spawner.state.clients.lock().unwrap().insert(
            "client-vo-1".to_string(),
            PairedEngineClient {
                uuid: "client-vo-1".to_string(),
                name: "Guest Mac".to_string(),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: None,
                paired_at: None,
            },
        );

        let ctrl: Arc<dyn HostControlContract> = Arc::new(MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()),
            adapter,
            spawner.clone(),
        ));

        // While engine is stopped, verify_client_permission MUST return EngineNotRunning (not false).
        assert!(matches!(
            ctrl.verify_client_permission("client-vo-1", LinkPulsePermission::view_only())
                .await,
            Err(HostControlError::EngineNotRunning)
        ));

        ctrl.set_allow_remote(true).await.expect("start engine");

        // Normal downgrade to view_only succeeds and passes live read-back verification.
        ctrl.update_client_permission("client-vo-1", LinkPulsePermission::view_only(), false)
            .await
            .expect("view-only update + read-back must succeed");
        assert!(ctrl
            .verify_client_permission("client-vo-1", LinkPulsePermission::view_only())
            .await
            .expect("verify view-only"));
        assert!(!ctrl
            .verify_client_permission("client-vo-1", LinkPulsePermission::full_control())
            .await
            .expect("verify full-control must be false"));

        // If engine returns HTTP 200 but silently ignores permission update, read-back MUST fail!
        spawner
            .state
            .ignore_permission_update
            .store(true, Ordering::Release);
        let err = ctrl
            .update_client_permission("client-vo-1", LinkPulsePermission::full_control(), false)
            .await
            .expect_err("ignored permission write must fail live read-back verification");
        assert!(matches!(err, HostControlError::Ipc(ref msg) if msg.contains("read-back verification failed")));

        ctrl.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn revoke_client_failure_isolates_engine_and_sets_degradation_code() {
        // Case A: Underlying engine returns HTTP 500 on /internal/clients/revoke.
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        spawner.state.clients.lock().unwrap().insert(
            "client-rev-1".to_string(),
            PairedEngineClient {
                uuid: "client-rev-1".to_string(),
                name: "Revoked iPad".to_string(),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: None,
                paired_at: None,
            },
        );
        spawner.state.fail_revoke.store(true, Ordering::Release);

        let events: Arc<StdMutex<Vec<HostRuntimeStatus>>> = Arc::new(StdMutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let ctrl: Arc<dyn HostControlContract> = Arc::new(MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()).with_status_callback(Arc::new(move |st| {
                events_cb.lock().unwrap().push(st);
            })),
            adapter.clone(),
            spawner.clone(),
        ));

        ctrl.set_allow_remote(true).await.expect("start engine");
        assert_eq!(adapter.assertions_created.load(Ordering::SeqCst), 1);

        let err = ctrl
            .revoke_client("client-rev-1")
            .await
            .expect_err("revoke failure must propagate error");
        assert!(matches!(err, HostControlError::Ipc(_)));

        let st = ctrl.status().await.expect("status after revoke isolation");
        assert!(!st.engine_running);
        assert!(!st.allow_remote);
        assert_eq!(
            st.degradation,
            Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure)
        );
        assert_eq!(
            adapter.assertions_released.load(Ordering::SeqCst),
            1,
            "display sleep assertion must be released on fail-closed isolation"
        );
        assert!(events
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.degradation == Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure)));

        // Case B: Underlying engine lies (HTTP 200) on /internal/clients/revoke without removing client.
        let adapter2 = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner2 = Arc::new(MockLoopbackEngineSpawner::new());
        spawner2.state.clients.lock().unwrap().insert(
            "client-rev-2".to_string(),
            PairedEngineClient {
                uuid: "client-rev-2".to_string(),
                name: "Sticky Peer".to_string(),
                permission: LinkPulsePermission::view_only(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: None,
                paired_at: None,
            },
        );
        spawner2
            .state
            .silent_noop_revoke
            .store(true, Ordering::Release);

        let ctrl2: Arc<dyn HostControlContract> = Arc::new(MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()),
            adapter2.clone(),
            spawner2.clone(),
        ));
        ctrl2.set_allow_remote(true).await.expect("start engine 2");

        let err2 = ctrl2
            .revoke_client("client-rev-2")
            .await
            .expect_err("silent noop revoke must fail read-back and isolate engine");
        assert!(matches!(err2, HostControlError::Ipc(ref m) if m.contains("still present")));

        let st2 = ctrl2.status().await.expect("status 2");
        assert!(!st2.engine_running);
        assert!(!st2.allow_remote);
        assert_eq!(
            st2.degradation,
            Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure)
        );
        assert_eq!(adapter2.assertions_released.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn explicit_isolate_engine_terminates_engine_and_reports_degradation() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        let ctrl: Arc<dyn HostControlContract> = Arc::new(MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()),
            adapter.clone(),
            spawner.clone(),
        ));

        let started = ctrl.set_allow_remote(true).await.expect("start");
        assert!(started.engine_running);

        let isolated = ctrl
            .isolate_engine("trust store revoked peer but engine timed out")
            .await
            .expect("isolate_engine returns isolated status");
        assert!(!isolated.engine_running);
        assert!(!isolated.allow_remote);
        assert_eq!(
            isolated.degradation,
            Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure)
        );
        assert!(isolated.summary.contains("trust store revoked peer"));
        assert_eq!(adapter.assertions_released.load(Ordering::SeqCst), 1);

        let log = spawner.state.call_log.lock().unwrap().clone();
        assert!(log.iter().any(|e| e == "disconnect:all"));
        assert!(log.iter().any(|e| e == "shutdown"));

        // Re-enabling explicitly clears the sticky isolation state once fixed.
        let restarted = ctrl.set_allow_remote(true).await.expect("restart");
        assert!(restarted.engine_running);
        assert_eq!(restarted.degradation, None);
        ctrl.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn p0_to_p1_accessibility_revocation_readback_mismatch_stops_engine_fail_closed() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        let events: Arc<StdMutex<Vec<HostRuntimeStatus>>> = Arc::new(StdMutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);

        let config = MacHostConfig::new(temp_data_dir())
            .with_accessibility_poll_interval(Duration::from_millis(20))
            .with_p0_monitor_interval(Duration::from_millis(20))
            .with_status_callback(Arc::new(move |st| {
                events_cb.lock().unwrap().push(st);
            }));

        let ctrl = MacHostController::with_adapters(config, adapter.clone(), spawner.clone());
        let started = ctrl.set_allow_remote(true).await.expect("start p0");
        assert!(started.engine_running);
        assert!(!started.view_only_enforced);

        // Simulate engine ignoring /internal/input-mode=true when Accessibility is revoked at runtime.
        spawner
            .state
            .ignore_input_mode_update
            .store(true, Ordering::Release);
        adapter.accessibility.store(false, Ordering::Release);

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if events.lock().unwrap().iter().any(|s| {
                    !s.engine_running && s.degradation == Some(HostDegradationCode::EngineNotRunning)
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("P0 monitor must stop engine fail-closed when P1 downgrade read-back mismatches");

        assert_eq!(adapter.assertions_released.load(Ordering::SeqCst), 1);
        ctrl.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn verify_and_update_client_permission_reject_missing_permission_and_missing_clients_array() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        spawner.state.clients.lock().unwrap().insert(
            "client-strict-1".to_string(),
            PairedEngineClient {
                uuid: "client-strict-1".to_string(),
                name: "Guest Mac".to_string(),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: None,
                paired_at: None,
            },
        );

        let ctrl: Arc<dyn HostControlContract> = Arc::new(MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()),
            adapter,
            spawner.clone(),
        ));
        ctrl.set_allow_remote(true).await.expect("start engine");

        // Case 1: `/internal/clients/list` omits `permission`/`perm` -> MUST NOT false-succeed as view_only.
        *spawner.state.clients_list_raw_override.lock().unwrap() = Some(json!({
            "clients": [{
                "uuid": "client-strict-1",
                "name": "Guest Mac"
            }]
        }));

        let verify_err = ctrl
            .verify_client_permission("client-strict-1", LinkPulsePermission::view_only())
            .await
            .expect_err("missing permission must fail verify_client_permission rather than defaulting to view_only");
        assert!(matches!(verify_err, HostControlError::Ipc(_)));

        let update_err = ctrl
            .update_client_permission("client-strict-1", LinkPulsePermission::view_only(), false)
            .await
            .expect_err("missing permission on read-back must fail update_client_permission");
        assert!(matches!(update_err, HostControlError::Ipc(_)));

        // Case 2: `/internal/clients/list` omits `clients` array entirely -> MUST NOT treat as empty list.
        *spawner.state.clients_list_raw_override.lock().unwrap() = Some(json!({}));
        let list_err = ctrl
            .list_clients()
            .await
            .expect_err("missing clients array must return IPC error");
        assert!(matches!(list_err, HostControlError::Ipc(_)));

        let verify_missing_arr_err = ctrl
            .verify_client_permission("client-strict-1", LinkPulsePermission::view_only())
            .await
            .expect_err("missing clients array must fail verify_client_permission");
        assert!(matches!(verify_missing_arr_err, HostControlError::Ipc(_)));

        ctrl.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn revoke_client_isolates_engine_on_malformed_or_missing_field_clients_list_readback() {
        let cases = [
            (
                "missing_permission_on_surviving_client",
                json!({
                    "clients": [{
                        "uuid": "client-other",
                        "name": "Other iPad"
                    }]
                }),
            ),
            ("missing_clients_array", json!({})),
            ("malformed_clients_not_array", json!({ "clients": "corrupted" })),
            ("malformed_clients_entry", json!({ "clients": [123] })),
        ];

        for (label, malformed_response) in cases {
            let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
            let spawner = Arc::new(MockLoopbackEngineSpawner::new());
            spawner.state.clients.lock().unwrap().insert(
                "client-rev-target".to_string(),
                PairedEngineClient {
                    uuid: "client-rev-target".to_string(),
                    name: "Revoked Device".to_string(),
                    permission: LinkPulsePermission::full_control(),
                    always_use_virtual_display: false,
                    connected: true,
                    spki_sha256: None,
                    paired_at: None,
                },
            );

            let events: Arc<StdMutex<Vec<HostRuntimeStatus>>> = Arc::new(StdMutex::new(Vec::new()));
            let events_cb = Arc::clone(&events);
            let ctrl: Arc<dyn HostControlContract> = Arc::new(MacHostController::with_adapters(
                MacHostConfig::new(temp_data_dir()).with_status_callback(Arc::new(move |st| {
                    events_cb.lock().unwrap().push(st);
                })),
                adapter.clone(),
                spawner.clone(),
            ));

            ctrl.set_allow_remote(true).await.expect("start engine");
            assert_eq!(adapter.assertions_created.load(Ordering::SeqCst), 1);

            // Engine returns HTTP 200 for revoke, then responds to read-back `/internal/clients/list`
            // with a malformed / missing-field payload.
            *spawner.state.clients_list_raw_override.lock().unwrap() = Some(malformed_response);

            let err = ctrl
                .revoke_client("client-rev-target")
                .await
                .expect_err(&format!(
                    "[{label}] revoke_client must fail and isolate engine when read-back list is malformed"
                ));
            assert!(
                matches!(err, HostControlError::Ipc(ref msg) if msg.contains("post-revoke verification failed")),
                "[{label}] unexpected error: {err}"
            );

            let st = ctrl.status().await.expect("status after isolation");
            assert!(!st.engine_running, "[{label}] engine must be stopped");
            assert!(!st.allow_remote, "[{label}] allow_remote must be cleared");
            assert_eq!(
                st.degradation,
                Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure),
                "[{label}] must report EngineIsolatedAfterRevokeFailure"
            );
            assert_eq!(
                adapter.assertions_released.load(Ordering::SeqCst),
                1,
                "[{label}] display sleep assertion must be released"
            );
            assert!(
                events.lock().unwrap().iter().any(|s| {
                    s.degradation == Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure)
                }),
                "[{label}] status callback must emit EngineIsolatedAfterRevokeFailure"
            );
        }
    }

    #[tokio::test]
    async fn low_power_mode_is_surfaced_without_downgrading_support_level() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        adapter.low_power_mode.store(true, Ordering::Release);
        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        let ctrl: Arc<dyn HostControlContract> = Arc::new(MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir()),
            adapter.clone(),
            spawner.clone(),
        ));

        let idle_status = ctrl.status().await.expect("idle status");
        assert!(idle_status.low_power_mode_enabled);
        assert_eq!(idle_status.support_level, HostSupportLevel::FullHost);
        assert_eq!(idle_status.degradation, None);

        let active_status = ctrl.set_allow_remote(true).await.expect("enable remote");
        assert!(active_status.engine_running);
        assert!(active_status.low_power_mode_enabled);
        assert_eq!(active_status.support_level, HostSupportLevel::FullHost);
        assert_eq!(active_status.degradation, None);

        adapter.low_power_mode.store(false, Ordering::Release);
        let cleared_status = ctrl.status().await.expect("status after LPM off");
        assert!(!cleared_status.low_power_mode_enabled);

        ctrl.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn virtual_display_target_ipc_failure_stops_engine_fail_closed() {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        adapter.active_displays.store(0, Ordering::Release);
        adapter.vd_available.store(true, Ordering::Release);
        adapter.vd_succeeds.store(true, Ordering::Release);

        let spawner = Arc::new(MockLoopbackEngineSpawner::new());
        spawner
            .state
            .fail_display_target
            .store(true, Ordering::Release);

        let events: Arc<StdMutex<Vec<HostRuntimeStatus>>> = Arc::new(StdMutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let ctrl: Arc<dyn HostControlContract> = Arc::new(MacHostController::with_adapters(
            MacHostConfig::new(temp_data_dir())
                .with_virtual_display_opt_in(true)
                .with_status_callback(Arc::new(move |st| {
                    events_cb.lock().unwrap().push(st);
                })),
            adapter.clone(),
            spawner.clone(),
        ));

        let err = ctrl
            .set_allow_remote(true)
            .await
            .expect_err("set_display_target failure must fail closed");
        assert!(
            matches!(err, HostControlError::Ipc(ref msg) if msg.contains("failed to apply virtual display target")),
            "unexpected error: {err}"
        );

        let st = ctrl.status().await.expect("status after display target fail");
        assert!(!st.engine_running, "engine must be stopped fail-closed");
        assert_eq!(
            adapter.assertions_created.load(Ordering::SeqCst),
            0,
            "display sleep assertion must not be acquired when virtual display binding fails"
        );
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.degradation == Some(HostDegradationCode::NoActiveDisplay)),
            "status callback must emit NoActiveDisplay on virtual display target failure"
        );
    }
}
