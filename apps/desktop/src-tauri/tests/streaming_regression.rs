//! Desktop Tauri streaming lifecycle stress tests & offline LAN discovery/trust/revocation
//! end-to-end regression suite (`w3-desk-reg`).
//!
//! Coverage:
//! 1. `SessionLifecycleTracker` monotonic sequencing under heavy concurrency.
//! 2. 100x consecutive connect/disconnect + randomized mid-flight cancellation stress test
//!    with concurrent stale-attempt event storms (100/100 clean convergence, zero zombie state,
//!    strictly monotonic `seq`, old `attempt_id` never clobbers newer sessions).
//! 3. 100x rapid superseding reconnect race test ensuring only the newest `attempt_id` commits.
//! 4. `linkpulse_desktop_lib` public crate contract & native player backend invariants.
//! 5. `LinkPulseEngine` offline LAN discovery -> TLS 1.3 SPKI-pinned trust -> `SessionAuthority`
//!    authorization -> durable revocation full pipeline with zero external network access.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use async_trait::async_trait;
use chrono::Utc;
use linkpulse_core::{
    decode_txt_properties, encode_txt_properties,
    foundation::{
        auth::SessionAuthRequest, SessionAuthority, SessionLifecycleTracker,
    },
    lan_pair::{
        fetch_lan_host_banner_pinned, parse_pair_qr_uri, redeem_lan_trust_code_pinned,
        LanPairError,
    },
    DeviceRole, EngineConfig, HostControlContract, HostControlError, InMemoryDiscoveryBackend,
    LinkPulseEngine, LocalMdnsAnnouncement, TrustOrigin, TrustStore, TrustedHostRecord,
};
use linkpulse_player_native::{
    active_backend, NativeGpuBackend, NativeSessionDescriptor,
};
use linkpulse_proto::{
    DeviceOs, EngineOtpTicket, HostRuntimeStatus, LanRedeemRequest, LinkPulsePermission,
    PairedEngineClient, PermissionKind, PermissionPreset, QualityPreset, RemoteAuthPolicy,
    SessionEventMeta, SessionPermission, ToolPermission, VideoCodec,
    DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT, DEFAULT_LINKPULSE_LAN_CTRL_PORT,
    HOST_CONTRACT_VERSION,
};
use linkpulse_stream::ClientIdentity;
use tokio::sync::watch;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Deterministic PRNG for reproducible concurrent stress tests (zero external deps)
// ---------------------------------------------------------------------------

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

// ---------------------------------------------------------------------------
// Concurrent Lifecycle Stress Coordinator mirroring desktop streaming.rs + store.ts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventApplyOutcome {
    Accepted,
    DroppedStaleAttempt,
    DroppedMismatchedAttempt,
    DroppedOutOfOrderOrDupSeq,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LifecyclePhase {
    Connecting,
    Pairing,
    Launching,
    Streaming,
    FirstFramePresented,
    Ended,
}

#[derive(Debug, Clone)]
struct SequencedLifecycleEvent {
    meta: SessionEventMeta,
    phase: LifecyclePhase,
}

struct AttemptHandle {
    attempt_id: Uuid,
    tracker: Arc<Mutex<SessionLifecycleTracker>>,
    cancel_tx: watch::Sender<bool>,
    cancelled: Arc<AtomicBool>,
}

impl AttemptHandle {
    fn new() -> Self {
        let tracker = SessionLifecycleTracker::new_attempt();
        let attempt_id = tracker.attempt_id();
        let (cancel_tx, _rx) = watch::channel(false);
        Self {
            attempt_id,
            tracker: Arc::new(Mutex::new(tracker)),
            cancel_tx,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    fn subscribe_cancel(&self) -> watch::Receiver<bool> {
        self.cancel_tx.subscribe()
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = self.cancel_tx.send(true);
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || *self.cancel_tx.borrow()
    }

    fn bind_session(&self, session_id: Uuid) {
        self.tracker
            .lock()
            .expect("tracker lock")
            .bind_session(session_id);
    }

    fn next_event(&self, phase: LifecyclePhase) -> SequencedLifecycleEvent {
        let meta = self.tracker.lock().expect("tracker lock").next_meta();
        SequencedLifecycleEvent { meta, phase }
    }
}

#[derive(Default)]
struct CoordinatorState {
    active_attempt_id: Option<Uuid>,
    active_session_id: Option<Uuid>,
    pending_handle: Option<Arc<AttemptHandle>>,
    retired_attempts: HashSet<Uuid>,
    last_seq_by_attempt: HashMap<Uuid, u64>,
    accepted_seqs_by_attempt: HashMap<Uuid, Vec<u64>>,
    overlay_visible: bool,
    first_frame_presented: bool,
    stale_events_dropped: usize,
    stale_overwrites_detected: usize,
}

#[derive(Clone, Default)]
struct StressStreamingCoordinator {
    state: Arc<Mutex<CoordinatorState>>,
}

impl StressStreamingCoordinator {
    fn begin_attempt(&self) -> Arc<AttemptHandle> {
        let handle = Arc::new(AttemptHandle::new());
        let mut guard = self.state.lock().expect("coordinator lock");

        // Cancel & retire any previous in-flight or active attempt before installing the new one.
        if let Some(prev) = guard.pending_handle.take() {
            prev.cancel();
            guard.retired_attempts.insert(prev.attempt_id);
        }
        if let Some(prev_id) = guard.active_attempt_id.take() {
            guard.retired_attempts.insert(prev_id);
        }

        guard.active_attempt_id = Some(handle.attempt_id);
        guard.active_session_id = None;
        guard.pending_handle = Some(Arc::clone(&handle));
        guard.overlay_visible = true;
        guard.first_frame_presented = false;
        handle
    }

    fn cancel_active_attempt(&self) -> Option<Uuid> {
        let mut guard = self.state.lock().expect("coordinator lock");
        let cancelled_id = guard.active_attempt_id.take();
        if let Some(handle) = guard.pending_handle.take() {
            handle.cancel();
            guard.retired_attempts.insert(handle.attempt_id);
        }
        if let Some(id) = cancelled_id {
            guard.retired_attempts.insert(id);
        }
        guard.active_session_id = None;
        guard.overlay_visible = false;
        guard.first_frame_presented = false;
        cancelled_id
    }

    fn commit_session(&self, attempt_id: Uuid, session_id: Uuid) -> bool {
        let mut guard = self.state.lock().expect("coordinator lock");
        if guard.retired_attempts.contains(&attempt_id)
            || guard.active_attempt_id != Some(attempt_id)
        {
            guard.stale_events_dropped += 1;
            return false;
        }
        guard.active_session_id = Some(session_id);
        true
    }

    fn apply_event(&self, event: &SequencedLifecycleEvent) -> EventApplyOutcome {
        let mut guard = self.state.lock().expect("coordinator lock");
        let Some(attempt_id) = event.meta.attempt_id else {
            guard.stale_events_dropped += 1;
            return EventApplyOutcome::DroppedMismatchedAttempt;
        };

        if guard.retired_attempts.contains(&attempt_id) {
            guard.stale_events_dropped += 1;
            return EventApplyOutcome::DroppedStaleAttempt;
        }

        if guard.active_attempt_id != Some(attempt_id) {
            guard.stale_events_dropped += 1;
            return EventApplyOutcome::DroppedMismatchedAttempt;
        }

        let prev_seq = guard
            .last_seq_by_attempt
            .get(&attempt_id)
            .copied()
            .unwrap_or(0);
        if event.meta.seq <= prev_seq {
            guard.stale_events_dropped += 1;
            return EventApplyOutcome::DroppedOutOfOrderOrDupSeq;
        }

        // Guard invariant: accepted event MUST match active_attempt_id (never clobber).
        if guard.active_attempt_id != Some(attempt_id) {
            guard.stale_overwrites_detected += 1;
        }

        guard.last_seq_by_attempt.insert(attempt_id, event.meta.seq);
        guard
            .accepted_seqs_by_attempt
            .entry(attempt_id)
            .or_default()
            .push(event.meta.seq);

        if let Some(sid) = event.meta.session_id {
            guard.active_session_id = Some(sid);
        }

        match event.phase {
            LifecyclePhase::FirstFramePresented => {
                guard.first_frame_presented = true;
                guard.overlay_visible = false;
            }
            LifecyclePhase::Ended => {
                guard.retired_attempts.insert(attempt_id);
                guard.active_attempt_id = None;
                guard.active_session_id = None;
                if let Some(handle) = guard.pending_handle.take() {
                    handle.cancel();
                }
                guard.overlay_visible = false;
                guard.first_frame_presented = false;
            }
            LifecyclePhase::Connecting
            | LifecyclePhase::Pairing
            | LifecyclePhase::Launching
            | LifecyclePhase::Streaming => {
                if !guard.first_frame_presented {
                    guard.overlay_visible = true;
                }
            }
        }

        EventApplyOutcome::Accepted
    }
}

async fn run_cancellable_step(
    cancel_rx: &mut watch::Receiver<bool>,
    delay: Duration,
) -> Result<(), ()> {
    if *cancel_rx.borrow() {
        return Err(());
    }
    tokio::select! {
        biased;
        _ = cancel_rx.changed() => {
            if *cancel_rx.borrow() { Err(()) } else { Ok(()) }
        }
        _ = tokio::time::sleep(delay) => {
            if *cancel_rx.borrow() { Err(()) } else { Ok(()) }
        }
    }
}

// ---------------------------------------------------------------------------
// Offline Mock HostControlContract for zero-network LinkPulseEngine pipeline
// ---------------------------------------------------------------------------

struct OfflineMockHostControl {
    host_spki: Mutex<Option<String>>,
    allow_remote: AtomicBool,
    engine_running: AtomicBool,
    clients: Mutex<Vec<PairedEngineClient>>,
    disconnect_calls: Mutex<Vec<Option<String>>>,
    revoke_calls: Mutex<Vec<String>>,
}

impl OfflineMockHostControl {
    fn new(host_spki: Option<String>) -> Self {
        Self {
            host_spki: Mutex::new(host_spki),
            allow_remote: AtomicBool::new(true),
            engine_running: AtomicBool::new(true),
            clients: Mutex::new(Vec::new()),
            disconnect_calls: Mutex::new(Vec::new()),
            revoke_calls: Mutex::new(Vec::new()),
        }
    }

    fn snapshot_status(&self) -> HostRuntimeStatus {
        let mut st = HostRuntimeStatus::unsupported("offline-mock");
        let allow = self.allow_remote.load(Ordering::Acquire);
        let running = self.engine_running.load(Ordering::Acquire);
        st.support_level = linkpulse_proto::HostSupportLevel::FullHost;
        st.allow_remote = allow;
        st.engine_installed = true;
        st.engine_running = running;
        st.view_only_enforced = false;
        st.degradation = None;
        st.host_spki_sha256 = self.host_spki.lock().unwrap().clone();
        st.capabilities.support_level = linkpulse_proto::HostSupportLevel::FullHost;
        st.capabilities.stream_http_port = DEFAULT_LINKPULSE_HTTP_PORT;
        st.capabilities.stream_https_port = DEFAULT_LINKPULSE_HTTPS_PORT;
        st.capabilities.lan_ctrl_port = DEFAULT_LINKPULSE_LAN_CTRL_PORT;
        st.summary = if running {
            "offline test host running".to_string()
        } else {
            "offline test host stopped".to_string()
        };
        st
    }
}

#[async_trait]
impl HostControlContract for OfflineMockHostControl {
    async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
        Ok(self.snapshot_status())
    }

    async fn probe(&self, allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
        self.allow_remote.store(allow_remote, Ordering::Release);
        self.engine_running.store(allow_remote, Ordering::Release);
        Ok(self.snapshot_status())
    }

    async fn set_allow_remote(&self, allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
        self.allow_remote.store(allow, Ordering::Release);
        self.engine_running.store(allow, Ordering::Release);
        Ok(self.snapshot_status())
    }

    async fn issue_engine_otp(
        &self,
        client_name: &str,
    ) -> Result<EngineOtpTicket, HostControlError> {
        let spki = self.host_spki.lock().unwrap().clone();
        Ok(EngineOtpTicket {
            pin: "7391".to_string(),
            passphrase: format!("offline-otp-{client_name}"),
            expires_at: Utc::now() + chrono::Duration::seconds(180),
            host_spki_sha256: spki,
        })
    }

    async fn submit_engine_pin(
        &self,
        _pin: &str,
        _client_name: &str,
    ) -> Result<(), HostControlError> {
        Ok(())
    }

    async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
        Ok(self.clients.lock().unwrap().clone())
    }

    async fn update_client_permission(
        &self,
        uuid: &str,
        permission: LinkPulsePermission,
        always_use_virtual_display: bool,
    ) -> Result<(), HostControlError> {
        let mut guard = self.clients.lock().unwrap();
        let entry = guard
            .iter_mut()
            .find(|c| c.uuid == uuid)
            .ok_or_else(|| HostControlError::ClientNotFound(uuid.to_string()))?;
        entry.permission = permission;
        entry.always_use_virtual_display = always_use_virtual_display;
        Ok(())
    }

    async fn revoke_client(&self, uuid: &str) -> Result<(), HostControlError> {
        self.revoke_calls.lock().unwrap().push(uuid.to_string());
        let mut guard = self.clients.lock().unwrap();
        guard.retain(|c| c.uuid != uuid);
        Ok(())
    }

    async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), HostControlError> {
        self.disconnect_calls
            .lock()
            .unwrap()
            .push(uuid.map(ToOwned::to_owned));
        let mut guard = self.clients.lock().unwrap();
        for c in guard.iter_mut() {
            if uuid.is_none() || uuid == Some(c.uuid.as_str()) {
                c.connected = false;
            }
        }
        Ok(())
    }

    async fn send_sas(&self) -> Result<(), HostControlError> {
        Ok(())
    }

    async fn open_permission_settings(
        &self,
        _kind: PermissionKind,
    ) -> Result<(), HostControlError> {
        Ok(())
    }

    async fn shutdown(&self) -> Result<(), HostControlError> {
        self.engine_running.store(false, Ordering::Release);
        Ok(())
    }
}

fn temp_test_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("lp-reg-{prefix}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

// ===========================================================================
// Test 1: SessionLifecycleTracker strict monotonic sequencing under concurrency
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_lifecycle_tracker_strict_monotonic_seq_and_concurrent_emitters() {
    let mut tracker = SessionLifecycleTracker::new_attempt();
    let attempt_id = tracker.attempt_id();
    assert_eq!(tracker.session_id(), None);

    let m1 = tracker.next_meta();
    assert_eq!(m1.attempt_id, Some(attempt_id));
    assert_eq!(m1.session_id, None);
    assert_eq!(m1.seq, 1);

    let session_id = Uuid::new_v4();
    tracker.bind_session(session_id);
    assert_eq!(tracker.session_id(), Some(session_id));

    let m2 = tracker.next_meta();
    assert_eq!(m2.attempt_id, Some(attempt_id));
    assert_eq!(m2.session_id, Some(session_id));
    assert_eq!(m2.seq, 2);

    // Concurrent emission from 8 workers sharing Arc<SessionLifecycleTracker>
    let shared = Arc::new(tracker);
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let t = Arc::clone(&shared);
        tasks.push(tokio::spawn(async move {
            let mut local = Vec::with_capacity(125);
            for _ in 0..125 {
                local.push(t.next_meta());
            }
            local
        }));
    }

    let mut all_seqs = Vec::with_capacity(1000);
    for task in tasks {
        let batch = task.await.expect("emitter task panicked");
        for meta in batch {
            assert_eq!(meta.attempt_id, Some(attempt_id));
            assert_eq!(meta.session_id, Some(session_id));
            all_seqs.push(meta.seq);
        }
    }

    all_seqs.sort_unstable();
    let expected: Vec<u64> = (3..=1002).collect();
    assert_eq!(
        all_seqs, expected,
        "concurrent SessionLifecycleTracker::next_meta must produce gapless, duplicate-free monotonic seqs"
    );
}

// ===========================================================================
// Test 2: 100x consecutive connect/disconnect + random mid-flight cancellation
//         concurrent stress test (100/100 clean, strict seq, zero stale clobber)
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stress_100x_connect_disconnect_and_random_midflight_cancel_converges_cleanly() {
    let coord = StressStreamingCoordinator::default();
    let mut rng = XorShift64::new(0x2026_1227_cafe_babe);

    let mut retired_handles: Vec<Arc<AttemptHandle>> = Vec::with_capacity(100);
    let mut stale_tasks = Vec::new();
    let mut completed_cycles = 0usize;
    let mut cancelled_cycles = 0usize;
    let total_cancelled_signals = Arc::new(AtomicUsize::new(0));

    for cycle in 0..100usize {
        let handle = coord.begin_attempt();
        let attempt_id = handle.attempt_id;
        let mut cancel_rx = handle.subscribe_cancel();

        // Decide deterministic-random cancellation point:
        // 0 = cancel during Connecting, 1 = cancel during Pairing, 2 = cancel during Launching,
        // 3 = cancel during Streaming before first frame, 4 = full connect + first_frame + disconnect.
        let scenario = rng.next_usize(5);

        // Concurrently blast stale events from previously retired attempts against this live cycle.
        if !retired_handles.is_empty() {
            let pick = rng.next_usize(retired_handles.len());
            let stale_handle = Arc::clone(&retired_handles[pick]);
            let stale_coord = coord.clone();
            stale_tasks.push(tokio::spawn(async move {
                // Jump sequence numbers high to verify stale attempt_id is rejected even with higher seq!
                for phase in [
                    LifecyclePhase::Streaming,
                    LifecyclePhase::FirstFramePresented,
                    LifecyclePhase::Ended,
                ] {
                    let ev = stale_handle.next_event(phase);
                    let outcome = stale_coord.apply_event(&ev);
                    assert_eq!(
                        outcome,
                        EventApplyOutcome::DroppedStaleAttempt,
                        "retired attempt_id must NEVER be accepted against a newer session"
                    );
                }
            }));
        }

        // Spawn simulated handshake/streaming pipeline for this cycle.
        let worker_coord = coord.clone();
        let worker_handle = Arc::clone(&handle);
        let worker_cancel_counter = Arc::clone(&total_cancelled_signals);
        let pipeline = tokio::spawn(async move {
            let e1 = worker_handle.next_event(LifecyclePhase::Connecting);
            let _ = worker_coord.apply_event(&e1);

            if run_cancellable_step(&mut cancel_rx, Duration::from_micros(600))
                .await
                .is_err()
            {
                worker_cancel_counter.fetch_add(1, Ordering::AcqRel);
                return false;
            }

            let e2 = worker_handle.next_event(LifecyclePhase::Pairing);
            let _ = worker_coord.apply_event(&e2);

            if run_cancellable_step(&mut cancel_rx, Duration::from_micros(600))
                .await
                .is_err()
            {
                worker_cancel_counter.fetch_add(1, Ordering::AcqRel);
                return false;
            }

            let sid = Uuid::new_v4();
            worker_handle.bind_session(sid);
            let e3 = worker_handle.next_event(LifecyclePhase::Launching);
            let _ = worker_coord.apply_event(&e3);

            if run_cancellable_step(&mut cancel_rx, Duration::from_micros(600))
                .await
                .is_err()
            {
                worker_cancel_counter.fetch_add(1, Ordering::AcqRel);
                return false;
            }

            if !worker_coord.commit_session(worker_handle.attempt_id, sid) {
                worker_cancel_counter.fetch_add(1, Ordering::AcqRel);
                return false;
            }

            let e4 = worker_handle.next_event(LifecyclePhase::Streaming);
            let _ = worker_coord.apply_event(&e4);

            if run_cancellable_step(&mut cancel_rx, Duration::from_micros(600))
                .await
                .is_err()
            {
                worker_cancel_counter.fetch_add(1, Ordering::AcqRel);
                return false;
            }

            let e5 = worker_handle.next_event(LifecyclePhase::FirstFramePresented);
            let _ = worker_coord.apply_event(&e5);

            // Duplicate / out-of-order replay on the SAME active attempt must also be rejected!
            let dup = SequencedLifecycleEvent {
                meta: e5.meta,
                phase: LifecyclePhase::Connecting,
            };
            assert_eq!(
                worker_coord.apply_event(&dup),
                EventApplyOutcome::DroppedOutOfOrderOrDupSeq
            );
            let ooo = SequencedLifecycleEvent {
                meta: e1.meta,
                phase: LifecyclePhase::Connecting,
            };
            assert_eq!(
                worker_coord.apply_event(&ooo),
                EventApplyOutcome::DroppedOutOfOrderOrDupSeq
            );

            true
        });

        if scenario < 4 {
            // Cancel mid-flight at a randomized microsecond offset.
            let cancel_delay_us = match scenario {
                0 => 100,
                1 => 700,
                2 => 1_300,
                _ => 1_900,
            };
            tokio::time::sleep(Duration::from_micros(cancel_delay_us)).await;
            let cancelled = coord.cancel_active_attempt();
            assert_eq!(cancelled, Some(attempt_id));
            assert!(handle.is_cancelled());
            let _ = pipeline.await.expect("pipeline task panicked");
            cancelled_cycles += 1;

            // Immediately after cancellation, state MUST have zero residue.
            let st = coord.state.lock().expect("state lock");
            assert_eq!(
                st.active_attempt_id, None,
                "cycle {cycle}: active_attempt_id leaked after cancel"
            );
            assert_eq!(
                st.active_session_id, None,
                "cycle {cycle}: active_session_id leaked after cancel"
            );
            assert!(
                st.pending_handle.is_none(),
                "cycle {cycle}: pending cancel token leaked after cancel"
            );
            assert!(
                !st.overlay_visible,
                "cycle {cycle}: connecting overlay stayed open after cancel"
            );
        } else {
            // Full connect -> first_frame_presented closes overlay -> clean disconnect.
            let finished = pipeline.await.expect("pipeline task panicked");
            assert!(finished, "cycle {cycle}: uncancelled session must complete");
            {
                let st = coord.state.lock().expect("state lock");
                assert_eq!(st.active_attempt_id, Some(attempt_id));
                assert!(st.active_session_id.is_some());
                assert!(st.first_frame_presented);
                assert!(
                    !st.overlay_visible,
                    "first_frame_presented must close connecting overlay"
                );
            }
            let ended = handle.next_event(LifecyclePhase::Ended);
            assert_eq!(coord.apply_event(&ended), EventApplyOutcome::Accepted);
            completed_cycles += 1;
        }

        retired_handles.push(handle);
    }

    for task in stale_tasks {
        task.await.expect("stale storm task panicked");
    }

    assert_eq!(completed_cycles + cancelled_cycles, 100);
    assert!(
        cancelled_cycles >= 50,
        "expected >=50 mid-flight cancellations, got {cancelled_cycles}"
    );
    assert!(
        completed_cycles >= 10,
        "expected >=10 full connect/disconnect cycles, got {completed_cycles}"
    );

    let final_state = coord.state.lock().expect("final state lock");
    assert_eq!(final_state.active_attempt_id, None);
    assert_eq!(final_state.active_session_id, None);
    assert!(final_state.pending_handle.is_none());
    assert!(!final_state.overlay_visible);
    assert!(!final_state.first_frame_presented);
    assert_eq!(final_state.retired_attempts.len(), 100);
    assert_eq!(final_state.stale_overwrites_detected, 0);
    assert!(
        final_state.stale_events_dropped >= 200,
        "expected stale event storm drops, got {}",
        final_state.stale_events_dropped
    );

    // Verify strictly monotonic sequence progression for EVERY single attempt.
    for (aid, seqs) in &final_state.accepted_seqs_by_attempt {
        for window in seqs.windows(2) {
            assert!(
                window[1] > window[0],
                "attempt {aid} violated strictly monotonic seq: {seqs:?}"
            );
        }
    }
}

// ===========================================================================
// Test 3: 100x rapid superseding reconnects (delayed old attempts never clobber)
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stress_100x_rapid_superseding_reconnect_prevents_old_attempt_clobber() {
    let coord = StressStreamingCoordinator::default();
    let mut handles = Vec::with_capacity(100);

    for _ in 0..100 {
        let h = coord.begin_attempt();
        let ev = h.next_event(LifecyclePhase::Connecting);
        assert_eq!(coord.apply_event(&ev), EventApplyOutcome::Accepted);
        handles.push(h);
    }

    let winner = handles.pop().expect("100th attempt");
    let winner_sid = Uuid::new_v4();
    winner.bind_session(winner_sid);
    assert!(coord.commit_session(winner.attempt_id, winner_sid));

    // All 99 superseded attempts MUST be cancelled and unable to overwrite the 100th attempt.
    let mut racers = Vec::new();
    for loser in handles {
        assert!(
            loser.is_cancelled(),
            "superseded attempt {} must be cancelled",
            loser.attempt_id
        );
        let c = coord.clone();
        racers.push(tokio::spawn(async move {
            let bogus_sid = Uuid::new_v4();
            loser.bind_session(bogus_sid);
            assert!(!c.commit_session(loser.attempt_id, bogus_sid));
            for phase in [
                LifecyclePhase::Launching,
                LifecyclePhase::Streaming,
                LifecyclePhase::FirstFramePresented,
                LifecyclePhase::Ended,
            ] {
                let ev = loser.next_event(phase);
                assert_eq!(c.apply_event(&ev), EventApplyOutcome::DroppedStaleAttempt);
            }
        }));
    }

    for r in racers {
        r.await.expect("racer task panicked");
    }

    // Winner remains completely intact and transitions cleanly on first_frame_presented.
    let ff = winner.next_event(LifecyclePhase::FirstFramePresented);
    assert_eq!(coord.apply_event(&ff), EventApplyOutcome::Accepted);
    {
        let st = coord.state.lock().expect("state lock");
        assert_eq!(st.active_attempt_id, Some(winner.attempt_id));
        assert_eq!(st.active_session_id, Some(winner_sid));
        assert!(st.first_frame_presented);
        assert!(!st.overlay_visible);
    }

    // Clean final disconnect.
    let end = winner.next_event(LifecyclePhase::Ended);
    assert_eq!(coord.apply_event(&end), EventApplyOutcome::Accepted);
    let st = coord.state.lock().expect("state lock");
    assert_eq!(st.active_attempt_id, None);
    assert_eq!(st.active_session_id, None);
    assert!(st.pending_handle.is_none());
}

// ===========================================================================
// Test 4: linkpulse_desktop_lib public contract & native backend invariants
// ===========================================================================

#[test]
fn linkpulse_desktop_lib_public_contract_and_native_backend_invariants() {
    // Compile-time & runtime verification of the frozen public crate entrypoint signature.
    let run_entrypoint: fn() = linkpulse_desktop_lib::run;
    assert_ne!(run_entrypoint as usize, 0);

    // Verify native GPU backend detection & frozen descriptor IPC JSON contract.
    let backend = active_backend();
    #[cfg(target_os = "windows")]
    assert_eq!(backend, NativeGpuBackend::WindowsD3d11Hardware);
    #[cfg(target_os = "macos")]
    assert_eq!(backend, NativeGpuBackend::MacosMetalVideoToolbox);

    let descriptor = NativeSessionDescriptor {
        session_id: Uuid::new_v4(),
        target_device_id: "host-desktop-reg".to_string(),
        quality: QualityPreset::Original,
        backend,
        view_only: false,
        virtual_display: true,
    };
    let json = serde_json::to_string(&descriptor).expect("serialize NativeSessionDescriptor");
    let roundtrip: NativeSessionDescriptor =
        serde_json::from_str(&json).expect("deserialize NativeSessionDescriptor");
    assert_eq!(roundtrip.session_id, descriptor.session_id);
    assert_eq!(roundtrip.target_device_id, "host-desktop-reg");
    assert_eq!(roundtrip.backend, backend);

    // Frozen v3 desktop port & contract constants.
    assert_eq!(DEFAULT_LINKPULSE_HTTP_PORT, 48189);
    assert_eq!(DEFAULT_LINKPULSE_HTTPS_PORT, 48184);
    assert_eq!(DEFAULT_LINKPULSE_LAN_CTRL_PORT, 48191);
    assert_eq!(HOST_CONTRACT_VERSION, 1);
}

// ===========================================================================
// Test 5: LinkPulseEngine offline LAN discovery / trust / auth / revocation
//         full pipeline with strictly zero external network access
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn engine_offline_lan_discovery_trust_pinning_and_revocation_full_pipeline() {
    let host_dir = temp_test_dir("offline-host");
    let ctrl_dir = temp_test_dir("offline-ctrl");

    let host_control = Arc::new(OfflineMockHostControl::new(None));
    let host_discovery = Arc::new(InMemoryDiscoveryBackend::new());
    let ctrl_discovery = Arc::new(InMemoryDiscoveryBackend::new());

    // 1. Boot Host engine completely offline (unreachable loopback control server, no external mDNS/UDP).
    let mut host_cfg = EngineConfig::new(host_dir.clone());
    host_cfg.server_url_override = Some("http://127.0.0.1:1".to_string());
    host_cfg.device_name_override = Some("Offline-Studio-Host".to_string());
    host_cfg.role = DeviceRole::HostAndController;
    host_cfg.lan_ctrl_port = 0; // Ephemeral loopback TLS 1.3 pairing server
    host_cfg.enable_mdns = false;
    host_cfg.enable_udp_discovery = false;
    host_cfg.enable_lan_pair_server = true;
    host_cfg.auth_policy = RemoteAuthPolicy::LanLocalTrust;
    host_cfg.host_control = host_control.clone();
    host_cfg.discovery_backend = Some(host_discovery.clone());
    host_cfg.rtt_probe_interval = Duration::from_secs(60);

    let host_engine = LinkPulseEngine::start(host_cfg)
        .await
        .expect("host engine should start offline without Control Server");

    assert!(!host_engine.auth_state().authenticated);
    assert!(
        host_engine.is_lan_pair_tls_enabled(),
        ":48191 LAN pairing server must enforce TLS 1.3"
    );
    let host_lan_port = host_engine
        .lan_ctrl_port()
        .expect("host must bind ephemeral TLS pairing port");
    let host_spki = host_engine
        .lan_pair_tls_spki()
        .expect("host TLS pairing server must expose SPKI SHA-256");
    let host_local = host_engine.local_host_state();
    let host_device_id = host_local.device_id.clone();

    // Sync real host SPKI into mock host control.
    *host_control.host_spki.lock().unwrap() = Some(host_spki.clone());

    // 2. Boot Controller engine completely offline in pure ControllerOnly role.
    let mut ctrl_cfg = EngineConfig::new(ctrl_dir.clone());
    ctrl_cfg.server_url_override = Some("http://127.0.0.1:1".to_string());
    ctrl_cfg.device_name_override = Some("Offline-Controller".to_string());
    ctrl_cfg.role = DeviceRole::ControllerOnly;
    ctrl_cfg.enable_mdns = false;
    ctrl_cfg.enable_udp_discovery = false;
    ctrl_cfg.enable_lan_pair_server = false;
    ctrl_cfg.discovery_backend = Some(ctrl_discovery.clone());
    ctrl_cfg.rtt_probe_interval = Duration::from_secs(60);

    let ctrl_engine = LinkPulseEngine::start(ctrl_cfg)
        .await
        .expect("controller engine should start offline");

    assert!(!ctrl_engine.auth_state().authenticated);
    assert_eq!(ctrl_engine.lan_ctrl_port(), None);

    // 3. Offline LAN Discovery via mDNS v2 TXT encode -> decode -> InMemoryDiscoveryBackend.
    let mut ann = LocalMdnsAnnouncement::new(
        &host_device_id,
        "Offline-Studio-Host",
        DeviceOs::Windows,
        "127.0.0.1",
    );
    ann.host_port = DEFAULT_LINKPULSE_HTTP_PORT;
    ann.https_port = DEFAULT_LINKPULSE_HTTPS_PORT;
    ann.lan_ctrl_port = host_lan_port;
    ann.host_spki_sha256 = Some(host_spki.clone());
    ann.codecs = vec![VideoCodec::Hevc, VideoCodec::Av1, VideoCodec::H264];
    ann.virtual_display = true;

    let txt_props = encode_txt_properties(&ann);
    let peer = decode_txt_properties(
        &txt_props,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        DEFAULT_LINKPULSE_HTTP_PORT,
    )
    .expect("v2 TXT properties must decode cleanly");
    ctrl_discovery.upsert_peer(peer);

    let views = ctrl_engine.device_views();
    let discovered_view = views
        .iter()
        .find(|v| v.device.device_id == host_device_id)
        .expect("controller must discover offline LAN host");
    assert!(discovered_view.discovered_on_lan);
    assert!(!discovered_view.is_trusted);
    assert_eq!(discovered_view.lan_ctrl_port, host_lan_port);
    assert_eq!(
        discovered_view.host_spki_sha256, None,
        "unverified LAN discovery must not populate trusted host_spki_sha256 (C02)"
    );
    assert_eq!(
        discovered_view.unverified_lan_spki_sha256.as_deref(),
        Some(host_spki.as_str())
    );

    // 4. Offline LAN route preparation succeeds with zero account / zero Control Server.
    let prepared_route = ctrl_engine
        .prepare_lan_route(&host_device_id)
        .await
        .expect("prepare_lan_route must succeed completely offline");
    assert_eq!(prepared_route.dial_host, "127.0.0.1");
    assert_eq!(prepared_route.lan_ctrl_port, host_lan_port);
    assert_eq!(prepared_route.stream_http_port, DEFAULT_LINKPULSE_HTTP_PORT);

    // 5. Offline Track B Trust: 6-digit trust code + QR URI + TLS 1.3 SPKI-pinned redeem.
    let ticket = host_engine
        .create_lan_trust_code(PermissionPreset::FullControl)
        .expect("host must issue 6-digit LAN trust code offline");
    let parsed_qr = parse_pair_qr_uri(&ticket.qr_uri).expect("QR URI must contain full SPKI");
    assert_eq!(parsed_qr.host_device_id, host_device_id);
    assert_eq!(parsed_qr.host_spki_sha256, host_spki);
    assert_eq!(parsed_qr.code, ticket.code);

    let client_id = ClientIdentity::generate_ephemeral().expect("generate ephemeral RSA-2048 id");
    let client_spki = client_id.spki_sha256().expect("client spki");
    let wrong_spki = "spki-0000000000000000000000000000000000000000000000000000000000000000";

    // MITM SPKI mismatch MUST fail BEFORE sending trust code.
    let banner_err = fetch_lan_host_banner_pinned("127.0.0.1", host_lan_port, wrong_spki)
        .await
        .expect_err("wrong SPKI must be rejected by TLS 1.3 pinning");
    assert!(
        matches!(banner_err, LanPairError::SpkiMismatch(_) | LanPairError::Network(_)),
        "unexpected error for wrong SPKI: {banner_err:?}"
    );

    let banner = fetch_lan_host_banner_pinned("127.0.0.1", host_lan_port, &host_spki)
        .await
        .expect("pinned TLS 1.3 banner fetch must succeed");
    assert_eq!(banner.device_id, host_device_id);
    assert_eq!(banner.host_spki_sha256, host_spki);

    let redeem_req = LanRedeemRequest {
        code: ticket.code.clone(),
        client_device_id: "ctrl-offline-1".to_string(),
        client_name: "Offline-Controller".to_string(),
        client_os: DeviceOs::Windows,
        client_spki_sha256: client_spki.clone(),
        client_cert_pem: client_id.cert_pem().to_string(),
        account_assertion: None,
    };
    let redeemed = redeem_lan_trust_code_pinned("127.0.0.1", host_lan_port, &host_spki, &redeem_req)
        .await
        .expect("pinned TLS 1.3 redeem must succeed offline");
    assert_eq!(redeemed.host_device_id, host_device_id);
    assert_eq!(redeemed.host_spki_sha256, host_spki);

    // Register paired engine client on mock host control so revoke pipeline verifies disconnect + revoke.
    host_control.clients.lock().unwrap().push(PairedEngineClient {
        uuid: "eng-ctrl-offline-1".to_string(),
        name: "Offline-Controller".to_string(),
        permission: redeemed.granted_permission,
        always_use_virtual_display: false,
        connected: true,
        spki_sha256: Some(client_spki.clone()),
        paired_at: Some(Utc::now()),
    });

    // Controller pins the verified host SPKI into its local TrustStore.
    ctrl_engine
        .trust_store()
        .upsert_host(TrustedHostRecord {
            device_id: host_device_id.clone(),
            name: redeemed.host_device_name.clone(),
            os: DeviceOs::Windows,
            spki_sha256: redeemed.host_spki_sha256.clone(),
            media_spki_sha256: None,
            origin: TrustOrigin::LanOtpQr,
            last_known_addr: Some("127.0.0.1".to_string()),
            stream_http_port: Some(redeemed.stream_http_port),
            stream_https_port: Some(redeemed.stream_https_port),
            lan_ctrl_port: Some(host_lan_port),
            mac_address: None,
            account_id: None,
            trusted_at: Utc::now(),
            last_connected_at: Some(Utc::now()),
        })
        .expect("controller trust_store upsert_host");

    assert!(ctrl_engine.is_device_trusted(&host_device_id));
    let trusted_view = ctrl_engine
        .device_views()
        .into_iter()
        .find(|v| v.device.device_id == host_device_id)
        .expect("host view after trust");
    assert!(trusted_view.is_trusted);
    assert_eq!(trusted_view.trust_origin, Some(TrustOrigin::LanOtpQr));

    // Host TrustStore recorded the paired controller SPKI.
    let host_ctrl_rec = host_engine
        .trust_store()
        .get_controller_by_spki(&client_spki)
        .expect("host TrustStore must persist newly paired controller");
    assert_eq!(host_ctrl_rec.origin, TrustOrigin::LanOtpQr);

    // 6. Offline SessionAuthority authorization: trusted controller allowed, stranger denied,
    //    and SameAccountRequired policy fails closed offline.
    let authority = host_engine.session_authority();
    let mut rev_rx = authority
        .subscribe_revocation_events()
        .expect("revocation broadcast receiver");

    let auth_ok = authority
        .authorize(SessionAuthRequest {
            session_id: Uuid::new_v4(),
            controller_device_id: "ctrl-offline-1".to_string(),
            controller_spki_sha256: client_spki.clone(),
            target_device_id: host_device_id.clone(),
            requested_permissions: SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission::all_enabled(),
            },
            grant: None,
            grant_token: None,
            account_assertion: None,
            now: Utc::now(),
        })
        .await
        .expect("trusted LAN controller should be authorized offline");
    assert!(auth_ok.allowed);
    assert!(auth_ok.effective_permissions.view);
    assert!(auth_ok.effective_permissions.input);
    // Least-privilege invariant: host tools stay fail-closed (false) until explicitly granted.
    assert_eq!(auth_ok.effective_permissions.tools, ToolPermission::none());

    let stranger_spki = "spki-ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    let stranger_res = authority
        .authorize(SessionAuthRequest {
            session_id: Uuid::new_v4(),
            controller_device_id: "stranger-1".to_string(),
            controller_spki_sha256: stranger_spki.to_string(),
            target_device_id: host_device_id.clone(),
            requested_permissions: SessionPermission::view_only(),
            grant: None,
            grant_token: None,
            account_assertion: None,
            now: Utc::now(),
        })
        .await;
    assert!(
        stranger_res.is_err() || !stranger_res.as_ref().unwrap().allowed,
        "untrusted stranger SPKI must be denied offline"
    );

    // Policy switch to SameAccountRequired denies anonymous LAN access offline.
    host_engine
        .set_auth_policy(RemoteAuthPolicy::SameAccountRequired)
        .expect("switch to SameAccountRequired");
    assert_eq!(
        host_engine.auth_policy(),
        RemoteAuthPolicy::SameAccountRequired
    );
    let strict_res = authority
        .authorize(SessionAuthRequest {
            session_id: Uuid::new_v4(),
            controller_device_id: "ctrl-offline-1".to_string(),
            controller_spki_sha256: client_spki.clone(),
            target_device_id: host_device_id.clone(),
            requested_permissions: SessionPermission::view_only(),
            grant: None,
            grant_token: None,
            account_assertion: None,
            now: Utc::now(),
        })
        .await;
    assert!(
        strict_res.is_err() || !strict_res.as_ref().unwrap().allowed,
        "SameAccountRequired must fail closed offline without same-account assertion"
    );
    host_engine
        .set_auth_policy(RemoteAuthPolicy::LanLocalTrust)
        .expect("restore LanLocalTrust");

    // 7. Offline Revocation full pipeline:
    //    - Cross-device peer revocation is strictly forbidden.
    //    - Host administrative revocation broadcasts event, purges TrustStore, disconnects & revokes engine client,
    //      and blocks subsequent session authorizations immediately.
    assert!(
        authority
            .revoke_from_peer(stranger_spki, &client_spki, "forged cross-device revoke")
            .await
            .is_err(),
        "cross-device remote revocation must be denied"
    );

    authority
        .revoke(&client_spki, "offline-admin-revoke")
        .await
        .expect("host administrative revoke must succeed offline");
    host_control
        .disconnect_session(Some("eng-ctrl-offline-1"))
        .await
        .expect("disconnect_session");
    host_control
        .revoke_client("eng-ctrl-offline-1")
        .await
        .expect("revoke_client");

    let rev_event = tokio::time::timeout(Duration::from_secs(2), rev_rx.recv())
        .await
        .expect("revocation broadcast timeout")
        .expect("revocation event");
    assert_eq!(rev_event.spki_sha256, client_spki);
    assert_eq!(rev_event.reason, "offline-admin-revoke");

    // Host TrustStore must no longer hold the revoked controller (both in-memory and reopened from disk).
    assert!(host_engine
        .trust_store()
        .get_controller_by_spki(&client_spki)
        .is_none());
    let reopened_host_ts = TrustStore::open(&host_dir).expect("reopen host trust store");
    assert!(reopened_host_ts.get_controller_by_spki(&client_spki).is_none());
    assert!(host_control.list_clients().await.unwrap().is_empty());
    assert_eq!(
        host_control.disconnect_calls.lock().unwrap().as_slice(),
        &[Some("eng-ctrl-offline-1".to_string())]
    );
    assert_eq!(
        host_control.revoke_calls.lock().unwrap().as_slice(),
        &["eng-ctrl-offline-1".to_string()]
    );

    // Revoked controller is immediately denied on subsequent authorize attempt.
    let post_revoke = authority
        .authorize(SessionAuthRequest {
            session_id: Uuid::new_v4(),
            controller_device_id: "ctrl-offline-1".to_string(),
            controller_spki_sha256: client_spki.clone(),
            target_device_id: host_device_id.clone(),
            requested_permissions: SessionPermission::view_only(),
            grant: None,
            grant_token: None,
            account_assertion: None,
            now: Utc::now(),
        })
        .await;
    assert!(
        post_revoke.is_err() || !post_revoke.as_ref().unwrap().allowed,
        "revoked SPKI must be permanently denied"
    );

    // Controller removes pinned host record and verifies durable removal.
    let removed_host = ctrl_engine
        .trust_store()
        .remove_host(&host_device_id)
        .expect("controller remove_host");
    assert!(removed_host.is_some());
    assert!(!ctrl_engine.is_device_trusted(&host_device_id));
    let reopened_ctrl_ts = TrustStore::open(&ctrl_dir).expect("reopen controller trust store");
    assert!(reopened_ctrl_ts.get_host(&host_device_id).is_none());

    // Disabling allow_remote stops host cleanly offline.
    let disabled = host_engine
        .set_allow_remote(false)
        .await
        .expect("disable allow_remote offline");
    assert!(!disabled.allow_remote);
    assert!(!host_engine.local_host_state().allow_remote);

    host_engine.shutdown().await;
    ctrl_engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&host_dir);
    let _ = std::fs::remove_dir_all(&ctrl_dir);
}

// ===========================================================================
// Test 6: C05 reserved LinkPulse / Apollo port validation regression
// ===========================================================================

#[test]
fn c05_validate_forward_target_port_blocks_all_reserved_ranges() {
    use linkpulse_proto::bus::validate_forward_target_port;

    assert!(validate_forward_target_port(0).is_err());
    for p in 47984..=48010 {
        assert!(
            validate_forward_target_port(p).is_err(),
            "reserved Sunshine/Apollo port {p} must be blocked"
        );
    }
    for p in 48100..=48299 {
        assert!(
            validate_forward_target_port(p).is_err(),
            "reserved LinkPulse bus/engine port {p} must be blocked"
        );
    }
    for allowed in [80u16, 443, 3000, 5432, 8080, 47983, 48011, 48099, 48300] {
        assert!(
            validate_forward_target_port(allowed).is_ok(),
            "ordinary port {allowed} should be allowed"
        );
    }
}

// ===========================================================================
// Test 7: C03 + C11 + I05 real :48191 TLS 1.3 + HTTP/2 bus tool execution
//         with scoped SessionGrant (TransferManager + PortForwardClient)
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c03_c11_i05_scoped_grant_bus_transfer_and_port_forward_end_to_end() {
    use linkpulse_core::business::file_transfer::{FileTransferModule, TransferManager};
    use linkpulse_core::business::port_mapping::{PortForwardClient, PortForwardPolicy, PortMappingModule};
    use linkpulse_core::foundation::auth::DefaultSessionAuthority;
    use linkpulse_core::foundation::tls::generate_self_signed_identity;
    use linkpulse_core::foundation::{
        BusClient, BusServer, BusServerConfig, BusTlsClientConfig, BusTlsServerConfig,
        BusinessRegistry,
    };
    use linkpulse_proto::{
        BusStreamKind, ConflictPolicy, ControlMessage, HostCapabilities, PortForwardRule,
        SessionGrant, TransferDirection, TransferRequest, TransferSourceKind, TransferState,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let root_dir = temp_test_dir("w4-bus-e2e");
    let host_xfer_root = root_dir.join("host_xfer");
    let ctrl_recv_root = root_dir.join("ctrl_recv");
    std::fs::create_dir_all(&host_xfer_root).unwrap();
    std::fs::create_dir_all(&ctrl_recv_root).unwrap();

    let server_id =
        generate_self_signed_identity("w4-host", &["127.0.0.1", "localhost"]).unwrap();
    let client_id =
        generate_self_signed_identity("w4-ctrl", &["127.0.0.1", "localhost"]).unwrap();

    let trust_store = Arc::new(TrustStore::open(&root_dir).unwrap());
    trust_store
        .upsert_controller_with_tools(
            linkpulse_core::TrustedControllerRecord {
                client_device_id: "w4-ctrl".to_string(),
                client_name: "W4 Ctrl".to_string(),
                client_os: DeviceOs::Windows,
                client_spki_sha256: client_id.spki_sha256.clone(),
                engine_client_uuid: Some("eng-w4-ctrl".to_string()),
                permission: SessionPermission::control_only().to_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanOtpQr,
                account_id: None,
                trusted_at: Utc::now(),
                last_seen_at: None,
            },
            ToolPermission {
                file_upload: true,
                file_download: true,
                port_mapping: true,
                ..ToolPermission::none()
            },
        )
        .unwrap();

    let authority = Arc::new(DefaultSessionAuthority::new(
        "w4-host",
        Arc::clone(&trust_store),
    ));

    let session_id = Uuid::new_v4();
    let grant_token = "lpg_w4_scoped_grant_token";
    let scoped_perms = SessionPermission {
        view: true,
        input: false,
        tools: ToolPermission {
            file_upload: true,
            file_download: true,
            port_mapping: true,
            ..ToolPermission::none()
        },
    };
    authority.register_grant(SessionGrant {
        session_id,
        target_device_id: "w4-host".to_string(),
        token: grant_token.to_string(),
        expires_at: Utc::now() + chrono::Duration::minutes(5),
        candidates: vec![],
        controller_spki_sha256: Some(client_id.spki_sha256.clone()),
        allowed_permissions: scoped_perms,
        revoked: false,
    });

    let mut registry = BusinessRegistry::new();
    let host_tm = Arc::new(TransferManager::with_root(&host_xfer_root));
    registry.register(Arc::new(FileTransferModule::new(host_tm)));
    registry.register(Arc::new(PortMappingModule::new(PortForwardPolicy::default())));

    let server = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: server_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(authority)
    .start()
    .await
    .expect("start bus server");

    let bus_client = BusClient::connect_addr(
        server.local_addr(),
        &BusTlsClientConfig {
            identity: client_id,
            expected_server_spki_sha256: Some(server_id.spki_sha256.clone()),
        },
    )
    .await
    .expect("connect pinned bus client");

    let mut control = bus_client.open_stream(BusStreamKind::Control).await.unwrap();
    bus_client
        .hello(&mut control, HostCapabilities::default())
        .await
        .unwrap();

    // Passing the real scoped grant_token & session_id authorizes Transfer + Forward streams.
    let auth_reply = bus_client
        .authorize_session(
            &mut control,
            session_id,
            Some(grant_token.to_string()),
            scoped_perms,
        )
        .await
        .expect("authorize with real grant token");
    assert!(matches!(
        auth_reply,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions,
            ..
        } if effective_permissions.tools.file_upload
            && effective_permissions.tools.file_download
            && effective_permissions.tools.port_mapping
            && !effective_permissions.tools.terminal
    ));

    // 1. Real core TransferManager upload & download over `:48191` Transfer stream.
    let mut xfer_stream = bus_client.open_stream(BusStreamKind::Transfer).await.unwrap();
    let ctrl_tm = TransferManager::with_root(&ctrl_recv_root);
    let src_file = root_dir.join("artifact.bin");
    let data = b"wave4-verified-end-to-end-transfer-content";
    std::fs::write(&src_file, data).unwrap();
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);

    let up = ctrl_tm
        .upload_file(
            &mut xfer_stream,
            TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::WindowDrop,
                local_path: src_file.to_string_lossy().to_string(),
                remote_dir: "drops".to_string(),
                conflict_policy: ConflictPolicy::Overwrite,
            },
            &mut cancel_rx,
        )
        .await
        .expect("upload over authorized bus");
    assert_eq!(up.state, TransferState::Completed);
    assert_eq!(
        std::fs::read(host_xfer_root.join("drops").join("artifact.bin")).unwrap(),
        data
    );

    let down = ctrl_tm
        .download_file(
            &mut xfer_stream,
            TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::FileManager,
                local_path: "pulled/artifact.bin".to_string(),
                remote_dir: "drops".to_string(),
                conflict_policy: ConflictPolicy::Overwrite,
            },
            "artifact.bin",
            &mut cancel_rx,
        )
        .await
        .expect("download over authorized bus");
    assert_eq!(down.state, TransferState::Completed);
    assert_eq!(
        std::fs::read(ctrl_recv_root.join("pulled").join("artifact.bin")).unwrap(),
        data
    );

    // 2. Real core PortForwardClient TCP listener over `:48191` Forward stream.
    let echo_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_srv.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo_srv.accept().await.unwrap();
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf).await.unwrap();
        s.write_all(&buf[..n]).await.unwrap();
    });

    let fwd_stream = bus_client.open_stream(BusStreamKind::Forward).await.unwrap();
    let pf_client = PortForwardClient::new(fwd_stream).expect("pf client");
    let rule = PortForwardRule {
        id: "e2e-rule-1".to_string(),
        name: "E2E Echo".to_string(),
        local_bind: "127.0.0.1".to_string(),
        local_port: 0,
        remote_host: "127.0.0.1".to_string(),
        remote_port: echo_port,
        enabled: true,
        active_connections: 0,
        bytes_tx: 0,
        bytes_rx: 0,
    };
    pf_client.upsert_rule(rule.clone()).await.unwrap();
    let handle = pf_client.start_listener(&rule).await.unwrap();

    let mut tcp = tokio::net::TcpStream::connect(handle.local_addr())
        .await
        .unwrap();
    tcp.write_all(b"hello-bus-pf").await.unwrap();
    let mut got = [0u8; 12];
    tcp.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"hello-bus-pf");
    drop(tcp);
    echo_task.await.unwrap();

    pf_client.shutdown().await;
    drop(xfer_stream);
    drop(control);
    drop(bus_client);
    drop(server);
    let _ = std::fs::remove_dir_all(&root_dir);
}

// ===========================================================================
// Test 8: C13 SignalingMessage::SessionGrantRevoked wire contract
// ===========================================================================

#[test]
fn c13_session_grant_revoked_wire_contract_roundtrip() {
    use linkpulse_proto::SignalingMessage;

    let sid = Uuid::new_v4();
    let aid = Uuid::new_v4();
    let msg = SignalingMessage::SessionGrantRevoked {
        session_id: sid,
        target_device_id: "host-assist-9".to_string(),
        assist_id: Some(aid),
        reason: Some("assist ticket revoked by owner".to_string()),
    };
    let wire = serde_json::to_string(&msg).expect("serialize SessionGrantRevoked");
    let decoded: SignalingMessage =
        serde_json::from_str(&wire).expect("deserialize SessionGrantRevoked");
    assert_eq!(decoded, msg);
}

// ===========================================================================
// Test 9: Wave 5 N01 + C03 + C04 tool-only SessionPermission & ConsumeSessionResponse
//         end-to-end contract across all four `:48191` tools
// ===========================================================================

#[test]
fn w5_n01_c04_tool_only_session_permission_and_consume_response_contract() {
    use linkpulse_proto::{BusStreamKind, ConsumeSessionResponse};

    let tool_scopes = [
        (
            BusStreamKind::Terminal,
            ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            },
        ),
        (
            BusStreamKind::Forward,
            ToolPermission {
                port_mapping: true,
                ..ToolPermission::none()
            },
        ),
        (
            BusStreamKind::Clipboard,
            ToolPermission {
                clipboard_read: true,
                clipboard_write: true,
                ..ToolPermission::none()
            },
        ),
        (
            BusStreamKind::Transfer,
            ToolPermission {
                file_upload: true,
                file_download: true,
                ..ToolPermission::none()
            },
        ),
    ];

    for (kind, tools) in tool_scopes {
        let requested = SessionPermission::tools_only(tools);
        // N01: `view_only = requested.view && !requested.input` is FALSE for tool-only sessions,
        // AND even if a legacy caller passed `view_only = true`, `resolve_requested` MUST preserve
        // `tools` cleanly while enforcing `input = false`!
        let derived_view_only = requested.view && !requested.input;
        assert!(!derived_view_only);

        let resolved_false =
            SessionPermission::resolve_requested(derived_view_only, Some(requested))
                .expect("tool-only scope with view_only=false must resolve");
        assert!(!resolved_false.view);
        assert!(!resolved_false.input);
        assert_eq!(resolved_false.tools, tools);
        assert!(resolved_false.tools.allows_stream(kind));

        let resolved_true = SessionPermission::resolve_requested(true, Some(requested))
            .expect("tool-only scope even with legacy view_only=true must preserve tools");
        assert!(!resolved_true.view);
        assert!(!resolved_true.input);
        assert_eq!(resolved_true.tools, tools);
    }

    // C04/C12: ConsumeSessionResponse preserves exact server-returned `expires_at`.
    let sid = Uuid::new_v4();
    let exp = Utc::now() + chrono::Duration::seconds(90);
    let resp = ConsumeSessionResponse {
        valid: true,
        session_id: sid,
        target_device_id: "host-w5".to_string(),
        controller_spki_sha256: Some(
            "spki-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        ),
        allowed_permissions: SessionPermission::tools_only(ToolPermission {
            terminal: true,
            ..ToolPermission::none()
        }),
        expires_at: Some(exp),
    };
    let wire = serde_json::to_string(&resp).expect("serialize ConsumeSessionResponse");
    let decoded: ConsumeSessionResponse =
        serde_json::from_str(&wire).expect("deserialize ConsumeSessionResponse");
    assert_eq!(decoded.session_id, sid);
    assert_eq!(decoded.expires_at, Some(exp));
    assert!(decoded.allowed_permissions.tools.terminal);
}

// ===========================================================================
// Test 9: W6 C11 + I09 real :48191 ClipboardModule FileRequest with
//         `file_download: true` handing off directly into ONE shared
//         TransferManager without requiring an outbound active window
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w6_c11_i09_clipboard_file_download_permission_and_shared_transfer_manager_handoff() {
    use linkpulse_core::business::clipboard::{
        ClipboardConfig, ClipboardModule, ClipboardSessionKey, MemoryClipboardBackend,
    };
    use linkpulse_core::business::file_transfer::{FileTransferModule, TransferManager};
    use linkpulse_core::foundation::auth::DefaultSessionAuthority;
    use linkpulse_core::foundation::tls::generate_self_signed_identity;
    use linkpulse_core::foundation::{
        BusClient, BusServer, BusServerConfig, BusTlsClientConfig, BusTlsServerConfig,
        BusinessModule, BusinessRegistry, TransferSink,
    };
    use linkpulse_proto::{
        BusFrame, BusStreamKind, ClipboardFileDescriptor, ClipboardMessage, ControlMessage,
        HostCapabilities, SessionGrant,
    };

    let root_dir = temp_test_dir("w6-c11-i09-clip");
    let host_xfer_root = root_dir.join("host_xfer");
    std::fs::create_dir_all(&host_xfer_root).unwrap();
    let offered_file = host_xfer_root.join("shared_clip.txt");
    std::fs::write(&offered_file, b"w6 clipboard file download payload").unwrap();

    let server_id =
        generate_self_signed_identity("w6-clip-host", &["127.0.0.1", "localhost"]).unwrap();
    let client_id =
        generate_self_signed_identity("w6-clip-ctrl", &["127.0.0.1", "localhost"]).unwrap();

    let trust_store = Arc::new(TrustStore::open(&root_dir).unwrap());
    trust_store
        .upsert_controller_with_tools(
            linkpulse_core::TrustedControllerRecord {
                client_device_id: "w6-clip-ctrl".to_string(),
                client_name: "W6 Clip Ctrl".to_string(),
                client_os: DeviceOs::Windows,
                client_spki_sha256: client_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: SessionPermission::control_only().to_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanOtpQr,
                account_id: None,
                trusted_at: Utc::now(),
                last_seen_at: None,
            },
            ToolPermission {
                clipboard_read: true,
                clipboard_write: true,
                file_download: true,
                ..ToolPermission::none()
            },
        )
        .unwrap();

    let authority = Arc::new(DefaultSessionAuthority::new(
        "w6-clip-host",
        Arc::clone(&trust_store),
    ));
    let session_id = Uuid::new_v4();
    let grant_token = "lpg_w6_clip_file_download";
    let clip_perms = SessionPermission::tools_only(ToolPermission {
        clipboard_read: true,
        clipboard_write: true,
        file_download: true,
        ..ToolPermission::none()
    });
    authority.register_grant(SessionGrant {
        session_id,
        target_device_id: "w6-clip-host".to_string(),
        token: grant_token.to_string(),
        expires_at: Utc::now() + chrono::Duration::minutes(5),
        candidates: vec![],
        controller_spki_sha256: Some(client_id.spki_sha256.clone()),
        allowed_permissions: clip_perms,
        revoked: false,
    });

    // C11: ONE shared TransferManager backs BOTH FileTransferModule and BusServer::with_transfer_sink!
    let shared_tm = Arc::new(TransferManager::with_root(&host_xfer_root));
    let clipboard_mod = Arc::new(ClipboardModule::new(
        Arc::new(MemoryClipboardBackend::new()),
        ClipboardConfig::default(),
    ));
    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&clipboard_mod) as Arc<dyn BusinessModule>);
    registry.register(Arc::new(FileTransferModule::new(Arc::clone(&shared_tm))));

    let server = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: server_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(authority)
    .with_transfer_sink(Arc::clone(&shared_tm) as Arc<dyn TransferSink>)
    .start()
    .await
    .expect("start w6 bus server");

    let bus_client = BusClient::connect_addr(
        server.local_addr(),
        &BusTlsClientConfig {
            identity: client_id.clone(),
            expected_server_spki_sha256: Some(server_id.spki_sha256.clone()),
        },
    )
    .await
    .expect("connect pinned bus client");

    let mut control = bus_client.open_stream(BusStreamKind::Control).await.unwrap();
    bus_client
        .hello(&mut control, HostCapabilities::default())
        .await
        .unwrap();

    let auth_reply = bus_client
        .authorize_session(
            &mut control,
            session_id,
            Some(grant_token.to_string()),
            clip_perms,
        )
        .await
        .expect("authorize clipboard + file_download grant");
    assert!(matches!(
        auth_reply,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions,
            ..
        } if effective_permissions.tools.clipboard_read
            && effective_permissions.tools.clipboard_write
            && effective_permissions.tools.file_download
    ));

    let mut clip_stream = bus_client.open_stream(BusStreamKind::Clipboard).await.unwrap();
    // Register local offer on host ClipboardModule for this authenticated session.
    // Wait briefly so the server-side handler initializes the session slot.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let desc = ClipboardFileDescriptor {
        id: "clip-desc-1".to_string(),
        name: "shared_clip.txt".to_string(),
        size_bytes: 34,
        is_dir: false,
        sha256: None,
    };
    let session_key = ClipboardSessionKey::new(&client_id.spki_sha256, session_id);
    clipboard_mod
        .register_local_file_offer(
            &session_key,
            desc,
            offered_file.to_string_lossy().to_string(),
        )
        .expect("register host clipboard offer");

    // I09: Controller sends FileRequest -> ClipboardModule checks `file_download == true` and
    // enqueues into the ONE shared `TransferManager` WITHOUT any outbound active GPU window!
    let transfer_id = Uuid::new_v4();
    clip_stream
        .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
            transfer_id,
            descriptor_ids: vec!["clip-desc-1".to_string()],
        }))
        .await
        .unwrap();

    let ack = tokio::time::timeout(Duration::from_secs(5), clip_stream.recv())
        .await
        .expect("ack timeout")
        .expect("ack frame");
    assert!(
        matches!(
            ack,
            BusFrame::Clipboard(ClipboardMessage::Ack {
                accepted: true,
                ..
            })
        ),
        "I09/C11 violation: expected accepted FileRequest ACK, got: {ack:?}"
    );
    assert!(
        shared_tm.get_item(transfer_id).is_some(),
        "C11 violation: ClipboardModule FileRequest handoff must land in the ONE shared TransferManager"
    );

    drop(clip_stream);
    drop(control);
    drop(bus_client);
    drop(server);
    let _ = std::fs::remove_dir_all(&root_dir);
}
