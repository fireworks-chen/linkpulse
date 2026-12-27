use std::{
    fs,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use linkpulse_core::{
    business::{
        assist::{
            format_nine_digit_code, generate_nine_digit_code, normalize_nine_digit_code,
            normalize_temp_code, AssistRevocationEvent, MAX_FAILED_ASSIST_ATTEMPTS,
        },
        AssistModule,
    },
    foundation::{
        auth::DefaultSessionAuthority, FoundationError, SessionAuthDecision, SessionAuthRequest,
        SessionAuthority,
    },
    trust_store::{TrustOrigin, TrustStore, TrustedControllerRecord},
};
use linkpulse_proto::{
    AccountTrustAssertion, AssistCodeMode, AssistRedeemRequest, AssistSessionState, AuthResponse,
    DeviceOs, LinkPulsePermission, PartnerFavorite, RegisterRequest, SessionPermission,
    ToolPermission,
};
use linkpulse_server::{build_router, db::Database, AppState};
use tokio::net::TcpListener;
use uuid::Uuid;

const HOST_SPKI: &str = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CTRL_SPKI_A: &str = "spki-1111111111111111111111111111111111111111111111111111111111111111";
const CTRL_SPKI_B: &str = "spki-2222222222222222222222222222222222222222222222222222222222222222";

struct TempDirGuard(std::path::PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct RecordingAuthority {
    spki_revocations: Mutex<Vec<(String, String)>>,
    session_revocations: Mutex<Vec<(Uuid, String, String)>>,
}

impl RecordingAuthority {
    fn new() -> Self {
        Self {
            spki_revocations: Mutex::new(Vec::new()),
            session_revocations: Mutex::new(Vec::new()),
        }
    }

    fn spki_records(&self) -> Vec<(String, String)> {
        self.spki_revocations.lock().unwrap().clone()
    }

    fn session_records(&self) -> Vec<(Uuid, String, String)> {
        self.session_revocations.lock().unwrap().clone()
    }
}

#[async_trait]
impl SessionAuthority for RecordingAuthority {
    async fn authorize(
        &self,
        _req: SessionAuthRequest,
    ) -> Result<SessionAuthDecision, FoundationError> {
        Ok(SessionAuthDecision {
            allowed: true,
            effective_permissions: SessionPermission::view_only(),
            reason: "ok".to_string(),
        })
    }

    async fn revoke(&self, spki_sha256: &str, reason: &str) -> Result<(), FoundationError> {
        self.spki_revocations
            .lock()
            .unwrap()
            .push((spki_sha256.to_string(), reason.to_string()));
        Ok(())
    }

    async fn revoke_session(
        &self,
        session_id: Uuid,
        spki_sha256: &str,
        reason: &str,
    ) -> Result<(), FoundationError> {
        self.session_revocations
            .lock()
            .unwrap()
            .push((session_id, spki_sha256.to_string(), reason.to_string()));
        Ok(())
    }
}

/// TrustStore-backed authority modeling I16 session-scoped revocation vs permanent SPKI revocation:
/// `revoke_session` revokes ONLY the temporary `session_id` while preserving independent
/// persistent paired controller trust in `TrustStore`, whereas `revoke` deletes persistent trust.
struct TrustPreservingSessionAuthority {
    trust_store: Arc<TrustStore>,
    spki_revocations: Mutex<Vec<(String, String)>>,
    session_revocations: Mutex<Vec<(Uuid, String, String)>>,
}

impl TrustPreservingSessionAuthority {
    fn new(trust_store: Arc<TrustStore>) -> Self {
        Self {
            trust_store,
            spki_revocations: Mutex::new(Vec::new()),
            session_revocations: Mutex::new(Vec::new()),
        }
    }

    fn spki_records(&self) -> Vec<(String, String)> {
        self.spki_revocations.lock().unwrap().clone()
    }

    fn session_records(&self) -> Vec<(Uuid, String, String)> {
        self.session_revocations.lock().unwrap().clone()
    }
}

#[async_trait]
impl SessionAuthority for TrustPreservingSessionAuthority {
    async fn authorize(
        &self,
        req: SessionAuthRequest,
    ) -> Result<SessionAuthDecision, FoundationError> {
        if self
            .session_revocations
            .lock()
            .unwrap()
            .iter()
            .any(|(sid, _, _)| *sid == req.session_id)
        {
            return Err(FoundationError::Revoked(
                "temporary assist session revoked".to_string(),
            ));
        }
        if self
            .trust_store
            .get_controller_by_spki(&req.controller_spki_sha256)
            .is_none()
        {
            return Err(FoundationError::Unauthorized(
                "controller not persistently trusted".to_string(),
            ));
        }
        Ok(SessionAuthDecision {
            allowed: true,
            effective_permissions: req.requested_permissions,
            reason: "ok".to_string(),
        })
    }

    async fn revoke(&self, spki_sha256: &str, reason: &str) -> Result<(), FoundationError> {
        self.spki_revocations
            .lock()
            .unwrap()
            .push((spki_sha256.to_string(), reason.to_string()));
        let _ = self.trust_store.remove_controller_by_spki(spki_sha256);
        Ok(())
    }

    async fn revoke_session(
        &self,
        session_id: Uuid,
        spki_sha256: &str,
        reason: &str,
    ) -> Result<(), FoundationError> {
        self.session_revocations
            .lock()
            .unwrap()
            .push((session_id, spki_sha256.to_string(), reason.to_string()));
        Ok(())
    }
}

async fn spawn_control_server() -> String {
    let db = Database::open_in_memory().expect("in-memory db");
    let state = AppState::new(db, "assist-e2e-jwt-secret-0123456789abcdef".to_string());
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    format!("http://{addr}")
}

#[test]
fn default_compat_and_deterministic_nine_digit_code_format() {
    // Default unconfigured module remains backward compatible and returns Unsupported.
    let unconfigured = AssistModule::default();
    assert!(matches!(
        unconfigured.local_identity(),
        Err(FoundationError::Unsupported(_))
    ));

    // Deterministic generation across case and bare-hex variations of SPKI.
    let code_a = generate_nine_digit_code("host-alpha", HOST_SPKI).expect("code_a");
    let code_upper =
        generate_nine_digit_code("host-alpha", &HOST_SPKI.to_ascii_uppercase()).expect("code_up");
    let code_bare = generate_nine_digit_code("host-alpha", &HOST_SPKI[5..]).expect("code_bare");

    assert_eq!(code_a.len(), 9);
    assert!(code_a.bytes().all(|b| b.is_ascii_digit()));
    assert!(!code_a.starts_with('0'));
    assert_eq!(code_a, code_upper);
    assert_eq!(code_a, code_bare);

    // Different device_id or SPKI yields different code.
    let code_other_dev = generate_nine_digit_code("host-beta", HOST_SPKI).expect("other_dev");
    let code_other_spki = generate_nine_digit_code("host-alpha", CTRL_SPKI_A).expect("other_spki");
    assert_ne!(code_a, code_other_dev);
    assert_ne!(code_a, code_other_spki);

    // Formatting and normalization round-trip.
    let formatted = format_nine_digit_code(&code_a).expect("format");
    assert_eq!(formatted.len(), 11);
    assert_eq!(normalize_nine_digit_code(&formatted).expect("norm"), code_a);
    assert_eq!(
        normalize_nine_digit_code(&format!("{}-{}-{}", &code_a[0..3], &code_a[3..6], &code_a[6..9]))
            .expect("norm hyphen"),
        code_a
    );

    // Malformed 9-digit codes and truncated SPKIs must fail closed.
    assert!(normalize_nine_digit_code("12345678").is_err());
    assert!(normalize_nine_digit_code("1234567890").is_err());
    assert!(normalize_nine_digit_code("12345ABCD").is_err());
    assert!(generate_nine_digit_code("host-alpha", "spki-short").is_err());
    assert!(generate_nine_digit_code("   ", HOST_SPKI).is_err());

    // AssistModule::new exposes deterministic local_identity.
    let dir = TempDirGuard::new("lp-assist-id");
    let module = AssistModule::new(dir.path(), "host-alpha", HOST_SPKI).expect("new module");
    let ident = module.local_identity().expect("local identity");
    assert_eq!(ident.device_id, "host-alpha");
    assert_eq!(ident.nine_digit_code, code_a);
    assert_eq!(ident.spki_sha256.as_deref(), Some(HOST_SPKI));
    assert!(ident.allow_assist);
    assert_eq!(ident.code_mode, AssistCodeMode::Temporary);
}

#[test]
fn ticket_defaults_least_privilege_and_enforces_single_use_spki_bound_redeem() {
    let dir = TempDirGuard::new("lp-assist-redeem");
    let module = AssistModule::new(dir.path(), "host-win-01", HOST_SPKI).expect("module");
    let ident = module.local_identity().expect("ident");

    // Default ticket must strictly be least-privilege view_only (no input, no host tools).
    let ticket = module.create_ticket(None, None).expect("create ticket");
    assert_eq!(ticket.device_id, "host-win-01");
    assert_eq!(ticket.nine_digit_code, ident.nine_digit_code);
    assert_eq!(ticket.temp_code.len(), 6);
    assert!(ticket.allowed_permissions.view);
    assert!(!ticket.allowed_permissions.input);
    assert!(!ticket.allowed_permissions.tools.has_any());
    assert_eq!(ticket.allowed_permissions, SessionPermission::view_only());
    assert_eq!(
        module.ticket_state(ticket.assist_id),
        Some(AssistSessionState::Pending)
    );

    // Zero / excessive duration must be rejected (no immortal backdoor tickets).
    assert!(module.create_ticket(None, Some(0)).is_err());
    assert!(module.create_ticket(None, Some(86_400)).is_err());

    // Redemption without valid full controller SPKI MUST fail closed (9-digit code is discovery only!).
    assert!(module
        .redeem_ticket(&ticket.nine_digit_code, &ticket.temp_code, "")
        .is_err());
    assert!(module
        .redeem_ticket(&ticket.nine_digit_code, &ticket.temp_code, "spki-truncated")
        .is_err());

    // Valid formatted 9-digit code + lowercase spaced temp_code + full SPKI succeeds once.
    let formatted_9d = format_nine_digit_code(&ticket.nine_digit_code).expect("fmt");
    let spaced_code = format!(
        "{}-{}",
        &ticket.temp_code[..3].to_ascii_lowercase(),
        &ticket.temp_code[3..].to_ascii_lowercase()
    );
    assert_eq!(
        normalize_temp_code(&spaced_code).expect("norm temp"),
        ticket.temp_code
    );

    let redeemed = module
        .redeem_ticket(&formatted_9d, &spaced_code, CTRL_SPKI_A)
        .expect("redeem valid");
    assert_eq!(redeemed.assist_id, ticket.assist_id);
    assert_eq!(redeemed.target_device_id, "host-win-01");
    assert_eq!(redeemed.target_spki_sha256.as_deref(), Some(HOST_SPKI));
    assert_eq!(
        redeemed.grant.controller_spki_sha256.as_deref(),
        Some(CTRL_SPKI_A)
    );
    assert_eq!(
        redeemed.grant.allowed_permissions,
        SessionPermission::view_only()
    );
    assert!(!redeemed.grant.revoked);
    assert!(module.is_session_active(redeemed.grant.session_id));
    assert_eq!(
        module.ticket_state(ticket.assist_id),
        Some(AssistSessionState::Active)
    );

    // Replay by the SAME controller SPKI or a DIFFERENT controller SPKI MUST be rejected.
    assert!(matches!(
        module.redeem_ticket(&ticket.nine_digit_code, &ticket.temp_code, CTRL_SPKI_A),
        Err(FoundationError::Unauthorized(_))
    ));
    assert!(matches!(
        module.redeem_ticket(&ticket.nine_digit_code, &ticket.temp_code, CTRL_SPKI_B),
        Err(FoundationError::Unauthorized(_))
    ));

    // ManualOnly mode forbids creating/redeeming temporary tickets.
    let manual = module
        .set_config(true, AssistCodeMode::ManualOnly)
        .expect("set manual");
    assert_eq!(manual.code_mode, AssistCodeMode::ManualOnly);
    assert!(matches!(
        module.create_ticket(None, None),
        Err(FoundationError::Unauthorized(_))
    ));

    // Re-enabling Temporary mode, disabling allow_assist permanently revokes prior pending tickets.
    module
        .set_config(true, AssistCodeMode::Temporary)
        .expect("re-enable temporary");
    let before_disable = module.create_ticket(None, Some(300)).expect("create");
    module
        .set_config(false, AssistCodeMode::Temporary)
        .expect("disable assist");
    module
        .set_config(true, AssistCodeMode::Temporary)
        .expect("re-enable assist");
    assert!(matches!(
        module.redeem_ticket(
            &before_disable.nine_digit_code,
            &before_disable.temp_code,
            CTRL_SPKI_B
        ),
        Err(FoundationError::Revoked(_))
    ));

    // Unredeemed expired ticket must be rejected.
    let t_exp = Utc::now();
    let short = module
        .create_ticket_at(None, Some(10), t_exp)
        .expect("short ticket");
    assert!(matches!(
        module.redeem_ticket_at(
            &short.nine_digit_code,
            &short.temp_code,
            CTRL_SPKI_B,
            t_exp + ChronoDuration::seconds(10)
        ),
        Err(FoundationError::Unauthorized(_))
    ));

    // Security invariant: persisted JSON must NEVER store temporary assist codes or grant tokens.
    let raw_disk = fs::read_to_string(module.storage_path().expect("storage path"))
        .expect("read persisted json");
    assert!(!raw_disk.contains(&ticket.temp_code));
    assert!(!raw_disk.contains(&redeemed.grant.token));
    assert!(!raw_disk.contains(&before_disable.temp_code));
}

#[test]
fn wrong_code_attempts_trigger_brute_force_rate_limit_cooldown() {
    let dir = TempDirGuard::new("lp-assist-ratelimit");
    let module = AssistModule::new(dir.path(), "host-rl-01", HOST_SPKI)
        .expect("module")
        .with_rate_limit(MAX_FAILED_ASSIST_ATTEMPTS, 60);

    let t0 = Utc::now();
    let ticket = module
        .create_ticket_at(None, Some(600), t0)
        .expect("create ticket");

    // Exhaust MAX_FAILED_ASSIST_ATTEMPTS wrong guesses from CTRL_SPKI_A.
    for i in 0..MAX_FAILED_ASSIST_ATTEMPTS {
        let err = module
            .redeem_ticket_at(
                &ticket.nine_digit_code,
                "ZZZZZZ",
                CTRL_SPKI_A,
                t0 + ChronoDuration::seconds(i as i64),
            )
            .expect_err("wrong temp code must fail");
        assert!(matches!(err, FoundationError::Unauthorized(_)));
    }

    // Even the REAL temp code from CTRL_SPKI_A is now blocked during the cooldown window.
    let throttled = module
        .redeem_ticket_at(
            &ticket.nine_digit_code,
            &ticket.temp_code,
            CTRL_SPKI_A,
            t0 + ChronoDuration::seconds(10),
        )
        .expect_err("must remain throttled during cooldown");
    assert!(
        throttled.to_string().contains("冷却"),
        "expected cooldown throttling error, got: {throttled}"
    );

    // CTRL_SPKI_A can succeed once the cooldown expires!
    let after_cooldown = t0 + ChronoDuration::seconds(70);
    let ok = module
        .redeem_ticket_at(
            &ticket.nine_digit_code,
            &ticket.temp_code,
            CTRL_SPKI_A,
            after_cooldown,
        )
        .expect("redeem after cooldown expires");
    assert_eq!(ok.grant.controller_spki_sha256.as_deref(), Some(CTRL_SPKI_A));

    // Rotating SPKIs cannot bypass global brute-force protection.
    let global_module = AssistModule::new(dir.path(), "host-rl-global", HOST_SPKI)
        .expect("global module")
        .with_rate_limit(2, 60);
    let t1 = Utc::now();
    let ticket2 = global_module
        .create_ticket_at(None, Some(600), t1)
        .expect("ticket2");
    for idx in 0..8u8 {
        let rotating_spki = format!("spki-{:064x}", idx + 10);
        let _ = global_module.redeem_ticket_at(
            &ticket2.nine_digit_code,
            "ZZZZZZ",
            &rotating_spki,
            t1 + ChronoDuration::seconds(idx as i64),
        );
    }
    let fresh_spki = format!("spki-{:064x}", 999u32);
    let global_blocked = global_module
        .redeem_ticket_at(
            &ticket2.nine_digit_code,
            &ticket2.temp_code,
            &fresh_spki,
            t1 + ChronoDuration::seconds(10),
        )
        .expect_err("global cooldown must block even fresh SPKI");
    assert!(global_blocked.to_string().contains("全局冷却"));
}

#[tokio::test]
async fn expiry_scanner_and_background_reaper_automatically_revoke_and_kick_active_sessions() {
    let dir = TempDirGuard::new("lp-assist-expiry");
    let trust_store = Arc::new(TrustStore::open(dir.path()).expect("open trust store"));
    trust_store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: "ctrl-a".to_string(),
                client_name: "Helper Mac".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: CTRL_SPKI_A.to_string(),
                engine_client_uuid: None,
                permission: LinkPulsePermission::view_only(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::minutes(2),
                last_seen_at: None,
            },
            ToolPermission::none(),
        )
        .expect("seed controller");

    let authority = Arc::new(DefaultSessionAuthority::new(
        "host-exp-01",
        Arc::clone(&trust_store),
    ));
    let mut auth_rev_rx = authority.subscribe_revocations();

    let cb_events: Arc<Mutex<Vec<AssistRevocationEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let cb_events_clone = Arc::clone(&cb_events);

    let module = Arc::new(
        AssistModule::new(dir.path(), "host-exp-01", HOST_SPKI)
            .expect("module")
            .with_session_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
            .with_revocation_callback(move |ev| {
                cb_events_clone.lock().unwrap().push(ev);
            }),
    );

    let t0 = Utc::now();
    let ticket = module
        .create_ticket_at(None, Some(30), t0)
        .expect("create ticket");

    let redeemed = module
        .redeem_request_at(
            &AssistRedeemRequest {
                nine_digit_code: ticket.nine_digit_code.clone(),
                temp_code: ticket.temp_code.clone(),
                controller_device_id: "ctrl-a".to_string(),
                controller_spki_sha256: CTRL_SPKI_A.to_string(),
                controller_name: "Helper Mac".to_string(),
            },
            t0 + ChronoDuration::seconds(5),
        )
        .expect("redeem");

    // Before expiry: authorize succeeds and reap does nothing.
    let decision = authority
        .authorize(SessionAuthRequest {
            session_id: redeemed.grant.session_id,
            controller_device_id: "ctrl-a".to_string(),
            controller_spki_sha256: CTRL_SPKI_A.to_string(),
            target_device_id: "host-exp-01".to_string(),
            requested_permissions: SessionPermission::view_only(),
            grant: Some(redeemed.grant.clone()),
            grant_token: None,
            account_assertion: None,
            now: t0 + ChronoDuration::seconds(10),
        })
        .await
        .expect("authorized before expiry");
    assert!(decision.allowed);
    assert_eq!(decision.effective_permissions, SessionPermission::view_only());

    let before_reap = module
        .reap_expired_sessions_at(t0 + ChronoDuration::seconds(29))
        .await
        .expect("reap before expiry");
    assert!(before_reap.is_empty());
    assert!(cb_events.lock().unwrap().is_empty());

    // At expiry (t0 + 30s): reap_expired_sessions_at triggers callback AND SessionAuthority::revoke.
    let reaped = module
        .reap_expired_sessions_at(t0 + ChronoDuration::seconds(30))
        .await
        .expect("reap at expiry");
    assert_eq!(reaped.len(), 1);
    assert_eq!(reaped[0].assist_id, ticket.assist_id);
    assert_eq!(reaped[0].session_id, Some(redeemed.grant.session_id));
    assert_eq!(reaped[0].controller_spki_sha256.as_deref(), Some(CTRL_SPKI_A));
    assert_eq!(reaped[0].state, AssistSessionState::Expired);
    assert!(!module.is_session_active(redeemed.grant.session_id));

    // Callback received the exact expiry event.
    {
        let recorded = cb_events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].assist_id, ticket.assist_id);
    }

    // DefaultSessionAuthority broadcast revocation immediately and now rejects authorize() for
    // the expired assist session_id as Revoked!
    let rev_ev = auth_rev_rx
        .try_recv()
        .expect("SessionAuthority must broadcast revocation on expiry");
    assert_eq!(rev_ev.spki_sha256, CTRL_SPKI_A);
    assert!(matches!(
        authority
            .authorize(SessionAuthRequest {
                session_id: redeemed.grant.session_id,
                controller_device_id: "ctrl-a".to_string(),
                controller_spki_sha256: CTRL_SPKI_A.to_string(),
                target_device_id: "host-exp-01".to_string(),
                requested_permissions: SessionPermission::view_only(),
                grant: None,
                grant_token: None,
                account_assertion: None,
                now: t0 + ChronoDuration::seconds(31),
            })
            .await,
        Err(FoundationError::Revoked(_))
    ));

    // Subsequent reap is idempotent (no duplicate callback or double revoke).
    let second_reap = module
        .reap_expired_sessions_at(t0 + ChronoDuration::seconds(35))
        .await
        .expect("idempotent second reap");
    assert!(second_reap.is_empty());
    assert_eq!(cb_events.lock().unwrap().len(), 1);

    // Also verify the built-in background expiry reaper automatically kicks a 1-second live session
    // using session-scoped revoke_session (NOT global SPKI revoke).
    let bg_auth = Arc::new(RecordingAuthority::new());
    let bg_module = Arc::new(
        AssistModule::new(dir.path(), "host-exp-bg", HOST_SPKI)
            .expect("bg module")
            .with_session_authority(Arc::clone(&bg_auth) as Arc<dyn SessionAuthority>),
    );
    let mut bg_rx = bg_module.subscribe_revocations();
    let reaper = bg_module.spawn_expiry_reaper(StdDuration::from_millis(60));

    let short_ticket = bg_module.create_ticket(None, Some(1)).expect("1s ticket");
    let short_redeemed = bg_module
        .redeem_ticket(&short_ticket.nine_digit_code, &short_ticket.temp_code, CTRL_SPKI_B)
        .expect("redeem 1s ticket");

    let bg_ev = tokio::time::timeout(StdDuration::from_secs(4), bg_rx.recv())
        .await
        .expect("background reaper timed out")
        .expect("broadcast event");
    assert_eq!(bg_ev.assist_id, short_ticket.assist_id);
    assert_eq!(bg_ev.session_id, Some(short_redeemed.grant.session_id));
    assert_eq!(bg_ev.state, AssistSessionState::Expired);
    assert!(
        bg_auth.spki_records().is_empty(),
        "expiring temporary assist session MUST NOT call global authority.revoke()"
    );
    assert_eq!(
        bg_auth.session_records(),
        vec![(
            short_redeemed.grant.session_id,
            CTRL_SPKI_B.to_string(),
            "assist_session_expired".to_string()
        )]
    );

    reaper.stop().await;
}

#[tokio::test]
async fn manual_revoke_immediately_invalidates_pending_and_active_tickets() {
    let dir = TempDirGuard::new("lp-assist-manual-revoke");
    let authority = Arc::new(RecordingAuthority::new());
    let cb_events: Arc<Mutex<Vec<AssistRevocationEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let cb_clone = Arc::clone(&cb_events);

    let module = AssistModule::new(dir.path(), "host-rev-01", HOST_SPKI)
        .expect("module")
        .with_session_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
        .with_revocation_callback(move |ev| {
            cb_clone.lock().unwrap().push(ev);
        });

    // 1. Revoking a Pending ticket prevents any subsequent redemption.
    let pending = module.create_ticket(None, Some(600)).expect("pending");
    let rev_pending = module
        .revoke_ticket(pending.assist_id)
        .await
        .expect("revoke pending");
    assert_eq!(rev_pending.state, AssistSessionState::Revoked);
    assert_eq!(rev_pending.controller_spki_sha256, None);
    assert!(matches!(
        module.redeem_ticket(&pending.nine_digit_code, &pending.temp_code, CTRL_SPKI_A),
        Err(FoundationError::Revoked(_))
    ));
    assert!(
        authority.spki_records().is_empty() && authority.session_records().is_empty(),
        "unredeemed pending ticket has no controller SPKI to revoke on authority"
    );

    // 2. Revoking an Active session immediately kicks ONLY that session via revoke_session.
    let active_ticket = module
        .create_ticket(Some(SessionPermission::control_only()), Some(600))
        .expect("active ticket");
    let redeemed = module
        .redeem_ticket(
            &active_ticket.nine_digit_code,
            &active_ticket.temp_code,
            CTRL_SPKI_B,
        )
        .expect("redeem");
    assert!(module.is_session_active(redeemed.grant.session_id));

    let rev_active = module
        .revoke_ticket_with_reason(active_ticket.assist_id, "host_user_clicked_stop")
        .await
        .expect("revoke active");
    assert_eq!(rev_active.state, AssistSessionState::Revoked);
    assert_eq!(rev_active.session_id, Some(redeemed.grant.session_id));
    assert_eq!(rev_active.controller_spki_sha256.as_deref(), Some(CTRL_SPKI_B));
    assert!(!module.is_session_active(redeemed.grant.session_id));
    assert_eq!(
        module.ticket_state(active_ticket.assist_id),
        Some(AssistSessionState::Revoked)
    );

    assert!(
        authority.spki_records().is_empty(),
        "manual assist revoke MUST call revoke_session(), NEVER global authority.revoke()"
    );
    let auth_recs = authority.session_records();
    assert_eq!(auth_recs.len(), 1);
    assert_eq!(
        auth_recs[0],
        (
            redeemed.grant.session_id,
            CTRL_SPKI_B.to_string(),
            "host_user_clicked_stop".to_string()
        )
    );
    assert_eq!(cb_events.lock().unwrap().len(), 2);

    // Re-revoking the same ticket is idempotent and does not double-fire authority.revoke_session.
    let _ = module
        .revoke_ticket(active_ticket.assist_id)
        .await
        .expect("idempotent revoke");
    assert_eq!(authority.session_records().len(), 1);
}

#[tokio::test]
async fn temporary_assist_revocation_preserves_persistent_trust_store_pairing_and_notifies_media() {
    let dir = TempDirGuard::new("lp-assist-i16-preserve-trust");
    let trust_store = Arc::new(TrustStore::open(dir.path()).expect("open trust store"));
    trust_store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: "ctrl-paired-a".to_string(),
                client_name: "Persistent Paired Mac".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: CTRL_SPKI_A.to_string(),
                engine_client_uuid: Some("eng-paired-a".to_string()),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::minutes(10),
                last_seen_at: None,
            },
            ToolPermission::all_enabled(),
        )
        .expect("seed persistent paired controller");

    let authority = Arc::new(TrustPreservingSessionAuthority::new(Arc::clone(&trust_store)));
    let media_calls: Arc<Mutex<Vec<(Uuid, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let media_calls_cb = Arc::clone(&media_calls);

    let module = AssistModule::new(dir.path(), "host-i16-01", HOST_SPKI)
        .expect("module")
        .with_session_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
        .with_media_revocation_callback(move |session_id, spki, reason| {
            media_calls_cb
                .lock()
                .unwrap()
                .push((session_id, spki.to_string(), reason.to_string()));
        });

    let ticket = module
        .create_ticket(Some(SessionPermission::view_only()), Some(300))
        .expect("create assist ticket");
    let redeemed = module
        .redeem_ticket(&ticket.nine_digit_code, &ticket.temp_code, CTRL_SPKI_A)
        .expect("redeem assist ticket for persistently paired controller");

    // Revoking the temporary assist session MUST kick ONLY that session_id and notify media.
    module
        .revoke_ticket_with_reason(ticket.assist_id, "host_ended_temp_assist")
        .await
        .expect("revoke temporary assist");

    assert!(
        authority.spki_records().is_empty(),
        "I16 invariant: temporary assist revoke MUST NOT invoke authority.revoke()"
    );
    assert_eq!(
        authority.session_records(),
        vec![(
            redeemed.grant.session_id,
            CTRL_SPKI_A.to_string(),
            "host_ended_temp_assist".to_string()
        )]
    );
    assert_eq!(
        *media_calls.lock().unwrap(),
        vec![(
            redeemed.grant.session_id,
            CTRL_SPKI_A.to_string(),
            "host_ended_temp_assist".to_string()
        )]
    );

    // The revoked temporary assist session_id is rejected...
    assert!(matches!(
        authority
            .authorize(SessionAuthRequest {
                session_id: redeemed.grant.session_id,
                controller_device_id: "ctrl-paired-a".to_string(),
                controller_spki_sha256: CTRL_SPKI_A.to_string(),
                target_device_id: "host-i16-01".to_string(),
                requested_permissions: SessionPermission::view_only(),
                grant: None,
                grant_token: None,
                account_assertion: None,
                now: Utc::now(),
            })
            .await,
        Err(FoundationError::Revoked(_))
    ));

    // ...while persistent TrustStore pairing for CTRL_SPKI_A remains completely intact!
    let still_trusted = trust_store
        .get_controller_by_spki(CTRL_SPKI_A)
        .expect("persistent TrustStore pairing MUST survive temporary assist revocation");
    assert_eq!(still_trusted.client_device_id, "ctrl-paired-a");
    assert_eq!(still_trusted.permission, LinkPulsePermission::full_control());
    assert_eq!(
        trust_store.get_controller_tool_permission(CTRL_SPKI_A),
        ToolPermission::all_enabled()
    );

    // An independent persistent session for the same paired controller continues to authorize cleanly.
    let persistent_decision = authority
        .authorize(SessionAuthRequest {
            session_id: Uuid::new_v4(),
            controller_device_id: "ctrl-paired-a".to_string(),
            controller_spki_sha256: CTRL_SPKI_A.to_string(),
            target_device_id: "host-i16-01".to_string(),
            requested_permissions: SessionPermission::control_only(),
            grant: None,
            grant_token: None,
            account_assertion: None,
            now: Utc::now(),
        })
        .await
        .expect("independent persistent session must remain authorized");
    assert!(persistent_decision.allowed);
}

#[tokio::test]
async fn lifecycle_owned_reaper_fires_expiry_and_media_callback_then_stops_cleanly_on_drop() {
    let dir = TempDirGuard::new("lp-assist-c13-reaper-drop");
    let trust_store = Arc::new(TrustStore::open(dir.path()).expect("open trust store"));
    trust_store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: "ctrl-paired-b".to_string(),
                client_name: "Persistent Paired Win".to_string(),
                client_os: DeviceOs::Windows,
                client_spki_sha256: CTRL_SPKI_B.to_string(),
                engine_client_uuid: None,
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::minutes(5),
                last_seen_at: None,
            },
            ToolPermission::none(),
        )
        .expect("seed persistent controller");

    let authority = Arc::new(TrustPreservingSessionAuthority::new(Arc::clone(&trust_store)));
    let media_calls: Arc<Mutex<Vec<(Uuid, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let media_calls_cb = Arc::clone(&media_calls);

    let module = Arc::new(
        AssistModule::new(dir.path(), "host-c13-reaper", HOST_SPKI)
            .expect("module")
            .with_session_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
            .with_media_revocation_callback(move |session_id, spki, reason| {
                media_calls_cb
                    .lock()
                    .unwrap()
                    .push((session_id, spki.to_string(), reason.to_string()));
            }),
    );

    let mut rev_rx = module.subscribe_revocations();
    let reaper = module.spawn_expiry_reaper(StdDuration::from_millis(50));
    assert!(reaper.is_running());
    let mut stopped_rx = reaper.subscribe_stopped();
    assert!(!*stopped_rx.borrow());

    // 1. Live 1-second temporary assist session auto-expires via background reaper.
    let ticket1 = module.create_ticket(None, Some(1)).expect("ticket1");
    let redeemed1 = module
        .redeem_ticket(&ticket1.nine_digit_code, &ticket1.temp_code, CTRL_SPKI_B)
        .expect("redeem1");

    let ev1 = tokio::time::timeout(StdDuration::from_secs(4), rev_rx.recv())
        .await
        .expect("reaper expiry timed out")
        .expect("expiry broadcast");
    assert_eq!(ev1.assist_id, ticket1.assist_id);
    assert_eq!(ev1.session_id, Some(redeemed1.grant.session_id));
    assert_eq!(ev1.state, AssistSessionState::Expired);

    // Media callback & session-scoped revoke_session fired automatically; persistent trust intact.
    assert!(authority.spki_records().is_empty());
    assert_eq!(
        authority.session_records(),
        vec![(
            redeemed1.grant.session_id,
            CTRL_SPKI_B.to_string(),
            "assist_session_expired".to_string()
        )]
    );
    assert_eq!(
        *media_calls.lock().unwrap(),
        vec![(
            redeemed1.grant.session_id,
            CTRL_SPKI_B.to_string(),
            "assist_session_expired".to_string()
        )]
    );
    assert!(
        trust_store.get_controller_by_spki(CTRL_SPKI_B).is_some(),
        "auto-expiry of temporary assist MUST preserve persistent TrustStore pairing"
    );

    // 2. Dropping the lifecycle-owned handle MUST cleanly shut down the background reaper task.
    drop(reaper);
    tokio::time::timeout(StdDuration::from_secs(2), async {
        while !*stopped_rx.borrow() {
            if stopped_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .expect("reaper task must stop promptly on Drop");
    assert!(*stopped_rx.borrow());

    // 3. Prove no orphan reaper keeps running after Drop: a new 1s ticket is NOT reaped in background.
    let ticket2 = module.create_ticket(None, Some(1)).expect("ticket2");
    let _redeemed2 = module
        .redeem_ticket(&ticket2.nine_digit_code, &ticket2.temp_code, CTRL_SPKI_B)
        .expect("redeem2");
    tokio::time::sleep(StdDuration::from_millis(1200)).await;
    assert_eq!(
        media_calls.lock().unwrap().len(),
        1,
        "dropped reaper must not continue reaping in the background"
    );
}

#[test]
fn favorites_remarks_and_config_persist_atomically_across_restart() {
    let dir = TempDirGuard::new("lp-assist-persist");
    let t_older = Utc::now() - ChronoDuration::minutes(5);
    let t_newer = Utc::now();

    {
        let module = AssistModule::new(dir.path(), "host-persist-01", HOST_SPKI).expect("open 1");
        assert!(module.list_favorites().expect("empty fav").is_empty());
        assert!(module.list_remarks().expect("empty rem").is_empty());

        let fav1 = module
            .upsert_favorite(PartnerFavorite {
                device_id: "partner-mac".to_string(),
                nine_digit_code: Some("641 730 578".to_string()),
                name: "Design MacBook".to_string(),
                remark: Some("Office Desk".to_string()),
                os: DeviceOs::Macos,
                spki_sha256: Some(CTRL_SPKI_A.to_ascii_uppercase()),
                added_at: t_older,
            })
            .expect("upsert fav1");
        assert_eq!(fav1.nine_digit_code.as_deref(), Some("641730578"));
        assert_eq!(fav1.spki_sha256.as_deref(), Some(CTRL_SPKI_A));

        module
            .upsert_favorite(PartnerFavorite {
                device_id: "partner-win".to_string(),
                nine_digit_code: Some("987-654-321".to_string()),
                name: "Render Rig".to_string(),
                remark: None,
                os: DeviceOs::Windows,
                spki_sha256: Some(CTRL_SPKI_B.to_string()),
                added_at: t_newer,
            })
            .expect("upsert fav2");

        let rem1 = module
            .set_remark("partner-mac", "  主力设计机  ")
            .expect("set remark 1");
        assert_eq!(rem1.remark, "主力设计机");
        module
            .set_remark("partner-win", "机房渲染节点")
            .expect("set remark 2");

        // Reject invalid inputs without corrupting persisted state.
        assert!(module.set_remark("partner-mac", "   ").is_err());
        assert!(module
            .upsert_favorite(PartnerFavorite {
                device_id: "bad-fav".to_string(),
                nine_digit_code: Some("not-9-digits".to_string()),
                name: "Bad".to_string(),
                remark: None,
                os: DeviceOs::Windows,
                spki_sha256: None,
                added_at: t_newer,
            })
            .is_err());

        // Also update assist config and verify persistence.
        module
            .set_config(false, AssistCodeMode::ManualOnly)
            .expect("set config");
    }

    // Verify no leftover atomic temp files remain on disk.
    let stray_tmps: Vec<_> = fs::read_dir(dir.path())
        .expect("read_dir")
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.contains(".tmp.")))
        .collect();
    assert!(stray_tmps.is_empty(), "leftover tmp files: {stray_tmps:?}");

    // Simulate full process restart by creating a brand new AssistModule on the same data_dir.
    {
        let reopened =
            AssistModule::new(dir.path(), "host-persist-01", HOST_SPKI).expect("reopen 2");
        let ident = reopened.local_identity().expect("reopened ident");
        assert!(!ident.allow_assist);
        assert_eq!(ident.code_mode, AssistCodeMode::ManualOnly);

        let favs = reopened.list_favorites().expect("reopened favs");
        assert_eq!(favs.len(), 2);
        assert_eq!(favs[0].device_id, "partner-win");
        assert_eq!(favs[0].nine_digit_code.as_deref(), Some("987654321"));
        assert_eq!(favs[1].device_id, "partner-mac");
        assert_eq!(favs[1].nine_digit_code.as_deref(), Some("641730578"));

        let remarks = reopened.list_remarks().expect("reopened remarks");
        assert_eq!(remarks.len(), 2);
        assert_eq!(remarks.get("partner-mac").map(String::as_str), Some("主力设计机"));
        assert_eq!(remarks.get("partner-win").map(String::as_str), Some("机房渲染节点"));

        assert!(reopened.remove_favorite("partner-win").expect("rm fav"));
        assert!(!reopened.remove_favorite("partner-win").expect("rm fav twice"));
        assert!(reopened.remove_remark("partner-win").expect("rm remark"));
        assert!(!reopened.remove_remark("partner-win").expect("rm remark twice"));
    }

    // Reopen a third time to verify removals persisted atomically as well.
    let reopened3 = AssistModule::new(dir.path(), "host-persist-01", HOST_SPKI).expect("reopen 3");
    let favs3 = reopened3.list_favorites().expect("favs 3");
    assert_eq!(favs3.len(), 1);
    assert_eq!(favs3[0].device_id, "partner-mac");
    let remarks3 = reopened3.list_remarks().expect("remarks 3");
    assert_eq!(remarks3.len(), 1);
    assert_eq!(reopened3.get_remark("partner-win").expect("get rem"), None);
    assert_eq!(
        reopened3.get_remark("partner-mac").expect("get rem"),
        Some("主力设计机".to_string())
    );
}

#[tokio::test]
async fn verify_remote_trust_assertion_accepts_authentic_and_rejects_expired_tampered_and_offline() {
    let base_url = spawn_control_server().await;
    let http = reqwest::Client::new();

    // Register a real user against linkpulse-server.
    let alice: AuthResponse = http
        .post(format!("{base_url}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: "assist-alice@example.com".to_string(),
            password: "strongpassword123".to_string(),
            display_name: Some("Alice".to_string()),
        })
        .send()
        .await
        .expect("register")
        .error_for_status()
        .expect("register status")
        .json()
        .await
        .expect("register json");

    let ctrl_dir = TempDirGuard::new("lp-assist-ctrl");
    let host_dir = TempDirGuard::new("lp-assist-host");
    let ctrl_module =
        AssistModule::new(ctrl_dir.path(), "mac-ctrl-alice", CTRL_SPKI_A).expect("ctrl module");
    let host_module =
        AssistModule::new(host_dir.path(), "win-host-alice", HOST_SPKI).expect("host module");

    // 1. Controller fetches a real signed AccountTrustAssertion via POST /api/v1/auth/trust-assertion.
    let assertion: AccountTrustAssertion = ctrl_module
        .request_remote_trust_assertion(
            &base_url,
            &alice.access_token,
            Some("win-host-alice"),
            Some(120),
        )
        .await
        .expect("issue remote trust assertion");
    assert_eq!(assertion.account_id, alice.user.user_id);
    assert_eq!(assertion.client_device_id, "mac-ctrl-alice");
    assert_eq!(assertion.client_spki_sha256, CTRL_SPKI_A);
    assert_eq!(assertion.target_device_id.as_deref(), Some("win-host-alice"));

    // 2. Host verifies authentic assertion via local checks + POST /api/v1/auth/trust-assertion/verify.
    let verified = host_module
        .verify_remote_trust_assertion(&base_url, &alice.access_token, &assertion, CTRL_SPKI_A)
        .await
        .expect("authentic assertion must verify");
    assert_eq!(verified.account_id, alice.user.user_id);
    assert_eq!(verified.client_device_id, "mac-ctrl-alice");
    assert_eq!(verified.client_spki_sha256, CTRL_SPKI_A);
    assert_eq!(verified.target_device_id.as_deref(), Some("win-host-alice"));

    // 3. Expired assertion is rejected fail-closed (even locally before network).
    let past_expiry = assertion.expires_at + ChronoDuration::seconds(1);
    assert!(matches!(
        host_module
            .verify_remote_trust_assertion_at(
                &base_url,
                &alice.access_token,
                &assertion,
                CTRL_SPKI_A,
                past_expiry,
            )
            .await,
        Err(FoundationError::Unauthorized(_))
    ));

    // 4. Future-skewed issued_at is rejected locally.
    let too_early = assertion.issued_at - ChronoDuration::seconds(60);
    assert!(matches!(
        host_module
            .verify_remote_trust_assertion_at(
                &base_url,
                &alice.access_token,
                &assertion,
                CTRL_SPKI_A,
                too_early,
            )
            .await,
        Err(FoundationError::Unauthorized(_))
    ));

    // 5. Mismatched expected controller SPKI is rejected.
    assert!(matches!(
        host_module
            .verify_remote_trust_assertion(&base_url, &alice.access_token, &assertion, CTRL_SPKI_B)
            .await,
        Err(FoundationError::Unauthorized(_))
    ));

    // 6. Mismatched target_device_id (assertion scoped for another host) is rejected.
    let other_host_dir = TempDirGuard::new("lp-assist-other-host");
    let other_host = AssistModule::new(other_host_dir.path(), "win-host-other", HOST_SPKI)
        .expect("other host");
    assert!(matches!(
        other_host
            .verify_remote_trust_assertion(&base_url, &alice.access_token, &assertion, CTRL_SPKI_A)
            .await,
        Err(FoundationError::Unauthorized(_))
    ));

    // 7. Tampered signature is rejected by Control Server remote verify.
    let mut tampered_sig = assertion.clone();
    tampered_sig.signature =
        "hmac-sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string();
    assert!(matches!(
        host_module
            .verify_remote_trust_assertion(
                &base_url,
                &alice.access_token,
                &tampered_sig,
                CTRL_SPKI_A,
            )
            .await,
        Err(FoundationError::Unauthorized(_))
    ));

    // 8. Tampered expires_at is rejected by Control Server remote verify (MAC mismatch).
    let mut tampered_exp = assertion.clone();
    tampered_exp.expires_at += ChronoDuration::hours(2);
    assert!(matches!(
        host_module
            .verify_remote_trust_assertion(
                &base_url,
                &alice.access_token,
                &tampered_exp,
                CTRL_SPKI_A,
            )
            .await,
        Err(FoundationError::Unauthorized(_))
    ));

    // 9. Tampered account_id (even if attacker recomputes account_hash) is rejected by Control Server.
    let mut tampered_acct = assertion.clone();
    tampered_acct.account_id = "uid-attacker-999".to_string();
    tampered_acct.account_hash = linkpulse_core::compute_account_hash(&tampered_acct.account_id);
    assert!(matches!(
        host_module
            .verify_remote_trust_assertion(
                &base_url,
                &alice.access_token,
                &tampered_acct,
                CTRL_SPKI_A,
            )
            .await,
        Err(FoundationError::Unauthorized(_))
    ));

    // 10. Stripping bound target_device_id (Some -> None) breaks server MAC and is rejected.
    let mut stripped_target = assertion.clone();
    stripped_target.target_device_id = None;
    assert!(matches!(
        host_module
            .verify_remote_trust_assertion(
                &base_url,
                &alice.access_token,
                &stripped_target,
                CTRL_SPKI_A,
            )
            .await,
        Err(FoundationError::Unauthorized(_))
    ));

    // 11. Unreachable Control Server MUST Fail-Closed (Transport error, never allowed).
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let closed_addr = closed_listener.local_addr().expect("addr");
    drop(closed_listener);
    let offline_err = host_module
        .verify_remote_trust_assertion(
            &format!("http://{closed_addr}"),
            &alice.access_token,
            &assertion,
            CTRL_SPKI_A,
        )
        .await
        .expect_err("offline server must fail closed");
    assert!(matches!(offline_err, FoundationError::Transport(_)));

    // 12. Tampered HTTP 200 non-JSON proxy response MUST Fail-Closed (Protocol error).
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let bad_addr = bad_listener.local_addr().expect("addr");
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if let Ok((mut stream, _)) = bad_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let body = "<html>captive portal</html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    let proto_err = host_module
        .verify_remote_trust_assertion(
            &format!("http://{bad_addr}"),
            &alice.access_token,
            &assertion,
            CTRL_SPKI_A,
        )
        .await
        .expect_err("non-JSON response must fail closed");
    assert!(matches!(proto_err, FoundationError::Protocol(_)));
}
