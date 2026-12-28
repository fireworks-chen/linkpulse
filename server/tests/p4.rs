use std::{collections::BTreeMap, sync::Arc, time::Duration};

use futures_util::{future::join_all, SinkExt, StreamExt};
use linkpulse_proto::{
    AssistCodeMode, AssistCodeTicket, AssistDeviceIdentity, AssistRedeemRequest,
    AssistRedeemResponse, AssistSessionState, AuthResponse, CandidateType, ConnectionCandidate,
    ConsumeSessionRequest, ConsumeSessionResponse, DeviceCapabilities, DeviceOs,
    DeviceRegisterPayload, DeviceRemarkRequest, PartnerFavorite, QualityPreset, RegisterRequest,
    RelayTicket, RelayTicketRequest, SessionGrant, SessionPermission, SessionRequest,
    SignalingMessage, VideoCodec, DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
};
use linkpulse_server::{
    assist::{
        AssistStore, CreateAssistTicketRequest, RevokeAssistTicketResponse,
        UpdateAssistConfigRequest,
    },
    build_router,
    db::Database,
    partners::{DeviceRemarkRecord, PartnersStore, UpsertFavoriteRequest},
    relay::{
        RelayCandidatesResponse, RelayStore, ReportRelayCandidatesRequest,
        VerifyRelayTicketRequest, VerifyRelayTicketResponse,
    },
    AppState,
};
use reqwest::StatusCode;
use tokio::net::TcpListener;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, http::HeaderValue, Message},
};
use uuid::Uuid;

async fn spawn_p4_server() -> (String, String) {
    spawn_p4_server_with_grant_ttl(300).await
}

async fn spawn_p4_server_with_grant_ttl(grant_ttl_secs: i64) -> (String, String) {
    let db = Database::open_in_memory().expect("in-memory sqlite");
    let mut state = AppState::new(db, "test-jwt-secret-key-for-linkpulse-p4".to_string());
    state.grant_ttl_secs = grant_ttl_secs;
    let app = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");

    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve p4 test app");
    });

    (format!("http://{addr}"), format!("ws://{addr}"))
}

async fn register_user(
    client: &reqwest::Client,
    http_base: &str,
    account: &str,
    display_name: &str,
) -> AuthResponse {
    client
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: account.to_string(),
            password: "password123".to_string(),
            display_name: Some(display_name.to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

fn sample_device(id: &str, name: &str, allow_remote: bool) -> DeviceRegisterPayload {
    DeviceRegisterPayload {
        device_id: id.to_string(),
        name: name.to_string(),
        os: DeviceOs::Windows,
        os_version: "Windows 11".to_string(),
        display_label: "3840×2160 120Hz".to_string(),
        codec_label: "HEVC 硬件".to_string(),
        capabilities: DeviceCapabilities {
            os: DeviceOs::Windows,
            max_resolution: "3840x2160".to_string(),
            max_fps: 120,
            codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
            chroma_444: true,
            virtual_display: true,
        },
        candidates: vec![ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: format!("192.168.10.50:{DEFAULT_LINKPULSE_HTTP_PORT}"),
            priority: 100,
        }],
        mac_address: Some("AA:BB:CC:DD:EE:44".to_string()),
        allow_remote,
        probe_port: Some(47990),
        apollo_http_port: Some(DEFAULT_LINKPULSE_HTTP_PORT),
        apollo_https_port: Some(DEFAULT_LINKPULSE_HTTPS_PORT),
    }
}

async fn recv_signal<S>(ws: &mut S) -> SignalingMessage
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let fut = async {
        while let Some(Ok(frame)) = ws.next().await {
            if let Message::Text(text) = frame {
                if let Ok(msg) = serde_json::from_str::<SignalingMessage>(&text) {
                    return msg;
                }
            }
        }
        panic!("ws closed before receiving signaling message");
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .expect("timed out waiting for ws signaling message")
}

async fn register_device_via_ws(
    ws_base: &str,
    access_token: &str,
    payload: DeviceRegisterPayload,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let mut req = format!("{ws_base}/ws/v1/signal")
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {access_token}")).unwrap(),
    );
    let (mut ws, _) = connect_async(req).await.expect("ws connect");
    let _ = recv_signal(&mut ws).await; // initial Snapshot

    ws.send(Message::Text(
        serde_json::to_string(&SignalingMessage::RegisterDevice { device: payload })
            .unwrap()
            .into(),
    ))
    .await
    .unwrap();
    // Drain DeviceStateUpdated + refreshed Snapshot
    let _ = recv_signal(&mut ws).await;
    let _ = recv_signal(&mut ws).await;
    ws
}

#[tokio::test]
async fn assist_identity_config_ticket_redeem_replay_revoke_and_grant_linkage() {
    let (http_base, ws_base) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    // Unauthenticated request must fail with 401.
    let unauth = client
        .get(format!("{http_base}/api/v1/assist/identity"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let alice = register_user(&client, &http_base, "assist-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "assist-bob@example.com", "Bob").await;

    // Register Alice's host device via WS so candidates and session_grants consume work end-to-end.
    let _ws_alice = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-alice-host", "Alice Workstation", true),
    )
    .await;

    let host_spki = "spki-1111111111111111111111111111111111111111111111111111111111111111";
    let helper_spki = "spki-2222222222222222222222222222222222222222222222222222222222222222";

    // 1. GET /api/v1/assist/identity generates a stable 9-digit code.
    let id1: AssistDeviceIdentity = client
        .get(format!(
            "{http_base}/api/v1/assist/identity?device_id=dev-alice-host&spki_sha256={host_spki}"
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(id1.device_id, "dev-alice-host");
    assert_eq!(id1.nine_digit_code.len(), 9);
    assert!(id1.nine_digit_code.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(id1.spki_sha256.as_deref(), Some(host_spki));
    assert!(id1.allow_assist);
    assert_eq!(id1.code_mode, AssistCodeMode::Temporary);

    let id2: AssistDeviceIdentity = client
        .get(format!("{http_base}/api/v1/assist/identity"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(id1.nine_digit_code, id2.nine_digit_code);

    // 2. PUT /api/v1/assist/config enforces allow_assist=false and ManualOnly mode.
    let disabled_cfg: AssistDeviceIdentity = client
        .put(format!("{http_base}/api/v1/assist/config"))
        .bearer_auth(&alice.access_token)
        .json(&UpdateAssistConfigRequest {
            device_id: Some("dev-alice-host".to_string()),
            allow_assist: false,
            code_mode: Some(AssistCodeMode::Temporary),
            spki_sha256: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!disabled_cfg.allow_assist);

    let blocked_ticket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_ticket.status(), StatusCode::FORBIDDEN);

    let manual_cfg: AssistDeviceIdentity = client
        .put(format!("{http_base}/api/v1/assist/config"))
        .bearer_auth(&alice.access_token)
        .json(&UpdateAssistConfigRequest {
            device_id: Some("dev-alice-host".to_string()),
            allow_assist: true,
            code_mode: Some(AssistCodeMode::ManualOnly),
            spki_sha256: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(manual_cfg.code_mode, AssistCodeMode::ManualOnly);

    let manual_blocked = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(manual_blocked.status(), StatusCode::FORBIDDEN);

    // Re-enable Temporary mode.
    let enabled_cfg: AssistDeviceIdentity = client
        .put(format!("{http_base}/api/v1/assist/config"))
        .bearer_auth(&alice.access_token)
        .json(&UpdateAssistConfigRequest {
            device_id: Some("dev-alice-host".to_string()),
            allow_assist: true,
            code_mode: Some(AssistCodeMode::Temporary),
            spki_sha256: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(enabled_cfg.allow_assist);
    assert_eq!(enabled_cfg.code_mode, AssistCodeMode::Temporary);

    // 3. Issue ticket with default least privilege (view-only, no input, no tools).
    let ticket: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ticket.device_id, "dev-alice-host");
    assert_eq!(ticket.nine_digit_code, id1.nine_digit_code);
    assert_eq!(ticket.temp_code.len(), 6);
    assert!(ticket.allowed_permissions.view);
    assert!(!ticket.allowed_permissions.input);
    assert!(!ticket.allowed_permissions.tools.has_any());

    // 4. Redeem without SPKI must fail with 400 BadRequest.
    let no_spki = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket.nine_digit_code.clone(),
            temp_code: ticket.temp_code.clone(),
            controller_device_id: "dev-bob-ctrl".to_string(),
            controller_spki_sha256: "   ".to_string(),
            controller_name: "Bob MacBook".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(no_spki.status(), StatusCode::BAD_REQUEST);

    // 5. Cross-account helper Bob redeems with formatted 9-digit code + lowercase temp_code + valid SPKI.
    let spaced_code = format!(
        "{} {} {}",
        &ticket.nine_digit_code[0..3],
        &ticket.nine_digit_code[3..6],
        &ticket.nine_digit_code[6..9]
    );
    let redeemed: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: spaced_code,
            temp_code: ticket.temp_code.to_lowercase(),
            controller_device_id: "dev-bob-ctrl".to_string(),
            controller_spki_sha256: helper_spki.to_string(),
            controller_name: "Bob MacBook".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(redeemed.assist_id, ticket.assist_id);
    assert_eq!(redeemed.target_device_id, "dev-alice-host");
    assert_eq!(redeemed.target_spki_sha256.as_deref(), Some(host_spki));
    assert_eq!(
        redeemed.grant.controller_spki_sha256.as_deref(),
        Some(helper_spki)
    );
    assert_eq!(redeemed.grant.allowed_permissions, SessionPermission::view_only());
    assert!(!redeemed.grant.candidates.is_empty());

    // 6. Replay of the same temporary assist ticket MUST be rejected (409 Conflict).
    let replay = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket.nine_digit_code.clone(),
            temp_code: ticket.temp_code.clone(),
            controller_device_id: "dev-bob-ctrl".to_string(),
            controller_spki_sha256: helper_spki.to_string(),
            controller_name: "Bob MacBook".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::CONFLICT);

    // 7. Cross-account revoke by Bob MUST fail with 404 NotFound.
    let cross_revoke = client
        .post(format!(
            "{http_base}/api/v1/assist/tickets/{}/revoke",
            ticket.assist_id
        ))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_revoke.status(), StatusCode::NOT_FOUND);

    // 8. Owner Alice revokes the redeemed assist ticket -> linked SessionGrant MUST be revoked too.
    let revoke_resp: RevokeAssistTicketResponse = client
        .post(format!(
            "{http_base}/api/v1/assist/tickets/{}/revoke",
            ticket.assist_id
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(revoke_resp.revoked);
    assert_eq!(revoke_resp.state, AssistSessionState::Revoked);
    assert_eq!(revoke_resp.grant_session_id, Some(redeemed.grant.session_id));
    assert!(revoke_resp.grant_revoked);

    // Consuming the revoked SessionGrant via /api/v1/sessions/{id}/consume MUST fail with 403 Forbidden.
    let consume_revoked = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            redeemed.grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: redeemed.grant.token.clone(),
            controller_spki_sha256: Some(helper_spki.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(consume_revoked.status(), StatusCode::FORBIDDEN);

    // 9. Revoking an unredeemed ticket prevents redemption (403 Forbidden).
    let ticket2: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let revoke2: RevokeAssistTicketResponse = client
        .post(format!(
            "{http_base}/api/v1/assist/tickets/{}/revoke",
            ticket2.assist_id
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(revoke2.revoked);
    assert!(!revoke2.grant_revoked);

    let redeem_revoked = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket2.nine_digit_code,
            temp_code: ticket2.temp_code,
            controller_device_id: "dev-bob-ctrl".to_string(),
            controller_spki_sha256: helper_spki.to_string(),
            controller_name: "Bob MacBook".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(redeem_revoked.status(), StatusCode::FORBIDDEN);

    // 10. Concurrent redeem race: only 1 out of 8 parallel requests may succeed; others get 409.
    let ticket3: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let futs = (0..8).map(|idx| {
        let client = client.clone();
        let url = format!("{http_base}/api/v1/assist/redeem");
        let token = bob.access_token.clone();
        let req = AssistRedeemRequest {
            nine_digit_code: ticket3.nine_digit_code.clone(),
            temp_code: ticket3.temp_code.clone(),
            controller_device_id: format!("dev-bob-race-{idx}"),
            controller_spki_sha256: helper_spki.to_string(),
            controller_name: format!("Race-{idx}"),
        };
        async move {
            let resp = client
                .post(url)
                .bearer_auth(token)
                .json(&req)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let body = if status == StatusCode::OK {
                Some(resp.json::<AssistRedeemResponse>().await.unwrap())
            } else {
                None
            };
            (status, body)
        }
    });
    let race_results = join_all(futs).await;
    let successes: Vec<AssistRedeemResponse> = race_results
        .iter()
        .filter_map(|(st, body)| (*st == StatusCode::OK).then(|| body.clone()).flatten())
        .collect();
    let conflicts = race_results
        .iter()
        .filter(|(st, _)| *st == StatusCode::CONFLICT)
        .count();
    assert_eq!(successes.len(), 1, "exactly one concurrent redeem may win");
    assert_eq!(conflicts, 7, "all losing concurrent redeems must return 409 Conflict");

    // 11. Unrevoked assist grant enforces SPKI binding on /api/v1/sessions/{id}/consume.
    let winner = &successes[0];
    let wrong_spki_consume = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            winner.grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: winner.grant.token.clone(),
            controller_spki_sha256: Some(
                "spki-9999999999999999999999999999999999999999999999999999999999999999".to_string(),
            ),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_spki_consume.status(), StatusCode::FORBIDDEN);

    let ok_consume: ConsumeSessionResponse = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            winner.grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: winner.grant.token.clone(),
            controller_spki_sha256: Some(helper_spki.to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ok_consume.valid);
    assert_eq!(
        ok_consume.controller_spki_sha256.as_deref(),
        Some(helper_spki)
    );
    assert_eq!(ok_consume.allowed_permissions, SessionPermission::view_only());
}

#[tokio::test]
async fn assist_ticket_expiry_config_disable_and_bruteforce_rate_limit() {
    let (http_base, _ws_base) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "exp-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "exp-bob@example.com", "Bob").await;
    let helper_spki = "spki-3333333333333333333333333333333333333333333333333333333333333333";

    // 1. Short-lived ticket expires after 1 second -> 410 Gone.
    let short_ticket: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-exp-1".to_string()),
            ttl_secs: Some(1),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(1200)).await;

    let expired_resp = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: short_ticket.nine_digit_code.clone(),
            temp_code: short_ticket.temp_code.clone(),
            controller_device_id: "dev-bob".to_string(),
            controller_spki_sha256: helper_spki.to_string(),
            controller_name: "Bob".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(expired_resp.status(), StatusCode::GONE);

    // 2. Disabling allow_assist AFTER ticket issuance blocks redemption (403 Forbidden).
    let live_ticket: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-exp-1".to_string()),
            ttl_secs: Some(120),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    client
        .put(format!("{http_base}/api/v1/assist/config"))
        .bearer_auth(&alice.access_token)
        .json(&UpdateAssistConfigRequest {
            device_id: Some("dev-exp-1".to_string()),
            allow_assist: false,
            code_mode: None,
            spki_sha256: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let disabled_redeem = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: live_ticket.nine_digit_code.clone(),
            temp_code: live_ticket.temp_code.clone(),
            controller_device_id: "dev-bob".to_string(),
            controller_spki_sha256: helper_spki.to_string(),
            controller_name: "Bob".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(disabled_redeem.status(), StatusCode::FORBIDDEN);

    // Re-enable allow_assist to test brute-force rate limit.
    client
        .put(format!("{http_base}/api/v1/assist/config"))
        .bearer_auth(&alice.access_token)
        .json(&UpdateAssistConfigRequest {
            device_id: Some("dev-exp-1".to_string()),
            allow_assist: true,
            code_mode: Some(AssistCodeMode::Temporary),
            spki_sha256: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // 3. Brute-force wrong temp_code triggers 429 Too Many Requests after 5 failures.
    let mut saw_429 = false;
    for attempt in 0..8 {
        let resp = client
            .post(format!("{http_base}/api/v1/assist/redeem"))
            .bearer_auth(&bob.access_token)
            .json(&AssistRedeemRequest {
                nine_digit_code: live_ticket.nine_digit_code.clone(),
                temp_code: format!("WRONG{attempt}"),
                controller_device_id: "dev-bob".to_string(),
                controller_spki_sha256: helper_spki.to_string(),
                controller_name: "Bob".to_string(),
            })
            .send()
            .await
            .unwrap();
        if attempt < 5 {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        } else if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "brute-force assist code guessing must trigger 429 Too Many Requests");
}

#[tokio::test]
async fn favorites_and_device_remarks_cross_account_isolation_and_validation() {
    let (http_base, ws_base) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    // Unauthenticated access rejected.
    assert_eq!(
        client
            .get(format!("{http_base}/api/v1/favorites"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{http_base}/api/v1/devices/remarks"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let alice = register_user(&client, &http_base, "fav-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "fav-bob@example.com", "Bob").await;

    let _ws_alice = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-alice-owned", "Alice Rig", true),
    )
    .await;

    // 1. Alice adds a favorite partner.
    let added: PartnerFavorite = client
        .post(format!("{http_base}/api/v1/favorites"))
        .bearer_auth(&alice.access_token)
        .json(&UpsertFavoriteRequest {
            device_id: "partner-studio-1".to_string(),
            nine_digit_code: Some("641 730 578".to_string()),
            name: "Studio Mac".to_string(),
            remark: Some("客户剪辑机".to_string()),
            os: DeviceOs::Macos,
            spki_sha256: Some(
                "spki-4444444444444444444444444444444444444444444444444444444444444444".to_string(),
            ),
            added_at: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(added.device_id, "partner-studio-1");
    assert_eq!(added.nine_digit_code.as_deref(), Some("641730578"));

    // Alice sees it; Bob MUST NOT see it.
    let alice_favs: Vec<PartnerFavorite> = client
        .get(format!("{http_base}/api/v1/favorites"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_favs.len(), 1);

    let bob_favs: Vec<PartnerFavorite> = client
        .get(format!("{http_base}/api/v1/favorites"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(bob_favs.is_empty(), "Bob must not see Alice's favorites");

    // Bob trying to delete Alice's favorite MUST return 404 and leave Alice's favorite intact.
    let bob_del_fav = client
        .delete(format!("{http_base}/api/v1/favorites/partner-studio-1"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_del_fav.status(), StatusCode::NOT_FOUND);

    // 2. Device remarks validation & cross-account ownership enforcement.
    // Bob cannot set a remark on Alice's device -> 404 NotFound.
    let bob_remark_alice = client
        .put(format!("{http_base}/api/v1/devices/dev-alice-owned/remark"))
        .bearer_auth(&bob.access_token)
        .json(&DeviceRemarkRequest {
            remark: "越权备注".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bob_remark_alice.status(), StatusCode::NOT_FOUND);

    // Alice's overly long remark (>128 chars) or empty remark -> 400 BadRequest.
    let empty_remark = client
        .put(format!("{http_base}/api/v1/devices/dev-alice-owned/remark"))
        .bearer_auth(&alice.access_token)
        .json(&DeviceRemarkRequest {
            remark: "   ".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(empty_remark.status(), StatusCode::BAD_REQUEST);

    let long_remark = client
        .put(format!("{http_base}/api/v1/devices/dev-alice-owned/remark"))
        .bearer_auth(&alice.access_token)
        .json(&DeviceRemarkRequest {
            remark: "长".repeat(129),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(long_remark.status(), StatusCode::BAD_REQUEST);

    // Alice sets valid remarks on both her own device and her favorited partner device.
    let saved_remark: DeviceRemarkRecord = client
        .put(format!("{http_base}/api/v1/devices/dev-alice-owned/remark"))
        .bearer_auth(&alice.access_token)
        .json(&DeviceRemarkRequest {
            remark: "  办公室渲染主力机  ".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(saved_remark.device_id, "dev-alice-owned");
    assert_eq!(saved_remark.remark, "办公室渲染主力机");

    let fav_remark: DeviceRemarkRecord = client
        .put(format!(
            "{http_base}/api/v1/devices/partner-studio-1/remark"
        ))
        .bearer_auth(&alice.access_token)
        .json(&DeviceRemarkRequest {
            remark: "远程协作伙伴".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fav_remark.remark, "远程协作伙伴");

    // Alice lists both remarks; Bob sees none and cannot delete Alice's remarks.
    let alice_remarks: BTreeMap<String, String> = client
        .get(format!("{http_base}/api/v1/devices/remarks"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_remarks.len(), 2);
    assert_eq!(
        alice_remarks.get("dev-alice-owned").map(String::as_str),
        Some("办公室渲染主力机")
    );

    let bob_remarks: BTreeMap<String, String> = client
        .get(format!("{http_base}/api/v1/devices/remarks"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(bob_remarks.is_empty());

    let bob_del_remark = client
        .delete(format!("{http_base}/api/v1/devices/dev-alice-owned/remark"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_del_remark.status(), StatusCode::NOT_FOUND);

    // Alice deletes her own remark & favorite cleanly.
    client
        .delete(format!("{http_base}/api/v1/devices/dev-alice-owned/remark"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    client
        .delete(format!("{http_base}/api/v1/favorites/partner-studio-1"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let alice_favs_after: Vec<PartnerFavorite> = client
        .get(format!("{http_base}/api/v1/favorites"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(alice_favs_after.is_empty());
}

#[tokio::test]
async fn relay_ticket_sign_verify_tamper_spki_mismatch_honest_boundary_and_candidates() {
    let (http_base, ws_base) = spawn_p4_server().await;
    let (other_http_base, _other_ws) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "relay-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "relay-bob@example.com", "Bob").await;
    let other_server_user =
        register_user(&client, &other_http_base, "relay-other@example.com", "Other").await;

    let _ws_ok = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-relay-ok", "Relay Host OK", true),
    )
    .await;
    let _ws_disabled = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-relay-disabled", "Relay Host Off", false),
    )
    .await;

    let spki_a = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let spki_b = "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let missing_session_id = Uuid::new_v4();

    // 1. Cross-account Bob without an assist grant CANNOT mint a relay ticket for Alice's device.
    let cross_ticket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&bob.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-relay-ok".to_string(),
            controller_spki_sha256: spki_b.to_string(),
            session_id: missing_session_id,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cross_ticket.status(), StatusCode::NOT_FOUND);

    // 1b. Same-account Alice with a missing/unissued session_id MUST be rejected (I15).
    let missing_grant_ticket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&alice.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-relay-ok".to_string(),
            controller_spki_sha256: spki_a.to_string(),
            session_id: missing_session_id,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(missing_grant_ticket.status(), StatusCode::FORBIDDEN);

    // 2. Target device with allow_remote=false MUST be rejected (403 Forbidden).
    let disabled_ticket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&alice.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-relay-disabled".to_string(),
            controller_spki_sha256: spki_a.to_string(),
            session_id: missing_session_id,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(disabled_ticket.status(), StatusCode::FORBIDDEN);

    // Create a real persisted SPKI-bound SessionGrant for Alice -> dev-relay-ok.
    let alice_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-relay-ok".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: Some("uid-alice-relay".to_string()),
            client_name: Some("Alice Relay Ctrl".to_string()),
            controller_spki_sha256: Some(spki_a.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let session_id = alice_grant.session_id;

    // 3. Invalid SPKI rejected with 400 BadRequest.
    let bad_spki = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&alice.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-relay-ok".to_string(),
            controller_spki_sha256: "".to_string(),
            session_id,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_spki.status(), StatusCode::BAD_REQUEST);

    // 4. Valid RelayTicket issuance enforces honest boundary: business_bus=true, media_direct=false!
    let ticket: RelayTicket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&alice.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-relay-ok".to_string(),
            controller_spki_sha256: spki_a.to_string(),
            session_id,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ticket.target_device_id, "dev-relay-ok");
    assert_eq!(ticket.controller_spki_sha256, spki_a);
    assert_eq!(ticket.session_id, session_id);
    assert!(
        ticket.expires_at <= alice_grant.expires_at,
        "relay ticket expiry must never exceed its associated session grant"
    );
    assert!(ticket.supports_business_bus, "relay ticket must enable :48191 business bus");
    assert!(
        !ticket.supports_media_direct,
        "honest boundary: relay ticket MUST NEVER claim supports_media_direct == true"
    );

    // 5. Verify valid ticket passes.
    let verified: VerifyRelayTicketResponse = client
        .post(format!("{http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&alice.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket: ticket.clone(),
            expected_controller_spki_sha256: Some(spki_a.to_string()),
            expected_target_device_id: Some("dev-relay-ok".to_string()),
            expected_session_id: Some(session_id),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(verified.valid);
    assert!(verified.supports_business_bus);
    assert!(!verified.supports_media_direct);

    // 6. Tampering supports_media_direct -> true MUST be rejected (403 Forbidden).
    let mut forged_media = ticket.clone();
    forged_media.supports_media_direct = true;
    let media_tamper = client
        .post(format!("{http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&alice.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket: forged_media,
            expected_controller_spki_sha256: Some(spki_a.to_string()),
            expected_target_device_id: Some("dev-relay-ok".to_string()),
            expected_session_id: Some(session_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(media_tamper.status(), StatusCode::FORBIDDEN);

    // 7. Tampering target_device_id or token signature MUST fail with 401 Unauthorized.
    let mut tampered_target = ticket.clone();
    tampered_target.target_device_id = "dev-other".to_string();
    let target_tamper = client
        .post(format!("{http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&alice.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket: tampered_target,
            expected_controller_spki_sha256: Some(spki_a.to_string()),
            expected_target_device_id: None,
            expected_session_id: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(target_tamper.status(), StatusCode::UNAUTHORIZED);

    let mut tampered_sig = ticket.clone();
    tampered_sig.token.push('0');
    let sig_tamper = client
        .post(format!("{http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&alice.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket: tampered_sig,
            expected_controller_spki_sha256: Some(spki_a.to_string()),
            expected_target_device_id: None,
            expected_session_id: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(sig_tamper.status(), StatusCode::UNAUTHORIZED);

    // 8. Valid signature but mismatched expected SPKI or target device MUST fail with 403 Forbidden.
    let spki_mismatch = client
        .post(format!("{http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&alice.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket: ticket.clone(),
            expected_controller_spki_sha256: Some(spki_b.to_string()),
            expected_target_device_id: Some("dev-relay-ok".to_string()),
            expected_session_id: Some(session_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(spki_mismatch.status(), StatusCode::FORBIDDEN);

    let target_mismatch = client
        .post(format!("{http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&alice.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket: ticket.clone(),
            expected_controller_spki_sha256: Some(spki_a.to_string()),
            expected_target_device_id: Some("dev-different".to_string()),
            expected_session_id: Some(session_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(target_mismatch.status(), StatusCode::FORBIDDEN);

    // 9. Ticket signed by server 1 MUST fail verification on server 2 (independent signing key).
    let wrong_server = client
        .post(format!("{other_http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&other_server_user.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket: ticket.clone(),
            expected_controller_spki_sha256: Some(spki_a.to_string()),
            expected_target_device_id: Some("dev-relay-ok".to_string()),
            expected_session_id: Some(session_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_server.status(), StatusCode::UNAUTHORIZED);

    // 10. Cross-account assist grant allows Bob to mint a relay ticket, and revoking assist invalidates it.
    let assist_ticket: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-relay-ok".to_string()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let assist_redeemed: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: assist_ticket.nine_digit_code,
            temp_code: assist_ticket.temp_code,
            controller_device_id: "dev-bob-helper".to_string(),
            controller_spki_sha256: spki_b.to_string(),
            controller_name: "Bob Helper".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let bob_relay_ticket: RelayTicket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&bob.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-relay-ok".to_string(),
            controller_spki_sha256: spki_b.to_string(),
            session_id: assist_redeemed.grant.session_id,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(bob_relay_ticket.supports_business_bus);
    assert!(!bob_relay_ticket.supports_media_direct);

    // Revoking Alice's assist ticket immediately invalidates Bob's relay ticket verification!
    client
        .post(format!(
            "{http_base}/api/v1/assist/tickets/{}/revoke",
            assist_ticket.assist_id
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let revoked_relay_verify = client
        .post(format!("{http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&alice.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket: bob_relay_ticket,
            expected_controller_spki_sha256: Some(spki_b.to_string()),
            expected_target_device_id: Some("dev-relay-ok".to_string()),
            expected_session_id: Some(assist_redeemed.grant.session_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_relay_verify.status(), StatusCode::FORBIDDEN);

    // 11. Relay candidates report & query: strips Clash fake-IP (198.18.x.x), keeps Tailscale (100.64.x.x), enforces ownership.
    let reported: RelayCandidatesResponse = client
        .post(format!("{http_base}/api/v1/relay/candidates"))
        .bearer_auth(&alice.access_token)
        .json(&ReportRelayCandidatesRequest {
            device_id: "dev-relay-ok".to_string(),
            candidates: vec![
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "198.18.0.2:48189".to_string(),
                    priority: 100,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::P2pVirtual,
                    addr: "100.64.22.10:48189".to_string(),
                    priority: 85,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "192.168.10.50:48189".to_string(),
                    priority: 100,
                },
            ],
            ttl_secs: Some(300),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reported.candidates.len(), 2);
    assert!(reported
        .candidates
        .iter()
        .any(|c| c.candidate_type == CandidateType::P2pVirtual && c.addr == "100.64.22.10:48189"));
    assert!(reported
        .candidates
        .iter()
        .all(|c| !c.addr.starts_with("198.18.")));

    let fetched: RelayCandidatesResponse = client
        .get(format!("{http_base}/api/v1/relay/candidates/dev-relay-ok"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fetched.candidates, reported.candidates);

    // Cross-account candidate query and report by Bob MUST fail with 404 NotFound.
    let bob_get_cands = client
        .get(format!("{http_base}/api/v1/relay/candidates/dev-relay-ok"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_get_cands.status(), StatusCode::NOT_FOUND);

    let bob_post_cands = client
        .post(format!("{http_base}/api/v1/relay/candidates"))
        .bearer_auth(&bob.access_token)
        .json(&ReportRelayCandidatesRequest {
            device_id: "dev-relay-ok".to_string(),
            candidates: vec![],
            ttl_secs: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bob_post_cands.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn relay_ticket_expiry_rejection() {
    let (http_base, ws_base) = spawn_p4_server_with_grant_ttl(1).await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "relay-exp@example.com", "Alice").await;
    let _ws = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-relay-exp", "Expiring Host", true),
    )
    .await;

    let spki = "spki-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-relay-exp".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(spki.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let session_id = grant.session_id;

    let ticket: RelayTicket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&alice.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-relay-exp".to_string(),
            controller_spki_sha256: spki.to_string(),
            session_id,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ticket.expires_at <= grant.expires_at);

    // Report short-lived relay candidates (1s TTL) alongside the 1s relay ticket.
    client
        .post(format!("{http_base}/api/v1/relay/candidates"))
        .bearer_auth(&alice.access_token)
        .json(&ReportRelayCandidatesRequest {
            device_id: "dev-relay-exp".to_string(),
            candidates: vec![ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: "100.64.99.1:48189".to_string(),
                priority: 90,
            }],
            ttl_secs: Some(1),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Immediate verify succeeds while unexpired.
    let ok = client
        .post(format!("{http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&alice.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket: ticket.clone(),
            expected_controller_spki_sha256: Some(spki.to_string()),
            expected_target_device_id: Some("dev-relay-exp".to_string()),
            expected_session_id: Some(session_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    // Wait for TTL expiry -> ticket verify MUST reject with 401 and expired candidates MUST not be returned.
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let expired = client
        .post(format!("{http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&alice.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket,
            expected_controller_spki_sha256: Some(spki.to_string()),
            expected_target_device_id: Some("dev-relay-exp".to_string()),
            expected_session_id: Some(session_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);

    let expired_cands: RelayCandidatesResponse = client
        .get(format!("{http_base}/api/v1/relay/candidates/dev-relay-exp"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        expired_cands.candidates.is_empty(),
        "expired relay candidates must not be returned"
    );
}

#[test]
fn p4_sqlite_stores_coexist_with_core_database_and_migrate_idempotently() {
    let db_path = std::env::temp_dir().join(format!("lp-p4-shared-sqlite-{}.db", Uuid::new_v4()));
    let now = chrono::Utc::now();

    let persisted_code = {
        let core_db = Database::open(&db_path).expect("open core Database");
        let assist = AssistStore::open(&db_path).expect("open AssistStore on same sqlite");
        let partners = PartnersStore::open(&db_path).expect("open PartnersStore on same sqlite");
        let relay = RelayStore::open(&db_path).expect("open RelayStore on same sqlite");

        let user = core_db
            .create_user("coexist@example.com", "Coexist", "hash")
            .expect("create user in core db");
        let id = assist
            .get_or_create_identity(&user.user_id, Some("dev-co-1"), "dev-co-1", None, now)
            .expect("create assist identity");
        partners
            .upsert_remark(&user.user_id, "dev-co-1", "持久备注", now)
            .expect("persist remark");
        relay
            .upsert_candidates(
                &user.user_id,
                "dev-co-1",
                &[ConnectionCandidate {
                    candidate_type: CandidateType::P2pVirtual,
                    addr: "100.64.1.9:48189".to_string(),
                    priority: 90,
                }],
                now,
                now + chrono::Duration::minutes(10),
            )
            .expect("persist candidates");
        (user.user_id, id.nine_digit_code)
    };

    // Reopen all 4 stores on the same file -> idempotent CREATE TABLE IF NOT EXISTS + durable data.
    {
        let core_db = Database::open(&db_path).expect("reopen core Database");
        let assist = AssistStore::open(&db_path).expect("reopen AssistStore");
        let partners = PartnersStore::open(&db_path).expect("reopen PartnersStore");
        let relay = RelayStore::open(&db_path).expect("reopen RelayStore");

        assert!(core_db.find_user_by_id(&persisted_code.0).unwrap().is_some());
        let id = assist
            .get_or_create_identity(
                &persisted_code.0,
                Some("dev-co-1"),
                "dev-co-1",
                None,
                now,
            )
            .expect("read persisted identity");
        assert_eq!(id.nine_digit_code, persisted_code.1);

        let remarks = partners.list_remarks(&persisted_code.0).unwrap();
        assert_eq!(remarks.get("dev-co-1").map(String::as_str), Some("持久备注"));

        let cands = relay
            .get_candidates(&persisted_code.0, "dev-co-1", now)
            .unwrap()
            .expect("persisted candidates present");
        assert_eq!(cands.candidates.len(), 1);
        assert_eq!(cands.candidates[0].addr, "100.64.1.9:48189");
    }

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
}

async fn assert_no_signal<S>(ws: &mut S, wait: Duration)
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let result = tokio::time::timeout(wait, async {
        while let Some(Ok(frame)) = ws.next().await {
            if let Message::Text(text) = frame {
                if let Ok(msg) = serde_json::from_str::<SignalingMessage>(&text) {
                    return Some(msg);
                }
            }
        }
        None
    })
    .await;

    if let Ok(Some(unexpected)) = result {
        panic!("expected no signaling message, but received {unexpected:?}");
    }
}

/// C14 regression: simultaneous redeem + revoke on both shared file-backed SQLite (single
/// `BEGIN IMMEDIATE` transaction) and separate in-memory stores must NEVER leave
/// `(ticket == revoked && grant.revoked == false)`.
#[tokio::test]
async fn assist_concurrent_redeem_and_revoke_never_leaves_unrevoked_grant() {
    use axum::{routing::{get, post}, Router};

    let db_path = std::env::temp_dir().join(format!("lp-c14-race-{}.db", Uuid::new_v4()));
    let db = Database::open(&db_path).expect("open shared sqlite db");
    let assist_store = AssistStore::open(&db_path).expect("open shared assist store");
    let state = AppState::new(db.clone(), "c14-race-jwt-secret-0123456789".to_string());

    let app = Router::new()
        .route("/api/v1/auth/register", post(linkpulse_server::routes::register))
        .route(
            "/api/v1/sessions/{session_id}/consume",
            post(linkpulse_server::routes::consume_session),
        )
        .route("/ws/v1/signal", get(linkpulse_server::ws::ws_signal_handler))
        .merge(linkpulse_server::assist::routes_with_store(
            assist_store.clone(),
        ))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    let http_base = format!("http://{addr}");
    let ws_base = format!("ws://{addr}");
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve c14 app");
    });

    let client = reqwest::Client::new();
    let alice = register_user(&client, &http_base, "c14-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "c14-bob@example.com", "Bob").await;

    let _ws_alice = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c14-host", "C14 Host", true),
    )
    .await;

    let helper_spki = "spki-1414141414141414141414141414141414141414141414141414141414141414";

    for round in 0..25usize {
        let ticket: AssistCodeTicket = client
            .post(format!("{http_base}/api/v1/assist/tickets"))
            .bearer_auth(&alice.access_token)
            .json(&CreateAssistTicketRequest {
                device_id: Some("dev-c14-host".to_string()),
                ..Default::default()
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let c1 = client.clone();
        let c2 = client.clone();
        let redeem_url = format!("{http_base}/api/v1/assist/redeem");
        let revoke_url = format!("{http_base}/api/v1/assist/tickets/{}/revoke", ticket.assist_id);
        let bob_tok = bob.access_token.clone();
        let alice_tok = alice.access_token.clone();
        let redeem_req = AssistRedeemRequest {
            nine_digit_code: ticket.nine_digit_code.clone(),
            temp_code: ticket.temp_code.clone(),
            controller_device_id: format!("dev-bob-c14-{round}"),
            controller_spki_sha256: helper_spki.to_string(),
            controller_name: format!("Bob-{round}"),
        };

        let redeem_fut = async move {
            b1.wait().await;
            let resp = c1
                .post(redeem_url)
                .bearer_auth(bob_tok)
                .json(&redeem_req)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let body = if status == StatusCode::OK {
                Some(resp.json::<AssistRedeemResponse>().await.unwrap())
            } else {
                None
            };
            (status, body)
        };

        let revoke_fut = async move {
            b2.wait().await;
            let resp = c2
                .post(revoke_url)
                .bearer_auth(alice_tok)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let body = resp.json::<RevokeAssistTicketResponse>().await.unwrap();
            (status, body)
        };

        let ((redeem_status, redeem_body), (revoke_status, revoke_body)) =
            tokio::join!(redeem_fut, revoke_fut);

        assert_eq!(revoke_status, StatusCode::OK);
        assert!(revoke_body.revoked);
        assert_eq!(revoke_body.state, AssistSessionState::Revoked);

        let (ticket_state, ticket_revoked, stored_grant_sid) = assist_store
            .get_ticket_state(ticket.assist_id)
            .expect("query ticket state")
            .expect("ticket must exist");
        assert_eq!(ticket_state, AssistSessionState::Revoked);
        assert!(ticket_revoked);

        match (redeem_status, redeem_body) {
            (StatusCode::OK, Some(redeemed)) => {
                // Redeem committed before revoke: revoke MUST have revoked the inserted grant.
                assert_eq!(stored_grant_sid, Some(redeemed.grant.session_id));
                let grant_row = db
                    .get_session_grant(redeemed.grant.session_id)
                    .expect("query session_grants")
                    .expect("grant row must exist");
                assert!(
                    !(ticket_state == AssistSessionState::Revoked && !grant_row.revoked),
                    "C14 invariant violated on round {round}: revoked ticket has unrevoked grant!"
                );
                assert!(grant_row.revoked);

                // Consuming that grant over HTTP MUST fail with 403 Forbidden.
                let consume_resp = client
                    .post(format!(
                        "{http_base}/api/v1/sessions/{}/consume",
                        redeemed.grant.session_id
                    ))
                    .bearer_auth(&alice.access_token)
                    .json(&ConsumeSessionRequest {
                        token: redeemed.grant.token,
                        controller_spki_sha256: Some(helper_spki.to_string()),
                    })
                    .send()
                    .await
                    .unwrap();
                assert_eq!(consume_resp.status(), StatusCode::FORBIDDEN);
            }
            (StatusCode::FORBIDDEN, None) => {
                // Revoke committed before redeem: no grant may have been created.
                assert_eq!(stored_grant_sid, None);
            }
            (other, _) => {
                panic!("unexpected redeem status on round {round}: {other}");
            }
        }
    }

    server_task.abort();
    drop(db);
    drop(assist_store);
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));

    // Also exercise the in-memory separate-store path (default build_router test configuration).
    let (mem_http, mem_ws) = spawn_p4_server().await;
    let mem_alice = register_user(&client, &mem_http, "c14-mem-alice@example.com", "Alice").await;
    let mem_bob = register_user(&client, &mem_http, "c14-mem-bob@example.com", "Bob").await;
    let _ws_mem = register_device_via_ws(
        &mem_ws,
        &mem_alice.access_token,
        sample_device("dev-c14-mem", "C14 Mem Host", true),
    )
    .await;

    for round in 0..15usize {
        let ticket: AssistCodeTicket = client
            .post(format!("{mem_http}/api/v1/assist/tickets"))
            .bearer_auth(&mem_alice.access_token)
            .json(&CreateAssistTicketRequest {
                device_id: Some("dev-c14-mem".to_string()),
                ..Default::default()
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let c1 = client.clone();
        let c2 = client.clone();
        let redeem_url = format!("{mem_http}/api/v1/assist/redeem");
        let revoke_url = format!("{mem_http}/api/v1/assist/tickets/{}/revoke", ticket.assist_id);
        let bob_tok = mem_bob.access_token.clone();
        let alice_tok = mem_alice.access_token.clone();
        let redeem_req = AssistRedeemRequest {
            nine_digit_code: ticket.nine_digit_code.clone(),
            temp_code: ticket.temp_code.clone(),
            controller_device_id: format!("dev-bob-mem-{round}"),
            controller_spki_sha256: helper_spki.to_string(),
            controller_name: format!("MemBob-{round}"),
        };

        let redeem_fut = async move {
            b1.wait().await;
            let resp = c1
                .post(redeem_url)
                .bearer_auth(bob_tok)
                .json(&redeem_req)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let body = if status == StatusCode::OK {
                Some(resp.json::<AssistRedeemResponse>().await.unwrap())
            } else {
                None
            };
            (status, body)
        };

        let revoke_fut = async move {
            b2.wait().await;
            let resp = c2
                .post(revoke_url)
                .bearer_auth(alice_tok)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            resp.json::<RevokeAssistTicketResponse>().await.unwrap()
        };

        let ((redeem_status, redeem_body), revoke_body) = tokio::join!(redeem_fut, revoke_fut);
        assert!(revoke_body.revoked);
        if let (StatusCode::OK, Some(redeemed)) = (redeem_status, redeem_body) {
            let consume_resp = client
                .post(format!(
                    "{mem_http}/api/v1/sessions/{}/consume",
                    redeemed.grant.session_id
                ))
                .bearer_auth(&mem_alice.access_token)
                .json(&ConsumeSessionRequest {
                    token: redeemed.grant.token,
                    controller_spki_sha256: Some(helper_spki.to_string()),
                })
                .send()
                .await
                .unwrap();
            assert_eq!(
                consume_resp.status(),
                StatusCode::FORBIDDEN,
                "in-memory C14 round {round}: revoked ticket must never leave consumable grant"
            );
        } else {
            assert_eq!(redeem_status, StatusCode::FORBIDDEN);
        }
    }
}

/// C13 regression: revoking an active assist session or regular session grant over HTTP
/// immediately pushes `SignalingMessage::SessionGrantRevoked` to the connected target host WS.
#[tokio::test]
async fn assist_and_session_revoke_pushes_session_grant_revoked_to_host_ws() {
    let (http_base, ws_base) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "c13-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "c13-bob@example.com", "Bob").await;

    let mut ws_host = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c13-host", "C13 Target Host", true),
    )
    .await;
    let mut ws_other = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c13-other", "C13 Unrelated Host", true),
    )
    .await;
    // Drain ws_host's DeviceStateUpdated for dev-c13-other coming online.
    let _ = recv_signal(&mut ws_host).await;

    let helper_spki = "spki-1313131313131313131313131313131313131313131313131313131313131313";

    // 1. Active assist ticket revoke -> target host immediately receives SessionGrantRevoked with assist_id.
    let ticket: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-c13-host".to_string()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let redeemed: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket.nine_digit_code,
            temp_code: ticket.temp_code,
            controller_device_id: "dev-bob-c13".to_string(),
            controller_spki_sha256: helper_spki.to_string(),
            controller_name: "Bob Helper".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Target host immediately learns the live session via AssistSessionActivated (C13/I18).
    match recv_signal(&mut ws_host).await {
        SignalingMessage::AssistSessionActivated {
            assist_id,
            session_id,
            target_device_id,
            controller_device_id,
            controller_spki_sha256,
            allowed_permissions,
            expires_at,
        } => {
            assert_eq!(assist_id, ticket.assist_id);
            assert_eq!(session_id, redeemed.grant.session_id);
            assert_eq!(target_device_id, "dev-c13-host");
            assert_eq!(controller_device_id, "dev-bob-c13");
            assert_eq!(controller_spki_sha256, helper_spki);
            assert_eq!(allowed_permissions, redeemed.grant.allowed_permissions);
            assert_eq!(expires_at, redeemed.grant.expires_at);
        }
        other => panic!("expected AssistSessionActivated on host WS, got {other:?}"),
    }
    assert_no_signal(&mut ws_other, Duration::from_millis(150)).await;

    let revoke_resp: RevokeAssistTicketResponse = client
        .post(format!(
            "{http_base}/api/v1/assist/tickets/{}/revoke",
            ticket.assist_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({ "reason": "host_ended_assist" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(revoke_resp.revoked);
    assert!(revoke_resp.grant_revoked);

    match recv_signal(&mut ws_host).await {
        SignalingMessage::SessionGrantRevoked {
            session_id,
            target_device_id,
            assist_id,
            reason,
        } => {
            assert_eq!(session_id, redeemed.grant.session_id);
            assert_eq!(target_device_id, "dev-c13-host");
            assert_eq!(assist_id, Some(ticket.assist_id));
            assert_eq!(reason.as_deref(), Some("host_ended_assist"));
        }
        other => panic!("expected SessionGrantRevoked on host WS, got {other:?}"),
    }
    assert_no_signal(&mut ws_other, Duration::from_millis(200)).await;

    // 2. Regular session grant revoke -> target host immediately receives SessionGrantRevoked (assist_id=None).
    let grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-c13-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(helper_spki.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/revoke",
            grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({ "reason": "manual_session_kick" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    match recv_signal(&mut ws_host).await {
        SignalingMessage::SessionGrantRevoked {
            session_id,
            target_device_id,
            assist_id,
            reason,
        } => {
            assert_eq!(session_id, grant.session_id);
            assert_eq!(target_device_id, "dev-c13-host");
            assert_eq!(assist_id, None);
            assert_eq!(reason.as_deref(), Some("manual_session_kick"));
        }
        other => panic!("expected SessionGrantRevoked after revoke_session, got {other:?}"),
    }
    assert_no_signal(&mut ws_other, Duration::from_millis(200)).await;
}

/// I15 regression: proves (a) relay ticket `expires_at` is strictly capped to `grant.expires_at`
/// even when server `grant_ttl_secs` is much longer, and (b) `verify_relay_ticket` and
/// `issue_relay_ticket` reject tickets whose associated `session_grant` has expired, been
/// revoked, is missing, or is SPKI-mismatched.
#[tokio::test]
async fn relay_ticket_caps_expiry_to_grant_and_rejects_expired_or_revoked_grant() {
    // Server default grant TTL is 180s, much longer than the 2s assist grant we issue below.
    let (http_base, ws_base) = spawn_p4_server_with_grant_ttl(180).await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "i15-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "i15-bob@example.com", "Bob").await;

    let _ws_host = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-i15-host", "I15 Host", true),
    )
    .await;

    let bob_spki = "spki-1515151515151515151515151515151515151515151515151515151515151515";
    let rogue_spki = "spki-9898989898989898989898989898989898989898989898989898989898989898";

    // (a) Short-lived 2-second assist grant on a 180s server -> relay ticket MUST cap to grant.expires_at.
    let assist_ticket: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-i15-host".to_string()),
            max_duration_secs: Some(2),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let redeemed: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: assist_ticket.nine_digit_code,
            temp_code: assist_ticket.temp_code,
            controller_device_id: "dev-bob-i15".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob I15".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // SPKI mismatch on issue_relay_ticket -> 403 Forbidden.
    let wrong_spki_issue = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&bob.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-i15-host".to_string(),
            controller_spki_sha256: rogue_spki.to_string(),
            session_id: redeemed.grant.session_id,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_spki_issue.status(), StatusCode::FORBIDDEN);

    let capped_ticket: RelayTicket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&bob.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-i15-host".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            session_id: redeemed.grant.session_id,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert!(
        capped_ticket.expires_at <= redeemed.grant.expires_at,
        "relay ticket expires_at ({}) MUST be <= grant.expires_at ({})",
        capped_ticket.expires_at,
        redeemed.grant.expires_at
    );
    assert!(
        capped_ticket.expires_at <= chrono::Utc::now() + chrono::Duration::seconds(5),
        "relay ticket must be capped near the 2s grant TTL, not the 180s server TTL"
    );

    // Immediate verify succeeds while grant is live.
    let verify_live: VerifyRelayTicketResponse = client
        .post(format!("{http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&alice.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket: capped_ticket.clone(),
            expected_controller_spki_sha256: Some(bob_spki.to_string()),
            expected_target_device_id: Some("dev-i15-host".to_string()),
            expected_session_id: Some(redeemed.grant.session_id),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(verify_live.valid);
    assert!(verify_live.expires_at <= redeemed.grant.expires_at);

    // (b1) Once the 2s grant expires, BOTH verify_relay_ticket AND re-issuing MUST reject.
    tokio::time::sleep(Duration::from_millis(2300)).await;

    let verify_after_exp = client
        .post(format!("{http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&alice.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket: capped_ticket,
            expected_controller_spki_sha256: Some(bob_spki.to_string()),
            expected_target_device_id: Some("dev-i15-host".to_string()),
            expected_session_id: Some(redeemed.grant.session_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(verify_after_exp.status(), StatusCode::UNAUTHORIZED);

    let issue_after_exp = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&bob.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-i15-host".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            session_id: redeemed.grant.session_id,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(issue_after_exp.status(), StatusCode::FORBIDDEN);

    // (b2) Revoking a same-account SessionGrant immediately invalidates its relay ticket.
    let alice_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-i15-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(bob_spki.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let alice_ticket: RelayTicket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&alice.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-i15-host".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            session_id: alice_grant.session_id,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(alice_ticket.expires_at <= alice_grant.expires_at);

    client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/revoke",
            alice_grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let verify_revoked = client
        .post(format!("{http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&alice.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket: alice_ticket,
            expected_controller_spki_sha256: Some(bob_spki.to_string()),
            expected_target_device_id: Some("dev-i15-host".to_string()),
            expected_session_id: Some(alice_grant.session_id),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(verify_revoked.status(), StatusCode::FORBIDDEN);

    let reissue_revoked = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&alice.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-i15-host".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            session_id: alice_grant.session_id,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(reissue_revoked.status(), StatusCode::FORBIDDEN);
}

/// C12 regression: cross-account assist grant authorizes consumption by EITHER the explicitly
/// recorded redeemer (User B) OR the host owner (User A), strictly rejects unrelated third-party
/// User C, returns exact `expires_at`, enforces single-use anti-replay, and notifies Host A on
/// redeemer self-revocation.
#[tokio::test]
async fn c12_cross_account_assist_grant_authorizes_redeemer_and_owner_and_rejects_third_party_and_replay()
{
    let (http_base, ws_base) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "c12-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "c12-bob@example.com", "Bob").await;
    let charlie = register_user(&client, &http_base, "c12-charlie@example.com", "Charlie").await;

    let mut ws_host = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c12-host", "C12 Host", true),
    )
    .await;

    let bob_spki = "spki-1212121212121212121212121212121212121212121212121212121212121212";

    // Case 1: User A creates assist ticket -> User B redeems -> User C rejected -> User B consumes once -> replays rejected.
    let ticket1: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-c12-host".to_string()),
            max_duration_secs: Some(90),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let redeemed1: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket1.nine_digit_code,
            temp_code: ticket1.temp_code,
            controller_device_id: "dev-bob-c12".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob C12".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    match recv_signal(&mut ws_host).await {
        SignalingMessage::AssistSessionActivated { session_id, .. } => {
            assert_eq!(session_id, redeemed1.grant.session_id);
        }
        other => panic!("expected AssistSessionActivated for redeemed1 on Host A WS, got {other:?}"),
    }

    // Unrelated third-party User C MUST be rejected on consume (401/403), revoke (404), and relay ticket (404).
    let charlie_consume = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            redeemed1.grant.session_id
        ))
        .bearer_auth(&charlie.access_token)
        .json(&ConsumeSessionRequest {
            token: redeemed1.grant.token.clone(),
            controller_spki_sha256: Some(bob_spki.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert!(
        charlie_consume.status() == StatusCode::UNAUTHORIZED
            || charlie_consume.status() == StatusCode::FORBIDDEN,
        "unrelated third-party User C must be rejected with 401/403, got {}",
        charlie_consume.status()
    );

    let charlie_revoke = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/revoke",
            redeemed1.grant.session_id
        ))
        .bearer_auth(&charlie.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(charlie_revoke.status(), StatusCode::NOT_FOUND);

    let charlie_relay = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&charlie.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-c12-host".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            session_id: redeemed1.grant.session_id,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(charlie_relay.status(), StatusCode::NOT_FOUND);

    // Explicitly recorded redeemer User B consumes cleanly ONCE and gets exact `expires_at`.
    let bob_consumed: ConsumeSessionResponse = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            redeemed1.grant.session_id
        ))
        .bearer_auth(&bob.access_token)
        .json(&ConsumeSessionRequest {
            token: redeemed1.grant.token.clone(),
            controller_spki_sha256: Some(bob_spki.to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(bob_consumed.valid);
    assert_eq!(bob_consumed.session_id, redeemed1.grant.session_id);
    assert_eq!(bob_consumed.target_device_id, "dev-c12-host");
    assert_eq!(bob_consumed.controller_spki_sha256.as_deref(), Some(bob_spki));
    assert_eq!(bob_consumed.expires_at, Some(redeemed1.grant.expires_at));

    // Replay by either User B or Host User A MUST be rejected (401 Unauthorized).
    for token_bearer in [&bob.access_token, &alice.access_token] {
        let replay = client
            .post(format!(
                "{http_base}/api/v1/sessions/{}/consume",
                redeemed1.grant.session_id
            ))
            .bearer_auth(token_bearer)
            .json(&ConsumeSessionRequest {
                token: redeemed1.grant.token.clone(),
                controller_spki_sha256: Some(bob_spki.to_string()),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    }

    // Case 2: Host Owner User A can also consume the redeemed cross-account grant cleanly once.
    let ticket2: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-c12-host".to_string()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let redeemed2: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket2.nine_digit_code,
            temp_code: ticket2.temp_code,
            controller_device_id: "dev-bob-c12-2".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob C12 #2".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    match recv_signal(&mut ws_host).await {
        SignalingMessage::AssistSessionActivated { session_id, .. } => {
            assert_eq!(session_id, redeemed2.grant.session_id);
        }
        other => panic!("expected AssistSessionActivated for redeemed2 on Host A WS, got {other:?}"),
    }

    let alice_consumed: ConsumeSessionResponse = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            redeemed2.grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: redeemed2.grant.token.clone(),
            controller_spki_sha256: Some(bob_spki.to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(alice_consumed.valid);
    assert_eq!(alice_consumed.expires_at, Some(redeemed2.grant.expires_at));

    let bob_replay_after_alice = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            redeemed2.grant.session_id
        ))
        .bearer_auth(&bob.access_token)
        .json(&ConsumeSessionRequest {
            token: redeemed2.grant.token,
            controller_spki_sha256: Some(bob_spki.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bob_replay_after_alice.status(), StatusCode::UNAUTHORIZED);

    // Case 3: Redeemer User B self-revoking the assist grant notifies Host A's WS and blocks consume.
    let ticket3: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-c12-host".to_string()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let redeemed3: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket3.nine_digit_code,
            temp_code: ticket3.temp_code,
            controller_device_id: "dev-bob-c12-3".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob C12 #3".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    match recv_signal(&mut ws_host).await {
        SignalingMessage::AssistSessionActivated { session_id, .. } => {
            assert_eq!(session_id, redeemed3.grant.session_id);
        }
        other => panic!("expected AssistSessionActivated for redeemed3 on Host A WS, got {other:?}"),
    }

    client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/revoke",
            redeemed3.grant.session_id
        ))
        .bearer_auth(&bob.access_token)
        .json(&serde_json::json!({ "reason": "helper_disconnected" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    match recv_signal(&mut ws_host).await {
        SignalingMessage::SessionGrantRevoked {
            session_id,
            target_device_id,
            reason,
            ..
        } => {
            assert_eq!(session_id, redeemed3.grant.session_id);
            assert_eq!(target_device_id, "dev-c12-host");
            assert_eq!(reason.as_deref(), Some("helper_disconnected"));
        }
        other => panic!("expected SessionGrantRevoked on Host A WS, got {other:?}"),
    }

    let consume_revoked = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            redeemed3.grant.session_id
        ))
        .bearer_auth(&bob.access_token)
        .json(&ConsumeSessionRequest {
            token: redeemed3.grant.token,
            controller_spki_sha256: Some(bob_spki.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(consume_revoked.status(), StatusCode::FORBIDDEN);
}

/// C14 regression: a separate disconnected `AssistStore` that does NOT share the core transactional
/// SQLite `Database` MUST fail closed on ticket issuance, redemption, and revocation with zero
/// non-transactional compensation fallback.
#[tokio::test]
async fn c14_disconnected_assist_store_fails_closed_without_compensation_fallback() {
    use axum::{routing::post, Router};

    let core_db = Database::open_in_memory().expect("open core in-memory db");
    let separate_assist = AssistStore::open_in_memory().expect("open disconnected assist store");
    let state = AppState::new(core_db.clone(), "c14-failclosed-jwt-secret-0123456789".to_string());

    let app = Router::new()
        .route("/api/v1/auth/register", post(linkpulse_server::routes::register))
        .merge(linkpulse_server::assist::routes_with_store(separate_assist))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    let http_base = format!("http://{addr}");
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve app");
    });

    let client = reqwest::Client::new();
    let alice = register_user(&client, &http_base, "c14-iso-alice@example.com", "Alice").await;

    // Creating an assist ticket against a disconnected store MUST fail closed (500).
    let create_resp = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-iso".to_string()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        create_resp.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "disconnected AssistStore must fail closed on ticket issuance"
    );

    // Revoking against a disconnected store MUST also fail closed (500).
    let revoke_resp = client
        .post(format!(
            "{http_base}/api/v1/assist/tickets/{}/revoke",
            Uuid::new_v4()
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        revoke_resp.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "disconnected AssistStore must fail closed on ticket revocation"
    );

    server_task.abort();
}

/// I14 regression: real Control Server WebSocket business-bus relay tunnel (`/api/v1/relay/tunnel`
/// and `/ws/relay`), verifying:
/// 1. `issue_relay_ticket` returns `ws://<host>/api/v1/relay/tunnel`,
/// 2. invalid / tampered / SPKI-mismatched / unauthenticated connections are rejected before upgrade,
/// 3. controller and host pair by `(ticket_id, session_id)` and exchange opaque TLS 1.3 mTLS binary
///    frames bit-for-bit without TLS termination (including early pipelined frames before host joins),
/// 4. duplicate-role and third-party connections are rejected with 409 Conflict,
/// 5. revoking the session grant immediately terminates live relay tunnels and blocks reconnection,
/// 6. hard `min(ticket.expires_at, grant.expires_at)` timeout terminates live tunnels and rejects
///    expired tickets.
#[tokio::test]
async fn i14_relay_tunnel_end_to_end_opaque_mtls_forwarding_and_rejections() {
    use linkpulse_server::relay::{
        RELAY_CONTROLLER_SPKI_HEADER, RELAY_PROTOCOL_HEADER, RELAY_PROTOCOL_VERSION,
        RELAY_ROLE_HEADER, RELAY_SESSION_ID_HEADER, RELAY_TARGET_DEVICE_HEADER,
        RELAY_TICKET_HEADER, RELAY_TICKET_ID_HEADER,
    };

    let (http_base, ws_base) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "i14-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "i14-bob@example.com", "Bob").await;

    let _ws_host_signal = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-i14-host", "I14 Host", true),
    )
    .await;

    let ctrl_spki = "spki-1414141414141414141414141414141414141414141414141414141414141414";
    let wrong_spki = "spki-ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    let grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-i14-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(ctrl_spki.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let ticket: RelayTicket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&alice.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-i14-host".to_string(),
            controller_spki_sha256: ctrl_spki.to_string(),
            session_id: grant.session_id,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // 1. Server-issued `relay_url` MUST return the strict relative path `/api/v1/relay/tunnel`
    //    when no trusted server env URL is configured (N10), resolved against client's trusted origin.
    assert_eq!(ticket.relay_url, linkpulse_server::relay::RELAY_TUNNEL_PATH);
    let resolved_tunnel_url = format!("{ws_base}{}", ticket.relay_url);
    assert!(ticket.supports_business_bus);
    assert!(!ticket.supports_media_direct);

    // 2. Reject unauthenticated, tampered, SPKI-mismatched, and wrong-protocol WS upgrade requests.
    let unauth_err = connect_async(&resolved_tunnel_url)
        .await
        .expect_err("unauthenticated relay tunnel must be rejected");
    assert!(
        matches!(
            unauth_err,
            tokio_tungstenite::tungstenite::Error::Http(ref resp) if resp.status() == 401
        ),
        "expected HTTP 401 for unauthenticated tunnel, got {unauth_err:?}"
    );

    let mut bad_token_req = resolved_tunnel_url.clone().into_client_request().unwrap();
    bad_token_req
        .headers_mut()
        .insert(RELAY_PROTOCOL_HEADER, HeaderValue::from_static(RELAY_PROTOCOL_VERSION));
    bad_token_req.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {}00", ticket.token)).unwrap(),
    );
    bad_token_req.headers_mut().insert(
        RELAY_TICKET_ID_HEADER,
        HeaderValue::from_str(&ticket.ticket_id.to_string()).unwrap(),
    );
    bad_token_req.headers_mut().insert(
        RELAY_SESSION_ID_HEADER,
        HeaderValue::from_str(&ticket.session_id.to_string()).unwrap(),
    );
    bad_token_req.headers_mut().insert(
        RELAY_CONTROLLER_SPKI_HEADER,
        HeaderValue::from_str(ctrl_spki).unwrap(),
    );
    let bad_token_err = connect_async(bad_token_req)
        .await
        .expect_err("tampered relay ticket token must be rejected");
    assert!(matches!(
        bad_token_err,
        tokio_tungstenite::tungstenite::Error::Http(ref resp) if resp.status() == 401
    ));

    let mut wrong_spki_req = resolved_tunnel_url.clone().into_client_request().unwrap();
    wrong_spki_req.headers_mut().insert(
        RELAY_TICKET_HEADER,
        HeaderValue::from_str(&ticket.token).unwrap(),
    );
    wrong_spki_req.headers_mut().insert(
        RELAY_TICKET_ID_HEADER,
        HeaderValue::from_str(&ticket.ticket_id.to_string()).unwrap(),
    );
    wrong_spki_req.headers_mut().insert(
        RELAY_SESSION_ID_HEADER,
        HeaderValue::from_str(&ticket.session_id.to_string()).unwrap(),
    );
    wrong_spki_req.headers_mut().insert(
        RELAY_CONTROLLER_SPKI_HEADER,
        HeaderValue::from_str(wrong_spki).unwrap(),
    );
    let wrong_spki_err = connect_async(wrong_spki_req)
        .await
        .expect_err("SPKI-mismatched relay tunnel must be rejected");
    assert!(matches!(
        wrong_spki_err,
        tokio_tungstenite::tungstenite::Error::Http(ref resp) if resp.status() == 403
    ));

    // 3. Connect controller via `LP-RELAY-V1` headers (matching `p2p_relay.rs` `RelayBusBridge`)
    //    and immediately pipeline an opaque TLS 1.3 ClientHello binary frame before host joins.
    let build_controller_req = |url: &str, t: &RelayTicket| {
        let mut req = url.into_client_request().unwrap();
        req.headers_mut().insert(
            RELAY_PROTOCOL_HEADER,
            HeaderValue::from_static(RELAY_PROTOCOL_VERSION),
        );
        req.headers_mut().insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {}", t.token)).unwrap(),
        );
        req.headers_mut().insert(
            RELAY_TICKET_ID_HEADER,
            HeaderValue::from_str(&t.ticket_id.to_string()).unwrap(),
        );
        req.headers_mut().insert(
            RELAY_SESSION_ID_HEADER,
            HeaderValue::from_str(&t.session_id.to_string()).unwrap(),
        );
        req.headers_mut().insert(
            RELAY_TARGET_DEVICE_HEADER,
            HeaderValue::from_str(&t.target_device_id).unwrap(),
        );
        req.headers_mut().insert(
            RELAY_CONTROLLER_SPKI_HEADER,
            HeaderValue::from_str(&t.controller_spki_sha256).unwrap(),
        );
        req
    };

    let build_host_req = |url: &str, t: &RelayTicket, host_jwt: &str| {
        let mut req = url.into_client_request().unwrap();
        req.headers_mut().insert(
            RELAY_TICKET_HEADER,
            HeaderValue::from_str(&t.token).unwrap(),
        );
        req.headers_mut().insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {host_jwt}")).unwrap(),
        );
        req.headers_mut().insert(
            RELAY_TICKET_ID_HEADER,
            HeaderValue::from_str(&t.ticket_id.to_string()).unwrap(),
        );
        req.headers_mut().insert(
            RELAY_SESSION_ID_HEADER,
            HeaderValue::from_str(&t.session_id.to_string()).unwrap(),
        );
        req.headers_mut().insert(
            RELAY_TARGET_DEVICE_HEADER,
            HeaderValue::from_str(&t.target_device_id).unwrap(),
        );
        req.headers_mut().insert(
            RELAY_CONTROLLER_SPKI_HEADER,
            HeaderValue::from_str(&t.controller_spki_sha256).unwrap(),
        );
        req.headers_mut()
            .insert(RELAY_ROLE_HEADER, HeaderValue::from_static("host"));
        req
    };

    let (mut ctrl_ws, _) = connect_async(build_controller_req(&resolved_tunnel_url, &ticket))
        .await
        .expect("controller connects to /api/v1/relay/tunnel");

    // Duplicate controller connection on same ticket MUST be rejected with 409 Conflict.
    let dup_ctrl_err = connect_async(build_controller_req(&resolved_tunnel_url, &ticket))
        .await
        .expect_err("duplicate controller role must be rejected");
    assert!(matches!(
        dup_ctrl_err,
        tokio_tungstenite::tungstenite::Error::Http(ref resp) if resp.status() == 409
    ));

    // Unrelated User B attempting to impersonate Host role with Bob's JWT MUST be rejected (403).
    let wrong_host_err = connect_async(build_host_req(
        &resolved_tunnel_url,
        &ticket,
        &bob.access_token,
    ))
    .await
    .expect_err("non-owner JWT impersonating host role must be rejected");
    assert!(matches!(
        wrong_host_err,
        tokio_tungstenite::tungstenite::Error::Http(ref resp) if resp.status() == 403
    ));

    // Simulated opaque TLS 1.3 ClientHello record bytes (sent BEFORE host joins).
    let tls_client_hello: Vec<u8> = vec![
        0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c, 0x03, 0x03, 0xde, 0xad, 0xbe, 0xef,
        0xca, 0xfe, 0xba, 0xbe, 0x42, 0x99,
    ];
    ctrl_ws
        .send(Message::Binary(tls_client_hello.clone().into()))
        .await
        .expect("controller sends pipelined opaque TLS record");

    let (mut host_ws, _) = connect_async(build_host_req(
        &resolved_tunnel_url,
        &ticket,
        &alice.access_token,
    ))
    .await
    .expect("host connects and pairs on /api/v1/relay/tunnel");

    // Third-party connection while active MUST be rejected with 409 Conflict.
    let hijack_err = connect_async(build_controller_req(&resolved_tunnel_url, &ticket))
        .await
        .expect_err("third connection to active relay slot must be rejected");
    assert!(matches!(
        hijack_err,
        tokio_tungstenite::tungstenite::Error::Http(ref resp) if resp.status() == 409
    ));

    // Host receives the exact opaque TLS 1.3 ClientHello bytes unmodified.
    let received_by_host = tokio::time::timeout(Duration::from_secs(3), host_ws.next())
        .await
        .expect("host recv timeout")
        .expect("host stream open")
        .expect("host binary frame");
    assert_eq!(received_by_host, Message::Binary(tls_client_hello.into()));

    // Host sends simulated opaque TLS 1.3 ServerHello + CertificateVerify bytes back.
    let tls_server_hello: Vec<u8> = vec![
        0x16, 0x03, 0x03, 0x00, 0x0c, 0x02, 0x00, 0x00, 0x08, 0x13, 0x01, 0xaa, 0xbb, 0xcc, 0xdd,
        0xee, 0xff,
    ];
    host_ws
        .send(Message::Binary(tls_server_hello.clone().into()))
        .await
        .expect("host sends opaque TLS ServerHello");

    let received_by_ctrl = tokio::time::timeout(Duration::from_secs(3), ctrl_ws.next())
        .await
        .expect("ctrl recv timeout")
        .expect("ctrl stream open")
        .expect("ctrl binary frame");
    assert_eq!(received_by_ctrl, Message::Binary(tls_server_hello.into()));

    // Cleanly close first tunnel pair so we can exercise `/ws/relay` alias + live revocation teardown.
    let _ = ctrl_ws.close(None).await;
    let _ = host_ws.close(None).await;
    drop(ctrl_ws);
    drop(host_ws);
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 4. Exercise `/ws/relay` alias with full `LP-RELAY-V1 ...` preamble in `X-LinkPulse-Relay-Ticket`
    //    AND verify live session revocation immediately tears down the active tunnel!
    let alias_url = format!("{ws_base}/ws/relay");
    let preamble = format!(
        "{RELAY_PROTOCOL_VERSION} {} {} {} {} {}",
        ticket.ticket_id,
        ticket.session_id,
        ticket.target_device_id,
        ticket.controller_spki_sha256,
        ticket.token
    );
    let mut alias_ctrl_req = alias_url.clone().into_client_request().unwrap();
    alias_ctrl_req
        .headers_mut()
        .insert(RELAY_TICKET_HEADER, HeaderValue::from_str(&preamble).unwrap());
    let mut alias_host_req = format!("{alias_url}?role=host")
        .into_client_request()
        .unwrap();
    alias_host_req
        .headers_mut()
        .insert(RELAY_TICKET_HEADER, HeaderValue::from_str(&preamble).unwrap());

    let (mut ctrl_ws2, _) = connect_async(alias_ctrl_req)
        .await
        .expect("controller connects on /ws/relay alias");
    let (mut host_ws2, _) = connect_async(alias_host_req)
        .await
        .expect("host connects on /ws/relay alias");

    let ping_bytes = b"\x17\x03\x03\x00\x05hello".to_vec();
    ctrl_ws2
        .send(Message::Binary(ping_bytes.clone().into()))
        .await
        .unwrap();
    let got2 = tokio::time::timeout(Duration::from_secs(3), host_ws2.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(got2, Message::Binary(ping_bytes.into()));

    // Revoke session grant -> active tunnel MUST tear down promptly and block reconnection (403).
    client
        .post(format!("{http_base}/api/v1/sessions/{}/revoke", grant.session_id))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let ctrl_closed = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(msg)) = ctrl_ws2.next().await {
            if matches!(msg, Message::Close(_)) {
                return true;
            }
        }
        true
    })
    .await
    .expect("controller tunnel must close promptly upon session revocation");
    assert!(ctrl_closed);

    let host_closed = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(msg)) = host_ws2.next().await {
            if matches!(msg, Message::Close(_)) {
                return true;
            }
        }
        true
    })
    .await
    .expect("host tunnel must close promptly upon session revocation");
    assert!(host_closed);

    let revoked_reconnect = connect_async(build_controller_req(&resolved_tunnel_url, &ticket))
        .await
        .expect_err("revoked ticket must be rejected on /api/v1/relay/tunnel");
    assert!(matches!(
        revoked_reconnect,
        tokio_tungstenite::tungstenite::Error::Http(ref resp) if resp.status() == 403
    ));

    // 5. Hard `min(ticket.expires_at, grant.expires_at)` timeout tears down an active tunnel
    //    and rejects connections once expired.
    let (short_http, short_ws) = spawn_p4_server_with_grant_ttl(2).await;
    let short_alice =
        register_user(&client, &short_http, "i14-exp-alice@example.com", "ShortAlice").await;
    let _ws_short_host = register_device_via_ws(
        &short_ws,
        &short_alice.access_token,
        sample_device("dev-i14-short", "I14 Short Host", true),
    )
    .await;

    let short_grant: SessionGrant = client
        .post(format!("{short_http}/api/v1/sessions"))
        .bearer_auth(&short_alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-i14-short".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(ctrl_spki.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let short_ticket: RelayTicket = client
        .post(format!("{short_http}/api/v1/relay/ticket"))
        .bearer_auth(&short_alice.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-i14-short".to_string(),
            controller_spki_sha256: ctrl_spki.to_string(),
            session_id: short_grant.session_id,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(short_ticket.expires_at <= short_grant.expires_at);
    assert_eq!(
        short_ticket.relay_url,
        linkpulse_server::relay::RELAY_TUNNEL_PATH
    );
    let short_resolved_url = format!("{short_ws}{}", short_ticket.relay_url);

    let (mut exp_ctrl_ws, _) =
        connect_async(build_controller_req(&short_resolved_url, &short_ticket))
            .await
            .expect("controller connects before expiry");
    let (mut exp_host_ws, _) = connect_async(build_host_req(
        &short_resolved_url,
        &short_ticket,
        &short_alice.access_token,
    ))
    .await
    .expect("host connects before expiry");

    // Tunnel MUST automatically close when the 2s hard deadline expires.
    let ctrl_expired = tokio::time::timeout(Duration::from_secs(4), async {
        while let Some(Ok(msg)) = exp_ctrl_ws.next().await {
            if matches!(msg, Message::Close(_)) {
                return true;
            }
        }
        true
    })
    .await
    .expect("controller tunnel must close when min(ticket, grant) expires");
    assert!(ctrl_expired);

    let host_expired = tokio::time::timeout(Duration::from_secs(4), async {
        while let Some(Ok(msg)) = exp_host_ws.next().await {
            if matches!(msg, Message::Close(_)) {
                return true;
            }
        }
        true
    })
    .await
    .expect("host tunnel must close when min(ticket, grant) expires");
    assert!(host_expired);

    let expired_reconnect =
        connect_async(build_controller_req(&short_resolved_url, &short_ticket))
            .await
            .expect_err("expired ticket must be rejected on /api/v1/relay/tunnel");
    assert!(matches!(
        expired_reconnect,
        tokio_tungstenite::tungstenite::Error::Http(ref resp) if resp.status() == 401
    ));
}

/// I14 regression: `POST /api/v1/relay/ticket` immediately pushes `SignalingMessage::RelayTunnelRequested`
/// to the connected target host's live WebSocket (for both same-account and cross-account assist grants),
/// isolates unrelated devices, and rejects any client-spoofed inbound `RelayTunnelRequested` WS frame.
#[tokio::test]
async fn i14_issue_relay_ticket_pushes_relay_tunnel_requested_to_host_ws_and_rejects_client_spoof() {
    let (http_base, ws_base) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "i14-push-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "i14-push-bob@example.com", "Bob").await;

    let mut ws_host = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-i14-push-host", "I14 Push Host", true),
    )
    .await;
    let mut ws_other = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-i14-push-other", "I14 Push Other", true),
    )
    .await;
    // Drain ws_host's DeviceStateUpdated for dev-i14-push-other coming online.
    let _ = recv_signal(&mut ws_host).await;

    let mut ws_ctrl = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-i14-push-ctrl", "I14 Push Ctrl", true),
    )
    .await;
    let _ = recv_signal(&mut ws_host).await;
    let _ = recv_signal(&mut ws_other).await;

    let ctrl_spki = "spki-14a414a414a414a414a414a414a414a414a414a414a414a414a414a414a414a4";
    let bob_spki = "spki-14b414b414b414b414b414b414b414b414b414b414b414b414b414b414b414b4";

    // 1. Same-account POST /api/v1/relay/ticket pushes RelayTunnelRequested to target host only.
    let grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-i14-push-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(ctrl_spki.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let ticket: RelayTicket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&alice.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-i14-push-host".to_string(),
            controller_spki_sha256: ctrl_spki.to_string(),
            session_id: grant.session_id,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    match recv_signal(&mut ws_host).await {
        SignalingMessage::RelayTunnelRequested { ticket: pushed } => {
            assert_eq!(pushed, ticket);
        }
        other => panic!("expected RelayTunnelRequested on target host WS, got {other:?}"),
    }
    assert_no_signal(&mut ws_other, Duration::from_millis(200)).await;
    assert_no_signal(&mut ws_ctrl, Duration::from_millis(100)).await;

    // 2. Cross-account assist POST /api/v1/relay/ticket by Bob routes RelayTunnelRequested to
    //    Alice's target host WS (`grant.user_id`), NOT Bob's account.
    let assist_ticket: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-i14-push-host".to_string()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let redeemed: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: assist_ticket.nine_digit_code,
            temp_code: assist_ticket.temp_code,
            controller_device_id: "dev-bob-i14".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob Relay Helper".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Drain AssistSessionActivated on Alice's host WS.
    match recv_signal(&mut ws_host).await {
        SignalingMessage::AssistSessionActivated { session_id, .. } => {
            assert_eq!(session_id, redeemed.grant.session_id);
        }
        other => panic!("expected AssistSessionActivated before cross-account relay, got {other:?}"),
    }

    let assist_relay_ticket: RelayTicket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&bob.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-i14-push-host".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            session_id: redeemed.grant.session_id,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    match recv_signal(&mut ws_host).await {
        SignalingMessage::RelayTunnelRequested { ticket: pushed } => {
            assert_eq!(pushed, assist_relay_ticket);
        }
        other => {
            panic!("expected cross-account RelayTunnelRequested on Alice host WS, got {other:?}")
        }
    }
    assert_no_signal(&mut ws_other, Duration::from_millis(200)).await;

    // 3. Client-spoofed inbound RelayTunnelRequested over WS MUST be rejected with Error and never forwarded.
    let spoofed_ticket = RelayTicket {
        ticket_id: Uuid::new_v4(),
        relay_url: format!("{ws_base}/api/v1/relay/tunnel"),
        session_id: Uuid::new_v4(),
        target_device_id: "dev-i14-push-host".to_string(),
        controller_spki_sha256: ctrl_spki.to_string(),
        token: "lpr1.forged".to_string(),
        expires_at: chrono::Utc::now() + chrono::Duration::seconds(60),
        supports_business_bus: true,
        supports_media_direct: false,
    };
    ws_ctrl
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::RelayTunnelRequested {
                ticket: spoofed_ticket,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();

    match recv_signal(&mut ws_ctrl).await {
        SignalingMessage::Error { message } => {
            assert!(
                message.contains("RelayTunnelRequested"),
                "expected RelayTunnelRequested rejection message, got: {message}"
            );
        }
        other => panic!("expected Error rejecting spoofed RelayTunnelRequested, got {other:?}"),
    }
    assert_no_signal(&mut ws_host, Duration::from_millis(200)).await;
}

/// C13 + I18 regression: `POST /api/v1/assist/redeem` immediately pushes
/// `SignalingMessage::AssistSessionActivated` with exact `assist_id`, `session_id`,
/// `target_device_id`, `controller_device_id`, `controller_spki_sha256`, directional
/// `allowed_permissions`, and `expires_at` to the connected target host's WebSocket,
/// sends nothing on failed/replayed redeems, and rejects client-spoofed inbound frames.
#[tokio::test]
async fn c13_i18_assist_redeem_pushes_assist_session_activated_to_host_ws_and_rejects_client_spoof()
{
    use linkpulse_proto::ToolPermission;

    let (http_base, ws_base) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "c13-i18-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "c13-i18-bob@example.com", "Bob").await;

    let mut ws_host = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c13-i18-host", "C13 I18 Target Host", true),
    )
    .await;
    let mut ws_other = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c13-i18-other", "C13 I18 Other Host", true),
    )
    .await;
    let _ = recv_signal(&mut ws_host).await;

    let mut ws_ctrl = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c13-i18-ctrl", "C13 I18 Ctrl", true),
    )
    .await;
    let _ = recv_signal(&mut ws_host).await;
    let _ = recv_signal(&mut ws_other).await;

    let bob_spki = "spki-1818181818181818181818181818181818181818181818181818181818181818";
    let directional_perms = SessionPermission {
        view: true,
        input: false,
        tools: ToolPermission {
            file_upload: true,
            file_download: false,
            clipboard_read: true,
            clipboard_write: false,
            terminal: false,
            port_mapping: false,
        },
    };

    let ticket: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-c13-i18-host".to_string()),
            allowed_permissions: Some(directional_perms),
            max_duration_secs: Some(600),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Failed redeem (wrong temp_code) MUST NOT push AssistSessionActivated.
    let bad_redeem = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket.nine_digit_code.clone(),
            temp_code: "WRONG1".to_string(),
            controller_device_id: "dev-bob-i18".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob I18".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_redeem.status(), StatusCode::UNAUTHORIZED);
    assert_no_signal(&mut ws_host, Duration::from_millis(150)).await;

    // Valid redeem pushes AssistSessionActivated with exact grant fields to target host WS.
    let redeemed: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket.nine_digit_code.clone(),
            temp_code: ticket.temp_code.clone(),
            controller_device_id: "dev-bob-i18".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob I18".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    match recv_signal(&mut ws_host).await {
        SignalingMessage::AssistSessionActivated {
            assist_id,
            session_id,
            target_device_id,
            controller_device_id,
            controller_spki_sha256,
            allowed_permissions,
            expires_at,
        } => {
            assert_eq!(assist_id, ticket.assist_id);
            assert_eq!(session_id, redeemed.grant.session_id);
            assert_eq!(target_device_id, "dev-c13-i18-host");
            assert_eq!(controller_device_id, "dev-bob-i18");
            assert_eq!(controller_spki_sha256, bob_spki);
            assert_eq!(allowed_permissions, directional_perms);
            assert_eq!(allowed_permissions, redeemed.grant.allowed_permissions);
            assert_eq!(expires_at, redeemed.grant.expires_at);
        }
        other => panic!("expected AssistSessionActivated on target host WS, got {other:?}"),
    }
    assert_no_signal(&mut ws_other, Duration::from_millis(200)).await;

    // Replay of already-redeemed ticket fails with 409 Conflict and pushes ZERO frames.
    let replay = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket.nine_digit_code,
            temp_code: ticket.temp_code,
            controller_device_id: "dev-bob-i18".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob I18".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::CONFLICT);
    assert_no_signal(&mut ws_host, Duration::from_millis(150)).await;

    // Client-spoofed inbound AssistSessionActivated over WS MUST be rejected with Error and never forwarded.
    ws_ctrl
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::AssistSessionActivated {
                assist_id: Uuid::new_v4(),
                session_id: Uuid::new_v4(),
                target_device_id: "dev-c13-i18-host".to_string(),
                controller_device_id: "dev-spoof".to_string(),
                controller_spki_sha256: bob_spki.to_string(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission::all_enabled(),
                },
                expires_at: chrono::Utc::now() + chrono::Duration::seconds(600),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();

    match recv_signal(&mut ws_ctrl).await {
        SignalingMessage::Error { message } => {
            assert!(
                message.contains("AssistSessionActivated"),
                "expected AssistSessionActivated rejection message, got: {message}"
            );
        }
        other => panic!("expected Error rejecting spoofed AssistSessionActivated, got {other:?}"),
    }
    assert_no_signal(&mut ws_host, Duration::from_millis(200)).await;
}

/// C12 regression: cross-account remote assist redeemer consumes primary assist grant `S1`
/// for media first, then requests a scoped tool-only secondary grant `S2` via
/// `POST /api/v1/sessions` + relay ticket via `POST /api/v1/relay/ticket`, and host revocation
/// of the assist ticket atomically cascades revocation to BOTH `S1` and `S2`.
#[tokio::test]
async fn cross_account_assist_media_first_secondary_tool_grant_relay_and_cascade_revoke() {
    use linkpulse_proto::{QualityPreset, ToolPermission};

    let (http_base, ws_base) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "c12-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "c12-bob@example.com", "Bob").await;

    let mut ws_host = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c12-host", "C12 Host", true),
    )
    .await;

    let bob_spki = "spki-c12c12c12c12c12c12c12c12c12c12c12c12c12c12c12c12c12c12c12c12c1212";
    let make_session_req = |requested_permissions: SessionPermission| SessionRequest {
        target_device_id: "dev-c12-host".to_string(),
        quality: QualityPreset::Balanced,
        view_only: false,
        virtual_display: false,
        client_width: 1920,
        client_height: 1080,
        client_fps: 60,
        client_cert_pem: None,
        client_unique_id: Some("bob-uid-12345678".to_string()),
        client_name: Some("Bob C12".to_string()),
        controller_spki_sha256: Some(bob_spki.to_string()),
        requested_permissions: Some(requested_permissions),
    };
    let assist_perms = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission {
            terminal: true,
            clipboard_read: true,
            ..ToolPermission::none()
        },
    };

    // 1. Alice issues an assist ticket granting view + input + terminal + clipboard_read (NO file_upload).
    let ticket: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-c12-host".to_string()),
            allowed_permissions: Some(assist_perms),
            max_duration_secs: Some(300),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // 2. Cross-account Bob redeems the assist ticket -> gets primary assist grant S1.
    let redeemed: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket.nine_digit_code.clone(),
            temp_code: ticket.temp_code.clone(),
            controller_device_id: "dev-bob-c12".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob C12".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Drain initial AssistSessionActivated frame on host WS.
    match recv_signal(&mut ws_host).await {
        SignalingMessage::AssistSessionActivated { session_id, .. } => {
            assert_eq!(session_id, redeemed.grant.session_id);
        }
        other => panic!("expected AssistSessionActivated, got {other:?}"),
    }

    // 3. Bob consumes primary assist grant S1 for media-first streaming.
    let consume_s1 = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            redeemed.grant.session_id
        ))
        .bearer_auth(&bob.access_token)
        .json(&ConsumeSessionRequest {
            token: redeemed.grant.token.clone(),
            controller_spki_sha256: Some(bob_spki.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(consume_s1.status(), StatusCode::OK);

    // 4. Cross-account Bob MUST be rejected if requesting media (`view: true`) or out-of-scope tools (`file_upload: true`).
    let media_escalation = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&bob.access_token)
        .json(&make_session_req(SessionPermission::view_only()))
        .send()
        .await
        .unwrap();
    assert_eq!(
        media_escalation.status(),
        StatusCode::NOT_FOUND,
        "cross-account create_session MUST reject view/input escalation"
    );

    let tool_escalation = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&bob.access_token)
        .json(&make_session_req(SessionPermission::tools_only(
            ToolPermission {
                file_upload: true,
                ..ToolPermission::none()
            },
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(
        tool_escalation.status(),
        StatusCode::FORBIDDEN,
        "cross-account create_session MUST reject tools outside parent assist scope"
    );

    // 5. Cross-account Bob requests scoped tool-only secondary grant S2 (`terminal: true`,
    //    `file_upload: true` -> intersected strictly down to `terminal: true`, capped to S1 expiry).
    let secondary_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&bob.access_token)
        .json(&make_session_req(SessionPermission::tools_only(
            ToolPermission {
                terminal: true,
                file_upload: true,
                ..ToolPermission::none()
            },
        )))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(secondary_grant.session_id, redeemed.grant.session_id);
    assert!(!secondary_grant.allowed_permissions.view);
    assert!(!secondary_grant.allowed_permissions.input);
    assert!(secondary_grant.allowed_permissions.tools.terminal);
    assert!(
        !secondary_grant.allowed_permissions.tools.file_upload,
        "secondary tool grant MUST intersect out ungranted tools"
    );
    assert!(
        secondary_grant.expires_at <= redeemed.grant.expires_at,
        "secondary tool grant MUST NOT outlive parent assist grant"
    );
    // Tool-only secondary grant MUST NEVER push SilentPairCertificate to host!
    assert_no_signal(&mut ws_host, Duration::from_millis(150)).await;

    // 6. Cross-account Bob can fetch Alice's reported relay candidates AND mint a business-bus
    //    relay ticket for S2, pushing RelayTunnelRequested to Alice's host WS!
    let cand_report = client
        .post(format!("{http_base}/api/v1/relay/candidates"))
        .bearer_auth(&alice.access_token)
        .json(&ReportRelayCandidatesRequest {
            device_id: "dev-c12-host".to_string(),
            candidates: vec![ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "192.168.50.10:48189".to_string(),
                priority: 100,
            }],
            ttl_secs: Some(300),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cand_report.status(), StatusCode::OK);
    let bob_cands = client
        .get(format!("{http_base}/api/v1/relay/candidates/dev-c12-host"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        bob_cands.status(),
        StatusCode::OK,
        "active cross-account assist redeemer should be able to fetch target host candidates"
    );
    let bob_cands_body: RelayCandidatesResponse = bob_cands.json().await.unwrap();
    assert_eq!(bob_cands_body.candidates.len(), 1);
    let charlie = register_user(&client, &http_base, "c12-charlie@example.com", "Charlie").await;
    let charlie_cands = client
        .get(format!("{http_base}/api/v1/relay/candidates/dev-c12-host"))
        .bearer_auth(&charlie.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        charlie_cands.status(),
        StatusCode::NOT_FOUND,
        "unrelated third-party account MUST be denied host candidates"
    );

    let relay_resp = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&bob.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-c12-host".to_string(),
            session_id: secondary_grant.session_id,
            controller_spki_sha256: bob_spki.to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(relay_resp.status(), StatusCode::CREATED);
    let relay_ticket: RelayTicket = relay_resp.json().await.unwrap();
    assert_eq!(relay_ticket.session_id, secondary_grant.session_id);
    assert!(relay_ticket.supports_business_bus);
    assert!(!relay_ticket.supports_media_direct);
    match recv_signal(&mut ws_host).await {
        SignalingMessage::RelayTunnelRequested { ticket } => {
            assert_eq!(ticket.ticket_id, relay_ticket.ticket_id);
            assert_eq!(ticket.session_id, secondary_grant.session_id);
        }
        other => panic!("expected RelayTunnelRequested on host WS, got {other:?}"),
    }

    // 7. Cross-account Bob consumes S2 cleanly once; second consume fails with 401.
    let consume_s2 = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            secondary_grant.session_id
        ))
        .bearer_auth(&bob.access_token)
        .json(&ConsumeSessionRequest {
            token: secondary_grant.token.clone(),
            controller_spki_sha256: Some(bob_spki.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(consume_s2.status(), StatusCode::OK);
    let consume_s2_replay = client
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            secondary_grant.session_id
        ))
        .bearer_auth(&bob.access_token)
        .json(&ConsumeSessionRequest {
            token: secondary_grant.token.clone(),
            controller_spki_sha256: Some(bob_spki.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(consume_s2_replay.status(), StatusCode::UNAUTHORIZED);

    // 8. Alice revokes the assist ticket -> atomically cascades revocation to BOTH S1 and S2!
    let revoke_resp = client
        .post(format!(
            "{http_base}/api/v1/assist/tickets/{}/revoke",
            ticket.assist_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({ "reason": "host ended assist" }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);

    let mut revoked_sids = Vec::new();
    for _ in 0..2 {
        match recv_signal(&mut ws_host).await {
            SignalingMessage::SessionGrantRevoked { session_id, .. } => {
                revoked_sids.push(session_id);
            }
            other => panic!("expected SessionGrantRevoked for parent & child grants, got {other:?}"),
        }
    }
    assert!(
        revoked_sids.contains(&redeemed.grant.session_id),
        "primary assist grant S1 must receive SessionGrantRevoked"
    );
    assert!(
        revoked_sids.contains(&secondary_grant.session_id),
        "derived secondary tool grant S2 must receive cascade SessionGrantRevoked"
    );

    // 9. After revocation, Bob can NO LONGER mint a relay ticket for S2 OR mint a new secondary tool grant!
    let relay_after_revoke = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&bob.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-c12-host".to_string(),
            session_id: secondary_grant.session_id,
            controller_spki_sha256: bob_spki.to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        relay_after_revoke.status(),
        StatusCode::FORBIDDEN,
        "cascade-revoked S2 must immediately fail relay ticket issuance"
    );

    let new_secondary_after_revoke = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&bob.access_token)
        .json(&make_session_req(SessionPermission::tools_only(
            ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            },
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(
        new_secondary_after_revoke.status(),
        StatusCode::NOT_FOUND,
        "revoked parent assist grant must not authorize new secondary tool grants"
    );
}

/// N09 regression: 25-round concurrency race using `tokio::sync::Barrier` racing cross-account
/// secondary tool grant creation (`POST /api/v1/sessions`) against parent assist ticket revocation
/// (`POST /api/v1/assist/tickets/{id}/revoke`), proving ZERO consumable or unrevoked child grants
/// can ever survive parent revocation.
#[tokio::test]
async fn n09_concurrent_secondary_tool_grant_vs_parent_assist_revoke_never_survives() {
    use linkpulse_proto::{QualityPreset, ToolPermission};

    let db = Database::open_in_memory().expect("in-memory sqlite");
    let state = AppState::new(
        db.clone(),
        "test-jwt-secret-key-for-linkpulse-n09-race".to_string(),
    );
    let app = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    let http_base = format!("http://{addr}");
    let ws_base = format!("ws://{addr}");
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve n09 app");
    });

    let client = reqwest::Client::new();
    let alice = register_user(&client, &http_base, "n09-race-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "n09-race-bob@example.com", "Bob").await;

    let mut ws_host = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-n09-host", "N09 Race Host", true),
    )
    .await;

    let bob_spki = "spki-09a909a909a909a909a909a909a909a909a909a909a909a909a909a909a909a9";
    let assist_perms = SessionPermission {
        view: true,
        input: false,
        tools: ToolPermission {
            terminal: true,
            clipboard_read: true,
            ..ToolPermission::none()
        },
    };

    for round in 0..25usize {
        let ticket: AssistCodeTicket = client
            .post(format!("{http_base}/api/v1/assist/tickets"))
            .bearer_auth(&alice.access_token)
            .json(&CreateAssistTicketRequest {
                device_id: Some("dev-n09-host".to_string()),
                allowed_permissions: Some(assist_perms),
                max_duration_secs: Some(300),
                ..Default::default()
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        let redeemed: AssistRedeemResponse = client
            .post(format!("{http_base}/api/v1/assist/redeem"))
            .bearer_auth(&bob.access_token)
            .json(&AssistRedeemRequest {
                nine_digit_code: ticket.nine_digit_code.clone(),
                temp_code: ticket.temp_code.clone(),
                controller_device_id: format!("dev-bob-n09-{round}"),
                controller_spki_sha256: bob_spki.to_string(),
                controller_name: format!("Bob N09 #{round}"),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let parent_sid = redeemed.grant.session_id;

        // Drain AssistSessionActivated for this round.
        match recv_signal(&mut ws_host).await {
            SignalingMessage::AssistSessionActivated { session_id, .. } => {
                assert_eq!(session_id, parent_sid);
            }
            other => panic!("round {round}: expected AssistSessionActivated, got {other:?}"),
        }

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let c1 = client.clone();
        let c2 = client.clone();
        let sessions_url = format!("{http_base}/api/v1/sessions");
        let revoke_url = format!("{http_base}/api/v1/assist/tickets/{}/revoke", ticket.assist_id);
        let bob_tok = bob.access_token.clone();
        let alice_tok = alice.access_token.clone();
        let secondary_req = SessionRequest {
            target_device_id: "dev-n09-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: Some(format!("bob-uid-n09-{round}")),
            client_name: Some(format!("Bob N09 #{round}")),
            controller_spki_sha256: Some(bob_spki.to_string()),
            requested_permissions: Some(SessionPermission::tools_only(ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            })),
        };

        let create_secondary_fut = async move {
            b1.wait().await;
            let resp = c1
                .post(sessions_url)
                .bearer_auth(bob_tok)
                .json(&secondary_req)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let grant = if status == StatusCode::OK {
                Some(resp.json::<SessionGrant>().await.unwrap())
            } else {
                None
            };
            (status, grant)
        };

        let revoke_parent_fut = async move {
            b2.wait().await;
            let resp = c2
                .post(revoke_url)
                .bearer_auth(alice_tok)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let body = resp.json::<RevokeAssistTicketResponse>().await.unwrap();
            (status, body)
        };

        let ((child_status, child_grant), (revoke_status, revoke_body)) =
            tokio::join!(create_secondary_fut, revoke_parent_fut);

        assert_eq!(revoke_status, StatusCode::OK);
        assert!(revoke_body.revoked);
        assert!(revoke_body.grant_revoked);

        // Parent grant MUST be revoked in SQLite.
        let parent_row = db
            .get_session_grant(parent_sid)
            .expect("query parent grant")
            .expect("parent grant must exist");
        assert!(parent_row.revoked, "round {round}: parent grant must be revoked");

        // Drain the parent's SessionGrantRevoked (and optional child SessionGrantRevoked) on host WS.
        let expected_revocations = if child_grant.is_some() { 2 } else { 1 };
        for _ in 0..expected_revocations {
            match recv_signal(&mut ws_host).await {
                SignalingMessage::SessionGrantRevoked { .. } => {}
                other => {
                    panic!("round {round}: expected SessionGrantRevoked, got {other:?}")
                }
            }
        }

        match (child_status, child_grant) {
            (StatusCode::OK, Some(child)) => {
                // Child committed BEFORE revoke: revoke MUST have atomically marked it revoked!
                let child_row = db
                    .get_session_grant(child.session_id)
                    .expect("query child grant")
                    .expect("child grant row must exist");
                assert_eq!(child_row.parent_session_id, Some(parent_sid));
                assert!(
                    child_row.revoked,
                    "N09 VIOLATED on round {round}: unrevoked child grant survived parent revocation!"
                );

                // Consuming the child grant over HTTP MUST fail with 403 Forbidden.
                let consume_child = client
                    .post(format!(
                        "{http_base}/api/v1/sessions/{}/consume",
                        child.session_id
                    ))
                    .bearer_auth(&bob.access_token)
                    .json(&ConsumeSessionRequest {
                        token: child.token,
                        controller_spki_sha256: Some(bob_spki.to_string()),
                    })
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    consume_child.status(),
                    StatusCode::FORBIDDEN,
                    "N09 VIOLATED on round {round}: child grant remained consumable after parent revocation!"
                );

                // Minting a relay ticket for the child grant MUST also fail with 403 Forbidden.
                let relay_child = client
                    .post(format!("{http_base}/api/v1/relay/ticket"))
                    .bearer_auth(&bob.access_token)
                    .json(&RelayTicketRequest {
                        target_device_id: "dev-n09-host".to_string(),
                        controller_spki_sha256: bob_spki.to_string(),
                        session_id: child.session_id,
                    })
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    relay_child.status(),
                    StatusCode::FORBIDDEN,
                    "N09 VIOLATED on round {round}: child grant still authorized relay ticket!"
                );
            }
            (StatusCode::FORBIDDEN | StatusCode::NOT_FOUND, None) => {
                // Revoke committed BEFORE atomic secondary insert: ZERO child grants created.
            }
            (other, _) => {
                panic!("round {round}: unexpected secondary grant status {other}");
            }
        }

        // Verify directly in SQLite that ZERO unrevoked child rows exist for `parent_sid`.
        let unrevoked_children: i64 = {
            let conn = db.shared_connection();
            let guard = conn.lock().unwrap();
            guard
                .query_row(
                    "SELECT COUNT(*) FROM session_grants WHERE parent_session_id = ?1 AND revoked = 0",
                    [parent_sid.to_string()],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(
            unrevoked_children, 0,
            "N09 VIOLATED on round {round}: found {unrevoked_children} unrevoked child rows for revoked parent {parent_sid}"
        );
    }

    server_task.abort();
}

/// N10 regression: `POST /api/v1/relay/ticket` MUST NEVER synthesize `ticket.relay_url` from
/// attacker-controlled HTTP headers (`Host`, `X-Forwarded-Proto`, `X-Forwarded-Host`). When no
/// trusted server env URL is configured, it MUST return the strict relative path
/// `"/api/v1/relay/tunnel"` both in the HTTP response and in `RelayTunnelRequested`.
#[tokio::test]
async fn n10_relay_ticket_ignores_spoofed_host_and_forwarded_proto_headers() {
    let (http_base, ws_base) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "n10-alice@example.com", "Alice").await;
    let mut ws_host = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-n10-host", "N10 Host", true),
    )
    .await;

    let ctrl_spki = "spki-1010101010101010101010101010101010101010101010101010101010101010";
    let grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&alice.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-n10-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: Some(ctrl_spki.to_string()),
            requested_permissions: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let ticket: RelayTicket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&alice.access_token)
        .header("Host", "evil.attacker:9999")
        .header("X-Forwarded-Proto", "https")
        .header("X-Forwarded-Host", "evil.attacker:9999")
        .json(&RelayTicketRequest {
            target_device_id: "dev-n10-host".to_string(),
            controller_spki_sha256: ctrl_spki.to_string(),
            session_id: grant.session_id,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert!(
        !ticket.relay_url.contains("evil.attacker"),
        "N10 VIOLATED: relay_url leaked spoofed Host header: {}",
        ticket.relay_url
    );
    if std::env::var_os("LINKPULSE_RELAY_URL").is_none()
        && std::env::var_os("LINKPULSE_PUBLIC_URL").is_none()
        && std::env::var_os("LINKPULSE_SERVER_URL").is_none()
    {
        assert_eq!(ticket.relay_url, linkpulse_server::relay::RELAY_TUNNEL_PATH);
    }

    // Host WS RelayTunnelRequested MUST also carry the exact safe relay_url without attacker host.
    match recv_signal(&mut ws_host).await {
        SignalingMessage::RelayTunnelRequested { ticket: pushed } => {
            assert_eq!(pushed, ticket);
            assert!(!pushed.relay_url.contains("evil.attacker"));
        }
        other => panic!("expected RelayTunnelRequested on host WS, got {other:?}"),
    }

    // Signed ticket with relative relay_url verifies cleanly via /api/v1/relay/ticket/verify.
    let verified: VerifyRelayTicketResponse = client
        .post(format!("{http_base}/api/v1/relay/ticket/verify"))
        .bearer_auth(&alice.access_token)
        .json(&VerifyRelayTicketRequest {
            ticket,
            expected_controller_spki_sha256: Some(ctrl_spki.to_string()),
            expected_target_device_id: Some("dev-n10-host".to_string()),
            expected_session_id: Some(grant.session_id),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(verified.valid);
}

/// C13 regression: when Bob redeems Alice's assist ticket while Alice's host WS is disconnected
/// (`notified == 0`), reconnecting Alice's host WS and sending `RegisterDevice` MUST immediately
/// replay `SignalingMessage::AssistSessionActivated` with exact fields for every active,
/// non-revoked, unexpired hosted assist session on that device (and NOTHING for pending, revoked,
/// or other-device tickets).
#[tokio::test]
async fn c13_host_ws_reconnect_replays_active_hosted_assist_session_activated() {
    use linkpulse_proto::ToolPermission;

    let (http_base, ws_base) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "c13-reconn-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "c13-reconn-bob@example.com", "Bob").await;

    // Register Alice's target host and an unrelated second device.
    let mut ws_host = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c13-reconn-host", "C13 Reconnect Host", true),
    )
    .await;
    let mut ws_other = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c13-reconn-other", "C13 Other Host", true),
    )
    .await;
    let _ = recv_signal(&mut ws_host).await; // drain dev-c13-reconn-other online update

    let bob_spki = "spki-13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c";
    let directional_perms = SessionPermission {
        view: true,
        input: false,
        tools: ToolPermission {
            file_upload: true,
            file_download: false,
            clipboard_read: true,
            clipboard_write: false,
            terminal: false,
            port_mapping: false,
        },
    };

    // Create 3 tickets for dev-c13-reconn-host:
    // (1) active_ticket -> redeemed while host WS is offline (MUST replay on reconnect),
    // (2) revoked_ticket -> redeemed then revoked before reconnect (MUST NOT replay),
    // (3) pending_ticket -> unredeemed pending ticket (MUST NOT replay).
    let active_ticket: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-c13-reconn-host".to_string()),
            allowed_permissions: Some(directional_perms),
            max_duration_secs: Some(600),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let revoked_ticket: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-c13-reconn-host".to_string()),
            allowed_permissions: Some(SessionPermission::view_only()),
            max_duration_secs: Some(600),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let _pending_ticket: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-c13-reconn-host".to_string()),
            allowed_permissions: Some(SessionPermission::view_only()),
            max_duration_secs: Some(600),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Disconnect Alice's host WS BEFORE Bob redeems (so initial push gets notified == 0).
    ws_host.close(None).await.unwrap();
    drop(ws_host);
    // Drain offline broadcasts on ws_other so we know the server processed the disconnect.
    let _ = recv_signal(&mut ws_other).await;
    let _ = recv_signal(&mut ws_other).await;

    // Bob redeems `revoked_ticket` then Alice revokes it while host is offline.
    let redeemed_revoked: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: revoked_ticket.nine_digit_code.clone(),
            temp_code: revoked_ticket.temp_code.clone(),
            controller_device_id: "dev-bob-revoked".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob Revoked".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    client
        .post(format!(
            "{http_base}/api/v1/assist/tickets/{}/revoke",
            revoked_ticket.assist_id
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Bob redeems `active_ticket` while Alice's host WS is disconnected (notified == 0).
    let redeemed_active: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: active_ticket.nine_digit_code.clone(),
            temp_code: active_ticket.temp_code.clone(),
            controller_device_id: "dev-bob-reconnect".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob Reconnect".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Alice's host reconnects and sends RegisterDevice -> server MUST immediately replay
    // AssistSessionActivated for `active_ticket` AND SessionGrantRevoked for `revoked_ticket`
    // right after DeviceStateUpdated + Snapshot (and NOTHING for `pending_ticket`).
    let mut ws_host_reconnected = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c13-reconn-host", "C13 Reconnect Host", true),
    )
    .await;

    match recv_signal(&mut ws_host_reconnected).await {
        SignalingMessage::AssistSessionActivated {
            assist_id,
            session_id,
            target_device_id,
            controller_device_id,
            controller_spki_sha256,
            allowed_permissions,
            expires_at,
        } => {
            assert_eq!(assist_id, active_ticket.assist_id);
            assert_eq!(session_id, redeemed_active.grant.session_id);
            assert_eq!(target_device_id, "dev-c13-reconn-host");
            assert_eq!(controller_device_id, "dev-bob-reconnect");
            assert_eq!(controller_spki_sha256, bob_spki);
            assert_eq!(allowed_permissions, directional_perms);
            assert_eq!(allowed_permissions, redeemed_active.grant.allowed_permissions);
            assert_eq!(expires_at, redeemed_active.grant.expires_at);
        }
        other => {
            panic!("expected replayed AssistSessionActivated on host WS reconnect, got {other:?}")
        }
    }

    match recv_signal(&mut ws_host_reconnected).await {
        SignalingMessage::SessionGrantRevoked {
            session_id,
            target_device_id,
            assist_id,
            reason,
        } => {
            assert_eq!(session_id, redeemed_revoked.grant.session_id);
            assert_eq!(target_device_id, "dev-c13-reconn-host");
            assert_eq!(assist_id, Some(revoked_ticket.assist_id));
            assert_eq!(reason.as_deref(), Some("协助授权在主机离线期间已被撤销"));
        }
        other => {
            panic!("expected replayed SessionGrantRevoked for offline-revoked ticket, got {other:?}")
        }
    }

    // No extra frames (pending ticket MUST NOT replay as active or revoked).
    assert_no_signal(&mut ws_host_reconnected, Duration::from_millis(200)).await;

    // Unrelated device `ws_other` receives ONLY DeviceStateUpdated for host coming online,
    // NEVER `AssistSessionActivated` or `SessionGrantRevoked` for `dev-c13-reconn-host`.
    match recv_signal(&mut ws_other).await {
        SignalingMessage::DeviceStateUpdated { device } => {
            assert_eq!(device.device_id, "dev-c13-reconn-host");
        }
        other => panic!("expected DeviceStateUpdated on ws_other, got {other:?}"),
    }
    assert_no_signal(&mut ws_other, Duration::from_millis(150)).await;

    // After Alice revokes `active_ticket`, reconnecting host WS MUST replay ZERO activations
    // and reconcile BOTH revoked grants via SessionGrantRevoked.
    client
        .post(format!(
            "{http_base}/api/v1/assist/tickets/{}/revoke",
            active_ticket.assist_id
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    match recv_signal(&mut ws_host_reconnected).await {
        SignalingMessage::SessionGrantRevoked { session_id, .. } => {
            assert_eq!(session_id, redeemed_active.grant.session_id);
        }
        other => panic!("expected SessionGrantRevoked, got {other:?}"),
    }

    ws_host_reconnected.close(None).await.unwrap();
    drop(ws_host_reconnected);
    let _ = recv_signal(&mut ws_other).await;
    let _ = recv_signal(&mut ws_other).await;

    let mut ws_host_after_revoke = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c13-reconn-host", "C13 Reconnect Host", true),
    )
    .await;
    let mut reconciled_revoked_sids = Vec::new();
    for _ in 0..2 {
        match recv_signal(&mut ws_host_after_revoke).await {
            SignalingMessage::SessionGrantRevoked {
                session_id,
                target_device_id,
                reason,
                ..
            } => {
                assert_eq!(target_device_id, "dev-c13-reconn-host");
                assert_eq!(reason.as_deref(), Some("协助授权在主机离线期间已被撤销"));
                reconciled_revoked_sids.push(session_id);
            }
            other => {
                panic!("expected only SessionGrantRevoked after all tickets revoked, got {other:?}")
            }
        }
    }
    assert!(reconciled_revoked_sids.contains(&redeemed_active.grant.session_id));
    assert!(reconciled_revoked_sids.contains(&redeemed_revoked.grant.session_id));
    assert_no_signal(&mut ws_host_after_revoke, Duration::from_millis(200)).await;
}

/// C13 regression (offline revocation reconciliation):
/// 1. Host registers on `/ws/v1/signal`, creates assist ticket #1, controller redeems it (host
///    receives `AssistSessionActivated`) and derives a secondary child tool grant `S2`.
/// 2. Host disconnects WS (goes offline).
/// 3. Owner revokes assist ticket #1 while host is offline (cascading to both primary `S1` and
///    child `S2`), and also creates & redeems a second active assist ticket #2.
/// 4. Host reconnects and sends `RegisterDevice` -> host receives `AssistSessionActivated` ONLY
///    for still-active ticket #2 (NEVER for revoked ticket #1) AND `SessionGrantRevoked` for BOTH
///    the offline-revoked primary session `S1` and its derived child tool grant `S2`!
#[tokio::test]
async fn c13_host_ws_reconnect_reconciles_offline_revoked_assist_and_child_grants() {
    use linkpulse_proto::{QualityPreset, ToolPermission};

    let (http_base, ws_base) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "c13-offrev-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "c13-offrev-bob@example.com", "Bob").await;

    // Register Alice's target host, an unrelated device of Alice's, and a Bob device using the
    // exact same device_id to verify multi-tenant isolation during revocation reconciliation.
    let mut ws_host = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c13-offrev-host", "C13 Offline Revoke Host", true),
    )
    .await;
    let mut ws_other = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c13-offrev-other", "C13 Offline Revoke Other", true),
    )
    .await;
    let _ = recv_signal(&mut ws_host).await; // drain dev-c13-offrev-other DeviceStateUpdated

    let bob_spki = "spki-c130ffrev0123456789abcdef0123456789abcdef0123456789abcdef01";
    let assist_perms = SessionPermission {
        view: true,
        input: false,
        tools: ToolPermission {
            terminal: true,
            clipboard_read: true,
            ..ToolPermission::none()
        },
    };

    // Step 1: Create ticket #1, Bob redeems it while host is online -> host gets AssistSessionActivated.
    let ticket1: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-c13-offrev-host".to_string()),
            allowed_permissions: Some(assist_perms),
            max_duration_secs: Some(600),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let redeemed1: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket1.nine_digit_code.clone(),
            temp_code: ticket1.temp_code.clone(),
            controller_device_id: "dev-bob-offrev-1".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob Helper 1".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    match recv_signal(&mut ws_host).await {
        SignalingMessage::AssistSessionActivated {
            assist_id,
            session_id,
            target_device_id,
            ..
        } => {
            assert_eq!(assist_id, ticket1.assist_id);
            assert_eq!(session_id, redeemed1.grant.session_id);
            assert_eq!(target_device_id, "dev-c13-offrev-host");
        }
        other => panic!("expected initial AssistSessionActivated on host WS, got {other:?}"),
    }

    // Derive a secondary child tool grant S2 under ticket #1's primary grant S1.
    let child_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&bob.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-c13-offrev-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: Some("bob-uid-offrev".to_string()),
            client_name: Some("Bob Helper 1".to_string()),
            controller_spki_sha256: Some(bob_spki.to_string()),
            requested_permissions: Some(SessionPermission::tools_only(ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            })),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(child_grant.session_id, redeemed1.grant.session_id);

    // Step 2: Host disconnects WS (goes offline).
    ws_host.close(None).await.unwrap();
    drop(ws_host);
    // Drain offline broadcasts on ws_other so we know the server processed host disconnect.
    let _ = recv_signal(&mut ws_other).await;
    let _ = recv_signal(&mut ws_other).await;

    // Step 3: While host is offline, owner revokes ticket #1 (cascading S1 + child S2) and
    // creates + redeems a second still-active assist ticket #2.
    let revoke_resp: RevokeAssistTicketResponse = client
        .post(format!(
            "{http_base}/api/v1/assist/tickets/{}/revoke",
            ticket1.assist_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&serde_json::json!({ "reason": "owner_revoked_while_host_offline" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(revoke_resp.revoked);
    assert!(revoke_resp.grant_revoked);

    let ticket2: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-c13-offrev-host".to_string()),
            allowed_permissions: Some(SessionPermission::view_only()),
            max_duration_secs: Some(600),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let redeemed2: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket2.nine_digit_code.clone(),
            temp_code: ticket2.temp_code.clone(),
            controller_device_id: "dev-bob-offrev-2".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob Helper 2".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Multi-tenant isolation check: if Bob registers a device with the exact same device_id
    // string, Bob MUST NOT receive Alice's offline revocations or activations.
    let mut ws_bob_same_dev = register_device_via_ws(
        &ws_base,
        &bob.access_token,
        sample_device("dev-c13-offrev-host", "Bob Same Device ID", true),
    )
    .await;
    assert_no_signal(&mut ws_bob_same_dev, Duration::from_millis(200)).await;

    // Step 4: Alice's host reconnects and sends RegisterDevice -> MUST receive
    // AssistSessionActivated ONLY for active ticket #2 AND SessionGrantRevoked for BOTH S1 and S2!
    let mut ws_host_reconnected = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-c13-offrev-host", "C13 Offline Revoke Host", true),
    )
    .await;

    let mut activated_sessions = Vec::new();
    let mut revoked_sessions = Vec::new();
    for _ in 0..3 {
        match recv_signal(&mut ws_host_reconnected).await {
            SignalingMessage::AssistSessionActivated {
                assist_id,
                session_id,
                target_device_id,
                controller_device_id,
                ..
            } => {
                assert_eq!(target_device_id, "dev-c13-offrev-host");
                activated_sessions.push((assist_id, session_id, controller_device_id));
            }
            SignalingMessage::SessionGrantRevoked {
                session_id,
                target_device_id,
                assist_id,
                reason,
            } => {
                assert_eq!(target_device_id, "dev-c13-offrev-host");
                assert_eq!(reason.as_deref(), Some("协助授权在主机离线期间已被撤销"));
                revoked_sessions.push((session_id, assist_id));
            }
            other => panic!("unexpected signaling frame on host reconnect: {other:?}"),
        }
    }

    assert_eq!(
        activated_sessions,
        vec![(
            ticket2.assist_id,
            redeemed2.grant.session_id,
            "dev-bob-offrev-2".to_string()
        )],
        "only still-active ticket #2 must replay AssistSessionActivated (NEVER revoked ticket #1)"
    );
    assert_eq!(revoked_sessions.len(), 2);
    assert!(
        revoked_sessions.contains(&(redeemed1.grant.session_id, Some(ticket1.assist_id))),
        "offline-revoked primary assist session S1 must be reconciled via SessionGrantRevoked with Some(assist_id)"
    );
    assert!(
        revoked_sessions.contains(&(child_grant.session_id, None)),
        "N16: offline-revoked secondary child tool grant S2 must be reconciled via SessionGrantRevoked with assist_id=None"
    );

    assert_no_signal(&mut ws_host_reconnected, Duration::from_millis(200)).await;

    // Unrelated device `ws_other` only sees DeviceStateUpdated for host reconnecting.
    match recv_signal(&mut ws_other).await {
        SignalingMessage::DeviceStateUpdated { device } => {
            assert_eq!(device.device_id, "dev-c13-offrev-host");
        }
        other => panic!("expected DeviceStateUpdated on ws_other, got {other:?}"),
    }
    assert_no_signal(&mut ws_other, Duration::from_millis(150)).await;
}

/// N16 regression: revoking ONLY a derived secondary child tool grant `C` via
/// `POST /api/v1/sessions/{C}/revoke` while the host WS is offline MUST keep parent assist `P`
/// live, and on host WS reconnect MUST replay:
/// - `AssistSessionActivated` for live parent `P` (with `assist_id == ticket.assist_id`), AND
/// - `SessionGrantRevoked { session_id: C, assist_id: None }` (NEVER `Some(parent_assist_id)`!).
#[tokio::test]
async fn n16_child_only_revocation_on_reconnect_preserves_none_assist_id_and_live_parent() {
    use linkpulse_proto::{QualityPreset, ToolPermission};

    let (http_base, ws_base) = spawn_p4_server().await;
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "n16-alice@example.com", "Alice").await;
    let bob = register_user(&client, &http_base, "n16-bob@example.com", "Bob").await;

    let mut ws_host = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-n16-host", "N16 Host", true),
    )
    .await;
    let mut ws_other = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-n16-other", "N16 Other", true),
    )
    .await;
    let _ = recv_signal(&mut ws_host).await; // drain ws_other DeviceStateUpdated

    let bob_spki = "spki-1616161616161616161616161616161616161616161616161616161616161616";
    let assist_perms = SessionPermission {
        view: true,
        input: false,
        tools: ToolPermission {
            terminal: true,
            clipboard_read: true,
            ..ToolPermission::none()
        },
    };

    // 1. Create assist ticket, Bob redeems it (parent P is live), Bob creates child tool grant C.
    let ticket: AssistCodeTicket = client
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some("dev-n16-host".to_string()),
            allowed_permissions: Some(assist_perms),
            max_duration_secs: Some(600),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let redeemed: AssistRedeemResponse = client
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket.nine_digit_code.clone(),
            temp_code: ticket.temp_code.clone(),
            controller_device_id: "dev-bob-n16".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            controller_name: "Bob N16".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let parent_sid = redeemed.grant.session_id;

    match recv_signal(&mut ws_host).await {
        SignalingMessage::AssistSessionActivated {
            assist_id,
            session_id,
            ..
        } => {
            assert_eq!(assist_id, ticket.assist_id);
            assert_eq!(session_id, parent_sid);
        }
        other => panic!("expected initial AssistSessionActivated, got {other:?}"),
    }

    let child_grant: SessionGrant = client
        .post(format!("{http_base}/api/v1/sessions"))
        .bearer_auth(&bob.access_token)
        .json(&SessionRequest {
            target_device_id: "dev-n16-host".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: Some("bob-uid-n16".to_string()),
            client_name: Some("Bob N16".to_string()),
            controller_spki_sha256: Some(bob_spki.to_string()),
            requested_permissions: Some(SessionPermission::tools_only(ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            })),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let child_sid = child_grant.session_id;
    assert_ne!(child_sid, parent_sid);

    // 2. Host disconnects WS (goes offline).
    ws_host.close(None).await.unwrap();
    drop(ws_host);
    let _ = recv_signal(&mut ws_other).await;
    let _ = recv_signal(&mut ws_other).await;

    // 3. Revoke ONLY child C via POST /api/v1/sessions/{C}/revoke (parent P stays active!).
    client
        .post(format!("{http_base}/api/v1/sessions/{child_sid}/revoke"))
        .bearer_auth(&bob.access_token)
        .json(&serde_json::json!({ "reason": "child_tool_closed_only" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // 4. Host reconnects and sends RegisterDevice -> MUST receive AssistSessionActivated for
    //    live parent P AND SessionGrantRevoked { session_id: C, assist_id: None } (NEVER Some!).
    let mut ws_host_reconnected = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-n16-host", "N16 Host", true),
    )
    .await;

    match recv_signal(&mut ws_host_reconnected).await {
        SignalingMessage::AssistSessionActivated {
            assist_id,
            session_id,
            target_device_id,
            controller_device_id,
            controller_spki_sha256,
            allowed_permissions,
            expires_at,
        } => {
            assert_eq!(assist_id, ticket.assist_id);
            assert_eq!(session_id, parent_sid);
            assert_eq!(target_device_id, "dev-n16-host");
            assert_eq!(controller_device_id, "dev-bob-n16");
            assert_eq!(controller_spki_sha256, bob_spki);
            assert_eq!(allowed_permissions, assist_perms);
            assert_eq!(expires_at, redeemed.grant.expires_at);
        }
        other => panic!("expected AssistSessionActivated for live parent P, got {other:?}"),
    }

    match recv_signal(&mut ws_host_reconnected).await {
        SignalingMessage::SessionGrantRevoked {
            session_id,
            target_device_id,
            assist_id,
            reason,
        } => {
            assert_eq!(session_id, child_sid);
            assert_eq!(target_device_id, "dev-n16-host");
            assert_eq!(
                assist_id, None,
                "N16 VIOLATED: child-only revocation replayed parent assist_id={assist_id:?}!"
            );
            assert_eq!(reason.as_deref(), Some("协助授权在主机离线期间已被撤销"));
        }
        other => panic!("expected SessionGrantRevoked for child C, got {other:?}"),
    }

    assert_no_signal(&mut ws_host_reconnected, Duration::from_millis(200)).await;

    // Verify child C is truly revoked (403) while parent P remains live and authorized.
    let consume_child = client
        .post(format!("{http_base}/api/v1/sessions/{child_sid}/consume"))
        .bearer_auth(&bob.access_token)
        .json(&ConsumeSessionRequest {
            token: child_grant.token,
            controller_spki_sha256: Some(bob_spki.to_string()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(consume_child.status(), StatusCode::FORBIDDEN);

    let parent_relay = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&bob.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-n16-host".to_string(),
            controller_spki_sha256: bob_spki.to_string(),
            session_id: parent_sid,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        parent_relay.status(),
        StatusCode::CREATED,
        "live parent P must remain valid after child-only revocation"
    );
}

/// N18 regression: offline revocation reconciliation MUST paginate past the old 128-row cap AND
/// survive outbound channel backpressure past the 256-slot `WS_OUTBOUND_CHANNEL_CAPACITY` without
/// silently dropping or duplicating any `SessionGrantRevoked` messages.
#[tokio::test]
async fn n18_reconnect_revocation_reconciliation_paginates_past_128_and_survives_backpressure() {
    use std::collections::HashSet;

    let db = Database::open_in_memory().expect("in-memory sqlite");
    let state = AppState::new(
        db.clone(),
        "test-jwt-secret-key-for-linkpulse-n18".to_string(),
    );
    let app = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve n18 app");
    });

    let http_base = format!("http://{addr}");
    let ws_base = format!("ws://{addr}");
    let client = reqwest::Client::new();

    let alice = register_user(&client, &http_base, "n18-alice@example.com", "Alice").await;

    // Register host device and an observer device, then take host offline.
    let mut ws_host = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-n18-host", "N18 Backpressure Host", true),
    )
    .await;
    let mut ws_observer = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_device("dev-n18-observer", "N18 Observer", true),
    )
    .await;
    let _ = recv_signal(&mut ws_host).await; // drain observer DeviceStateUpdated

    // Create 5 grants via real HTTP while host is online, then disconnect host and revoke them
    // while offline (plus 295 more offline-revoked grants in SQLite = 300 total, strictly
    // exceeding BOTH the old 128-row DB cap AND the 256-slot WS outbound channel capacity!).
    let mut expected_revoked: HashSet<Uuid> = HashSet::with_capacity(300);
    let ctrl_spki = "spki-1818181818181818181818181818181818181818181818181818181818181818";
    let mut http_grant_ids = Vec::with_capacity(5);
    for _ in 0..5 {
        let grant: SessionGrant = client
            .post(format!("{http_base}/api/v1/sessions"))
            .bearer_auth(&alice.access_token)
            .json(&SessionRequest {
                target_device_id: "dev-n18-host".to_string(),
                quality: QualityPreset::Balanced,
                view_only: true,
                virtual_display: false,
                client_width: 1920,
                client_height: 1080,
                client_fps: 60,
                client_cert_pem: None,
                client_unique_id: None,
                client_name: None,
                controller_spki_sha256: Some(ctrl_spki.to_string()),
                requested_permissions: None,
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        http_grant_ids.push(grant.session_id);
        assert!(expected_revoked.insert(grant.session_id));
    }

    ws_host.close(None).await.unwrap();
    drop(ws_host);
    let _ = recv_signal(&mut ws_observer).await;
    let _ = recv_signal(&mut ws_observer).await;

    // Revoke the 5 HTTP-created grants while host is offline.
    for sid in http_grant_ids {
        client
            .post(format!("{http_base}/api/v1/sessions/{sid}/revoke"))
            .bearer_auth(&alice.access_token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    // Create the remaining 295 directly in SQLite, including batches sharing identical `expires_at`
    // across the 128 and 256 page boundaries to exercise deterministic cursor tie-breaking.
    let now = chrono::Utc::now();
    let tie_exp_1 = now + chrono::Duration::minutes(10);
    let tie_exp_2 = now + chrono::Duration::minutes(20);
    for i in 0..295usize {
        let sid = Uuid::new_v4();
        let exp = if (115..145).contains(&i) {
            tie_exp_1
        } else if (240..270).contains(&i) {
            tie_exp_2
        } else {
            now + chrono::Duration::seconds(i as i64)
        };
        db.insert_session_grant(
            sid,
            &alice.user.user_id,
            "dev-n18-host",
            &format!("tok-n18-{i}"),
            Some(ctrl_spki),
            &SessionPermission::view_only(),
            None,
            now - chrono::Duration::minutes(1),
            exp,
        )
        .expect("insert offline grant");
        db.revoke_session_grant(sid, &alice.user.user_id)
            .expect("revoke offline grant");
        assert!(expected_revoked.insert(sid));
    }
    assert_eq!(expected_revoked.len(), 300);

    // Reconnect host on `/ws/v1/signal` and send RegisterDevice.
    let mut req = format!("{ws_base}/ws/v1/signal")
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {}", alice.access_token)).unwrap(),
    );
    let (mut ws_reconnected, _) = connect_async(req).await.expect("ws reconnect");
    let _ = recv_signal(&mut ws_reconnected).await; // initial Snapshot

    ws_reconnected
        .send(Message::Text(
            serde_json::to_string(&SignalingMessage::RegisterDevice {
                device: sample_device("dev-n18-host", "N18 Backpressure Host", true),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();

    // Deliberate brief reader pause so the server fills the 256-slot outbound WS channel and
    // exercises real backpressure in `enqueue_signal_reliable` before draining.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut seen_device_updated = false;
    let mut seen_refreshed_snapshot = false;
    let mut received_revoked: HashSet<Uuid> = HashSet::with_capacity(300);
    let mut total_revoked_frames = 0usize;

    let drain_fut = async {
        while total_revoked_frames < 300 || !seen_device_updated || !seen_refreshed_snapshot {
            match recv_signal(&mut ws_reconnected).await {
                SignalingMessage::DeviceStateUpdated { device } => {
                    assert_eq!(device.device_id, "dev-n18-host");
                    seen_device_updated = true;
                }
                SignalingMessage::Snapshot { .. } => {
                    seen_refreshed_snapshot = true;
                }
                SignalingMessage::SessionGrantRevoked {
                    session_id,
                    target_device_id,
                    assist_id,
                    reason,
                } => {
                    assert_eq!(target_device_id, "dev-n18-host");
                    assert_eq!(assist_id, None);
                    assert_eq!(reason.as_deref(), Some("协助授权在主机离线期间已被撤销"));
                    total_revoked_frames += 1;
                    assert!(
                        received_revoked.insert(session_id),
                        "N18 VIOLATED: duplicate SessionGrantRevoked for session_id={session_id}"
                    );
                }
                other => panic!("unexpected signaling message during N18 reconnect drain: {other:?}"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), drain_fut)
        .await
        .expect("timed out draining all 300 reconciled SessionGrantRevoked frames");

    assert_eq!(total_revoked_frames, 300);
    assert_eq!(
        received_revoked, expected_revoked,
        "N18 VIOLATED: reconciled revocation set must match all 300 offline-revoked grants with zero drops"
    );
    assert_no_signal(&mut ws_reconnected, Duration::from_millis(200)).await;

    server_task.abort();
}

#[tokio::test]
async fn w10_n18_concurrent_live_revocation_during_register_and_full_queue_never_escapes() {
    use std::collections::HashSet;

    let db = Database::open_in_memory().expect("in-memory sqlite");
    let state = AppState::new(
        db.clone(),
        "test-jwt-secret-key-for-linkpulse-w10-n18".to_string(),
    );
    let hub = state.hub.clone();
    let app = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve w10 n18 app");
    });

    let base_url = format!("http://{addr}");
    let ws_url = format!("ws://{addr}");
    let http = reqwest::Client::new();

    let alice = register_user(&http, &base_url, "w10-n18-alice@example.com", "Alice W10 N18").await;
    let host_device_id = "dev-w10-n18-host";
    let ctrl_spki =
        "spki-7777777777777777777777777777777777777777777777777777777777777777";

    // Part A: Fail-closed live `send_critical_to_device_with_timeout` on a saturated outbound
    // queue MUST NOT silently drop `SessionGrantRevoked` — even when eviction occurs BEFORE any
    // waiter polls `force_close_rx` (e.g., while `handle_socket` is awaiting message handling!),
    // persistent level-triggered cancellation MUST remain set and immediately break on read (N18)!
    {
        let (stalled_tx, _stalled_rx) = tokio::sync::mpsc::channel::<SignalingMessage>(1);
        stalled_tx
            .try_send(SignalingMessage::Error {
                message: "fill-queue".to_string(),
            })
            .expect("fill 1-slot channel");
        let stalled_conn = Uuid::new_v4();
        let mut force_close_rx = hub
            .register_connection_with_close_notify(&alice.user.user_id, stalled_conn, stalled_tx)
            .await;
        hub.bind_device(
            &alice.user.user_id,
            stalled_conn,
            "dev-stalled-n18".to_string(),
        )
        .await;

        // Intentionally DO NOT spawn a waiter prior to eviction (simulating eviction occurring
        // while `handle_socket` is busy inside `handle_client_message` outside its read select!).
        assert!(!*force_close_rx.borrow());

        let delivered = hub
            .send_critical_to_device_with_timeout(
                &alice.user.user_id,
                "dev-stalled-n18",
                SignalingMessage::SessionGrantRevoked {
                    session_id: Uuid::new_v4(),
                    target_device_id: "dev-stalled-n18".to_string(),
                    assist_id: None,
                    reason: Some("critical revoke".to_string()),
                },
                Duration::from_millis(60),
            )
            .await;
        assert_eq!(delivered, 0, "stalled undrained socket cannot accept frame");
        assert!(
            *force_close_rx.borrow(),
            "N18: persistent watch cancellation MUST remain true even when no waiter was active during eviction!"
        );
        // Subsequent poll/borrow observes cancellation immediately without hanging.
        let _ = force_close_rx.borrow_and_update();
        assert!(
            !hub.online_device_ids(&alice.user.user_id)
                .await
                .contains("dev-stalled-n18"),
            "N18: stalled host socket MUST be evicted from SignalHub on critical revocation timeout"
        );
    }

    // Part B + C (N18 + N20): Concurrent live revocations AND concurrent live assist redemption
    // interleaved DURING a heavy 200-row RegisterDevice reconciliation MUST ALL reach the
    // reconnecting host (0 escaped revocations AND 0 escaped activations)!
    let bob = register_user(&http, &base_url, "w10-n20-bob@example.com", "Bob W10 N20").await;
    let mut ws_init = register_device_via_ws(
        &ws_url,
        &alice.access_token,
        sample_device(host_device_id, "W10 N18 Host", true),
    )
    .await;

    // Create a valid assist ticket on the host before taking it offline; Bob will redeem it
    // CONCURRENTLY while the host is running RegisterDevice (testing N20 post-bind activation catch-up)!
    let assist_ticket: AssistCodeTicket = http
        .post(format!("{base_url}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some(host_device_id.to_string()),
            spki_sha256: Some(ctrl_spki.to_string()),
            ttl_secs: Some(600),
            allowed_permissions: Some(SessionPermission::view_only()),
            ..Default::default()
        })
        .send()
        .await
        .expect("create assist ticket")
        .error_for_status()
        .expect("ticket status")
        .json()
        .await
        .expect("ticket json");

    ws_init.close(None).await.unwrap();
    drop(ws_init);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut expected_revoked: HashSet<Uuid> = HashSet::new();
    let now = chrono::Utc::now();
    let base_exp = now + chrono::Duration::minutes(30);
    for i in 0..200i64 {
        let sid = Uuid::new_v4();
        db.insert_session_grant(
            sid,
            &alice.user.user_id,
            host_device_id,
            &format!("tok-pre-{i}-{sid}"),
            Some(ctrl_spki),
            &SessionPermission::view_only(),
            None,
            now - chrono::Duration::minutes(1),
            base_exp + chrono::Duration::seconds(i),
        )
        .expect("insert pre-revoked grant");
        db.revoke_session_grant(sid, &alice.user.user_id)
            .expect("revoke pre-revoked grant");
        expected_revoked.insert(sid);
    }

    // Prepare 20 live-interleaved grants with EARLIER `expires_at` keys than Phase 1's rows that
    // will be revoked via real HTTP concurrently while RegisterDevice runs!
    let mut live_sids = Vec::new();
    for i in 0..20i64 {
        let sid = Uuid::new_v4();
        db.insert_session_grant(
            sid,
            &alice.user.user_id,
            host_device_id,
            &format!("tok-live-{i}-{sid}"),
            Some(ctrl_spki),
            &SessionPermission::view_only(),
            None,
            now - chrono::Duration::minutes(1),
            base_exp - chrono::Duration::seconds(100 + i),
        )
        .expect("insert live grant");
        live_sids.push(sid);
        expected_revoked.insert(sid);
    }

    let mut req = format!("{ws_url}/ws/v1/signal")
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {}", alice.access_token)).unwrap(),
    );
    let (mut ws_re, _) = connect_async(req).await.expect("connect reconnect ws");
    let _ = recv_signal(&mut ws_re).await; // initial Snapshot

    let revoker = tokio::spawn({
        let http = http.clone();
        let base_url = base_url.clone();
        let token = alice.access_token.clone();
        let live_sids = live_sids.clone();
        async move {
            for sid in live_sids {
                let resp = http
                    .post(format!("{base_url}/api/v1/sessions/{sid}/revoke"))
                    .bearer_auth(&token)
                    .send()
                    .await
                    .expect("revoke live grant");
                assert!(
                    resp.status().is_success(),
                    "revoke {sid} failed: {}",
                    resp.status()
                );
            }
        }
    });

    // Concurrently redeem the assist ticket via Bob while RegisterDevice is running!
    let redeemer = tokio::spawn({
        let http = http.clone();
        let base_url = base_url.clone();
        let token = bob.access_token.clone();
        let nine = assist_ticket.nine_digit_code.clone();
        let temp = assist_ticket.temp_code.clone();
        async move {
            let redeemed: AssistRedeemResponse = http
                .post(format!("{base_url}/api/v1/assist/redeem"))
                .bearer_auth(&token)
                .json(&AssistRedeemRequest {
                    nine_digit_code: nine,
                    temp_code: temp,
                    controller_device_id: "bob-ctrl-n20".to_string(),
                    controller_spki_sha256: ctrl_spki.to_string(),
                    controller_name: "Bob N20".to_string(),
                })
                .send()
                .await
                .expect("redeem concurrent assist")
                .error_for_status()
                .expect("redeem status")
                .json()
                .await
                .expect("redeem json");
            redeemed.grant.session_id
        }
    });

    let register_json = serde_json::to_string(&SignalingMessage::RegisterDevice {
        device: sample_device(host_device_id, "W10 N18 Host", true),
    })
    .unwrap();
    ws_re.send(Message::Text(register_json.into())).await.unwrap();

    let expected_activated_sid = redeemer.await.unwrap();
    let mut received: HashSet<Uuid> = HashSet::new();
    let mut saw_concurrent_activation = false;
    let drain_all = async {
        while received.len() < expected_revoked.len() || !saw_concurrent_activation {
            match recv_signal(&mut ws_re).await {
                SignalingMessage::SessionGrantRevoked { session_id, .. } => {
                    received.insert(session_id);
                }
                SignalingMessage::AssistSessionActivated { session_id, .. } => {
                    if session_id == expected_activated_sid {
                        saw_concurrent_activation = true;
                    }
                }
                SignalingMessage::DeviceStateUpdated { .. }
                | SignalingMessage::Snapshot { .. } => {}
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), drain_all)
        .await
        .expect("N18+N20 VIOLATED: timed out waiting for all 220 revocations + concurrent AssistSessionActivated");
    revoker.await.unwrap();

    assert!(
        saw_concurrent_activation,
        "N20 VIOLATED: concurrently redeemed AssistSessionActivated MUST reach reconnecting host"
    );
    assert_eq!(
        received, expected_revoked,
        "N18 VIOLATED: every single pre-existing AND concurrently interleaved revocation MUST reach the host"
    );

    server_task.abort();
}
