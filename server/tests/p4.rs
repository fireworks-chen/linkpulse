use std::{collections::BTreeMap, time::Duration};

use futures_util::{future::join_all, SinkExt, StreamExt};
use linkpulse_proto::{
    AssistCodeMode, AssistCodeTicket, AssistDeviceIdentity, AssistRedeemRequest,
    AssistRedeemResponse, AssistSessionState, AuthResponse, CandidateType, ConnectionCandidate,
    ConsumeSessionRequest, ConsumeSessionResponse, DeviceCapabilities, DeviceOs,
    DeviceRegisterPayload, DeviceRemarkRequest, PartnerFavorite, RegisterRequest, RelayTicket,
    RelayTicketRequest, SessionPermission, SignalingMessage, VideoCodec,
    DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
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
    let session_id = Uuid::new_v4();

    // 1. Cross-account Bob without an assist grant CANNOT mint a relay ticket for Alice's device.
    let cross_ticket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&bob.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-relay-ok".to_string(),
            controller_spki_sha256: spki_b.to_string(),
            session_id,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cross_ticket.status(), StatusCode::NOT_FOUND);

    // 2. Target device with allow_remote=false MUST be rejected (403 Forbidden).
    let disabled_ticket = client
        .post(format!("{http_base}/api/v1/relay/ticket"))
        .bearer_auth(&alice.access_token)
        .json(&RelayTicketRequest {
            target_device_id: "dev-relay-disabled".to_string(),
            controller_spki_sha256: spki_a.to_string(),
            session_id,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(disabled_ticket.status(), StatusCode::FORBIDDEN);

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
    let session_id = Uuid::new_v4();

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
