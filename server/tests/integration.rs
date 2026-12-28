use aes_gcm::{
    Aes128Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use kagelin_server::{
    AppState,
    auth::{AuthGuard, RateLimiter, apply_env_password_reset_if_needed},
    build_app,
    db::Database,
    inject_script_nonce,
    push::{PushScheduler, encrypt_web_push_payload},
    routes::caldav::{has_path_smuggling, parse_multistatus},
    secrets::{
        decrypt_push_token, decrypt_secret_pair, encrypt_push_token, encrypt_secret_pair,
        load_or_create_secrets,
    },
    ssrf::is_blocked_ip,
};
use p256::{PublicKey, ecdh::EphemeralSecret};
use serde_json::{Value, json};
use sha2::Sha256;
use std::{fs, net::IpAddr, path::PathBuf, sync::Arc};
use tower::ServiceExt;

fn test_app(trust_proxy: bool, static_dir: Option<PathBuf>) -> (axum::Router, Arc<AppState>) {
    let db = Arc::new(Database::open(":memory:").expect("open in-memory db"));
    let secrets = Arc::new(load_or_create_secrets(":memory:").expect("load secrets"));
    let push_scheduler = Arc::new(PushScheduler::new(db.clone(), secrets.clone()));
    let auth_guard = Arc::new(AuthGuard::new());
    let rate_limiter = Arc::new(RateLimiter::new());
    let state = Arc::new(AppState {
        db,
        secrets,
        push_scheduler,
        auth_guard,
        rate_limiter,
        version: "1.59.1".into(),
        static_dir,
        trust_proxy,
        reset_password_env_active: false,
    });
    (build_app(state.clone()), state)
}

async fn send(
    app: &axum::Router,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let res = app.clone().oneshot(req).await.expect("oneshot failed");
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.expect("body").to_bytes();
    let val = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    (status, headers, val)
}

fn json_req(
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    origin: Option<&str>,
    body: Value,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "localhost:3000")
        .header("content-type", "application/json");
    if let Some(c) = cookie {
        builder = builder.header("cookie", c);
    }
    if let Some(o) = origin {
        builder = builder.header("origin", o);
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

fn get_req(uri: &str, cookie: Option<&str>, origin: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("host", "localhost:3000");
    if let Some(c) = cookie {
        builder = builder.header("cookie", c);
    }
    if let Some(o) = origin {
        builder = builder.header("origin", o);
    }
    builder.body(Body::empty()).unwrap()
}

fn extract_cookie(headers: &axum::http::HeaderMap) -> String {
    let set_cookie = headers
        .get("set-cookie")
        .expect("set-cookie present")
        .to_str()
        .unwrap();
    set_cookie.split(';').next().unwrap().to_string()
}

async fn setup_owner(app: &axum::Router) -> String {
    let (status, headers, body) = send(
        app,
        json_req(
            Method::POST,
            "/api/v1/auth/setup",
            None,
            Some("http://localhost:3000"),
            json!({ "email": "owner@example.com", "password": "correct-horse-battery" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "setup failed: {body}");
    extract_cookie(&headers)
}

#[tokio::test]
async fn healthz_capabilities_and_security_headers() {
    let (app, _) = test_app(true, None);

    let (st, hdrs, body) = send(&app, get_req("/healthz", None, None)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["ok"], true);
    assert_eq!(hdrs.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(hdrs.get("x-content-type-options").unwrap(), "nosniff");
    assert!(hdrs.get("content-security-policy").is_some());
    assert!(hdrs.get("strict-transport-security").is_none());

    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/capabilities")
        .header("host", "kagelin.example.com")
        .header("x-forwarded-proto", "https")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, body) = send(&app, req).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["mode"], "self-hosted");
    assert_eq!(body["setupComplete"], false);
    assert_eq!(body["requestIsHttps"], true);
    assert_eq!(body["diagnostics"]["schemaVersion"], 4);
    assert!(hdrs.get("strict-transport-security").is_some());
}

#[tokio::test]
async fn auth_lifecycle_csrf_and_password_reset() {
    let (app, state) = test_app(false, None);

    // Cross-site unauthenticated setup blocked by CSRF middleware
    let bad_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/setup")
        .header("host", "localhost:3000")
        .header("sec-fetch-site", "cross-site")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({ "email": "evil@example.com", "password": "correct-horse-battery" }).to_string(),
        ))
        .unwrap();
    let (st, _, _) = send(&app, bad_req).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let cookie = setup_owner(&app).await;

    // Duplicate setup rejected
    let (st, _, body) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/auth/setup",
            None,
            Some("http://localhost:3000"),
            json!({ "email": "other@example.com", "password": "another-strong-password" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "REGISTRATION_CLOSED");

    // Authenticated safe GET without Origin succeeds (same-origin browser GET / SW fetch)
    let (st, _, body) = send(
        &app,
        get_req(
            "/api/v1/auth/session",
            Some(&format!("flag_only; {cookie}")),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["session"]["user"]["email"], "owner@example.com");

    // Authenticated mutating POST without Origin rejected by CSRF
    let (st, _, _) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/projects",
            Some(&cookie),
            None,
            json!({ "name": "NoOrigin" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Authenticated mutating POST with wrong Origin rejected by CSRF
    let (st, _, _) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/projects",
            Some(&cookie),
            Some("https://evil.example"),
            json!({ "name": "WrongOrigin" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Bad login password returns INVALID_CREDENTIALS JSON
    let (st, _, body) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some("http://localhost:3000"),
            json!({ "email": "owner@example.com", "password": "wrong-password-123" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "INVALID_CREDENTIALS");

    let (st, _, body) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/auth/change-password",
            Some(&cookie),
            Some("http://localhost:3000"),
            json!({ "currentPassword": "wrong-password-123", "password": "brand-new-strong-password" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "INVALID_CURRENT_PASSWORD");

    // Change password invalidates old cookie and issues new one
    let (st, hdrs, _) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/auth/change-password",
            Some(&cookie),
            Some("http://localhost:3000"),
            json!({ "currentPassword": "correct-horse-battery", "password": "brand-new-strong-password" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let new_cookie = extract_cookie(&hdrs);
    assert_ne!(cookie, new_cookie);

    let (_, _, old_sess) = send(&app, get_req("/api/v1/auth/session", Some(&cookie), None)).await;
    assert!(old_sess["session"].is_null());

    // One-shot env password reset + idempotency using credential_enc_key
    let (active, applied) = apply_env_password_reset_if_needed(
        &state.db,
        &state.auth_guard,
        Some("env-reset-password-123"),
        &state.secrets.credential_enc_key,
    )
    .await
    .unwrap();
    assert!(active && applied);
    let (active2, applied2) = apply_env_password_reset_if_needed(
        &state.db,
        &state.auth_guard,
        Some("env-reset-password-123"),
        &state.secrets.credential_enc_key,
    )
    .await
    .unwrap();
    assert!(active2 && !applied2);

    let legacy = hex::encode(<Sha256 as sha2::Digest>::digest(b"legacy-reset-password-1"));
    state
        .db
        .with_conn(|c| {
            c.execute(
                "UPDATE system_meta SET value = ?1 WHERE key = 'reset_owner_password_sentinel'",
                [&legacy],
            )
        })
        .unwrap();
    let (active3, applied3) = apply_env_password_reset_if_needed(
        &state.db,
        &state.auth_guard,
        Some("legacy-reset-password-1"),
        &state.secrets.credential_enc_key,
    )
    .await
    .unwrap();
    assert!(active3 && !applied3);

    // Login with reset password succeeds
    let (st, _, body) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some("http://localhost:3000"),
            json!({ "email": "owner@example.com", "password": "env-reset-password-123" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["user"]["email"], "owner@example.com");
}

#[tokio::test]
async fn full_crud_if_match_and_sw_actions() {
    let (app, state) = test_app(false, None);
    let cookie = setup_owner(&app).await;
    let orig = Some("http://localhost:3000");

    // Project create + If-Match optimistic concurrency
    let (st, _, proj) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/projects",
            Some(&cookie),
            orig,
            json!({ "name": "Work", "color": "#112233" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let proj_id = proj["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(proj["data"]["version"], 1);

    // Malformed If-Match -> 400 INVALID_IF_MATCH (including leading zero & unmatched quotes)
    for bad in ["abc", "01", "\"1"] {
        let req = Request::builder()
            .method(Method::PATCH)
            .uri(format!("/api/v1/projects/{proj_id}"))
            .header("host", "localhost:3000")
            .header("cookie", &cookie)
            .header("origin", "http://localhost:3000")
            .header("if-match", bad)
            .header("content-type", "application/json")
            .body(Body::from(json!({ "name": "Renamed" }).to_string()))
            .unwrap();
        let (st, _, body) = send(&app, req).await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for If-Match={bad}"
        );
        assert_eq!(body["error"]["code"], "INVALID_IF_MATCH");
    }

    // Matching If-Match -> 200 & version increments to 2
    let req = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/api/v1/projects/{proj_id}"))
        .header("host", "localhost:3000")
        .header("cookie", &cookie)
        .header("origin", "http://localhost:3000")
        .header("if-match", "\"1\"")
        .header("content-type", "application/json")
        .body(Body::from(json!({ "name": "Renamed" }).to_string()))
        .unwrap();
    let (st, _, body) = send(&app, req).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["data"]["version"], 2);

    // Stale If-Match -> 412 VERSION_CONFLICT
    let req = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/api/v1/projects/{proj_id}"))
        .header("host", "localhost:3000")
        .header("cookie", &cookie)
        .header("origin", "http://localhost:3000")
        .header("if-match", "1")
        .header("content-type", "application/json")
        .body(Body::from(json!({ "name": "Stale" }).to_string()))
        .unwrap();
    let (st, _, body) = send(&app, req).await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);
    assert_eq!(body["error"]["code"], "VERSION_CONFLICT");
    assert_eq!(body["error"]["expectedVersion"], 1);
    assert_eq!(body["error"]["actualVersion"], 2);

    // SQLite CHECK violation maps to 400 BAD_REQUEST (not 500)
    let (st, _, _) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/tasks",
            Some(&cookie),
            orig,
            json!({ "content": "Bad priority", "priority": 99 }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Task + Label + TaskLabel + Snooze
    let (st, _, task) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/tasks",
            Some(&cookie),
            orig,
            json!({
                "content": "Ship Rust backend",
                "project_id": proj_id,
                "priority": 1,
                "due_date": "2099-12-22T15:00:00.000Z"
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let task_id = task["data"]["id"].as_str().unwrap().to_string();

    let (st, _, label) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/labels",
            Some(&cookie),
            orig,
            json!({ "name": "rust" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let label_id = label["data"]["id"].as_str().unwrap().to_string();

    let (st, _, _) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/task-labels",
            Some(&cookie),
            orig,
            json!({ "rows": [{ "task_id": task_id, "label_id": label_id }] }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    state.db.with_conn(|c| {
        c.execute(
            "UPDATE notification_queue SET status = 'sent' WHERE reference_id = ?1 AND type = 'due_date'",
            rusqlite::params![task_id],
        )
        .unwrap();
    });
    let (st, _, snooze_body) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/notifications/snooze",
            Some(&cookie),
            orig,
            json!({ "type": "due_date", "referenceId": task_id, "minutes": "15" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(snooze_body["outcome"], "snoozed");

    // Habits + measurable done rejection + skip (-2)
    let (st, _, bool_habit) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/habits",
            Some(&cookie),
            orig,
            json!({ "name": "Meditate", "habit_type": "boolean" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let bh_id = bool_habit["data"]["id"].as_str().unwrap().to_string();

    let (st, _, meas_habit) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/habits",
            Some(&cookie),
            orig,
            json!({ "name": "Water", "habit_type": "measurable", "target_value": 8, "unit": "cups" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let mh_id = meas_habit["data"]["id"].as_str().unwrap().to_string();

    let (st, _, entry_res) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/habits/entry",
            Some(&cookie),
            orig,
            json!({ "habitId": bh_id, "date": "2026-12-21", "state": "skip" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(entry_res["data"]["value"], -2.0);

    let (st, _, _) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/habits/entry",
            Some(&cookie),
            orig,
            json!({ "habitId": mh_id, "date": "2026-12-21", "state": "done" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Events + Timer + Atomic Claim
    let (st, _, ev) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/events",
            Some(&cookie),
            orig,
            json!({
                "title": "Standup",
                "start_time": "2026-12-22T09:00:00.000Z",
                "end_time": "2026-12-22T09:30:00.000Z"
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(ev["data"]["title"], "Standup");

    let (st, _, _) = send(
        &app,
        json_req(
            Method::PUT,
            "/api/v1/timer",
            Some(&cookie),
            orig,
            json!({
                "mode": "focus",
                "remaining_seconds": 1500,
                "is_running": true,
                "ends_at": "2026-12-22T10:00:00.000Z"
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, claim1) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/timer/claim",
            Some(&cookie),
            orig,
            json!({ "expectedEndsAt": "2026-12-22T10:00:00.000Z", "nextState": { "is_running": false, "ends_at": null } }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(claim1["claimed"], true);

    let (_, _, claim2) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/timer/claim",
            Some(&cookie),
            orig,
            json!({ "expectedEndsAt": "2026-12-22T10:00:00.000Z" }),
        ),
    )
    .await;
    assert_eq!(claim2["claimed"], false);

    let integrity: String = state.db.with_conn(|c| {
        c.query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap()
    });
    assert_eq!(integrity, "ok");
}

#[tokio::test]
async fn push_target_ssrf_and_secrets_crypto() {
    let (app, state) = test_app(false, None);
    let cookie = setup_owner(&app).await;
    let orig = Some("http://localhost:3000");

    for blocked in [
        "http://127.0.0.1:8080/topic",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.1/hook",
        "http://[::1]/hook",
    ] {
        let (st, _, _) = send(
            &app,
            json_req(
                Method::PUT,
                "/api/v1/push/target",
                Some(&cookie),
                orig,
                json!({ "kind": "ntfy", "url": blocked }),
            ),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected SSRF block for {blocked}"
        );
    }

    // Cloud IMDS & IPv6 link-local stay blocked even when allow_private=true
    assert!(is_blocked_ip(
        "169.254.169.254".parse::<IpAddr>().unwrap(),
        true
    ));
    assert!(is_blocked_ip("fe80::1".parse::<IpAddr>().unwrap(), true));
    assert!(is_blocked_ip(
        "64:ff9b::127.0.0.1".parse::<IpAddr>().unwrap(),
        false
    ));
    assert!(is_blocked_ip(
        "64:ff9b::169.254.169.254".parse::<IpAddr>().unwrap(),
        true
    ));

    // Corrupt secrets.json fails fast instead of silently overwriting
    let bad_path = std::env::temp_dir().join(format!(
        "kagelin-corrupt-secrets-{}.json",
        uuid::Uuid::new_v4()
    ));
    fs::write(&bad_path, "{not-valid-json").unwrap();
    assert!(load_or_create_secrets(bad_path.to_str().unwrap()).is_err());
    assert_eq!(fs::read_to_string(&bad_path).unwrap(), "{not-valid-json");
    let _ = fs::remove_file(&bad_path);

    let key = &state.secrets.credential_enc_key;
    let (ct, iv) = encrypt_secret_pair("s3cr3t-pass", key).unwrap();
    assert_eq!(decrypt_secret_pair(&ct, &iv, key).unwrap(), "s3cr3t-pass");

    let enc_tok = encrypt_push_token("tk_abc123", "user-1", key).unwrap();
    assert!(enc_tok.starts_with("enc:v1:"));
    assert_eq!(
        decrypt_push_token(Some(&enc_tok), "user-1", key).as_deref(),
        Some("tk_abc123")
    );
    assert!(decrypt_push_token(Some(&enc_tok), "user-2", key).is_none());
}

#[test]
fn web_push_rfc8291_aes128gcm_roundtrip() {
    let mut rng = rand::thread_rng();
    let ua_secret = EphemeralSecret::random(&mut rng);
    let ua_pub = ua_secret.public_key().to_sec1_bytes();
    let auth_secret = [0x42u8; 16];

    let msg = br#"{"title":"Task due","body":"Ship it","data":{"url":"/"}}"#;
    let body = encrypt_web_push_payload(msg, &B64URL.encode(&ua_pub), &B64URL.encode(auth_secret))
        .expect("encrypt");

    // Parse RFC 8188 header: salt(16) || rs(4) || idlen(1) || as_pub(65) || ct
    let salt = &body[0..16];
    let idlen = body[20] as usize;
    assert_eq!(idlen, 65);
    let as_pub_bytes = &body[21..21 + idlen];
    let ct = &body[21 + idlen..];

    let as_pk = PublicKey::from_sec1_bytes(as_pub_bytes).unwrap();
    let shared = ua_secret.diffie_hellman(&as_pk);

    type HmacSha256 = Hmac<Sha256>;
    let mut m1 = <HmacSha256 as Mac>::new_from_slice(&auth_secret).unwrap();
    m1.update(shared.raw_secret_bytes().as_slice());
    let prk_key = m1.finalize().into_bytes();

    let mut key_info = Vec::new();
    key_info.extend_from_slice(b"WebPush: info\0");
    key_info.extend_from_slice(&ua_pub);
    key_info.extend_from_slice(as_pub_bytes);
    let mut m2 = <HmacSha256 as Mac>::new_from_slice(&prk_key).unwrap();
    m2.update(&key_info);
    m2.update(&[1u8]);
    let ikm = m2.finalize().into_bytes();

    let mut m3 = <HmacSha256 as Mac>::new_from_slice(salt).unwrap();
    m3.update(&ikm);
    let prk = m3.finalize().into_bytes();

    let mut m4 = <HmacSha256 as Mac>::new_from_slice(&prk).unwrap();
    m4.update(b"Content-Encoding: aes128gcm\0");
    m4.update(&[1u8]);
    let cek = &m4.finalize().into_bytes()[..16];

    let mut m5 = <HmacSha256 as Mac>::new_from_slice(&prk).unwrap();
    m5.update(b"Content-Encoding: nonce\0");
    m5.update(&[1u8]);
    let nonce = &m5.finalize().into_bytes()[..12];

    let cipher = Aes128Gcm::new_from_slice(cek).unwrap();
    let plain = cipher.decrypt(Nonce::from_slice(nonce), ct).unwrap();
    assert_eq!(plain.last(), Some(&0x02));
    assert_eq!(&plain[..plain.len() - 1], msg);
}

#[test]
fn caldav_multistatus_ignores_404_propstat_and_reads_cdata() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
      <d:response>
        <d:href>/calendars/user/work/</d:href>
        <d:propstat>
          <d:prop>
            <d:displayname>Fake404</d:displayname>
            <d:resourcetype><c:calendar/></d:resourcetype>
          </d:prop>
          <d:status>HTTP/1.1 404 Not Found</d:status>
        </d:propstat>
        <d:propstat>
          <d:prop>
            <d:displayname><![CDATA[Work & Play]]></d:displayname>
            <d:resourcetype><c:calendar/></d:resourcetype>
            <c:supported-calendar-component-set><c:comp name="VEVENT"/></c:supported-calendar-component-set>
          </d:prop>
          <d:status>HTTP/1.1 200 OK</d:status>
        </d:propstat>
      </d:response>
    </d:multistatus>"#;
    let items = parse_multistatus(xml);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].status, 200);
    assert_eq!(items[0].display_name.as_deref(), Some("Work & Play"));
    assert!(items[0].is_calendar);
    assert_eq!(items[0].component_types, vec!["vevent"]);
}

#[test]
fn caldav_proxy_allows_email_segments_but_not_smuggling() {
    let email = ["dav", "calendars", "alice", "alice@example.com"];
    assert!(!has_path_smuggling(
        "/proxy/c/dav/calendars/alice/alice@example.com/",
        &email
    ));
    assert!(has_path_smuggling("/proxy/c//evil@host/", &["evil@host"]));
    assert!(has_path_smuggling(
        "/proxy/c/dav/%2e%2e/x",
        &["dav", "%2e%2e", "x"]
    ));
}

#[tokio::test]
async fn static_html_nonce_csp_rsc_and_traversal() {
    let dir = std::env::temp_dir().join(format!("kagelin-static-test-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(dir.join("_next/static/chunks")).unwrap();
    fs::write(
        dir.join("index.html"),
        "<!doctype html><html><head><!-- <script>comment</script> --><script data-nonce=\"x\">self.__next_f.push(\"<script>inner</script>\")</script></head><body>ok</body></html>",
    )
    .unwrap();
    fs::write(dir.join("index.txt"), "0:[\"$\",\"div\"]\n").unwrap();
    fs::write(dir.join("robots.txt"), "User-agent: *\n").unwrap();
    fs::write(dir.join("_next/static/chunks/app.js"), "console.log(1);").unwrap();

    // Unit check: inject_script_nonce does not touch JS string or HTML comment, handles data-nonce
    let injected = inject_script_nonce(
        "<!-- <script>c</script> --><script data-nonce=\"x\">var s=\"<script>inner</script>\";</script>",
        "N123",
    );
    assert_eq!(
        injected,
        "<!-- <script>c</script> --><script nonce=\"N123\" data-nonce=\"x\">var s=\"<script>inner</script>\";</script>"
    );

    let (app, _) = test_app(false, Some(dir.clone()));

    let res = app.clone().oneshot(get_req("/", None, None)).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let csp = res
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(csp.contains("'strict-dynamic'"));
    let nonce = csp
        .split("'nonce-")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap();
    let html =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains(&format!("<script nonce=\"{nonce}\" data-nonce=\"x\">")));
    assert!(html.contains("self.__next_f.push(\"<script>inner</script>\")"));

    // RSC prefetch serves sibling .txt with text/x-component
    let rsc_req = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header("host", "localhost:3000")
        .header("rsc", "1")
        .body(Body::empty())
        .unwrap();
    let rsc_res = app.clone().oneshot(rsc_req).await.unwrap();
    assert_eq!(rsc_res.status(), StatusCode::OK);
    assert_eq!(
        rsc_res.headers().get("content-type").unwrap(),
        "text/x-component; charset=utf-8"
    );

    // Direct /robots.txt with rsc: 1 stays text/plain
    let robots_req = Request::builder()
        .method(Method::GET)
        .uri("/robots.txt")
        .header("host", "localhost:3000")
        .header("rsc", "1")
        .body(Body::empty())
        .unwrap();
    let robots_res = app.clone().oneshot(robots_req).await.unwrap();
    assert_eq!(
        robots_res.headers().get("content-type").unwrap(),
        "text/plain; charset=utf-8"
    );

    // Path traversal (raw and percent-encoded) blocked
    for bad in ["/../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd"] {
        let trav = app.clone().oneshot(get_req(bad, None, None)).await.unwrap();
        assert_eq!(trav.status(), StatusCode::NOT_FOUND);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn today_follows_profile_timezone() {
    let (app, _) = test_app(false, None);
    let cookie = setup_owner(&app).await;
    let orig = Some("http://localhost:3000");
    let tz = chrono_tz::Pacific::Kiritimati;
    let midnight = (Utc::now().with_timezone(&tz).date_naive() + Duration::days(1))
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_local_timezone(tz)
        .unwrap()
        .with_timezone(&Utc);
    let iso = |t: DateTime<Utc>| t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();

    let (st, _, _) = send(
        &app,
        json_req(
            Method::PATCH,
            "/api/v1/profile",
            Some(&cookie),
            orig,
            json!({ "timezone": tz.name() }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for (content, at) in [
        ("tonight", midnight - Duration::minutes(1)),
        ("tomorrow", midnight),
    ] {
        let (st, _, _) = send(
            &app,
            json_req(
                Method::POST,
                "/api/v1/tasks",
                Some(&cookie),
                orig,
                json!({ "content": content, "do_date": iso(at) }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }

    let (_, _, body) = send(
        &app,
        get_req(
            "/api/v1/tasks?filter=today&includeSubtasks=false",
            Some(&cookie),
            None,
        ),
    )
    .await;
    let today: Vec<_> = body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["content"].as_str().unwrap())
        .collect();
    assert_eq!(today, ["tonight"]);
}

#[tokio::test]
async fn past_reminders_never_queue_up() {
    let (app, state) = test_app(false, None);
    let cookie = setup_owner(&app).await;
    let orig = Some("http://localhost:3000");
    let past = "2020-01-01T09:00:00.000Z";
    let pending = || -> i64 {
        state.db.with_conn(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM notification_queue WHERE status = 'pending'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        })
    };

    for (uri, body) in [
        (
            "/api/v1/tasks",
            json!({ "content": "overdue", "due_date": past, "do_date": past }),
        ),
        (
            "/api/v1/events",
            json!({ "title": "done", "start_time": past, "end_time": past }),
        ),
    ] {
        let (st, _, _) = send(&app, json_req(Method::POST, uri, Some(&cookie), orig, body)).await;
        assert_eq!(st, StatusCode::CREATED);
    }
    assert_eq!(pending(), 0, "imported past items must not queue");

    let (st, _, _) = send(
        &app,
        json_req(
            Method::POST,
            "/api/v1/tasks",
            Some(&cookie),
            orig,
            json!({ "content": "later", "due_date": "2099-01-01T09:00:00.000Z" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    state.push_scheduler.tick().await;
    assert_eq!(pending(), 1, "future reminders survive without a channel");

    state.db.with_conn(|c| {
        c.execute(
            "UPDATE notification_queue SET scheduled_at = ?1",
            rusqlite::params![past],
        )
        .unwrap();
    });
    state.push_scheduler.tick().await;
    assert_eq!(pending(), 0, "missed reminders lapse without a channel");
}

#[test]
fn snapshot_is_a_consistent_copy_of_a_live_db() {
    let dir = std::env::temp_dir().join(format!("kagelin-snapshot-{}", std::process::id()));
    let db = Database::open(dir.join("kagelin.db").to_str().unwrap()).unwrap();
    for value in ["first", "second"] {
        db.with_conn(|c| {
            c.execute(
                "INSERT OR REPLACE INTO system_meta (key, value, updated_at) VALUES ('probe', ?1, '')",
                [value],
            )
            .unwrap();
        });
        db.snapshot();
        let copy = rusqlite::Connection::open(dir.join("backups/latest.db")).unwrap();
        let ok: String = copy
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        let probe: String = copy
            .query_row(
                "SELECT value FROM system_meta WHERE key = 'probe'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!((ok.as_str(), probe.as_str()), ("ok", value));
    }
    let _ = fs::remove_dir_all(dir);
}
