use crate::{
    AppState,
    auth::{expected_origin, get_client_ip, require_user},
    db::{new_id, now_iso},
    error::{ApiError, ApiResult},
    notifications::{SnoozeOutcome, snooze_notification, snooze_reminder},
    push::{
        WebPushTarget, dispatch_to_external_target, dispatch_web_push, get_push_target,
        record_push_target_result, upsert_push_target, validate_push_target_url,
    },
    routes::{
        json_bool, json_non_empty_str, json_opt_f64, json_opt_str, parse_json_col, q_non_empty,
        read_json_object, stringify_json_field,
    },
    ssrf::{assert_safe_push_endpoint, build_pinned_client, resolve_safe_target},
};
use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, Query, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use rusqlite::{OptionalExtension, Row, params, params_from_iter, types::Value as SqlValue};
use serde_json::{Value, json};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use url::Url;

const MAX_WEBDAV_BYTES: usize = 50 * 1024 * 1024;
const WEBDAV_TIMEOUT_SECS: u64 = 30;
const PUSH_RATE_MAX: usize = 10;
const WEBDAV_RATE_MAX: usize = 60;
const MINUTE_WINDOW_MS: u128 = 60_000;

fn default_user_settings() -> Value {
    json!({
        "notifications": {
            "morning_briefing": true,
            "evening_plan": true,
            "due_date_alerts": true,
            "do_date_alerts": true,
            "timer_alerts": true,
            "habit_reminders": true,
            "event_reminders": true,
            "event_reminder_minutes": 10,
        },
        "adminLandingPage": "tasks",
    })
}

fn map_profile(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, String>("id")?,
        "display_name": row.get::<_, Option<String>>("display_name")?,
        "settings": parse_json_col(row.get::<_, Option<String>>("settings")?, default_user_settings()),
        "timezone": row.get::<_, Option<String>>("timezone")?.unwrap_or_else(|| "UTC".into()),
        "is_premium": row.get::<_, i64>("is_premium").unwrap_or(0) != 0,
        "is_admin": row.get::<_, i64>("is_admin").unwrap_or(0) != 0,
        "created_at": row.get::<_, String>("created_at")?,
        "updated_at": row.get::<_, String>("updated_at")?,
    }))
}

fn map_push_sub(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, String>("id")?,
        "user_id": row.get::<_, String>("user_id")?,
        "endpoint": row.get::<_, String>("endpoint")?,
        "subscription": parse_json_col(row.get::<_, Option<String>>("subscription")?, json!({})),
        "created_at": row.get::<_, String>("created_at")?,
        "updated_at": row.get::<_, String>("updated_at")?,
    }))
}

async fn get_profile(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let profile = state.db.with_conn(|c| {
        c.query_row(
            "SELECT * FROM profiles WHERE id = ?1",
            params![auth.user_id],
            map_profile,
        )
        .optional()
    })?;
    Ok(Json(json!({ "data": profile })))
}

async fn update_profile(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let updates = read_json_object(body).await?;
    let updated = state.db.with_conn(|c| -> rusqlite::Result<Option<Value>> {
        let existing: Option<String> = c
            .query_row(
                "SELECT id FROM profiles WHERE id = ?1",
                params![auth.user_id],
                |r| r.get(0),
            )
            .optional()?;
        if existing.is_none() {
            return Ok(None);
        }
        let mut sets = Vec::new();
        let mut vals = Vec::new();
        if let Some(dn) = updates.get("display_name") {
            sets.push("display_name = ?");
            vals.push(match dn {
                Value::String(s) => SqlValue::Text(s.clone()),
                _ => SqlValue::Null,
            });
        }
        if let Some(tz) = json_non_empty_str(&updates, "timezone") {
            sets.push("timezone = ?");
            vals.push(SqlValue::Text(tz));
        }
        if let Some(s) = updates.get("settings") {
            sets.push("settings = ?");
            vals.push(SqlValue::Text(
                stringify_json_field(Some(s)).unwrap_or_else(|| "{}".into()),
            ));
        }
        sets.push("updated_at = ?");
        vals.push(SqlValue::Text(
            json_non_empty_str(&updates, "updated_at").unwrap_or_else(now_iso),
        ));
        vals.push(SqlValue::Text(auth.user_id.clone()));
        c.execute(
            &format!("UPDATE profiles SET {} WHERE id = ?", sets.join(", ")),
            params_from_iter(vals.iter()),
        )?;
        c.query_row(
            "SELECT * FROM profiles WHERE id = ?1",
            params![auth.user_id],
            map_profile,
        )
        .optional()
    })?;
    let Some(profile) = updated else {
        return Err(ApiError::not_found("Profile not found"));
    };
    Ok(Json(json!({ "data": profile })))
}

async fn upsert_backup_profile(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let now = now_iso();
    state.db.with_conn(|c| {
        c.execute(
            "INSERT INTO profiles (id, display_name, settings, timezone, is_premium, is_admin, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 0, 0, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
               display_name = COALESCE(excluded.display_name, profiles.display_name),
               settings = excluded.settings,
               timezone = excluded.timezone,
               updated_at = excluded.updated_at",
            params![
                auth.user_id,
                json_opt_str(&input, "display_name"),
                stringify_json_field(input.get("settings")).unwrap_or_else(|| "{}".into()),
                json_non_empty_str(&input, "timezone").unwrap_or_else(|| "UTC".into()),
                json_non_empty_str(&input, "created_at").unwrap_or_else(|| now.clone()),
                json_non_empty_str(&input, "updated_at").unwrap_or(now),
            ],
        )
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn clear_account_data(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    state.db.with_tx(|c| -> rusqlite::Result<()> {
        for table in [
            "tasks",
            "projects",
            "labels",
            "habits",
            "focus_logs",
            "calendar_events",
            "notification_queue",
        ] {
            c.execute(
                &format!("DELETE FROM {table} WHERE user_id = ?1"),
                params![auth.user_id],
            )?;
        }
        Ok(())
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn list_push_subscriptions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let subs: Vec<Value> = state.db.with_conn(|c| -> rusqlite::Result<Vec<Value>> {
        let mut stmt = c.prepare(
            "SELECT * FROM push_subscriptions WHERE user_id = ?1 ORDER BY created_at ASC",
        )?;
        let it = stmt.query_map(params![auth.user_id], map_push_sub)?;
        it.collect()
    })?;
    Ok(Json(json!({ "data": subs })))
}

async fn upsert_push_subscription(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let Some(sub_obj) = input.get("subscription").and_then(|v| v.as_object()) else {
        return Err(ApiError::bad_request("subscription.endpoint required"));
    };
    let Some(endpoint) = json_non_empty_str(sub_obj, "endpoint") else {
        return Err(ApiError::bad_request("subscription.endpoint required"));
    };
    assert_safe_push_endpoint(&endpoint).map_err(|e| ApiError::bad_request(e.0))?;

    let now = now_iso();
    let sub_json = Value::Object(sub_obj.clone()).to_string();
    let stored = state.db.with_conn(|c| -> rusqlite::Result<Value> {
        c.execute(
            "INSERT INTO push_subscriptions (id, user_id, endpoint, subscription, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)
             ON CONFLICT(user_id, endpoint) DO UPDATE SET
               subscription = excluded.subscription,
               updated_at = excluded.updated_at",
            params![new_id(), auth.user_id, endpoint, sub_json, now],
        )?;
        c.query_row(
            "SELECT * FROM push_subscriptions WHERE user_id = ?1 AND endpoint = ?2",
            params![auth.user_id, endpoint],
            map_push_sub,
        )
    })?;
    Ok(Json(json!({ "data": stored })))
}

async fn delete_push_subscription(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let Some(endpoint) = q_non_empty(&q, "endpoint") else {
        return Err(ApiError::bad_request("endpoint query param required"));
    };
    state.db.with_conn(|c| {
        c.execute(
            "DELETE FROM push_subscriptions WHERE user_id = ?1 AND endpoint = ?2",
            params![auth.user_id, endpoint],
        )
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn send_push(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    if let Err(retry_after) = state.rate_limiter.check(
        &format!("push-send:{}", auth.user_id),
        PUSH_RATE_MAX,
        MINUTE_WINDOW_MS,
    ) {
        return Err(ApiError::RateLimited {
            message: "Too many push requests".into(),
            retry_after,
        });
    }
    let input = read_json_object(body).await?;
    let filter_endpoint = json_non_empty_str(&input, "endpoint");
    let title = json_opt_str(&input, "title").unwrap_or_else(|| "Kagelin".into());
    let msg_body = json_opt_str(&input, "body").unwrap_or_default();
    let data = input.get("data").cloned().unwrap_or_else(|| json!({}));
    let payload = json!({
        "title": title,
        "body": msg_body,
        "data": data,
    })
    .to_string();

    let subs: Vec<WebPushTarget> = state.db.with_conn(|c| -> rusqlite::Result<Vec<WebPushTarget>> {
        let mut stmt = c.prepare(
            "SELECT endpoint, subscription FROM push_subscriptions WHERE user_id = ?1 ORDER BY created_at ASC",
        )?;
        let it = stmt.query_map(params![auth.user_id], |r| {
            Ok(WebPushTarget::from_row(r.get(0)?, &r.get::<_, String>(1)?))
        })?;
        it.collect()
    })?;
    let targets: Vec<WebPushTarget> = if let Some(ref ep) = filter_endpoint {
        subs.into_iter().filter(|t| &t.endpoint == ep).collect()
    } else {
        subs
    };
    let summary = dispatch_web_push(&targets, &payload, &state.secrets).await;
    if !summary.expired_endpoints.is_empty() {
        state.db.with_conn(|c| {
            for ep in &summary.expired_endpoints {
                let _ = c.execute(
                    "DELETE FROM push_subscriptions WHERE user_id = ?1 AND endpoint = ?2",
                    params![auth.user_id, ep],
                );
            }
        });
    }
    let mut res = json!({
        "success": summary.sent_count > 0,
        "sentCount": summary.sent_count,
        "failedCount": summary.failed_count,
    });
    if filter_endpoint.is_some() {
        res["endpointMatched"] = Value::Bool(!targets.is_empty());
    }
    Ok(Json(res))
}

async fn get_push_target_route(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let target = state
        .db
        .with_conn(|c| get_push_target(c, &auth.user_id, &state.secrets.credential_enc_key))?;
    Ok(Json(json!({ "data": target.map(|t| t.to_public()) })))
}

async fn put_push_target_route(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let kind = json_opt_str(&input, "kind").unwrap_or_default();
    if kind != "ntfy" && kind != "webhook" {
        return Err(ApiError::bad_request("kind must be 'ntfy' or 'webhook'"));
    }
    let Some(raw_url) = json_opt_str(&input, "url") else {
        return Err(ApiError::bad_request("url is required"));
    };
    let validated_url = validate_push_target_url(&raw_url, None)
        .await
        .map_err(ApiError::bad_request)?;
    let enabled = input.get("enabled").and_then(|v| v.as_bool()) != Some(false);
    let auth_token = json_opt_str(&input, "authToken");
    let clear_auth_token = json_bool(&input, "clearAuthToken", false);

    let stored = state.db.with_conn(|c| {
        upsert_push_target(
            c,
            &auth.user_id,
            &state.secrets.credential_enc_key,
            enabled,
            &kind,
            &validated_url,
            auth_token.as_deref(),
            clear_auth_token,
        )
    })?;
    Ok(Json(json!({ "data": stored.to_public() })))
}

async fn delete_push_target_route(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    state.db.with_conn(|c| {
        c.execute(
            "DELETE FROM push_targets WHERE user_id = ?1",
            params![auth.user_id],
        )
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn test_push_target_route(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    if let Err(retry_after) = state.rate_limiter.check(
        &format!("push-send:{}", auth.user_id),
        PUSH_RATE_MAX,
        MINUTE_WINDOW_MS,
    ) {
        return Err(ApiError::RateLimited {
            message: "Too many push requests".into(),
            retry_after,
        });
    }
    let target = state
        .db
        .with_conn(|c| get_push_target(c, &auth.user_id, &state.secrets.credential_enc_key))?;
    let Some(target) = target else {
        return Err(ApiError::not_found("No push target configured"));
    };
    let res = dispatch_to_external_target(
        &target,
        "test",
        "Kagelin Test",
        "Test notification from your Self-Hosted Kagelin instance.",
        "/",
        &json!({}),
    )
    .await;
    state.db.with_conn(|c| {
        let _ = record_push_target_result(c, &auth.user_id, res.ok, res.error.as_deref());
    });
    Ok(Json(
        serde_json::to_value(res).unwrap_or_else(|_| json!({ "ok": false })),
    ))
}

async fn snooze_notification_route(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let minutes = json_opt_f64(&input, "minutes").unwrap_or(10.0);

    if let (Some(rtype), Some(ref_id)) = (
        json_non_empty_str(&input, "type"),
        json_non_empty_str(&input, "referenceId"),
    ) {
        if rtype != "due_date" && rtype != "do_date" && rtype != "event_reminder" {
            return Err(ApiError::bad_request("Invalid reminder type"));
        }
        let outcome = state
            .db
            .with_conn(|c| snooze_reminder(c, &auth.user_id, &rtype, &ref_id, minutes))?;
        if outcome == SnoozeOutcome::NotFound {
            return Err(ApiError::BadRequest(
                "NOT_FOUND",
                "Reminder not found".into(),
            ));
        }
        return Ok(Json(json!({
            "success": true,
            "ok": true,
            "outcome": outcome.as_str(),
        })));
    }

    if let Some(nid) = json_non_empty_str(&input, "notificationId") {
        let ok = state
            .db
            .with_conn(|c| snooze_notification(c, &auth.user_id, &nid, minutes))?;
        return Ok(Json(json!({ "success": ok, "ok": ok })));
    }

    Err(ApiError::bad_request(
        "type and referenceId (or notificationId) required",
    ))
}

const WEBDAV_ALLOWED_METHODS: &[&str] = &[
    "GET",
    "PUT",
    "DELETE",
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "OPTIONS",
    "REPORT",
    "HEAD",
];

const WEBDAV_REQ_HEADERS: &[&str] = &[
    "authorization",
    "content-type",
    "depth",
    "destination",
    "overwrite",
    "if",
    "if-match",
    "if-none-match",
    "lock-token",
    "timeout",
    "range",
];

const WEBDAV_RES_HEADERS: &[&str] = &[
    "content-type",
    "etag",
    "last-modified",
    "dav",
    "allow",
    "accept-ranges",
    "content-range",
    "lock-token",
];

fn extract_raw_webdav_tail(uri_path: &str) -> Result<String, ApiError> {
    let tail = uri_path
        .strip_prefix("/webdav/")
        .or_else(|| uri_path.strip_prefix("/webdav"))
        .unwrap_or("");
    let lower = tail.to_ascii_lowercase();
    if tail.contains(['?', '#', '\\', '\0'])
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || lower.contains("%3f")
        || lower.contains("%23")
    {
        return Err(ApiError::PlainError(
            StatusCode::BAD_REQUEST,
            "Invalid WebDAV path".into(),
        ));
    }
    for seg in tail.split('/') {
        if seg == ".." || seg == "." {
            return Err(ApiError::PlainError(
                StatusCode::BAD_REQUEST,
                "Invalid WebDAV path".into(),
            ));
        }
    }
    Ok(tail.trim_start_matches('/').to_string())
}

async fn webdav_proxy_impl(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> ApiResult<Response> {
    let _auth = require_user(&state.db, req.headers())?;
    let method_str = req.method().as_str().to_uppercase();
    if !WEBDAV_ALLOWED_METHODS.contains(&method_str.as_str()) {
        return Err(ApiError::PlainError(
            StatusCode::METHOD_NOT_ALLOWED,
            "Method not allowed".into(),
        ));
    }

    let req_origin = expected_origin(req.headers(), state.trust_proxy);
    let origin = req
        .headers()
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    if let Some(orig) = origin {
        let orig_norm = Url::parse(orig)
            .ok()
            .map(|u| u.origin().ascii_serialization());
        if orig_norm.is_none() || orig_norm != req_origin {
            return Err(ApiError::PlainError(
                StatusCode::FORBIDDEN,
                "Cross-origin requests are not allowed".into(),
            ));
        }
    }
    let sec_fetch = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok());
    if let Some(sfs) = sec_fetch {
        if sfs != "same-origin" {
            return Err(ApiError::PlainError(
                StatusCode::FORBIDDEN,
                "Cross-site requests are not allowed".into(),
            ));
        }
    }
    if origin.is_none() && sec_fetch != Some("same-origin") {
        return Err(ApiError::PlainError(
            StatusCode::FORBIDDEN,
            "Same-origin browser headers are required".into(),
        ));
    }

    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let ip = get_client_ip(req.headers(), state.trust_proxy, peer);
    if let Err(retry_after) =
        state
            .rate_limiter
            .check(&format!("webdav:{ip}"), WEBDAV_RATE_MAX, MINUTE_WINDOW_MS)
    {
        return Err(ApiError::RateLimited {
            message: "Too many WebDAV requests".into(),
            retry_after,
        });
    }

    let Some(base_url_raw) = req
        .headers()
        .get("x-webdav-url")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
    else {
        return Err(ApiError::PlainError(
            StatusCode::BAD_REQUEST,
            "Missing X-WebDAV-URL header".into(),
        ));
    };

    let base_parsed = Url::parse(&base_url_raw).map_err(|_| {
        ApiError::PlainError(
            StatusCode::BAD_REQUEST,
            "Invalid X-WebDAV-URL header".into(),
        )
    })?;
    if base_parsed.query().is_some() || base_parsed.fragment().is_some() {
        return Err(ApiError::PlainError(
            StatusCode::BAD_REQUEST,
            "X-WebDAV-URL must not contain query or fragment".into(),
        ));
    }

    let path_tail = extract_raw_webdav_tail(req.uri().path())?;
    let base_trimmed = base_url_raw.trim_end_matches('/');
    let target_url = if path_tail.is_empty() {
        format!("{base_trimmed}/")
    } else {
        format!("{base_trimmed}/{path_tail}")
    };

    let allow_private = std::env::var("KAGELIN_WEBDAV_ALLOW_PRIVATE_IPS")
        .map(|v| v == "true")
        .unwrap_or(false);
    let resolved = resolve_safe_target(&target_url, allow_private)
        .await
        .map_err(|e| ApiError::PlainError(StatusCode::BAD_REQUEST, e.0))?;
    let base_prefix = format!("{}/", base_parsed.path().trim_end_matches('/'));
    let resolved_path_norm = if resolved.url.path() == base_parsed.path().trim_end_matches('/') {
        base_prefix.as_str()
    } else {
        resolved.url.path()
    };
    if resolved.url.origin() != base_parsed.origin()
        || !resolved_path_norm.starts_with(&base_prefix)
    {
        return Err(ApiError::PlainError(
            StatusCode::BAD_REQUEST,
            "Target path escapes X-WebDAV-URL base path".into(),
        ));
    }

    let client = build_pinned_client(&resolved, Duration::from_secs(WEBDAV_TIMEOUT_SECS))
        .map_err(|e| ApiError::PlainError(StatusCode::BAD_GATEWAY, e.0))?;

    let reqwest_method = reqwest::Method::from_bytes(method_str.as_bytes()).map_err(|_| {
        ApiError::PlainError(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed".into())
    })?;
    let mut out_req = client.request(reqwest_method, resolved.url.as_str());
    for &hname in WEBDAV_REQ_HEADERS {
        if let Some(val) = req.headers().get(hname) {
            if let Ok(s) = val.to_str() {
                out_req = out_req.header(hname, s);
            }
        }
    }

    if !matches!(
        req.method(),
        &Method::GET | &Method::HEAD | &Method::OPTIONS
    ) {
        let bytes = axum::body::to_bytes(req.into_body(), MAX_WEBDAV_BYTES)
            .await
            .map_err(|_| {
                ApiError::PlainError(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Request body exceeds size limit".into(),
                )
            })?;
        if !bytes.is_empty() {
            out_req = out_req.body(bytes);
        }
    }

    let upstream = out_req.send().await.map_err(|_| {
        ApiError::PlainError(
            StatusCode::BAD_GATEWAY,
            "WebDAV upstream request failed".into(),
        )
    })?;

    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut res_headers = HeaderMap::new();
    for &hname in WEBDAV_RES_HEADERS {
        if let Some(val) = upstream.headers().get(hname) {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(hname.as_bytes()),
                HeaderValue::from_bytes(val.as_bytes()),
            ) {
                res_headers.insert(hn, hv);
            }
        }
    }
    if matches!(status.as_u16(), 204 | 205 | 304) {
        return Ok((status, res_headers).into_response());
    }
    if let Some(cl) = upstream.content_length() {
        if cl as usize > MAX_WEBDAV_BYTES {
            return Err(ApiError::PlainError(
                StatusCode::BAD_GATEWAY,
                "Upstream response exceeds size limit".into(),
            ));
        }
    }
    let mut buf = Vec::new();
    let mut stream = upstream;
    while let Some(chunk) = stream.chunk().await.map_err(|_| {
        ApiError::PlainError(
            StatusCode::BAD_GATEWAY,
            "WebDAV upstream request failed".into(),
        )
    })? {
        if buf.len() + chunk.len() > MAX_WEBDAV_BYTES {
            return Err(ApiError::PlainError(
                StatusCode::BAD_GATEWAY,
                "Upstream response exceeds size limit".into(),
            ));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok((status, res_headers, buf).into_response())
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/profile", get(get_profile).patch(update_profile))
        .route("/profile/backup-profile", post(upsert_backup_profile))
        .route("/profile/clear", post(clear_account_data))
        .route(
            "/push/subscribe",
            get(list_push_subscriptions)
                .post(upsert_push_subscription)
                .delete(delete_push_subscription),
        )
        .route("/push/send", post(send_push))
        .route(
            "/push/target",
            get(get_push_target_route)
                .put(put_push_target_route)
                .delete(delete_push_target_route),
        )
        .route("/push/target/test", post(test_push_target_route))
        .route("/notifications/snooze", post(snooze_notification_route))
        .route("/webdav", any(webdav_proxy_impl))
        .route("/webdav/", any(webdav_proxy_impl))
        .route("/webdav/{*path}", any(webdav_proxy_impl))
}
