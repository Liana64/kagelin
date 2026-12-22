use crate::{
    AppState,
    db::{Database, new_id, now_iso},
    error::{ApiError, ApiResult},
};
use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, State},
    http::{Extensions, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{Duration, Utc};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rusqlite::{OptionalExtension, params};
use scrypt::{Params as ScryptParams, scrypt};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

pub const SESSION_COOKIE_NAME: &str = "kagelin_session";
const SESSION_TTL_SECONDS: i64 = 30 * 24 * 60 * 60;
const AUTH_WINDOW_MS: u128 = 15 * 60 * 1000;
const AUTH_MAX_ATTEMPTS: usize = 10;
const MAX_RATE_LIMIT_KEYS: usize = 4000;
const MAX_AUTH_BODY_BYTES: usize = 16 * 1024;
pub const MIN_PASSWORD_LENGTH: usize = 10;

#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    pub session_id: String,
    pub user_id: String,
    pub email: String,
    pub expires_at: String,
}

pub struct RateLimiter {
    buckets: Mutex<HashMap<String, Vec<u128>>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn check(&self, key: &str, max_attempts: usize, window_ms: u128) -> Result<(), u64> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let window_start = now_ms.saturating_sub(window_ms);
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());

        if map.len() >= MAX_RATE_LIMIT_KEYS && !map.contains_key(key) {
            map.retain(|_, times| times.iter().any(|&t| t > window_start));
            if map.len() >= MAX_RATE_LIMIT_KEYS {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, v)| v.last().copied().unwrap_or(0))
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
        }

        let entry = map.entry(key.to_string()).or_default();
        entry.retain(|&t| t > window_start);
        if entry.len() >= max_attempts {
            let earliest = entry.first().copied().unwrap_or(now_ms);
            let retry_ms = (earliest + window_ms).saturating_sub(now_ms);
            let retry_secs = ((retry_ms + 999) / 1000).max(1) as u64;
            return Err(retry_secs);
        }
        entry.push(now_ms);
        Ok(())
    }
}

pub struct AuthGuard {
    scrypt_sem: Arc<Semaphore>,
    limiter: RateLimiter,
}

impl Default for AuthGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthGuard {
    pub fn new() -> Self {
        Self {
            scrypt_sem: Arc::new(Semaphore::new(2)),
            limiter: RateLimiter::new(),
        }
    }

    pub fn check_rate_limit(&self, ip: &str) -> Result<(), u64> {
        self.limiter.check(ip, AUTH_MAX_ATTEMPTS, AUTH_WINDOW_MS)
    }

    pub async fn hash_password(&self, password: String) -> ApiResult<(String, String)> {
        let mut salt_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt_bytes);
        let salt = hex::encode(salt_bytes);
        let _permit = self
            .scrypt_sem
            .acquire()
            .await
            .map_err(|_| ApiError::Internal("scrypt semaphore closed".into()))?;
        let salt_clone = salt.clone();
        let hash = tokio::task::spawn_blocking(move || derive_scrypt_hex(&password, &salt_clone))
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))??;
        Ok((hash, salt))
    }

    pub async fn verify_password(
        &self,
        password: String,
        salt: String,
        expected_hash_hex: String,
    ) -> ApiResult<bool> {
        let _permit = self
            .scrypt_sem
            .acquire()
            .await
            .map_err(|_| ApiError::Internal("scrypt semaphore closed".into()))?;
        tokio::task::spawn_blocking(move || {
            let derived = derive_scrypt_bytes(&password, &salt)?;
            let Ok(expected) = hex::decode(&expected_hash_hex) else {
                return Ok(false);
            };
            if derived.len() != expected.len() {
                return Ok(false);
            }
            Ok(bool::from(derived.ct_eq(&expected)))
        })
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
    }
}

fn derive_scrypt_bytes(password: &str, salt: &str) -> ApiResult<[u8; 64]> {
    let params = ScryptParams::new(14, 8, 1, 64)
        .map_err(|e| ApiError::Internal(format!("scrypt params: {e}")))?;
    let mut output = [0u8; 64];
    scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut output)
        .map_err(|e| ApiError::Internal(format!("scrypt derive: {e}")))?;
    Ok(output)
}

fn derive_scrypt_hex(password: &str, salt: &str) -> ApiResult<String> {
    Ok(hex::encode(derive_scrypt_bytes(password, salt)?))
}

pub fn hash_session_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn create_session(db: &Database, user_id: &str) -> ApiResult<(String, String)> {
    let id = new_id();
    let mut token_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token_bytes);
    let token = hex::encode(token_bytes);
    let token_hash = hash_session_token(&token);
    let now = Utc::now();
    let created_at = now.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
    let expires_at = (now + Duration::seconds(SESSION_TTL_SECONDS))
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();

    db.with_conn(|c| {
        c.execute(
            "INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, user_id, token_hash, expires_at, created_at],
        )
    })?;

    Ok((token, expires_at))
}

pub fn get_session_by_token(db: &Database, token: &str) -> Option<AuthenticatedSession> {
    if token.is_empty() {
        return None;
    }
    let token_hash = hash_session_token(token);
    let now = now_iso();
    db.with_conn(|c| {
        c.query_row(
            "SELECT s.id, s.user_id, s.expires_at, u.email
             FROM sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = ?1 AND s.expires_at > ?2",
            params![token_hash, now],
            |row| {
                Ok(AuthenticatedSession {
                    session_id: row.get(0)?,
                    user_id: row.get(1)?,
                    expires_at: row.get(2)?,
                    email: row.get(3)?,
                })
            },
        )
        .optional()
        .ok()
        .flatten()
    })
}

pub fn parse_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for header in headers.get_all("cookie") {
        let Ok(raw) = header.to_str() else { continue };
        for part in raw.split(';') {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub fn get_session(db: &Database, headers: &HeaderMap) -> Option<AuthenticatedSession> {
    let token = parse_cookie(headers, SESSION_COOKIE_NAME)?;
    get_session_by_token(db, &token)
}

pub fn require_user(db: &Database, headers: &HeaderMap) -> ApiResult<AuthenticatedSession> {
    get_session(db, headers).ok_or_else(ApiError::unauthorized)
}

pub fn is_request_https(headers: &HeaderMap, trust_proxy: bool) -> bool {
    if trust_proxy {
        if let Some(proto) = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
        {
            let first = proto
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if first == "https" {
                return true;
            }
            if first == "http" {
                return false;
            }
        }
    }
    false
}

pub fn build_session_cookie(token: &str, is_https: bool) -> String {
    let secure = if is_https { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL_SECONDS}{secure}"
    )
}

pub fn build_clear_session_cookie(is_https: bool) -> String {
    let secure = if is_https { "; Secure" } else { "" };
    format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure}")
}

pub fn expected_origin(headers: &HeaderMap, trust_proxy: bool) -> Option<String> {
    let scheme = if is_request_https(headers, trust_proxy) {
        "https"
    } else {
        "http"
    };
    let host = if trust_proxy {
        headers
            .get("x-forwarded-host")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    } else {
        None
    }
    .or_else(|| {
        headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
    })
    .filter(|s| !s.is_empty())?;
    let parsed = url::Url::parse(&format!("{scheme}://{host}")).ok()?;
    Some(parsed.origin().ascii_serialization())
}

pub fn validate_csrf_origin(method: &Method, headers: &HeaderMap, trust_proxy: bool) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return true;
    }
    let Some(expected) = expected_origin(headers, trust_proxy) else {
        return false;
    };
    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        if let Ok(parsed) = url::Url::parse(origin.trim()) {
            return parsed.origin().ascii_serialization() == expected;
        }
        return false;
    }
    if let Some(referer) = headers.get("referer").and_then(|v| v.to_str().ok()) {
        if let Ok(parsed) = url::Url::parse(referer.trim()) {
            return parsed.origin().ascii_serialization() == expected;
        }
        return false;
    }
    false
}

pub fn get_client_ip(headers: &HeaderMap, trust_proxy: bool, peer: Option<SocketAddr>) -> String {
    if trust_proxy {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(ip) = xff.split(',').rev().map(str::trim).find(|s| !s.is_empty()) {
                return ip.to_string();
            }
        }
        if let Some(real) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return real.to_string();
        }
    }
    peer.map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| "local".to_string())
}

pub async fn apply_env_password_reset_if_needed(
    db: &Database,
    auth_guard: &AuthGuard,
    reset_password_value: Option<&str>,
    sentinel_key_hex: &str,
) -> ApiResult<(bool, bool)> {
    let trimmed = reset_password_value.unwrap_or("").trim();
    if trimmed.is_empty() {
        return Ok((false, false));
    }
    if trimmed.len() < MIN_PASSWORD_LENGTH {
        eprintln!(
            "[selfhosted] Ignoring KAGELIN_RESET_OWNER_PASSWORD: must be at least {MIN_PASSWORD_LENGTH} characters."
        );
        return Ok((true, false));
    }

    let owner_id: Option<String> = db.with_conn(|c| {
        c.query_row(
            "SELECT id FROM users ORDER BY created_at ASC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
    })?;
    let Some(owner_id) = owner_id else {
        return Ok((true, false));
    };

    type HmacSha256 = Hmac<Sha256>;
    let key = hex::decode(sentinel_key_hex).map_err(|_| {
        ApiError::Internal("Invalid credential_enc_key hex for reset sentinel".into())
    })?;
    let mut mac = HmacSha256::new_from_slice(&key)
        .map_err(|_| ApiError::Internal("HMAC init failed".into()))?;
    mac.update(trimmed.as_bytes());
    let sentinel = format!("hmac:{}", hex::encode(mac.finalize().into_bytes()));

    let existing: Option<String> = db.with_conn(|c| {
        c.query_row(
            "SELECT value FROM system_meta WHERE key = 'reset_owner_password_sentinel'",
            [],
            |r| r.get(0),
        )
        .optional()
    })?;
    let legacy = hex::encode(Sha256::digest(trimmed.as_bytes()));
    if existing.as_deref() == Some(sentinel.as_str())
        || existing.as_deref() == Some(legacy.as_str())
    {
        return Ok((true, false));
    }

    let (hash, salt) = auth_guard.hash_password(trimmed.to_string()).await?;
    let now = now_iso();
    db.with_tx(|c| -> ApiResult<()> {
        c.execute(
            "UPDATE users SET password_hash = ?1, password_salt = ?2, updated_at = ?3 WHERE id = ?4",
            params![hash, salt, now, owner_id],
        )?;
        c.execute("DELETE FROM sessions WHERE user_id = ?1", params![owner_id])?;
        c.execute(
            "INSERT INTO system_meta (key, value, updated_at)
             VALUES ('reset_owner_password_sentinel', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![sentinel, now],
        )?;
        Ok(())
    })?;

    Ok((true, true))
}

fn is_valid_email(email: &str) -> bool {
    let trimmed = email.trim();
    if trimmed.is_empty() || trimmed.len() > 320 || trimmed.contains(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
}

async fn read_auth_json<T: for<'de> Deserialize<'de>>(body: Body) -> ApiResult<T> {
    let bytes = axum::body::to_bytes(body, MAX_AUTH_BODY_BYTES)
        .await
        .map_err(|_| ApiError::PayloadTooLarge("Request body too large".into()))?;
    let val: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::bad_request("Malformed JSON body"))?;
    serde_json::from_value(val).map_err(|_| ApiError::Unprocessable("Invalid auth payload".into()))
}

#[derive(Deserialize)]
struct SetupPayload {
    email: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangePasswordPayload {
    current_password: String,
    password: String,
}

async fn handle_setup(
    State(state): State<Arc<AppState>>,
    ext: Extensions,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Response> {
    let peer = ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let ip = get_client_ip(&headers, state.trust_proxy, peer);
    if let Err(retry_after) = state.auth_guard.check_rate_limit(&ip) {
        return Err(ApiError::RateLimited {
            message: "Too many auth attempts".into(),
            retry_after,
        });
    }

    let payload: SetupPayload = read_auth_json(body).await?;

    let count: i64 = state
        .db
        .with_conn(|c| c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0)))?;
    if count > 0 {
        return Err(ApiError::forbidden(
            "REGISTRATION_CLOSED",
            "Owner account already configured",
        ));
    }

    if !is_valid_email(&payload.email)
        || payload.password.len() < MIN_PASSWORD_LENGTH
        || payload.password.len() > 256
    {
        return Err(ApiError::Unprocessable("Invalid setup payload".into()));
    }

    let email = payload.email.trim().to_lowercase();
    let (hash, salt) = state.auth_guard.hash_password(payload.password).await?;
    let user_id = new_id();
    let now = now_iso();
    let display_name = email.split('@').next().unwrap_or("Owner").to_string();

    state.db.with_tx(|c| -> ApiResult<()> {
        let again: i64 = c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        if again > 0 {
            return Err(ApiError::forbidden(
                "REGISTRATION_CLOSED",
                "Owner account already configured",
            ));
        }
        c.execute(
            "INSERT INTO users (id, email, password_hash, password_salt, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![user_id, email, hash, salt, now, now],
        )?;
        c.execute(
            "INSERT INTO profiles (id, display_name, settings, timezone, is_premium, is_admin, created_at, updated_at)
             VALUES (?1, ?2, '{}', 'UTC', 0, 1, ?3, ?4)",
            params![user_id, display_name, now, now],
        )?;
        c.execute(
            "INSERT INTO projects (id, user_id, name, color, view_style, is_inbox, is_archived, sort_order, created_at, updated_at)
             VALUES (?1, ?2, 'Inbox', '#D0BCFF', 'list', 1, 0, 0, ?3, ?4)",
            params![new_id(), user_id, now, now],
        )?;
        Ok(())
    })?;

    let (token, _) = create_session(&state.db, &user_id)?;
    let https = is_request_https(&headers, state.trust_proxy);
    let mut res_headers = HeaderMap::new();
    res_headers.insert(
        "set-cookie",
        HeaderValue::from_str(&build_session_cookie(&token, https))
            .map_err(|e| ApiError::Internal(e.to_string()))?,
    );

    Ok((
        StatusCode::CREATED,
        res_headers,
        Json(json!({ "user": { "id": user_id, "email": email } })),
    )
        .into_response())
}

async fn handle_login(
    State(state): State<Arc<AppState>>,
    ext: Extensions,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Response> {
    let peer = ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let ip = get_client_ip(&headers, state.trust_proxy, peer);
    if let Err(retry_after) = state.auth_guard.check_rate_limit(&ip) {
        return Err(ApiError::RateLimited {
            message: "Too many login attempts".into(),
            retry_after,
        });
    }

    let payload: SetupPayload = read_auth_json(body).await?;

    if !is_valid_email(&payload.email)
        || payload.password.is_empty()
        || payload.password.len() > 256
    {
        return Err(ApiError::Unprocessable("Invalid email or password".into()));
    }

    let email = payload.email.trim().to_lowercase();
    let user: Option<(String, String, String, String)> = state.db.with_conn(|c| {
        c.query_row(
            "SELECT id, email, password_hash, password_salt FROM users WHERE email = ?1",
            params![email],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
    })?;

    let Some((user_id, user_email, hash, salt)) = user else {
        let _ = state
            .auth_guard
            .verify_password(
                payload.password,
                "00000000000000000000000000000000".into(),
                "0".repeat(128),
            )
            .await;
        return Err(ApiError::unauthorized_code(
            "INVALID_CREDENTIALS",
            "Invalid email or password",
        ));
    };

    if !state
        .auth_guard
        .verify_password(payload.password, salt, hash)
        .await?
    {
        return Err(ApiError::unauthorized_code(
            "INVALID_CREDENTIALS",
            "Invalid email or password",
        ));
    }

    let (token, _) = create_session(&state.db, &user_id)?;
    let https = is_request_https(&headers, state.trust_proxy);
    let mut res_headers = HeaderMap::new();
    res_headers.insert(
        "set-cookie",
        HeaderValue::from_str(&build_session_cookie(&token, https))
            .map_err(|e| ApiError::Internal(e.to_string()))?,
    );

    Ok((
        StatusCode::OK,
        res_headers,
        Json(json!({ "user": { "id": user_id, "email": user_email } })),
    )
        .into_response())
}

async fn handle_logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if let Some(token) = parse_cookie(&headers, SESSION_COOKIE_NAME) {
        let token_hash = hash_session_token(&token);
        let _ = state.db.with_conn(|c| {
            c.execute(
                "DELETE FROM sessions WHERE token_hash = ?1",
                params![token_hash],
            )
        });
    }
    let https = is_request_https(&headers, state.trust_proxy);
    let mut res_headers = HeaderMap::new();
    res_headers.insert(
        "set-cookie",
        HeaderValue::from_str(&build_clear_session_cookie(https))
            .map_err(|e| ApiError::Internal(e.to_string()))?,
    );
    Ok((StatusCode::OK, res_headers, Json(json!({ "ok": true }))).into_response())
}

async fn handle_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    match get_session(&state.db, &headers) {
        Some(s) => Json(json!({
            "session": {
                "user": { "id": s.user_id, "email": s.email }
            }
        })),
        None => Json(json!({ "session": null })),
    }
}

async fn handle_change_password(
    State(state): State<Arc<AppState>>,
    ext: Extensions,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Response> {
    let auth = require_user(&state.db, &headers)?;
    let peer = ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let ip = get_client_ip(&headers, state.trust_proxy, peer);
    if let Err(retry_after) = state.auth_guard.check_rate_limit(&ip) {
        return Err(ApiError::RateLimited {
            message: "Too many attempts".into(),
            retry_after,
        });
    }
    let payload: ChangePasswordPayload = read_auth_json(body).await?;
    if payload.password.len() < MIN_PASSWORD_LENGTH || payload.password.len() > 256 {
        return Err(ApiError::Unprocessable(
            "Password must be at least 10 characters".into(),
        ));
    }
    let (current_hash, current_salt): (String, String) = state.db.with_conn(|c| {
        c.query_row(
            "SELECT password_hash, password_salt FROM users WHERE id = ?1",
            params![auth.user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
    })?;
    if !state
        .auth_guard
        .verify_password(payload.current_password, current_salt, current_hash)
        .await?
    {
        return Err(ApiError::forbidden(
            "INVALID_CURRENT_PASSWORD",
            "Current password is incorrect",
        ));
    }

    let (hash, salt) = state.auth_guard.hash_password(payload.password).await?;
    let now = now_iso();
    state.db.with_tx(|c| -> ApiResult<()> {
        c.execute(
            "UPDATE users SET password_hash = ?1, password_salt = ?2, updated_at = ?3 WHERE id = ?4",
            params![hash, salt, now, auth.user_id],
        )?;
        c.execute("DELETE FROM sessions WHERE user_id = ?1", params![auth.user_id])?;
        Ok(())
    })?;

    let (token, _) = create_session(&state.db, &auth.user_id)?;
    let https = is_request_https(&headers, state.trust_proxy);
    let mut res_headers = HeaderMap::new();
    res_headers.insert(
        "set-cookie",
        HeaderValue::from_str(&build_session_cookie(&token, https))
            .map_err(|e| ApiError::Internal(e.to_string()))?,
    );
    Ok((StatusCode::OK, res_headers, Json(json!({ "ok": true }))).into_response())
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/setup", post(handle_setup))
        .route("/login", post(handle_login))
        .route("/logout", post(handle_logout))
        .route("/session", get(handle_session))
        .route("/change-password", post(handle_change_password))
}
