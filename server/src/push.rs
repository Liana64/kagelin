use crate::{
    db::{Database, new_id, now_iso},
    error::{ApiError, ApiResult},
    notifications::parse_notification_prefs,
    secrets::{ServerSecrets, decrypt_push_token, encrypt_push_token},
    ssrf::{assert_safe_push_endpoint, build_pinned_client, resolve_safe_target},
};
use aes_gcm::{
    Aes128Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use base64::{
    Engine,
    engine::general_purpose::{
        STANDARD as B64, STANDARD_NO_PAD as B64_NOPAD, URL_SAFE as B64URL_PAD,
        URL_SAFE_NO_PAD as B64URL,
    },
};
use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone, Timelike, Utc};
use chrono_tz::Tz;
use hmac::{Hmac, Mac};
use p256::{
    PublicKey,
    ecdh::EphemeralSecret,
    ecdsa::{Signature, SigningKey, signature::Signer},
};
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration as StdDuration,
};
use url::Url;

const BATCH_SIZE: i64 = 25;
const MAX_RETRIES: i64 = 3;
const TERMINAL_RETENTION_DAYS: i64 = 7;
const HABIT_REMINDER_WINDOW_MINUTES: i64 = 10;
const HABIT_REMINDER_DEDUPE_HOURS: i64 = 20;
const MAX_ERROR_LENGTH: usize = 200;
const PUSH_TIMEOUT_SECS: u64 = 10;

#[derive(Debug, Clone)]
pub struct StoredPushTarget {
    pub id: String,
    pub user_id: String,
    pub enabled: bool,
    pub kind: String,
    pub url: String,
    pub auth_token: Option<String>,
    pub last_error: Option<String>,
    pub last_error_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PushTargetPublic {
    pub id: String,
    pub enabled: bool,
    pub kind: String,
    pub url: String,
    pub has_auth_token: bool,
    pub last_error: Option<String>,
    pub last_error_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl StoredPushTarget {
    pub fn to_public(&self) -> PushTargetPublic {
        PushTargetPublic {
            id: self.id.clone(),
            enabled: self.enabled,
            kind: self.kind.clone(),
            url: self.url.clone(),
            has_auth_token: self
                .auth_token
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false),
            last_error: self.last_error.clone(),
            last_error_at: self.last_error_at.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
        }
    }
}

pub fn is_private_push_ip_allowed() -> bool {
    std::env::var("KAGELIN_PUSH_ALLOW_PRIVATE_IPS")
        .map(|v| v == "true")
        .unwrap_or(false)
}

fn sanitize_single_line(s: &str) -> String {
    s.replace(['\r', '\n'], " ").trim().to_string()
}

fn sanitize_error(msg: &str) -> String {
    let clean = sanitize_single_line(msg);
    let truncated: String = clean.chars().take(MAX_ERROR_LENGTH).collect();
    if truncated.is_empty() {
        "Push target delivery failed".to_string()
    } else {
        truncated
    }
}

fn format_ssrf_msg(msg: &str, allow_private: bool) -> String {
    if !allow_private && msg.to_lowercase().contains("private, link-local") {
        "Target URL resolves to a private or loopback IP address. Set KAGELIN_PUSH_ALLOW_PRIVATE_IPS=true to allow local network targets.".into()
    } else {
        sanitize_error(msg)
    }
}

pub async fn validate_push_target_url(
    raw_url: &str,
    allow_private_override: Option<bool>,
) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("Push target URL is required".into());
    }
    let allow_private = allow_private_override.unwrap_or_else(is_private_push_ip_allowed);
    resolve_safe_target(trimmed, allow_private)
        .await
        .map_err(|e| format_ssrf_msg(&e.0, allow_private))?;
    Ok(trimmed.to_string())
}

pub fn get_push_target(
    conn: &Connection,
    user_id: &str,
    enc_key_hex: &str,
) -> rusqlite::Result<Option<StoredPushTarget>> {
    conn.query_row(
        "SELECT id, user_id, enabled, kind, url, auth_token, last_error, last_error_at, created_at, updated_at
         FROM push_targets WHERE user_id = ?1",
        params![user_id],
        |r| {
            let uid: String = r.get(1)?;
            let raw_tok: Option<String> = r.get(5)?;
            Ok(StoredPushTarget {
                id: r.get(0)?,
                auth_token: decrypt_push_token(raw_tok.as_deref(), &uid, enc_key_hex),
                user_id: uid,
                enabled: r.get::<_, i64>(2)? != 0,
                kind: if r.get::<_, String>(3)? == "webhook" {
                    "webhook".into()
                } else {
                    "ntfy".into()
                },
                url: r.get(4)?,
                last_error: r.get(6)?,
                last_error_at: r.get(7)?,
                created_at: r.get(8)?,
                updated_at: r.get(9)?,
            })
        },
    )
    .optional()
}

pub fn upsert_push_target(
    conn: &Connection,
    user_id: &str,
    enc_key_hex: &str,
    enabled: bool,
    kind: &str,
    url: &str,
    auth_token: Option<&str>,
    clear_auth_token: bool,
) -> ApiResult<StoredPushTarget> {
    let existing = get_push_target(conn, user_id, enc_key_hex)?;
    let now = now_iso();
    let trimmed_url = url.trim();
    let trimmed_tok = auth_token.map(str::trim).unwrap_or("");

    let next_tok: Option<String> = if clear_auth_token {
        None
    } else if !trimmed_tok.is_empty() {
        Some(trimmed_tok.to_string())
    } else {
        existing.as_ref().and_then(|e| e.auth_token.clone())
    };

    let config_changed = existing
        .as_ref()
        .map(|e| e.url != trimmed_url || e.kind != kind || e.auth_token != next_tok)
        .unwrap_or(false);

    let (next_err, next_err_at) = if config_changed {
        (None, None)
    } else {
        (
            existing.as_ref().and_then(|e| e.last_error.clone()),
            existing.as_ref().and_then(|e| e.last_error_at.clone()),
        )
    };

    let id = existing
        .as_ref()
        .map(|e| e.id.clone())
        .unwrap_or_else(new_id);
    let created_at = existing
        .as_ref()
        .map(|e| e.created_at.clone())
        .unwrap_or_else(|| now.clone());

    let stored_tok: Option<String> = match next_tok {
        Some(ref pt) => Some(
            encrypt_push_token(pt, user_id, enc_key_hex)
                .map_err(|e| ApiError::Internal(format!("Push token encryption failed: {e}")))?,
        ),
        None => None,
    };

    conn.execute(
        "INSERT INTO push_targets (
           id, user_id, enabled, kind, url, auth_token, last_error, last_error_at, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(user_id) DO UPDATE SET
           enabled = excluded.enabled,
           kind = excluded.kind,
           url = excluded.url,
           auth_token = excluded.auth_token,
           last_error = excluded.last_error,
           last_error_at = excluded.last_error_at,
           updated_at = excluded.updated_at",
        params![
            id,
            user_id,
            if enabled { 1i64 } else { 0i64 },
            kind,
            trimmed_url,
            stored_tok,
            next_err,
            next_err_at,
            created_at,
            now
        ],
    )?;

    get_push_target(conn, user_id, enc_key_hex)?
        .ok_or_else(|| ApiError::Internal("Push target missing after upsert".into()))
}

pub fn record_push_target_result(
    conn: &Connection,
    user_id: &str,
    ok: bool,
    error: Option<&str>,
) -> rusqlite::Result<()> {
    let now = now_iso();
    if ok {
        conn.execute(
            "UPDATE push_targets SET last_error = NULL, last_error_at = NULL, updated_at = ?1 WHERE user_id = ?2",
            params![now, user_id],
        )?;
    } else {
        let msg = sanitize_error(error.unwrap_or("Push target delivery failed"));
        conn.execute(
            "UPDATE push_targets SET last_error = ?1, last_error_at = ?2, updated_at = ?2 WHERE user_id = ?3",
            params![msg, now, user_id],
        )?;
    }
    Ok(())
}

pub fn has_enabled_push_target(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT 1 FROM push_targets WHERE enabled = 1 LIMIT 1",
        [],
        |r| r.get::<_, i64>(0),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

fn format_auth_header(raw: &str) -> Option<String> {
    let cleaned = raw.replace(['\r', '\n'], "").trim().to_string();
    if cleaned.is_empty() {
        return None;
    }
    let lower = cleaned.to_ascii_lowercase();
    if lower.starts_with("bearer ") || lower.starts_with("basic ") {
        Some(cleaned)
    } else {
        Some(format!("Bearer {cleaned}"))
    }
}

fn ntfy_event_tag(event: &str) -> Option<&'static str> {
    match event {
        "due_date" | "do_date" => Some("bell"),
        "event_reminder" => Some("calendar"),
        "habit_reminder" => Some("repeat"),
        "timer_end" => Some("alarm_clock"),
        "morning_briefing" | "briefing" => Some("sunrise"),
        "evening_plan" | "evening" => Some("moon"),
        _ => None,
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalDispatchResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub async fn dispatch_to_external_target(
    target: &StoredPushTarget,
    event: &str,
    title: &str,
    body: &str,
    url: &str,
    data: &Value,
) -> ExternalDispatchResult {
    let allow_private = is_private_push_ip_allowed();
    let resolved = match resolve_safe_target(&target.url, allow_private).await {
        Ok(r) => r,
        Err(e) => {
            return ExternalDispatchResult {
                ok: false,
                status_code: None,
                error: Some(format_ssrf_msg(&e.0, allow_private)),
            };
        }
    };
    let client = match build_pinned_client(&resolved, StdDuration::from_secs(PUSH_TIMEOUT_SECS)) {
        Ok(c) => c,
        Err(e) => {
            return ExternalDispatchResult {
                ok: false,
                status_code: None,
                error: Some(sanitize_error(&e.0)),
            };
        }
    };

    let mut req = client.post(resolved.url.as_str());
    if let Some(ref tok) = target.auth_token {
        if let Some(auth) = format_auth_header(tok) {
            req = req.header("Authorization", auth);
        }
    }

    let req = if target.kind == "ntfy" {
        let clean_title = {
            let t = sanitize_single_line(title);
            if t.is_empty() {
                "Kagelin".to_string()
            } else {
                t
            }
        };
        let encoded_title = if clean_title.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
            format!("=?UTF-8?B?{}?=", B64.encode(clean_title.as_bytes()))
        } else {
            clean_title.clone()
        };
        let tags = match ntfy_event_tag(event) {
            Some(t) => format!("kagelin,{t}"),
            None => "kagelin".to_string(),
        };
        let msg = if body.trim().is_empty() {
            clean_title
        } else {
            body.trim().to_string()
        };
        req.header("Content-Type", "text/plain; charset=utf-8")
            .header("Title", encoded_title)
            .header("Tags", tags)
            .body(msg)
    } else {
        let payload = json!({
            "event": event,
            "title": title,
            "body": body,
            "url": url,
            "timestamp": now_iso(),
            "data": data,
        });
        req.header("Content-Type", "application/json; charset=utf-8")
            .body(payload.to_string())
    };

    match req.send().await {
        Ok(res) => {
            let status = res.status().as_u16();
            if res.status().is_success() {
                ExternalDispatchResult {
                    ok: true,
                    status_code: Some(status),
                    error: None,
                }
            } else {
                ExternalDispatchResult {
                    ok: false,
                    status_code: Some(status),
                    error: Some(sanitize_error(&format!("HTTP {status}"))),
                }
            }
        }
        Err(e) => ExternalDispatchResult {
            ok: false,
            status_code: None,
            error: Some(sanitize_error(&e.to_string())),
        },
    }
}

fn decode_b64_flexible(s: &str) -> Result<Vec<u8>, String> {
    B64URL
        .decode(s)
        .or_else(|_| B64URL_PAD.decode(s))
        .or_else(|_| B64_NOPAD.decode(s))
        .or_else(|_| B64.decode(s))
        .map_err(|_| "Invalid base64 key".to_string())
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(salt).expect("HMAC accepts any key size");
    mac.update(ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

fn hkdf_expand(prk: &[u8; 32], info: &[u8], len: usize) -> Vec<u8> {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(prk).expect("HMAC accepts any key size");
    mac.update(info);
    mac.update(&[1u8]);
    let out = mac.finalize().into_bytes();
    out[..len].to_vec()
}

/// RFC 8291 + RFC 8188 `aes128gcm` Web Push payload encryption.
pub fn encrypt_web_push_payload(
    plaintext: &[u8],
    ua_p256dh_b64: &str,
    ua_auth_b64: &str,
) -> Result<Vec<u8>, String> {
    let ua_pub_bytes = decode_b64_flexible(ua_p256dh_b64)?;
    let auth_secret = decode_b64_flexible(ua_auth_b64)?;
    if ua_pub_bytes.len() != 65 || auth_secret.len() != 16 {
        return Err("Invalid subscription push keys".into());
    }
    let ua_pk =
        PublicKey::from_sec1_bytes(&ua_pub_bytes).map_err(|_| "Invalid p256dh key".to_string())?;

    let mut rng = rand::thread_rng();
    let as_secret = EphemeralSecret::random(&mut rng);
    let as_pub_bytes = as_secret.public_key().to_sec1_bytes();
    let shared = as_secret.diffie_hellman(&ua_pk);

    let prk_key = hkdf_extract(&auth_secret, shared.raw_secret_bytes().as_slice());
    let mut key_info = Vec::with_capacity(14 + 65 + 65);
    key_info.extend_from_slice(b"WebPush: info\0");
    key_info.extend_from_slice(&ua_pub_bytes);
    key_info.extend_from_slice(&as_pub_bytes);
    let ikm = hkdf_expand(&prk_key, &key_info, 32);

    let mut salt = [0u8; 16];
    rng.fill_bytes(&mut salt);
    let prk = hkdf_extract(&salt, &ikm);
    let cek = hkdf_expand(&prk, b"Content-Encoding: aes128gcm\0", 16);
    let nonce = hkdf_expand(&prk, b"Content-Encoding: nonce\0", 12);

    let mut record = Vec::with_capacity(plaintext.len() + 1);
    record.extend_from_slice(plaintext);
    record.push(0x02);

    let cipher =
        Aes128Gcm::new_from_slice(&cek).map_err(|_| "AES-128-GCM init failed".to_string())?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), record.as_slice())
        .map_err(|_| "Web Push payload encryption failed".to_string())?;

    let mut body = Vec::with_capacity(16 + 4 + 1 + 65 + ciphertext.len());
    body.extend_from_slice(&salt);
    body.extend_from_slice(&4096u32.to_be_bytes());
    body.push(as_pub_bytes.len() as u8);
    body.extend_from_slice(&as_pub_bytes);
    body.extend_from_slice(&ciphertext);
    Ok(body)
}

fn build_vapid_jwt(endpoint: &str, vapid_priv_b64url: &str) -> Result<String, String> {
    let parsed = Url::parse(endpoint).map_err(|_| "Invalid push endpoint".to_string())?;
    let aud = parsed.origin().ascii_serialization();
    let exp = Utc::now().timestamp() + 12 * 3600;
    let header = B64URL.encode(r#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = B64URL.encode(
        json!({
            "aud": aud,
            "exp": exp,
            "sub": "mailto:admin@kagelin.local",
        })
        .to_string(),
    );
    let signing_input = format!("{header}.{claims}");
    let priv_bytes = B64URL
        .decode(vapid_priv_b64url)
        .map_err(|_| "Invalid VAPID private key".to_string())?;
    let key = SigningKey::from_slice(&priv_bytes).map_err(|_| "Invalid P-256 key".to_string())?;
    let sig: Signature = key.sign(signing_input.as_bytes());
    let sig_b64 = B64URL.encode(sig.to_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

#[derive(Debug, Clone)]
pub struct WebPushTarget {
    pub endpoint: String,
    pub p256dh: Option<String>,
    pub auth: Option<String>,
}

impl WebPushTarget {
    pub fn from_row(endpoint: String, sub_json: &str) -> Self {
        let parsed: Value = serde_json::from_str(sub_json).unwrap_or(Value::Null);
        let keys = parsed.get("keys");
        let p256dh = keys
            .and_then(|k| k.get("p256dh"))
            .and_then(|v| v.as_str())
            .map(String::from);
        let auth = keys
            .and_then(|k| k.get("auth"))
            .and_then(|v| v.as_str())
            .map(String::from);
        Self {
            endpoint,
            p256dh,
            auth,
        }
    }
}

pub struct WebPushSummary {
    pub sent_count: usize,
    pub failed_count: usize,
    pub expired_endpoints: Vec<String>,
    pub last_error: Option<String>,
}

pub async fn dispatch_web_push(
    targets: &[WebPushTarget],
    payload_json: &str,
    secrets: &ServerSecrets,
) -> WebPushSummary {
    let mut summary = WebPushSummary {
        sent_count: 0,
        failed_count: 0,
        expired_endpoints: Vec::new(),
        last_error: None,
    };

    for target in targets {
        if let Err(e) = assert_safe_push_endpoint(&target.endpoint) {
            summary.failed_count += 1;
            summary.last_error = Some(e.0);
            continue;
        }
        let resolved = match resolve_safe_target(&target.endpoint, false).await {
            Ok(r) => r,
            Err(e) => {
                summary.failed_count += 1;
                summary.last_error = Some(e.0);
                continue;
            }
        };
        let jwt = match build_vapid_jwt(&target.endpoint, &secrets.vapid_private_key) {
            Ok(j) => j,
            Err(e) => {
                summary.failed_count += 1;
                summary.last_error = Some(e);
                continue;
            }
        };
        let client = match build_pinned_client(&resolved, StdDuration::from_secs(PUSH_TIMEOUT_SECS))
        {
            Ok(c) => c,
            Err(e) => {
                summary.failed_count += 1;
                summary.last_error = Some(e.0);
                continue;
            }
        };
        let auth_hdr = format!("vapid t={jwt}, k={}", secrets.vapid_public_key);
        let mut req = client
            .post(resolved.url.as_str())
            .header("TTL", "86400")
            .header("Authorization", auth_hdr);

        if let (Some(p256dh), Some(auth)) = (target.p256dh.as_deref(), target.auth.as_deref()) {
            match encrypt_web_push_payload(payload_json.as_bytes(), p256dh, auth) {
                Ok(encrypted) => {
                    req = req
                        .header("Content-Encoding", "aes128gcm")
                        .header("Content-Type", "application/octet-stream")
                        .body(encrypted);
                }
                Err(e) => {
                    summary.failed_count += 1;
                    summary.last_error = Some(e);
                    continue;
                }
            }
        } else {
            req = req.header("Content-Length", "0");
        }

        match req.send().await {
            Ok(res) => {
                let code = res.status().as_u16();
                if res.status().is_success() {
                    summary.sent_count += 1;
                } else {
                    summary.failed_count += 1;
                    if code == 404 || code == 410 {
                        summary.expired_endpoints.push(target.endpoint.clone());
                    }
                    summary.last_error = Some(format!("HTTP {code}"));
                }
            }
            Err(e) => {
                summary.failed_count += 1;
                summary.last_error = Some(sanitize_error(&e.to_string()));
            }
        }
    }

    summary
}

pub fn parse_tz(name: Option<&str>) -> Tz {
    name.and_then(|s| s.parse::<Tz>().ok()).unwrap_or(Tz::UTC)
}

pub fn local_midnight_utc(date: NaiveDate, tz: Tz) -> String {
    let dt = tz
        .with_ymd_and_hms(date.year(), date.month(), date.day(), 0, 0, 0)
        .earliest()
        .or_else(|| {
            tz.with_ymd_and_hms(date.year(), date.month(), date.day(), 1, 0, 0)
                .earliest()
        })
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|| Utc.from_utc_datetime(&date.and_hms_opt(0, 0, 0).unwrap()));
    dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

fn plural(n: i64, one: &str, many: &str) -> String {
    if n == 1 {
        format!("{n} {one}")
    } else {
        format!("{n} {many}")
    }
}

fn habit_window_unsatisfied(
    conn: &Connection,
    habit_id: &str,
    habit_type: &str,
    freq_count: i64,
    freq_days: Option<i64>,
    freq_period: Option<&str>,
    target_type: Option<&str>,
    target_value: Option<f64>,
    date: NaiveDate,
) -> bool {
    let window_days = freq_days.unwrap_or(match freq_period {
        Some("week") => 7,
        Some("month") => 30,
        _ => 1,
    });
    let start_date = (date - Duration::days((window_days - 1).max(0)))
        .format("%Y-%m-%d")
        .to_string();
    let end_date = date.format("%Y-%m-%d").to_string();

    let Ok(mut stmt) = conn.prepare(
        "SELECT value FROM habit_entries WHERE habit_id = ?1 AND date >= ?2 AND date <= ?3 AND value >= 0",
    ) else {
        return false;
    };
    let Ok(rows) = stmt.query_map(params![habit_id, start_date, end_date], |r| {
        r.get::<_, f64>(0)
    }) else {
        return false;
    };

    let mut satisfied = 0i64;
    for val in rows.flatten() {
        let ok = if habit_type == "measurable" {
            match (target_value, target_type) {
                (Some(tv), Some("at_least")) if tv > 0.0 => val >= tv,
                (Some(tv), Some("at_most")) if tv > 0.0 => val <= tv,
                (Some(_), Some("at_most")) => val <= 0.0,
                _ => val >= 1.0,
            }
        } else {
            (val - 1.0).abs() < f64::EPSILON
        };
        if ok {
            satisfied += 1;
        }
    }
    satisfied < freq_count
}

fn enqueue_daily_briefings(db: &Database, now: DateTime<Utc>) {
    let now_str = now.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
    let profiles: Vec<(String, Option<String>, Option<String>)> = db.with_conn(|c| {
        let Ok(mut stmt) = c.prepare("SELECT id, timezone, settings FROM profiles") else {
            return Vec::new();
        };
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map(|it| it.flatten().collect())
            .unwrap_or_default()
    });

    for (user_id, tz_name, settings_raw) in profiles {
        let tz = parse_tz(tz_name.as_deref());
        let local = now.with_timezone(&tz);
        let prefs = parse_notification_prefs(settings_raw.as_deref());
        let date = local.date_naive();
        let date_str = date.format("%Y-%m-%d").to_string();

        let kinds = [
            (
                "morning",
                "briefing",
                prefs.morning_briefing,
                local.hour() == 8,
            ),
            ("evening", "evening", prefs.evening_plan, local.hour() == 18),
        ];

        for (kind, queue_type, enabled, in_window) in kinds {
            if !enabled || !in_window {
                continue;
            }
            let meta_key = format!("briefing_sent:{user_id}:{kind}:{date_str}");
            let _ = db.with_tx(|c| -> rusqlite::Result<()> {
                let exists: Option<i64> = c
                    .query_row(
                        "SELECT 1 FROM system_meta WHERE key = ?1",
                        params![meta_key],
                        |r| r.get(0),
                    )
                    .optional()?;
                if exists.is_some() {
                    return Ok(());
                }

                let today_start = local_midnight_utc(date, tz);
                let today_end = local_midnight_utc(date + Duration::days(1), tz);
                let tomorrow_end = local_midnight_utc(date + Duration::days(2), tz);
                let (target_start, target_end) = if kind == "morning" {
                    (&today_start, &today_end)
                } else {
                    (&today_end, &tomorrow_end)
                };

                let body_opt: Option<String> = if kind == "morning" {
                    let (tasks_today, overdue, due_today): (i64, i64, i64) = c.query_row(
                        "SELECT
                           COALESCE(SUM(CASE WHEN do_date >= ?1 AND do_date < ?2 THEN 1 ELSE 0 END), 0),
                           COALESCE(SUM(CASE WHEN COALESCE(do_date, due_date) < ?1 THEN 1 ELSE 0 END), 0),
                           COALESCE(SUM(CASE WHEN due_date >= ?1 AND due_date < ?2 THEN 1 ELSE 0 END), 0)
                         FROM tasks WHERE user_id = ?3 AND is_completed = 0",
                        params![today_start, today_end, user_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )?;
                    let events_today: i64 = c.query_row(
                        "SELECT COUNT(*) FROM calendar_events WHERE user_id = ?1 AND is_archived = 0 AND start_time < ?2 AND end_time > ?3",
                        params![user_id, today_end, today_start],
                        |r| r.get(0),
                    )?;
                    let mut hstmt = c.prepare(
                        "SELECT id, habit_type, COALESCE(frequency_count, 1), frequency_days, frequency_period, target_type, target_value
                         FROM habits WHERE user_id = ?1 AND archived_at IS NULL
                           AND NOT EXISTS (SELECT 1 FROM habit_entries e WHERE e.habit_id = habits.id AND e.date = ?2)",
                    )?;
                    let habits: Vec<(
                        String,
                        String,
                        i64,
                        Option<i64>,
                        Option<String>,
                        Option<String>,
                        Option<f64>,
                    )> = hstmt
                        .query_map(params![user_id, date_str], |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get(2)?,
                                r.get(3)?,
                                r.get(4)?,
                                r.get(5)?,
                                r.get(6)?,
                            ))
                        })?
                        .flatten()
                        .collect();
                    let habits_pending = habits
                        .iter()
                        .filter(|h| {
                            habit_window_unsatisfied(
                                c,
                                &h.0,
                                &h.1,
                                h.2,
                                h.3,
                                h.4.as_deref(),
                                h.5.as_deref(),
                                h.6,
                                date,
                            )
                        })
                        .count() as i64;

                    let mut parts = Vec::new();
                    if tasks_today > 0 {
                        parts.push(plural(tasks_today, "task", "tasks"));
                    }
                    if overdue > 0 {
                        parts.push(format!("{overdue} overdue"));
                    }
                    if due_today > 0 {
                        parts.push(format!("{due_today} due today"));
                    }
                    if events_today > 0 {
                        parts.push(plural(events_today, "event", "events"));
                    }
                    if habits_pending > 0 {
                        parts.push(format!(
                            "{} pending",
                            plural(habits_pending, "habit", "habits")
                        ));
                    }
                    if parts.is_empty() {
                        None
                    } else {
                        Some(format!("You have {}.", parts.join(", ")))
                    }
                } else {
                    let tasks_finished: i64 = c.query_row(
                        "SELECT COUNT(*) FROM tasks WHERE user_id = ?1 AND is_completed = 1 AND completed_at >= ?2 AND completed_at < ?3",
                        params![user_id, today_start, today_end],
                        |r| r.get(0),
                    )?;
                    let habits_finished: i64 = c.query_row(
                        "SELECT COUNT(*) FROM habit_entries e JOIN habits h ON h.id = e.habit_id
                         WHERE h.user_id = ?1 AND h.archived_at IS NULL AND e.date = ?2 AND e.value > 0",
                        params![user_id, date_str],
                        |r| r.get(0),
                    )?;
                    let tasks_tomorrow: i64 = c.query_row(
                        "SELECT COUNT(*) FROM tasks WHERE user_id = ?1 AND is_completed = 0 AND do_date >= ?2 AND do_date < ?3",
                        params![user_id, target_start, target_end],
                        |r| r.get(0),
                    )?;
                    let events_tomorrow: i64 = c.query_row(
                        "SELECT COUNT(*) FROM calendar_events WHERE user_id = ?1 AND is_archived = 0 AND start_time < ?2 AND end_time > ?3",
                        params![user_id, target_end, target_start],
                        |r| r.get(0),
                    )?;
                    let mut finished = Vec::new();
                    if tasks_finished > 0 {
                        finished.push(plural(tasks_finished, "task", "tasks"));
                    }
                    if habits_finished > 0 {
                        finished.push(plural(habits_finished, "habit", "habits"));
                    }
                    let mut tomorrow = Vec::new();
                    if tasks_tomorrow > 0 {
                        tomorrow.push(plural(tasks_tomorrow, "task", "tasks"));
                    }
                    if events_tomorrow > 0 {
                        tomorrow.push(plural(events_tomorrow, "event", "events"));
                    }
                    let mut sentences = Vec::new();
                    if !finished.is_empty() {
                        sentences.push(format!("Finished today: {}.", finished.join(", ")));
                    }
                    if !tomorrow.is_empty() {
                        sentences.push(format!("Tomorrow: {}.", tomorrow.join(", ")));
                    }
                    if sentences.is_empty() {
                        None
                    } else {
                        Some(sentences.join(" "))
                    }
                };

                c.execute(
                    "INSERT INTO system_meta (key, value, updated_at) VALUES (?1, ?2, ?2)",
                    params![meta_key, now_str],
                )?;

                if let Some(mut body) = body_opt {
                    let mut data = json!({ "url": "/" });
                    let next_min_start = if now_str.as_str() > target_start.as_str() {
                        &now_str
                    } else {
                        target_start
                    };
                    let next_event: Option<(String, String, String)> = c
                        .query_row(
                            "SELECT id, title, start_time FROM calendar_events
                             WHERE user_id = ?1 AND is_archived = 0 AND all_day = 0
                               AND start_time >= ?2 AND start_time < ?3
                             ORDER BY start_time ASC LIMIT 1",
                            params![user_id, next_min_start, target_end],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?;

                    if let Some((ev_id, ev_title, ev_start)) = next_event {
                        let time_prefix = DateTime::parse_from_rfc3339(&ev_start)
                            .ok()
                            .map(|d| {
                                let l = d.with_timezone(&tz);
                                format!("{:02}:{:02} ", l.hour(), l.minute())
                            })
                            .unwrap_or_default();
                        body = format!("{body} Next: {time_prefix}{ev_title}");
                        data["eventId"] = Value::String(ev_id);
                    } else if let Some((t_id, t_content)) = c
                        .query_row(
                            "SELECT id, content FROM tasks
                             WHERE user_id = ?1 AND is_completed = 0
                               AND do_date >= ?2 AND do_date < ?3
                             ORDER BY priority ASC, do_date ASC, created_at ASC LIMIT 1",
                            params![user_id, target_start, target_end],
                            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                        )
                        .optional()?
                    {
                        if !t_content.is_empty() {
                            body = format!("{body} Next: {t_content}");
                            data["taskId"] = Value::String(t_id);
                        }
                    }

                    let payload = json!({
                        "title": if kind == "morning" { "Morning Briefing" } else { "Evening Plan" },
                        "body": body,
                        "data": data,
                    })
                    .to_string();
                    c.execute(
                        "INSERT INTO notification_queue (id, user_id, scheduled_at, type, payload, status, reference_id, created_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, 'pending', NULL, ?3)",
                        params![new_id(), user_id, now_str, queue_type, payload],
                    )?;
                }
                Ok(())
            });
        }
    }
}

fn enqueue_due_habit_reminders(db: &Database, now: DateTime<Utc>) {
    let now_str = now.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
    let dedupe_cutoff = (now - Duration::hours(HABIT_REMINDER_DEDUPE_HOURS))
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();

    db.with_conn(|c| {
        let Ok(mut stmt) = c.prepare(
            "SELECT h.id, h.user_id, h.name, h.question, h.habit_type,
                    h.reminder_time, h.reminder_days, COALESCE(h.frequency_count, 1),
                    h.frequency_days, h.frequency_period, h.target_type, h.target_value,
                    p.timezone, p.settings
             FROM habits h
             JOIN profiles p ON p.id = h.user_id
             WHERE h.archived_at IS NULL AND h.reminder_time IS NOT NULL",
        ) else {
            return;
        };
        let rows: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, Option<i64>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, Option<f64>>(11)?,
                    r.get::<_, Option<String>>(12)?,
                    r.get::<_, Option<String>>(13)?,
                ))
            })
            .map(|it| it.flatten().collect())
            .unwrap_or_default();

        for (
            id,
            user_id,
            name,
            question,
            habit_type,
            reminder_time,
            reminder_days,
            freq_count,
            freq_days,
            freq_period,
            target_type,
            target_value,
            tz_name,
            settings_raw,
        ) in rows
        {
            let prefs = parse_notification_prefs(settings_raw.as_deref());
            if !prefs.habit_reminders {
                continue;
            }
            let Some((hh, mm)) = reminder_time.trim().split_once(':') else {
                continue;
            };
            let (Ok(h), Ok(m)) = (hh.parse::<i64>(), mm.parse::<i64>()) else {
                continue;
            };
            if !(0..24).contains(&h) || !(0..60).contains(&m) {
                continue;
            }
            let tz = parse_tz(tz_name.as_deref());
            let local = now.with_timezone(&tz);
            let remind_mod = h * 60 + m;
            let local_mod = (local.hour() as i64) * 60 + (local.minute() as i64);
            let mut remind_date = local.date_naive();
            let mut delta = local_mod - remind_mod;
            if delta < 0 {
                remind_date -= Duration::days(1);
                delta += 24 * 60;
            }
            if !(0..HABIT_REMINDER_WINDOW_MINUTES).contains(&delta) {
                continue;
            }
            let dow = remind_date.weekday().num_days_from_sunday() as i64;
            if ((reminder_days >> dow) & 1) != 1 {
                continue;
            }
            let remind_ymd = remind_date.format("%Y-%m-%d").to_string();
            let already_logged: Option<i64> = c
                .query_row(
                    "SELECT 1 FROM habit_entries WHERE habit_id = ?1 AND date = ?2 LIMIT 1",
                    params![id, remind_ymd],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten();
            if already_logged.is_some() {
                continue;
            }
            if !habit_window_unsatisfied(
                c,
                &id,
                &habit_type,
                freq_count,
                freq_days,
                freq_period.as_deref(),
                target_type.as_deref(),
                target_value,
                remind_date,
            ) {
                continue;
            }
            let recent: Option<i64> = c
                .query_row(
                    "SELECT 1 FROM notification_queue WHERE reference_id = ?1 AND type = 'habit_reminder' AND created_at > ?2 LIMIT 1",
                    params![id, dedupe_cutoff],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten();
            if recent.is_some() {
                continue;
            }

            let body = question
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Time to check in.");
            let payload = json!({
                "title": if name.is_empty() { "Habit reminder" } else { name.as_str() },
                "body": body,
                "data": {
                    "url": "/habits",
                    "habitId": id,
                    "date": remind_ymd,
                    "habitKind": habit_type,
                },
            })
            .to_string();
            let _ = c.execute(
                "INSERT INTO notification_queue (id, user_id, scheduled_at, type, payload, status, reference_id, created_at)
                 VALUES (?1, ?2, ?3, 'habit_reminder', ?4, 'pending', ?5, ?3)",
                params![new_id(), user_id, now_str, payload, id],
            );
        }
    });
}

struct RunningGuard<'a>(&'a AtomicBool);
impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

pub struct PushScheduler {
    db: Arc<Database>,
    secrets: Arc<ServerSecrets>,
    running: AtomicBool,
    last_tick_at: Mutex<Option<String>>,
}

impl PushScheduler {
    pub fn new(db: Arc<Database>, secrets: Arc<ServerSecrets>) -> Self {
        Self {
            db,
            secrets,
            running: AtomicBool::new(false),
            last_tick_at: Mutex::new(None),
        }
    }

    pub fn last_tick_at(&self) -> Option<String> {
        self.last_tick_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub async fn tick(&self) {
        if self
            .running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let _guard = RunningGuard(&self.running);
        let _ = self.tick_inner().await;
    }

    async fn tick_inner(&self) -> rusqlite::Result<()> {
        let now = Utc::now();
        let now_str = now.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();

        let has_any_channel = self.db.with_conn(|c| {
            let has_subs = c
                .query_row("SELECT 1 FROM push_subscriptions LIMIT 1", [], |r| {
                    r.get::<_, i64>(0)
                })
                .optional()
                .ok()
                .flatten()
                .is_some();
            has_subs || has_enabled_push_target(c)
        });

        if !has_any_channel {
            let cutoff = (now - Duration::days(TERMINAL_RETENTION_DAYS))
                .format("%Y-%m-%dT%H:%M:%S%.3fZ")
                .to_string();
            self.db.with_conn(|c| {
                let _ = c.execute(
                    "UPDATE notification_queue SET status = 'cancelled'
                     WHERE status = 'pending' AND COALESCE(next_attempt_at, scheduled_at) <= ?1",
                    params![now_str],
                );
                let _ = c.execute(
                    "DELETE FROM notification_queue WHERE status IN ('sent', 'failed', 'cancelled') AND created_at < ?1",
                    params![cutoff],
                );
                let _ = c.execute("DELETE FROM sessions WHERE expires_at < ?1", params![now_str]);
            });
            return Ok(());
        }

        *self.last_tick_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(now_str.clone());
        enqueue_daily_briefings(&self.db, now);
        enqueue_due_habit_reminders(&self.db, now);

        let stale_cutoff = (now - Duration::minutes(5))
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();

        let due_rows: Vec<(String, String, String, String, i64)> =
            self.db.with_tx(|c| -> rusqlite::Result<_> {
                c.execute(
                    "UPDATE notification_queue
                     SET status = CASE WHEN retry_count + 1 >= ?1 THEN 'failed' ELSE 'pending' END,
                         retry_count = retry_count + 1,
                         claimed_at = NULL
                     WHERE status = 'processing' AND claimed_at < ?2",
                    params![MAX_RETRIES, stale_cutoff],
                )?;
                let mut stmt = c.prepare(
                    "SELECT id, user_id, type, payload, retry_count
                     FROM notification_queue
                     WHERE status = 'pending' AND COALESCE(next_attempt_at, scheduled_at) <= ?1
                     ORDER BY COALESCE(next_attempt_at, scheduled_at) ASC
                     LIMIT ?2",
                )?;
                let rows: Vec<_> = stmt
                    .query_map(params![now_str, BATCH_SIZE], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    })?
                    .flatten()
                    .collect();
                for row in &rows {
                    c.execute(
                        "UPDATE notification_queue SET status = 'processing', claimed_at = ?1 WHERE id = ?2",
                        params![now_str, row.0],
                    )?;
                }
                Ok(rows)
            })?;

        for (id, user_id, event_type, raw_payload, retry_count) in due_rows {
            let (web_targets, target_opt) = self.db.with_conn(|c| {
                let subs: Vec<WebPushTarget> = c
                    .prepare(
                        "SELECT endpoint, subscription FROM push_subscriptions WHERE user_id = ?1",
                    )
                    .and_then(|mut s| {
                        s.query_map(params![user_id], |r| {
                            Ok(WebPushTarget::from_row(r.get(0)?, &r.get::<_, String>(1)?))
                        })
                        .map(|it| it.flatten().collect())
                    })
                    .unwrap_or_default();
                let target = get_push_target(c, &user_id, &self.secrets.credential_enc_key)
                    .ok()
                    .flatten()
                    .filter(|t| t.enabled);
                (subs, target)
            });

            if web_targets.is_empty() && target_opt.is_none() {
                self.db.with_conn(|c| {
                    let _ = c.execute(
                        "UPDATE notification_queue SET status = 'cancelled' WHERE id = ?1",
                        params![id],
                    );
                });
                continue;
            }

            let mut total_sent = 0usize;
            let mut last_err: Option<String> = None;

            if !web_targets.is_empty() {
                let summary = dispatch_web_push(&web_targets, &raw_payload, &self.secrets).await;
                total_sent += summary.sent_count;
                if summary.last_error.is_some() {
                    last_err = summary.last_error;
                }
                if !summary.expired_endpoints.is_empty() {
                    self.db.with_conn(|c| {
                        for ep in &summary.expired_endpoints {
                            let _ = c.execute(
                                "DELETE FROM push_subscriptions WHERE user_id = ?1 AND endpoint = ?2",
                                params![user_id, ep],
                            );
                        }
                    });
                }
            }

            if let Some(target) = target_opt {
                let parsed: Value =
                    serde_json::from_str(&raw_payload).unwrap_or_else(|_| json!({}));
                let title = parsed
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Kagelin");
                let body = parsed.get("body").and_then(|v| v.as_str()).unwrap_or("");
                let url = parsed
                    .get("url")
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        parsed
                            .get("data")
                            .and_then(|d| d.get("url"))
                            .and_then(|v| v.as_str())
                    })
                    .unwrap_or("/");
                let data = parsed.get("data").cloned().unwrap_or_else(|| json!({}));
                let res =
                    dispatch_to_external_target(&target, &event_type, title, body, url, &data)
                        .await;
                self.db.with_conn(|c| {
                    let _ = record_push_target_result(c, &user_id, res.ok, res.error.as_deref());
                });
                if res.ok {
                    total_sent += 1;
                } else if let Some(e) = res.error {
                    last_err = Some(e);
                }
            }

            let done_at = now_iso();
            self.db.with_conn(|c| {
                if total_sent > 0 {
                    let _ = c.execute(
                        "UPDATE notification_queue SET status = 'sent', sent_at = ?1 WHERE id = ?2",
                        params![done_at, id],
                    );
                } else {
                    let next_retry = retry_count + 1;
                    if next_retry >= MAX_RETRIES {
                        let _ = c.execute(
                            "UPDATE notification_queue SET status = 'failed', retry_count = ?1, error_message = ?2 WHERE id = ?3",
                            params![next_retry, last_err, id],
                        );
                    } else {
                        let next_attempt = (Utc::now() + Duration::minutes(next_retry))
                            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
                            .to_string();
                        let _ = c.execute(
                            "UPDATE notification_queue SET status = 'pending', retry_count = ?1, next_attempt_at = ?2, error_message = ?3 WHERE id = ?4",
                            params![next_retry, next_attempt, last_err, id],
                        );
                    }
                }
            });
        }

        let cutoff = (Utc::now() - Duration::days(TERMINAL_RETENTION_DAYS))
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();
        self.db.with_conn(|c| {
            let _ = c.execute(
                "DELETE FROM notification_queue WHERE status IN ('sent', 'failed', 'cancelled') AND created_at < ?1",
                params![cutoff],
            );
            let _ = c.execute("DELETE FROM sessions WHERE expires_at < ?1", params![now_str]);
        });
        Ok(())
    }
}
