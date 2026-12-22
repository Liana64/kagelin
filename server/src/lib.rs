pub mod auth;
pub mod db;
pub mod error;
pub mod notifications;
pub mod push;
pub mod routes;
pub mod secrets;
pub mod ssrf;

use auth::{
    AuthGuard, RateLimiter, SESSION_COOKIE_NAME, is_request_https, parse_cookie,
    validate_csrf_origin,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use db::Database;
use error::ApiError;
use push::{PushScheduler, has_enabled_push_target};
use rand::RngCore;
use secrets::ServerSecrets;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

pub struct AppState {
    pub db: Arc<Database>,
    pub secrets: Arc<ServerSecrets>,
    pub push_scheduler: Arc<PushScheduler>,
    pub auth_guard: Arc<AuthGuard>,
    pub rate_limiter: Arc<RateLimiter>,
    pub version: String,
    pub static_dir: Option<PathBuf>,
    pub trust_proxy: bool,
    pub reset_password_env_active: bool,
}

fn generate_csp_nonce() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    B64.encode(bytes)
}

fn self_hosted_csp(nonce: Option<&str>) -> String {
    let script_src = match nonce {
        Some(n) => format!("'self' 'nonce-{n}' 'strict-dynamic' 'wasm-unsafe-eval'"),
        None => "'self' 'unsafe-inline' 'wasm-unsafe-eval'".to_string(),
    };
    format!(
        "default-src 'self'; script-src {script_src}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-src 'none'; worker-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
}

fn find_tag_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
        i += 1;
    }
    None
}

fn has_nonce_attr(attrs: &str) -> bool {
    let bytes = attrs.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = &attrs[name_start..i];
        if name.eq_ignore_ascii_case("nonce") {
            return true;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
            }
        } else if i == name_start && i < bytes.len() {
            i += 1;
        }
    }
    false
}

fn find_script_close(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i + 8 < bytes.len() {
        if bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i + 2..i + 8].eq_ignore_ascii_case(b"script")
        {
            let next = bytes[i + 8];
            if matches!(next, b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'/') {
                return find_tag_end(bytes, i + 8)
                    .map(|e| e + 1)
                    .unwrap_or(bytes.len());
            }
        }
        i += 1;
    }
    bytes.len()
}

pub fn inject_script_nonce(html: &str, nonce: &str) -> String {
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len() + 256);
    let mut pos = 0usize;

    while pos < bytes.len() {
        let Some(rel) = bytes[pos..].iter().position(|&b| b == b'<') else {
            out.push_str(&html[pos..]);
            break;
        };
        let lt = pos + rel;
        out.push_str(&html[pos..lt]);

        if bytes[lt..].starts_with(b"<!--") {
            let end = html[lt + 4..]
                .find("-->")
                .map(|idx| lt + 4 + idx + 3)
                .unwrap_or(bytes.len());
            out.push_str(&html[lt..end]);
            pos = end;
            continue;
        }

        if lt + 7 <= bytes.len() && bytes[lt + 1..lt + 7].eq_ignore_ascii_case(b"script") {
            let boundary = bytes.get(lt + 7).copied();
            if matches!(
                boundary,
                Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')
            ) {
                if let Some(gt) = find_tag_end(bytes, lt + 7) {
                    let attrs = &html[lt + 7..gt];
                    let self_closing = attrs.trim_end().ends_with('/');
                    out.push_str(&html[lt..lt + 7]);
                    if !has_nonce_attr(attrs) {
                        out.push_str(" nonce=\"");
                        out.push_str(nonce);
                        out.push('"');
                    }
                    out.push_str(&html[lt + 7..=gt]);
                    if self_closing {
                        pos = gt + 1;
                    } else {
                        let close_end = find_script_close(bytes, gt + 1);
                        out.push_str(&html[gt + 1..close_end]);
                        pos = close_end;
                    }
                    continue;
                }
            }
        }

        out.push('<');
        pos = lt + 1;
    }
    out
}

async fn security_headers_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let https = is_request_https(req.headers(), state.trust_proxy);
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "referrer-policy",
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    if !headers.contains_key("content-security-policy") {
        if let Ok(csp) = HeaderValue::from_str(&self_hosted_csp(None)) {
            headers.insert("content-security-policy", csp);
        }
    }
    if https {
        headers.insert(
            "strict-transport-security",
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    res
}

async fn csrf_middleware(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let has_session_cookie = parse_cookie(req.headers(), SESSION_COOKIE_NAME)
        .map(|v| !v.is_empty())
        .unwrap_or(false);

    if has_session_cookie {
        if !validate_csrf_origin(req.method(), req.headers(), state.trust_proxy) {
            return ApiError::forbidden("FORBIDDEN", "CSRF origin mismatch").into_response();
        }
    } else if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        let origin = req.headers().get("origin");
        let sec_fetch = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok());
        if (sec_fetch.is_some() && sec_fetch != Some("same-origin"))
            || (origin.is_some()
                && !validate_csrf_origin(req.method(), req.headers(), state.trust_proxy))
        {
            return ApiError::forbidden("FORBIDDEN", "CSRF origin mismatch").into_response();
        }
    }

    next.run(req).await
}

async fn healthz() -> Json<Value> {
    Json(json!({ "ok": true }))
}

async fn capabilities(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Json<Value> {
    let (setup_complete, push_subs, push_target_configured) = state.db.with_conn(|c| {
        let users: i64 = c
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .unwrap_or(0);
        let subs: i64 = c
            .query_row("SELECT COUNT(*) FROM push_subscriptions", [], |r| r.get(0))
            .unwrap_or(0);
        (users > 0, subs, has_enabled_push_target(c))
    });
    let request_is_https = is_request_https(&headers, state.trust_proxy);

    Json(json!({
        "mode": "self-hosted",
        "version": state.version,
        "setupComplete": setup_complete,
        "registrationOpen": false,
        "e2eeEnabled": false,
        "vapidPublicKey": state.secrets.vapid_public_key,
        "resetPasswordEnvActive": state.reset_password_env_active,
        "requestIsHttps": request_is_https,
        "diagnostics": {
            "schemaVersion": state.db.schema_version(),
            "walMode": state.db.wal_mode,
            "pushSubscriptions": push_subs,
            "pushTargetConfigured": push_target_configured,
            "lastPushTickAt": state.push_scheduler.last_tick_at(),
        },
    }))
}

fn mime_for_ext(ext: &str) -> &'static str {
    match ext {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "wasm" => "application/wasm",
        "webmanifest" => "application/manifest+json; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn percent_decode_path(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let h1 = (bytes[i + 1] as char).to_digit(16)?;
            let h2 = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((h1 << 4) | h2) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn sanitize_rel_path(req_path: &str) -> Option<PathBuf> {
    let decoded = percent_decode_path(req_path)?;
    if decoded.contains('\0') || decoded.contains('\\') {
        return None;
    }
    let mut out = PathBuf::new();
    for comp in Path::new(decoded.trim_start_matches('/')).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            Component::ParentDir => return None,
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    Some(out)
}

fn serve_static_file(static_dir: &Path, req_path: &str, is_rsc: bool) -> Response {
    let Ok(canonical_root) = fs::canonicalize(static_dir) else {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    };
    let Some(rel) = sanitize_rel_path(req_path) else {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    };
    let trimmed = rel.to_string_lossy().replace('\\', "/");

    let mut candidates: Vec<(PathBuf, bool)> = Vec::new();
    if is_rsc && !trimmed.ends_with(".txt") {
        if trimmed.is_empty() {
            candidates.push((PathBuf::from("index.txt"), true));
        } else {
            candidates.push((PathBuf::from(format!("{trimmed}.txt")), true));
            candidates.push((rel.join("index.txt"), true));
        }
    }
    if trimmed.is_empty() {
        candidates.push((PathBuf::from("index.html"), false));
    } else {
        candidates.push((rel.clone(), false));
        candidates.push((PathBuf::from(format!("{trimmed}.html")), false));
        candidates.push((rel.join("index.html"), false));
    }

    for (cand, is_rsc_cand) in candidates {
        let full = canonical_root.join(&cand);
        let Ok(canon) = fs::canonicalize(&full) else {
            continue;
        };
        if !canon.starts_with(&canonical_root) || !canon.is_file() {
            continue;
        }
        let ext = canon
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let content_type = if is_rsc_cand {
            "text/x-component; charset=utf-8"
        } else {
            mime_for_ext(&ext)
        };
        let cache_control = if trimmed.starts_with("_next/static/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };

        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static(content_type));
        headers.insert("cache-control", HeaderValue::from_static(cache_control));
        if is_rsc_cand || ext == "html" {
            headers.insert("vary", HeaderValue::from_static("RSC"));
        }

        let Ok(bytes) = fs::read(&canon) else {
            continue;
        };
        if ext == "html" {
            let nonce = generate_csp_nonce();
            if let Ok(csp) = HeaderValue::from_str(&self_hosted_csp(Some(&nonce))) {
                headers.insert("content-security-policy", csp);
            }
            let html = String::from_utf8_lossy(&bytes);
            let nonced = inject_script_nonce(&html, &nonce);
            return (StatusCode::OK, headers, nonced).into_response();
        }
        return (StatusCode::OK, headers, bytes).into_response();
    }

    let not_found = canonical_root.join("404.html");
    if let Ok(canon) = fs::canonicalize(&not_found) {
        if canon.starts_with(&canonical_root) && canon.is_file() {
            if let Ok(bytes) = fs::read(&canon) {
                let nonce = generate_csp_nonce();
                let mut headers = HeaderMap::new();
                headers.insert(
                    "content-type",
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                headers.insert("cache-control", HeaderValue::from_static("no-cache"));
                headers.insert("vary", HeaderValue::from_static("RSC"));
                if let Ok(csp) = HeaderValue::from_str(&self_hosted_csp(Some(&nonce))) {
                    headers.insert("content-security-policy", csp);
                }
                let html = String::from_utf8_lossy(&bytes);
                return (
                    StatusCode::NOT_FOUND,
                    headers,
                    inject_script_nonce(&html, &nonce),
                )
                    .into_response();
            }
        }
    }

    (StatusCode::NOT_FOUND, "Not found").into_response()
}

async fn static_fallback(State(state): State<Arc<AppState>>, req: Request) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    }
    let Some(ref dir) = state.static_dir else {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    };
    let is_rsc = req.headers().get("rsc").and_then(|v| v.to_str().ok()) == Some("1");
    let dir = dir.clone();
    let path = req.uri().path().to_owned();
    tokio::task::spawn_blocking(move || serve_static_file(&dir, &path, is_rsc))
        .await
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub fn build_app(state: Arc<AppState>) -> Router {
    let api_router = Router::new()
        .route("/capabilities", get(capabilities))
        .nest("/auth", auth::router())
        .merge(routes::tasks::router())
        .merge(routes::habits::router())
        .merge(routes::calendar::router())
        .merge(routes::focus::router())
        .merge(routes::profile::router())
        .nest("/caldav", routes::caldav::router())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            csrf_middleware,
        ));

    let mut app = Router::new()
        .route("/healthz", get(healthz))
        .nest("/api/v1", api_router);

    if state.static_dir.is_some() {
        app = app.fallback(static_fallback);
    }

    app.layer(DefaultBodyLimit::max(52 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_middleware,
        ))
        .with_state(state)
}
