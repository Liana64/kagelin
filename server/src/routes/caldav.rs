use crate::{
    AppState,
    auth::require_user,
    db::{new_id, now_iso},
    error::{ApiError, ApiResult},
    routes::{json_opt_str, read_json_object},
    secrets::{decrypt_secret_pair, encrypt_secret_pair},
    ssrf::{build_pinned_client, resolve_safe_target},
};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{any, delete, patch, post},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use quick_xml::{Reader, events::Event};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use url::Url;

const MAX_CALDAV_REQ_BYTES: usize = 256 * 1024;
const MAX_CALDAV_RES_BYTES: usize = 5 * 1024 * 1024;
const CALDAV_TIMEOUT_SECS: u64 = 15;
const MAX_REDIRECT_HOPS: usize = 3;
const CALDAV_CONNECT_RATE_MAX: usize = 10;
const CALDAV_PROXY_RATE_MAX: usize = 120;
const MINUTE_WINDOW_MS: u128 = 60_000;

const VALID_PROVIDERS: &[&str] = &["caldav", "icloud", "fastmail", "nextcloud"];
const ALLOWED_PROXY_METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"];
const TUNNELED_METHODS: &[&str] = &["PROPFIND", "REPORT"];
const FORWARDED_REQ_HEADERS: &[&str] = &[
    "content-type",
    "depth",
    "if-match",
    "if-none-match",
    "prefer",
];
const FORWARDED_RES_HEADERS: &[&str] = &[
    "content-type",
    "etag",
    "dav",
    "allow",
    "last-modified",
    "retry-after",
];

fn allow_private_ips() -> bool {
    if let Ok(v) = std::env::var("KAGELIN_CALDAV_ALLOW_PRIVATE_IPS") {
        return v == "true";
    }
    std::env::var("KAGELIN_WEBDAV_ALLOW_PRIVATE_IPS")
        .map(|v| v == "true")
        .unwrap_or(false)
}

fn basic_auth(username: &str, password: &str) -> String {
    format!("Basic {}", B64.encode(format!("{username}:{password}")))
}

fn is_icloud_handoff(from: &Url, to: &Url) -> bool {
    let is_icloud = |u: &Url| {
        u.scheme() == "https"
            && u.host_str()
                .map(|h| h == "icloud.com" || h.ends_with(".icloud.com"))
                .unwrap_or(false)
    };
    is_icloud(from) && is_icloud(to)
}

fn validate_caldav_scheme(raw: &str, allow_private: bool) -> ApiResult<Url> {
    let url = Url::parse(raw)
        .map_err(|_| ApiError::BadRequest("SSRF_BLOCKED", "Invalid CalDAV server URL".into()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ApiError::BadRequest(
            "SSRF_BLOCKED",
            "Credentials must not be embedded in serverUrl".into(),
        ));
    }
    if allow_private {
        if url.scheme() != "https" && url.scheme() != "http" {
            return Err(ApiError::BadRequest(
                "SSRF_BLOCKED",
                format!("Scheme not allowed: {}:", url.scheme()),
            ));
        }
    } else if url.scheme() != "https" {
        return Err(ApiError::BadRequest(
            "SSRF_BLOCKED",
            "Cloud CalDAV requires HTTPS".into(),
        ));
    }
    Ok(url)
}

fn assert_trusted_target(from: &Url, to: &Url) -> ApiResult<()> {
    if to.origin() != from.origin() && !is_icloud_handoff(from, to) {
        return Err(ApiError::BadRequest(
            "SSRF_BLOCKED",
            "CalDAV discovery referenced a cross-origin URL".into(),
        ));
    }
    Ok(())
}

fn ensure_trailing_slash(path: &str) -> String {
    if path.ends_with('/') {
        path.to_string()
    } else {
        format!("{path}/")
    }
}

fn normalize_dav_href(href: &str, base: &Url) -> String {
    let path = base
        .join(href)
        .map(|u| u.path().to_string())
        .unwrap_or_else(|_| href.to_string());
    let mut out = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    if out.is_empty() { "/".into() } else { out }
}

const PROPFIND_PRINCIPAL_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:current-user-principal/>
  </d:prop>
</d:propfind>"#;

const PROPFIND_HOME_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop>
    <c:calendar-home-set/>
  </d:prop>
</d:propfind>"#;

const PROPFIND_COLLECTIONS_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:cs="http://calendarserver.org/ns/" xmlns:ic="http://apple.com/ns/ical/">
  <d:prop>
    <d:displayname/>
    <d:resourcetype/>
    <c:supported-calendar-component-set/>
    <c:calendar-description/>
    <cs:getctag/>
    <d:sync-token/>
    <ic:calendar-color/>
  </d:prop>
</d:propfind>"#;

#[derive(Debug, Default)]
pub struct DavItem {
    pub href: Option<String>,
    pub status: u16,
    pub display_name: Option<String>,
    pub is_calendar: bool,
    pub ctag: Option<String>,
    pub sync_token: Option<String>,
    pub color: Option<String>,
    pub description: Option<String>,
    pub current_user_principal: Option<String>,
    pub calendar_home_set: Option<String>,
    pub component_types: Vec<String>,
}

#[derive(Debug, Default)]
struct PropStatBuf {
    status: u16,
    display_name: Option<String>,
    is_calendar: bool,
    ctag: Option<String>,
    sync_token: Option<String>,
    color: Option<String>,
    description: Option<String>,
    current_user_principal: Option<String>,
    calendar_home_set: Option<String>,
    component_types: Vec<String>,
}

fn local_name_lower(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    s.rsplit(':').next().unwrap_or(&s).to_ascii_lowercase()
}

fn parse_http_status(text: &str) -> u16 {
    for tok in text.split_whitespace() {
        if tok.len() == 3 && tok.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(n) = tok.parse::<u16>() {
                return n;
            }
        }
    }
    200
}

fn handle_dav_text(
    text: &str,
    stack: &[String],
    cur: &mut Option<DavItem>,
    ps: &mut Option<PropStatBuf>,
    has_item_status: &mut bool,
) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    let Some(item) = cur.as_mut() else { return };
    let top = stack.last().map(String::as_str).unwrap_or("");
    let parent = stack
        .len()
        .checked_sub(2)
        .and_then(|i| stack.get(i))
        .map(String::as_str)
        .unwrap_or("");

    match (parent, top) {
        ("response", "href") => {
            if item.href.is_none() {
                item.href = Some(trimmed.to_string());
            }
        }
        ("response", "status") => {
            item.status = parse_http_status(trimmed);
            *has_item_status = true;
        }
        ("propstat", "status") => {
            if let Some(p) = ps.as_mut() {
                p.status = parse_http_status(trimmed);
            }
        }
        ("current-user-principal", "href") => {
            if let Some(p) = ps.as_mut() {
                if p.current_user_principal.is_none() {
                    p.current_user_principal = Some(trimmed.to_string());
                }
            }
        }
        ("calendar-home-set", "href") => {
            if let Some(p) = ps.as_mut() {
                if p.calendar_home_set.is_none() {
                    p.calendar_home_set = Some(trimmed.to_string());
                }
            }
        }
        ("prop", "displayname") => {
            if let Some(p) = ps.as_mut() {
                if p.display_name.is_none() {
                    p.display_name = Some(trimmed.to_string());
                }
            }
        }
        ("prop", "getctag") => {
            if let Some(p) = ps.as_mut() {
                if p.ctag.is_none() {
                    p.ctag = Some(trimmed.to_string());
                }
            }
        }
        ("prop", "sync-token") => {
            if let Some(p) = ps.as_mut() {
                if p.sync_token.is_none() {
                    p.sync_token = Some(trimmed.to_string());
                }
            }
        }
        ("prop", "calendar-color") => {
            if let Some(p) = ps.as_mut() {
                if p.color.is_none() {
                    p.color = Some(trimmed.to_string());
                }
            }
        }
        ("prop", "calendar-description") => {
            if let Some(p) = ps.as_mut() {
                if p.description.is_none() {
                    p.description = Some(trimmed.to_string());
                }
            }
        }
        _ => {}
    }
}

pub fn parse_multistatus(xml: &str) -> Vec<DavItem> {
    let trimmed = xml.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return Vec::new();
    }

    let mut reader = Reader::from_str(trimmed);
    reader.config_mut().trim_text(true);

    let mut items = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut cur: Option<DavItem> = None;
    let mut cur_ps: Option<PropStatBuf> = None;
    let mut ps_count: usize = 0;
    let mut first_ps_status: u16 = 200;
    let mut has_item_status = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = local_name_lower(e.name().as_ref());
                if name == "response" {
                    cur = Some(DavItem {
                        status: 200,
                        ..Default::default()
                    });
                    cur_ps = None;
                    ps_count = 0;
                    first_ps_status = 200;
                    has_item_status = false;
                } else if name == "propstat" {
                    cur_ps = Some(PropStatBuf {
                        status: 200,
                        ..Default::default()
                    });
                    ps_count += 1;
                } else if name == "calendar"
                    && stack.last().map(String::as_str) == Some("resourcetype")
                {
                    if let Some(ref mut ps) = cur_ps {
                        ps.is_calendar = true;
                    }
                } else if name == "comp"
                    && stack.last().map(String::as_str) == Some("supported-calendar-component-set")
                {
                    if let Some(ref mut ps) = cur_ps {
                        for attr in e.attributes().flatten() {
                            if local_name_lower(attr.key.as_ref()) == "name" {
                                let v = String::from_utf8_lossy(&attr.value).to_ascii_uppercase();
                                if v == "VEVENT"
                                    && !ps.component_types.iter().any(|x| x == "vevent")
                                {
                                    ps.component_types.push("vevent".into());
                                } else if v == "VTODO"
                                    && !ps.component_types.iter().any(|x| x == "vtodo")
                                {
                                    ps.component_types.push("vtodo".into());
                                }
                            }
                        }
                    }
                }
                stack.push(name);
            }
            Ok(Event::Empty(e)) => {
                let name = local_name_lower(e.name().as_ref());
                if name == "calendar" && stack.last().map(String::as_str) == Some("resourcetype") {
                    if let Some(ref mut ps) = cur_ps {
                        ps.is_calendar = true;
                    }
                } else if name == "comp"
                    && stack.last().map(String::as_str) == Some("supported-calendar-component-set")
                {
                    if let Some(ref mut ps) = cur_ps {
                        for attr in e.attributes().flatten() {
                            if local_name_lower(attr.key.as_ref()) == "name" {
                                let v = String::from_utf8_lossy(&attr.value).to_ascii_uppercase();
                                if v == "VEVENT"
                                    && !ps.component_types.iter().any(|x| x == "vevent")
                                {
                                    ps.component_types.push("vevent".into());
                                } else if v == "VTODO"
                                    && !ps.component_types.iter().any(|x| x == "vtodo")
                                {
                                    ps.component_types.push("vtodo".into());
                                }
                            }
                        }
                    }
                }
            }
            Ok(Event::Text(e)) => {
                if let Ok(val_cow) = e.unescape() {
                    handle_dav_text(
                        &val_cow,
                        &stack,
                        &mut cur,
                        &mut cur_ps,
                        &mut has_item_status,
                    );
                }
            }
            Ok(Event::CData(e)) => {
                let text = String::from_utf8_lossy(e.as_ref());
                handle_dav_text(&text, &stack, &mut cur, &mut cur_ps, &mut has_item_status);
            }
            Ok(Event::End(e)) => {
                let name = local_name_lower(e.name().as_ref());
                if name == "propstat" {
                    if let Some(ps) = cur_ps.take() {
                        if ps_count == 1 {
                            first_ps_status = ps.status;
                        }
                        if (200..300).contains(&ps.status) {
                            if let Some(ref mut item) = cur {
                                if item.display_name.is_none() {
                                    item.display_name = ps.display_name;
                                }
                                if ps.is_calendar {
                                    item.is_calendar = true;
                                }
                                if item.ctag.is_none() {
                                    item.ctag = ps.ctag;
                                }
                                if item.sync_token.is_none() {
                                    item.sync_token = ps.sync_token;
                                }
                                if item.color.is_none() {
                                    item.color = ps.color;
                                }
                                if item.description.is_none() {
                                    item.description = ps.description;
                                }
                                if item.current_user_principal.is_none() {
                                    item.current_user_principal = ps.current_user_principal;
                                }
                                if item.calendar_home_set.is_none() {
                                    item.calendar_home_set = ps.calendar_home_set;
                                }
                                for ct in ps.component_types {
                                    if !item.component_types.contains(&ct) {
                                        item.component_types.push(ct);
                                    }
                                }
                            }
                        }
                    }
                } else if name == "response" {
                    if let Some(mut item) = cur.take() {
                        if !has_item_status && ps_count == 1 {
                            item.status = first_ps_status;
                        }
                        if item.href.is_some() {
                            items.push(item);
                        }
                    }
                }
                let _ = stack.pop();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    items
}

async fn read_reqwest_capped(mut res: reqwest::Response, max_bytes: usize) -> ApiResult<Vec<u8>> {
    if let Some(cl) = res.content_length() {
        if cl as usize > max_bytes {
            return Err(ApiError::BadGateway(
                "RESPONSE_TOO_LARGE",
                "Upstream response exceeds 5 MB".into(),
            ));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|_| ApiError::bad_gateway("CalDAV upstream request failed"))?
    {
        if buf.len() + chunk.len() > max_bytes {
            return Err(ApiError::BadGateway(
                "RESPONSE_TOO_LARGE",
                "Upstream response exceeds 5 MB".into(),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn fetch_discovery_with_redirects(
    initial_url: &str,
    body_xml: &str,
    depth: &str,
    auth_header: &str,
    allow_private: bool,
) -> ApiResult<(u16, String, Url)> {
    let mut current = validate_caldav_scheme(initial_url, allow_private)?;
    let mut send_auth = true;

    for hop in 0..=MAX_REDIRECT_HOPS {
        let resolved = resolve_safe_target(current.as_str(), allow_private)
            .await
            .map_err(|e| ApiError::BadRequest("SSRF_BLOCKED", e.0))?;
        let client = build_pinned_client(&resolved, Duration::from_secs(CALDAV_TIMEOUT_SECS))
            .map_err(|e| ApiError::bad_gateway(e.0))?;
        let method = reqwest::Method::from_bytes(b"PROPFIND").unwrap();
        let mut req = client
            .request(method, resolved.url.as_str())
            .header("Content-Type", "application/xml; charset=utf-8")
            .header("Depth", depth)
            .body(body_xml.to_string());
        if send_auth {
            req = req.header("Authorization", auth_header);
        }
        let res = req
            .send()
            .await
            .map_err(|_| ApiError::bad_gateway("Failed to connect to CalDAV server"))?;
        let status = res.status().as_u16();
        if (300..400).contains(&status) {
            if let Some(loc) = res.headers().get("location").and_then(|v| v.to_str().ok()) {
                if hop == MAX_REDIRECT_HOPS {
                    return Err(ApiError::bad_gateway("Too many CalDAV discovery redirects"));
                }
                let next_url = current
                    .join(loc)
                    .map_err(|_| ApiError::bad_gateway("Invalid redirect URL"))?;
                let next_valid = validate_caldav_scheme(next_url.as_str(), allow_private)?;
                if next_valid.origin() != current.origin()
                    && !is_icloud_handoff(&current, &next_valid)
                {
                    send_auth = false;
                }
                current = next_valid;
                continue;
            }
        }
        let bytes = read_reqwest_capped(res, MAX_CALDAV_RES_BYTES).await?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        return Ok((status, text, current));
    }
    Err(ApiError::bad_gateway("CalDAV discovery redirect loop"))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiscoveredCollection {
    url: String,
    display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ctag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sync_token: Option<String>,
    component_types: Vec<String>,
}

async fn handle_connect(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    if let Err(retry_after) = state.rate_limiter.check(
        &format!("caldav-connect:{}", auth.user_id),
        CALDAV_CONNECT_RATE_MAX,
        MINUTE_WINDOW_MS,
    ) {
        return Err(ApiError::RateLimited {
            message: "Too many CalDAV connection attempts".into(),
            retry_after,
        });
    }
    let input = read_json_object(body).await?;

    let provider = json_opt_str(&input, "provider").unwrap_or_default();
    if !VALID_PROVIDERS.contains(&provider.as_str()) {
        return Err(ApiError::BadRequest(
            "INVALID_PROVIDER",
            "Unsupported CalDAV provider".into(),
        ));
    }
    let server_url = json_opt_str(&input, "serverUrl")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("INVALID_URL", "serverUrl is required".into()))?;
    let username = json_opt_str(&input, "username")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("INVALID_USERNAME", "username is required".into()))?;
    let password = json_opt_str(&input, "password")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("INVALID_PASSWORD", "password is required".into()))?;

    let allow_priv = allow_private_ips();
    let auth_header = basic_auth(&username, &password);
    let mut entry_url = validate_caldav_scheme(&server_url, allow_priv)?;

    let (mut p_status, mut p_xml, mut p_final) = fetch_discovery_with_redirects(
        entry_url.as_str(),
        PROPFIND_PRINCIPAL_XML,
        "0",
        &auth_header,
        allow_priv,
    )
    .await?;

    if p_status == 401 || p_status == 403 {
        return Err(ApiError::unauthorized_code(
            "AUTH_FAILED",
            "CalDAV authentication failed",
        ));
    }
    if p_status == 404 || p_status == 405 {
        let wk = entry_url
            .join("/.well-known/caldav")
            .map_err(|_| ApiError::bad_gateway("Invalid well-known URL"))?;
        let step = fetch_discovery_with_redirects(
            wk.as_str(),
            PROPFIND_PRINCIPAL_XML,
            "0",
            &auth_header,
            allow_priv,
        )
        .await?;
        p_status = step.0;
        p_xml = step.1;
        p_final = step.2;
        if p_status == 401 || p_status == 403 {
            return Err(ApiError::unauthorized_code(
                "AUTH_FAILED",
                "CalDAV authentication failed",
            ));
        }
    }
    if !(200..300).contains(&p_status) {
        return Err(ApiError::bad_gateway(format!(
            "CalDAV discovery failed with status {p_status}"
        )));
    }
    assert_trusted_target(&entry_url, &p_final)?;
    entry_url = p_final;

    let principal_items = parse_multistatus(&p_xml);
    let principal_href = principal_items
        .into_iter()
        .find_map(|i| i.current_user_principal);

    let mut principal_url: Option<Url> = None;
    let mut home_url = entry_url.clone();

    if let Some(phref) = principal_href {
        let pu = entry_url
            .join(&phref)
            .map_err(|_| ApiError::bad_gateway("Invalid principal URL"))?;
        let pu = validate_caldav_scheme(pu.as_str(), allow_priv)?;
        assert_trusted_target(&entry_url, &pu)?;
        let (h_status, h_xml, h_final) = fetch_discovery_with_redirects(
            pu.as_str(),
            PROPFIND_HOME_XML,
            "0",
            &auth_header,
            allow_priv,
        )
        .await?;
        if h_status == 401 || h_status == 403 {
            return Err(ApiError::unauthorized_code(
                "AUTH_FAILED",
                "CalDAV authentication failed",
            ));
        }
        if !(200..300).contains(&h_status) {
            return Err(ApiError::bad_gateway(format!(
                "CalDAV calendar-home-set failed with status {h_status}"
            )));
        }
        assert_trusted_target(&pu, &h_final)?;
        let home_href = parse_multistatus(&h_xml)
            .into_iter()
            .find_map(|i| i.calendar_home_set);
        if let Some(hh) = home_href {
            let hu = h_final
                .join(&hh)
                .map_err(|_| ApiError::bad_gateway("Invalid calendar home URL"))?;
            let hu = validate_caldav_scheme(hu.as_str(), allow_priv)?;
            assert_trusted_target(&h_final, &hu)?;
            home_url = hu;
        } else {
            home_url = h_final;
        }
        principal_url = Some(pu);
    }

    let (c_status, c_xml, c_final) = fetch_discovery_with_redirects(
        home_url.as_str(),
        PROPFIND_COLLECTIONS_XML,
        "1",
        &auth_header,
        allow_priv,
    )
    .await?;
    if c_status == 401 || c_status == 403 {
        return Err(ApiError::unauthorized_code(
            "AUTH_FAILED",
            "CalDAV authentication failed",
        ));
    }
    if !(200..300).contains(&c_status) {
        return Err(ApiError::bad_gateway(format!(
            "CalDAV collection listing failed with status {c_status}"
        )));
    }
    assert_trusted_target(&home_url, &c_final)?;

    let canonical_origin = c_final.origin().ascii_serialization();
    let calendar_home_path = ensure_trailing_slash(&normalize_dav_href(c_final.path(), &c_final));
    let principal_path = principal_url
        .as_ref()
        .map(|u| normalize_dav_href(u.path(), &c_final));

    let collections: Vec<DiscoveredCollection> = parse_multistatus(&c_xml)
        .into_iter()
        .filter(|i| i.is_calendar && (200..300).contains(&i.status))
        .map(|i| {
            let href = i.href.unwrap_or_default();
            DiscoveredCollection {
                url: ensure_trailing_slash(&normalize_dav_href(&href, &c_final)),
                display_name: i.display_name.unwrap_or_else(|| "Unnamed Calendar".into()),
                description: i.description,
                color: i.color,
                ctag: i.ctag,
                sync_token: i.sync_token,
                component_types: if i.component_types.is_empty() {
                    vec!["vevent".into()]
                } else {
                    i.component_types
                },
            }
        })
        .collect();

    let (u_ct, u_iv) = encrypt_secret_pair(&username, &state.secrets.credential_enc_key)
        .map_err(ApiError::Internal)?;
    let (p_ct, p_iv) = encrypt_secret_pair(&password, &state.secrets.credential_enc_key)
        .map_err(ApiError::Internal)?;

    let conn_id = new_id();
    let now = now_iso();
    state.db.with_conn(|c| {
        c.execute(
            "INSERT INTO caldav_credentials (
               id, user_id, provider, canonical_origin, principal_url, calendar_home_url,
               username_ciphertext, username_iv, password_ciphertext, password_iv, created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?11)",
            params![
                conn_id,
                auth.user_id,
                provider,
                canonical_origin,
                principal_path,
                calendar_home_path,
                u_ct,
                u_iv,
                p_ct,
                p_iv,
                now,
            ],
        )
    })?;

    Ok(Json(json!({
        "connectionId": conn_id,
        "collections": collections,
    })))
}

async fn handle_update_credentials(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    if let Err(retry_after) = state.rate_limiter.check(
        &format!("caldav-connect:{}", auth.user_id),
        CALDAV_CONNECT_RATE_MAX,
        MINUTE_WINDOW_MS,
    ) {
        return Err(ApiError::RateLimited {
            message: "Too many CalDAV connection attempts".into(),
            retry_after,
        });
    }
    let existing: Option<(String, String, String, String)> = state.db.with_conn(|c| {
        c.query_row(
            "SELECT canonical_origin, calendar_home_url, username_ciphertext, username_iv
             FROM caldav_credentials WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
    })?;
    let Some((origin, home_url, u_ct_old, u_iv_old)) = existing else {
        return Err(ApiError::not_found("CalDAV connection not found"));
    };

    let input = read_json_object(body).await?;
    let password = json_opt_str(&input, "password")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("INVALID_PASSWORD", "password is required".into()))?;
    let new_username = json_opt_str(&input, "username")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let effective_username = match new_username.clone() {
        Some(u) => u,
        None => decrypt_secret_pair(&u_ct_old, &u_iv_old, &state.secrets.credential_enc_key)
            .map_err(|_| {
                ApiError::BadRequest(
                    "USERNAME_REQUIRED",
                    "username is required because stored credentials could not be decrypted".into(),
                )
            })?,
    };

    let allow_priv = allow_private_ips();
    let verify_url = Url::parse(&origin)
        .and_then(|u| u.join(&home_url))
        .map_err(|_| ApiError::bad_gateway("Invalid stored CalDAV URL"))?;
    validate_caldav_scheme(verify_url.as_str(), allow_priv)?;
    let resolved = resolve_safe_target(verify_url.as_str(), allow_priv)
        .await
        .map_err(|e| ApiError::BadRequest("SSRF_BLOCKED", e.0))?;
    let client = build_pinned_client(&resolved, Duration::from_secs(CALDAV_TIMEOUT_SECS))
        .map_err(|e| ApiError::bad_gateway(e.0))?;
    let method = reqwest::Method::from_bytes(b"PROPFIND").unwrap();
    let res = client
        .request(method, resolved.url.as_str())
        .header("Authorization", basic_auth(&effective_username, &password))
        .header("Content-Type", "application/xml; charset=utf-8")
        .header("Depth", "0")
        .body(PROPFIND_PRINCIPAL_XML)
        .send()
        .await
        .map_err(|_| ApiError::bad_gateway("Failed to verify CalDAV credentials"))?;
    let st = res.status().as_u16();
    if st == 401 || st == 403 {
        return Err(ApiError::unauthorized_code(
            "AUTH_FAILED",
            "CalDAV authentication failed",
        ));
    }
    if !(200..300).contains(&st) {
        return Err(ApiError::bad_gateway(format!(
            "CalDAV verification failed with status {st}"
        )));
    }

    let (p_ct, p_iv) = encrypt_secret_pair(&password, &state.secrets.credential_enc_key)
        .map_err(ApiError::Internal)?;
    let now = now_iso();
    let changes = if let Some(u) = new_username {
        let (u_ct, u_iv) = encrypt_secret_pair(&u, &state.secrets.credential_enc_key)
            .map_err(ApiError::Internal)?;
        state.db.with_conn(|c| {
            c.execute(
                "UPDATE caldav_credentials
                 SET username_ciphertext = ?1, username_iv = ?2, password_ciphertext = ?3, password_iv = ?4, updated_at = ?5
                 WHERE id = ?6 AND user_id = ?7",
                params![u_ct, u_iv, p_ct, p_iv, now, id, auth.user_id],
            )
        })?
    } else {
        state.db.with_conn(|c| {
            c.execute(
                "UPDATE caldav_credentials
                 SET password_ciphertext = ?1, password_iv = ?2, updated_at = ?3
                 WHERE id = ?4 AND user_id = ?5",
                params![p_ct, p_iv, now, id, auth.user_id],
            )
        })?
    };
    if changes == 0 {
        return Err(ApiError::not_found("CalDAV connection not found"));
    }
    Ok(Json(json!({ "ok": true })))
}

async fn handle_disconnect(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let auth = require_user(&state.db, &headers)?;
    let changes = state.db.with_conn(|c| {
        c.execute(
            "DELETE FROM caldav_credentials WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
        )
    })?;
    if changes == 0 {
        return Err(ApiError::not_found("CalDAV connection not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub fn has_path_smuggling(raw_path: &str, segments: &[&str]) -> bool {
    let lower = raw_path.to_ascii_lowercase();
    if raw_path.contains(['?', '#', '\\', '\0'])
        || raw_path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || raw_path.contains("//")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return true;
    }
    for seg in segments {
        let sl = seg.to_ascii_lowercase();
        if *seg == ".."
            || *seg == "."
            || seg.is_empty()
            || seg.contains("..")
            || seg.contains(['?', '#', '\\', '\0'])
            || sl.contains("%2e")
            || sl.contains("%00")
        {
            return true;
        }
    }
    false
}

async fn handle_proxy_inner(
    state: Arc<AppState>,
    connection_id: String,
    req: Request,
) -> ApiResult<Response> {
    let auth = require_user(&state.db, req.headers())?;
    if let Err(retry_after) = state.rate_limiter.check(
        &format!("caldav-proxy:{}", auth.user_id),
        CALDAV_PROXY_RATE_MAX,
        MINUTE_WINDOW_MS,
    ) {
        return Err(ApiError::RateLimited {
            message: "Too many CalDAV proxy requests".into(),
            retry_after,
        });
    }
    let incoming_method = req.method().as_str().to_uppercase();
    if !ALLOWED_PROXY_METHODS.contains(&incoming_method.as_str()) {
        return Err(ApiError::method_not_allowed("HTTP method not allowed"));
    }
    let upstream_method = if incoming_method == "POST" {
        let tunneled = req
            .headers()
            .get("x-caldav-method")
            .and_then(|v| v.to_str().ok())
            .map(str::to_uppercase)
            .unwrap_or_default();
        if !TUNNELED_METHODS.contains(&tunneled.as_str()) {
            return Err(ApiError::MethodNotAllowed(
                "INVALID_CALDAV_METHOD",
                "POST requires X-CalDAV-Method: PROPFIND | REPORT".into(),
            ));
        }
        tunneled
    } else {
        incoming_method
    };

    let raw_uri = req.uri();
    if raw_uri.query().is_some() {
        return Err(ApiError::BadRequest(
            "INVALID_PATH",
            "Invalid CalDAV target path".into(),
        ));
    }
    let raw_path = raw_uri.path();
    let prefix = format!("/proxy/{connection_id}/");
    let raw_rest = raw_path.strip_prefix(&prefix).unwrap_or("");
    let segments: Vec<&str> = raw_rest.split('/').filter(|s| !s.is_empty()).collect();
    if has_path_smuggling(raw_path, &segments) {
        return Err(ApiError::BadRequest(
            "INVALID_PATH",
            "Invalid CalDAV target path".into(),
        ));
    }

    let cred: Option<(String, String, String, String, String, String)> = state.db.with_conn(|c| {
        c.query_row(
            "SELECT canonical_origin, calendar_home_url, username_ciphertext, username_iv, password_ciphertext, password_iv
             FROM caldav_credentials WHERE id = ?1 AND user_id = ?2",
            params![connection_id, auth.user_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()
    })?;
    let Some((origin, home_url, u_ct, u_iv, p_ct, p_iv)) = cred else {
        return Err(ApiError::not_found("CalDAV connection not found"));
    };

    let username =
        decrypt_secret_pair(&u_ct, &u_iv, &state.secrets.credential_enc_key).map_err(|_| {
            ApiError::unauthorized_code(
                "AUTH_FAILED",
                "Stored CalDAV credentials could not be decrypted; reconnect required",
            )
        })?;
    let password =
        decrypt_secret_pair(&p_ct, &p_iv, &state.secrets.credential_enc_key).map_err(|_| {
            ApiError::unauthorized_code(
                "AUTH_FAILED",
                "Stored CalDAV credentials could not be decrypted; reconnect required",
            )
        })?;

    let trailing_slash = raw_path.ends_with('/') && !segments.is_empty();
    let reconstructed = format!(
        "/{}{}",
        segments.join("/"),
        if trailing_slash { "/" } else { "" }
    );
    let target_url = Url::parse(&origin)
        .and_then(|u| u.join(&reconstructed))
        .map_err(|_| ApiError::BadRequest("INVALID_PATH", "Invalid CalDAV target path".into()))?;
    let normalized_path = if target_url.path() == home_url.trim_end_matches('/') {
        home_url.as_str()
    } else {
        target_url.path()
    };
    if target_url.origin().ascii_serialization() != origin
        || !normalized_path.starts_with(&home_url)
    {
        return Err(ApiError::forbidden(
            "PATH_OUT_OF_SCOPE",
            "Target path is outside calendar_home_url",
        ));
    }

    let allow_priv = allow_private_ips();
    validate_caldav_scheme(target_url.as_str(), allow_priv)?;
    let resolved = resolve_safe_target(target_url.as_str(), allow_priv)
        .await
        .map_err(|e| ApiError::BadRequest("SSRF_BLOCKED", e.0))?;
    let client = build_pinned_client(&resolved, Duration::from_secs(CALDAV_TIMEOUT_SECS))
        .map_err(|e| ApiError::bad_gateway(e.0))?;

    let req_method = reqwest::Method::from_bytes(upstream_method.as_bytes())
        .map_err(|_| ApiError::method_not_allowed("Invalid method"))?;
    let mut out_req = client
        .request(req_method, resolved.url.as_str())
        .header("Authorization", basic_auth(&username, &password));
    for &hname in FORWARDED_REQ_HEADERS {
        if let Some(val) = req.headers().get(hname) {
            if let Ok(s) = val.to_str() {
                out_req = out_req.header(hname, s);
            }
        }
    }

    let body_bytes = axum::body::to_bytes(req.into_body(), MAX_CALDAV_REQ_BYTES)
        .await
        .map_err(|_| ApiError::PayloadTooLarge("Request body exceeds 256 KB".into()))?;
    if !body_bytes.is_empty() {
        out_req = out_req.body(body_bytes);
    }

    let upstream = out_req
        .send()
        .await
        .map_err(|_| ApiError::bad_gateway("CalDAV upstream request failed"))?;
    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut out_headers = HeaderMap::new();
    for &hname in FORWARDED_RES_HEADERS {
        if let Some(val) = upstream.headers().get(hname) {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(hname.as_bytes()),
                HeaderValue::from_bytes(val.as_bytes()),
            ) {
                out_headers.insert(hn, hv);
            }
        }
    }
    if matches!(status.as_u16(), 204 | 205 | 304) {
        return Ok((status, out_headers).into_response());
    }
    let bytes = read_reqwest_capped(upstream, MAX_CALDAV_RES_BYTES).await?;
    Ok((status, out_headers, bytes).into_response())
}

async fn handle_proxy_root(
    State(state): State<Arc<AppState>>,
    Path(connection_id): Path<String>,
    req: Request,
) -> ApiResult<Response> {
    handle_proxy_inner(state, connection_id, req).await
}

async fn handle_proxy_path(
    State(state): State<Arc<AppState>>,
    Path((connection_id, _rest)): Path<(String, String)>,
    req: Request,
) -> ApiResult<Response> {
    handle_proxy_inner(state, connection_id, req).await
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/connect", post(handle_connect))
        .route(
            "/connections/{id}/credentials",
            patch(handle_update_credentials),
        )
        .route("/connections/{id}", delete(handle_disconnect))
        .route("/proxy/{connection_id}/", any(handle_proxy_root))
        .route("/proxy/{connection_id}/{*path}", any(handle_proxy_path))
}
