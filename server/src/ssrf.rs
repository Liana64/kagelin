use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};
use tokio::net::lookup_host;
use url::Url;

#[derive(Debug, Clone)]
pub struct SsrfError(pub String);

impl std::fmt::Display for SsrfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn is_always_blocked_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        || a == 0
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_private() || ip.is_loopback() || (a == 100 && (64..=127).contains(&b))
}

fn embedded_v4_from_v6(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let segs = v6.segments();
    // IPv4-compatible ::/96 (excluding :: and ::1)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback() && !v6.is_unspecified() {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // RFC 2765 IPv4-translated ::ffff:0:0:0/96
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0])
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001)
    {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }
    // 6to4 2002::/16
    if segs[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        ));
    }
    // Teredo 2001:0000::/32 (inverted IPv4 in last 32 bits)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        let hi = !segs[6];
        let lo = !segs[7];
        return Some(Ipv4Addr::new(
            (hi >> 8) as u8,
            (hi & 0xff) as u8,
            (lo >> 8) as u8,
            (lo & 0xff) as u8,
        ));
    }
    None
}

pub fn is_blocked_ip(ip: IpAddr, allow_private: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if is_always_blocked_v4(v4) {
                return true;
            }
            if allow_private {
                false
            } else {
                is_private_v4(v4)
            }
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_v4_from_v6(v6) {
                return is_blocked_ip(IpAddr::V4(v4), allow_private);
            }
            let segs = v6.segments();
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
            let is_discard = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
            if v6.is_multicast()
                || v6.is_unspecified()
                || is_link_local
                || is_site_local
                || is_doc
                || is_discard
            {
                return true;
            }
            if allow_private {
                return false;
            }
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            v6.is_loopback() || is_ula || v6 == Ipv6Addr::LOCALHOST
        }
    }
}

pub fn assert_safe_push_endpoint(raw_url: &str) -> Result<Url, SsrfError> {
    let parsed = Url::parse(raw_url).map_err(|_| SsrfError("Invalid push endpoint URL".into()))?;
    if parsed.scheme() != "https" {
        return Err(SsrfError("Push endpoint must use https:".into()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SsrfError(
            "Push endpoint must not contain embedded credentials".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| SsrfError("Missing push endpoint host".into()))?
        .trim_end_matches('.')
        .to_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err(SsrfError("Push endpoint cannot target localhost".into()));
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if is_blocked_ip(ip, false) {
            return Err(SsrfError("Push endpoint cannot target a private IP".into()));
        }
    }
    Ok(parsed)
}

pub struct ResolvedTarget {
    pub url: Url,
    pub host: String,
    pub raw_host: String,
    pub addrs: Vec<SocketAddr>,
}

struct StrictPinnedResolver {
    allowed_hosts: Vec<String>,
    addrs: Vec<SocketAddr>,
}

impl Resolve for StrictPinnedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let req_host = name.as_str().to_ascii_lowercase();
        let matched = self
            .allowed_hosts
            .iter()
            .any(|h| h == &req_host || h.trim_end_matches('.') == req_host.trim_end_matches('.'));
        let addrs = self.addrs.clone();
        Box::pin(async move {
            if !matched {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Unexpected DNS lookup for unpinned host",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

pub async fn resolve_safe_target(
    raw_url: &str,
    allow_private: bool,
) -> Result<ResolvedTarget, SsrfError> {
    let parsed = Url::parse(raw_url.trim()).map_err(|_| SsrfError("Invalid target URL".into()))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(SsrfError(format!(
                "Scheme not allowed: {other}: (use http: or https:)"
            )));
        }
    }
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| SsrfError("Missing target hostname".into()))?
        .to_lowercase();
    let host = raw_host.trim_end_matches('.').to_string();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.is_empty() {
        return Err(SsrfError("Missing target hostname".into()));
    }
    if !allow_private
        && (bare == "localhost"
            || bare.ends_with(".localhost")
            || bare.ends_with(".local")
            || bare.ends_with(".internal"))
    {
        return Err(SsrfError(
            "Target URL resolves to a private, link-local, or loopback IP address".into(),
        ));
    }

    let port = parsed.port_or_known_default().unwrap_or(443);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if is_blocked_ip(ip, allow_private) {
            return Err(SsrfError(
                "Target URL resolves to a private, link-local, or loopback IP address".into(),
            ));
        }
        return Ok(ResolvedTarget {
            url: parsed,
            host: bare.to_string(),
            raw_host,
            addrs: vec![SocketAddr::new(ip, port)],
        });
    }

    let addrs: Vec<SocketAddr> = lookup_host((bare, port))
        .await
        .map_err(|_| SsrfError("Failed to resolve target hostname".into()))?
        .collect();
    if addrs.is_empty() {
        return Err(SsrfError("Target hostname resolved to no addresses".into()));
    }
    for addr in &addrs {
        if is_blocked_ip(addr.ip(), allow_private) {
            return Err(SsrfError(
                "Target URL resolves to a private, link-local, or loopback IP address".into(),
            ));
        }
    }

    Ok(ResolvedTarget {
        url: parsed,
        host: bare.to_string(),
        raw_host,
        addrs,
    })
}

pub fn build_pinned_client(
    target: &ResolvedTarget,
    timeout: std::time::Duration,
) -> Result<reqwest::Client, SsrfError> {
    let resolver = Arc::new(StrictPinnedResolver {
        allowed_hosts: vec![target.host.clone(), target.raw_host.clone()],
        addrs: target.addrs.clone(),
    });
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .dns_resolver(resolver)
        .build()
        .map_err(|e| SsrfError(format!("Failed to construct HTTP client: {e}")))
}
