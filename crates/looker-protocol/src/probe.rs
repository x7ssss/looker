use std::fmt;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ProxyProto {
    #[cfg_attr(feature = "serde", serde(rename = "socks5"))]
    Socks5,
    #[cfg_attr(feature = "serde", serde(rename = "socks4"))]
    Socks4,
    #[cfg_attr(feature = "serde", serde(rename = "http"))]
    HttpConnect,
}

impl ProxyProto {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProxyProto::Socks5 => "socks5",
            ProxyProto::Socks4 => "socks4",
            ProxyProto::HttpConnect => "http",
        }
    }

    /// Returns the URL scheme that instructs HTTP clients (like `reqwest`) to
    /// delegate DNS resolution to the proxy itself (`socks5h`, `socks4a`, `http`).
    pub fn remote_dns_scheme(&self) -> &'static str {
        match self {
            ProxyProto::Socks5 => "socks5h",
            ProxyProto::Socks4 => "socks4a",
            ProxyProto::HttpConnect => "http",
        }
    }
}

/// Normalizes a proxy URL so SOCKS5 and SOCKS4 use remote DNS resolution
/// (`socks5h://` and `socks4a://`), preventing local IPv6 AAAA resolution
/// from failing against IPv4-only SOCKS proxies.
pub fn normalize_proxy_url(url: &str) -> String {
    let trimmed = url.trim();
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        if scheme.eq_ignore_ascii_case("socks5") {
            return format!("socks5h://{}", rest);
        }
        if scheme.eq_ignore_ascii_case("socks4") {
            return format!("socks4a://{}", rest);
        }
    }
    trimmed.to_string()
}

impl fmt::Display for ProxyProto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for ProxyProto {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "socks5" | "socks5h" => Ok(ProxyProto::Socks5),
            "socks4" | "socks4a" => Ok(ProxyProto::Socks4),
            "http" | "https" | "connect" => Ok(ProxyProto::HttpConnect),
            other => Err(format!("Unknown proxy protocol: {}", other)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub proto: ProxyProto,
    pub latency: Duration,
    pub success: bool,
    pub error: Option<String>,
}
