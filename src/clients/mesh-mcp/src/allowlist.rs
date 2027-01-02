//! Strict deny-by-default allowlist for `tunnel_expose_tcp` and bind-address
//! validation for `tunnel_forward_tcp`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::settings::McpSettings;

/// Normalized host component of an expose target or allowlist rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetHost {
    Ip(IpAddr),
    Name(String),
}

impl TargetHost {
    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("host must not be empty".to_string());
        }
        if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err("host contains whitespace or control characters".to_string());
        }
        if trimmed.contains('*') {
            return Err("wildcard hosts are not permitted in allowlist rules".to_string());
        }
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            return Ok(Self::Ip(normalize_ip(ip)));
        }
        if !unbracketed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
        {
            return Err(format!("invalid host '{trimmed}'"));
        }
        Ok(Self::Name(unbracketed.to_ascii_lowercase()))
    }

    fn matches(&self, target: &Self) -> bool {
        self == target
    }
}

impl fmt::Display for TargetHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]"),
            Self::Ip(IpAddr::V4(v4)) => write!(f, "{v4}"),
            Self::Name(name) => f.write_str(name),
        }
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Splits `<host>:<rest>` supporting bracketed IPv6 (`[::1]:8080`), IPv4 (`127.0.0.1:8080`),
/// and DNS hostnames (`localhost:8080`).
fn split_host_and_port_spec(raw: &str) -> Result<(&str, &str), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("target must not be empty".to_string());
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| "unterminated '[' in IPv6 host specification".to_string())?;
        let host = &trimmed[..close + 2];
        let after = &rest[close + 1..];
        let port_spec = after
            .strip_prefix(':')
            .ok_or_else(|| "expected ':port' after IPv6 address".to_string())?;
        return Ok((host, port_spec));
    }
    let idx = trimmed
        .rfind(':')
        .ok_or_else(|| format!("expected '<host>:<port>' in '{trimmed}'"))?;
    let host = &trimmed[..idx];
    let port_spec = &trimmed[idx + 1..];
    if host.contains(':') {
        return Err("IPv6 addresses must be enclosed in brackets, e.g. [::1]:8080".to_string());
    }
    Ok((host, port_spec))
}

/// Parsed concrete local TCP target `<host>:<port>` for `tunnel_expose_tcp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposeTarget {
    pub host: TargetHost,
    pub port: u16,
}

impl ExposeTarget {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (host_str, port_str) = split_host_and_port_spec(raw)?;
        let host = TargetHost::parse(host_str)?;
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port '{port_str}'"))?;
        if port == 0 {
            return Err("target port must be non-zero".to_string());
        }
        Ok(Self { host, port })
    }

    pub fn dial_string(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

impl fmt::Display for ExposeTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// Single `--allow-expose <host:port|host:start-end>` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposeRule {
    pub host: TargetHost,
    pub port_start: u16,
    pub port_end: u16,
}

impl ExposeRule {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (host_str, port_spec) = split_host_and_port_spec(raw)?;
        let host = TargetHost::parse(host_str)?;
        let (port_start, port_end) = if let Some((a, b)) = port_spec.split_once('-') {
            let start = a
                .parse::<u16>()
                .map_err(|_| format!("invalid range start port '{a}'"))?;
            let end = b
                .parse::<u16>()
                .map_err(|_| format!("invalid range end port '{b}'"))?;
            if start == 0 || end == 0 {
                return Err("allowlist ports must be non-zero".to_string());
            }
            if start > end {
                return Err(format!("allowlist port range {start}-{end} is inverted"));
            }
            (start, end)
        } else {
            let port = port_spec
                .parse::<u16>()
                .map_err(|_| format!("invalid allowlist port '{port_spec}'"))?;
            if port == 0 {
                return Err("allowlist port must be non-zero".to_string());
            }
            (port, port)
        };
        Ok(Self {
            host,
            port_start,
            port_end,
        })
    }

    pub fn matches(&self, target: &ExposeTarget) -> bool {
        self.host.matches(&target.host)
            && target.port >= self.port_start
            && target.port <= self.port_end
    }
}

impl fmt::Display for ExposeRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.port_start == self.port_end {
            write!(f, "{}:{}", self.host, self.port_start)
        } else {
            write!(f, "{}:{}-{}", self.host, self.port_start, self.port_end)
        }
    }
}

/// Deny-by-default allowlist guarding `tunnel_expose_tcp`.
#[derive(Debug, Clone, Default)]
pub struct ExposeAllowlist {
    rules: Vec<ExposeRule>,
}

impl ExposeAllowlist {
    /// Constructs an empty allowlist that denies all expose requests.
    pub fn deny_all() -> Self {
        Self { rules: Vec::new() }
    }

    /// Parses a slice of `--allow-expose` rule strings, enforcing the settings cap.
    pub fn from_raw_rules(raw_rules: &[String], settings: &McpSettings) -> Result<Self, String> {
        let cap = settings.tunnels().max_allowlist_rules();
        if raw_rules.len() > cap {
            return Err(format!(
                "too many --allow-expose rules ({}, max {cap})",
                raw_rules.len()
            ));
        }
        let mut rules = Vec::with_capacity(raw_rules.len());
        for raw in raw_rules {
            rules.push(ExposeRule::parse(raw)?);
        }
        Ok(Self { rules })
    }

    /// Returns `true` ONLY if at least one explicit rule matches `target`.
    pub fn is_allowed(&self, target: &ExposeTarget) -> bool {
        self.rules.iter().any(|rule| rule.matches(target))
    }

    /// Returns configured rules as formatted strings for status/diagnostics.
    pub fn describe_rules(&self) -> Vec<String> {
        self.rules.iter().map(ToString::to_string).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// Validates and resolves `local_bind` for `tunnel_forward_tcp`.
///
/// Defaults to `127.0.0.1:0` and refuses any non-loopback IP unless
/// `settings.tunnels().allow_non_loopback_bind()` is `true`.
pub fn validate_forward_bind(
    raw: Option<&str>,
    settings: &McpSettings,
) -> Result<SocketAddr, String> {
    let addr = match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => SocketAddr::new(settings.tunnels().default_forward_bind_ip(), 0),
        Some(spec) => {
            if let Ok(sock) = spec.parse::<SocketAddr>() {
                SocketAddr::new(normalize_ip(sock.ip()), sock.port())
            } else if let Some(port_str) = spec.strip_prefix("localhost:") {
                let port = port_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid local_bind port '{port_str}'"))?;
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
            } else {
                return Err(format!(
                    "invalid local_bind '{spec}' (expected '<ip>:<port>' or 'localhost:<port>')"
                ));
            }
        }
    };

    if !addr.ip().is_loopback() && !settings.tunnels().allow_non_loopback_bind() {
        return Err(format!(
            "refusing non-loopback local_bind '{}' (restart with --allow-non-loopback-bind to override)",
            addr
        ));
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_by_default_blocks_all_targets() {
        let allowlist = ExposeAllowlist::deny_all();
        let target = ExposeTarget::parse("127.0.0.1:8080").unwrap();
        assert!(!allowlist.is_allowed(&target));
        assert!(allowlist.is_empty());
    }

    #[test]
    fn allowlist_matches_exact_port_range_and_ipv6() {
        let settings = McpSettings::default();
        let allowlist = ExposeAllowlist::from_raw_rules(
            &[
                "127.0.0.1:8080".to_string(),
                "127.0.0.1:9000-9010".to_string(),
                "[::1]:3000".to_string(),
                "localhost:5432".to_string(),
            ],
            &settings,
        )
        .unwrap();

        assert!(allowlist.is_allowed(&ExposeTarget::parse("127.0.0.1:8080").unwrap()));
        assert!(!allowlist.is_allowed(&ExposeTarget::parse("127.0.0.1:8081").unwrap()));
        assert!(allowlist.is_allowed(&ExposeTarget::parse("127.0.0.1:9000").unwrap()));
        assert!(allowlist.is_allowed(&ExposeTarget::parse("127.0.0.1:9005").unwrap()));
        assert!(allowlist.is_allowed(&ExposeTarget::parse("127.0.0.1:9010").unwrap()));
        assert!(!allowlist.is_allowed(&ExposeTarget::parse("127.0.0.1:9011").unwrap()));
        assert!(allowlist.is_allowed(&ExposeTarget::parse("[::1]:3000").unwrap()));
        assert!(allowlist.is_allowed(&ExposeTarget::parse("LOCALHOST:5432").unwrap()));
        assert!(!allowlist.is_allowed(&ExposeTarget::parse("10.0.0.1:8080").unwrap()));
        // IPv4-mapped IPv6 normalizes to IPv4 so rule matches consistently.
        assert!(allowlist.is_allowed(&ExposeTarget::parse("[::ffff:127.0.0.1]:8080").unwrap()));
    }

    #[test]
    fn rejects_invalid_rules_and_wildcards() {
        let settings = McpSettings::default();
        for bad in [
            "*:8080",
            "127.0.0.1:0",
            "127.0.0.1:9000-8000",
            "::1:8080",
            "127.0.0.1",
            "",
        ] {
            assert!(
                ExposeAllowlist::from_raw_rules(&[bad.to_string()], &settings).is_err(),
                "expected '{bad}' to fail"
            );
        }
    }

    #[test]
    fn forward_bind_enforces_loopback_unless_explicitly_enabled() {
        let strict = McpSettings::default();
        assert_eq!(
            validate_forward_bind(None, &strict).unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        );
        assert_eq!(
            validate_forward_bind(Some("127.0.0.1:12345"), &strict).unwrap(),
            "127.0.0.1:12345".parse().unwrap()
        );
        assert_eq!(
            validate_forward_bind(Some("localhost:12345"), &strict).unwrap(),
            "127.0.0.1:12345".parse().unwrap()
        );
        assert!(validate_forward_bind(Some("[::1]:12345"), &strict).is_ok());
        assert!(validate_forward_bind(Some("0.0.0.0:12345"), &strict).is_err());
        assert!(validate_forward_bind(Some("[::]:12345"), &strict).is_err());
        assert!(validate_forward_bind(Some("192.168.1.5:12345"), &strict).is_err());

        let permissive = McpSettings::default().with_allow_non_loopback_bind(true);
        assert!(validate_forward_bind(Some("0.0.0.0:12345"), &permissive).is_ok());
    }
}
