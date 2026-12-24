//! Pure, cross-platform Linux tunnel route planner mirroring macOS `TunnelRouteBuilder.swift`.
//!
//! Converts `ncmesh_vpn_core::RouteSnapshot` into deterministic IPv6/IPv4 interface addresses,
//! overlay device routes, Exit Node `/1` split-default routes (`0.0.0.0/1` + `128.0.0.0/1`,
//! `::/1` + `8000::/1`), non-overlapping RFC 1918 LAN bypasses, `/32` & `/128` underlay host
//! loop-guard routes, and `systemd-resolved` `~mesh` split-DNS configuration.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ncmesh_vpn_core::{Ipv4Cidr, Ipv6Cidr, RouteSnapshot};

use crate::settings::LinuxVpnSettings;

/// Pure split-DNS specification for `systemd-resolved` (`resolvectl`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxDnsSpec {
    pub servers: Vec<IpAddr>,
    /// Routing-only domain without leading `~` (e.g. `"mesh"` -> `~mesh`).
    pub domain: String,
}

/// Deterministic kernel configuration plan for one Linux TUN interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxRoutePlan {
    pub mtu_bytes: u16,
    pub local_ipv6: Ipv6Addr,
    pub local_ipv6_prefix_len: u8,
    pub local_ipv4: Option<(Ipv4Addr, u8)>,
    pub overlay_v6_routes: Vec<Ipv6Cidr>,
    pub overlay_v4_routes: Vec<Ipv4Cidr>,
    pub exit_active: bool,
    pub exit_v6_routes: Vec<Ipv6Cidr>,
    pub exit_v4_routes: Vec<Ipv4Cidr>,
    /// Underlay `/128` host routes bypassed via the physical IPv6 default gateway.
    pub bypass_v6_routes: Vec<Ipv6Cidr>,
    /// Underlay `/32` host routes and non-overlapping RFC 1918 LAN CIDRs bypassed via
    /// the physical IPv4 default gateway.
    pub bypass_v4_routes: Vec<Ipv4Cidr>,
    pub dns: Option<LinuxDnsSpec>,
}

/// Minimal diff between an old and new [`LinuxRoutePlan`] for flicker-free route updates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteDelta {
    pub v6_dev_add: Vec<(Ipv6Cidr, u32)>,
    pub v6_dev_del: Vec<(Ipv6Cidr, u32)>,
    pub v4_dev_add: Vec<(Ipv4Cidr, u32)>,
    pub v4_dev_del: Vec<(Ipv4Cidr, u32)>,
    pub v6_bypass_add: Vec<Ipv6Cidr>,
    pub v6_bypass_del: Vec<Ipv6Cidr>,
    pub v4_bypass_add: Vec<Ipv4Cidr>,
    pub v4_bypass_del: Vec<Ipv4Cidr>,
}

impl RouteDelta {
    /// Computes minimal route additions and removals between `old` and `new`.
    pub fn diff(
        old: Option<&LinuxRoutePlan>,
        new: &LinuxRoutePlan,
        settings: &LinuxVpnSettings,
    ) -> Self {
        let overlay_metric = settings.tunnel().overlay_route_metric();
        let exit_metric = settings.tunnel().exit_route_metric();

        let collect_v6_dev = |p: &LinuxRoutePlan| -> BTreeSet<(Ipv6Cidr, u32)> {
            let mut s = BTreeSet::new();
            for &r in &p.overlay_v6_routes {
                s.insert((r, overlay_metric));
            }
            for &r in &p.exit_v6_routes {
                s.insert((r, exit_metric));
            }
            s
        };
        let collect_v4_dev = |p: &LinuxRoutePlan| -> BTreeSet<(Ipv4Cidr, u32)> {
            let mut s = BTreeSet::new();
            for &r in &p.overlay_v4_routes {
                s.insert((r, overlay_metric));
            }
            for &r in &p.exit_v4_routes {
                s.insert((r, exit_metric));
            }
            s
        };

        let old_v6_dev = old.map(collect_v6_dev).unwrap_or_default();
        let new_v6_dev = collect_v6_dev(new);

        let old_v4_dev = old.map(collect_v4_dev).unwrap_or_default();
        let new_v4_dev = collect_v4_dev(new);

        let old_v6_bypass: BTreeSet<Ipv6Cidr> = old
            .map(|p| p.bypass_v6_routes.iter().copied().collect())
            .unwrap_or_default();
        let new_v6_bypass: BTreeSet<Ipv6Cidr> = new.bypass_v6_routes.iter().copied().collect();

        let old_v4_bypass: BTreeSet<Ipv4Cidr> = old
            .map(|p| p.bypass_v4_routes.iter().copied().collect())
            .unwrap_or_default();
        let new_v4_bypass: BTreeSet<Ipv4Cidr> = new.bypass_v4_routes.iter().copied().collect();

        Self {
            v6_dev_add: new_v6_dev.difference(&old_v6_dev).copied().collect(),
            v6_dev_del: old_v6_dev.difference(&new_v6_dev).copied().collect(),
            v4_dev_add: new_v4_dev.difference(&old_v4_dev).copied().collect(),
            v4_dev_del: old_v4_dev.difference(&new_v4_dev).copied().collect(),
            v6_bypass_add: new_v6_bypass.difference(&old_v6_bypass).copied().collect(),
            v6_bypass_del: old_v6_bypass.difference(&new_v6_bypass).copied().collect(),
            v4_bypass_add: new_v4_bypass.difference(&old_v4_bypass).copied().collect(),
            v4_bypass_del: old_v4_bypass.difference(&new_v4_bypass).copied().collect(),
        }
    }
}

/// Validates a Linux network interface name (`1..=15` safe ASCII chars, no `/`, whitespace, or NUL).
pub fn validate_interface_name(name: &str, settings: &LinuxVpnSettings) -> Result<(), String> {
    let max_len = settings.tunnel().max_interface_name_len();
    if name.is_empty() {
        return Err("interface name must not be empty".to_string());
    }
    if name.len() > max_len {
        return Err(format!(
            "interface name '{name}' exceeds Linux IFNAMSIZ limit of {max_len} bytes"
        ));
    }
    if name == "." || name == ".." {
        return Err(format!("invalid interface name '{name}'"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "interface name '{name}' contains unsupported characters"
        ));
    }
    Ok(())
}

/// Validates a split-DNS domain label (e.g. `"mesh"` or `"corp.mesh"`).
pub fn sanitize_dns_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_start_matches('~').trim_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("split-DNS domain must be 1..=253 characters".to_string());
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("invalid split-DNS domain '{raw}'"));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Builds a deterministic [`LinuxRoutePlan`] from a [`RouteSnapshot`].
///
/// Mirrors macOS `TunnelRouteBuilder.buildPlan`:
/// - Always configures the active IPv6 overlay `/128` host address and `/16` device route.
/// - Configures IPv4 overlay address (`/32`) + overlay CIDR route when `cgnat_ipv4_enabled`
///   and a conflict-free IPv4 prefix was selected.
/// - When Exit Node is active:
///   - Adds `/1` split-default routes (`::/1` + `8000::/1` and `0.0.0.0/1` + `128.0.0.0/1`)
///     so the host's existing physical default route stays intact for underlay traffic.
///   - Assigns RFC 5737 fallback `192.0.2.2/32` if IPv4 overlay is unavailable/disabled.
///   - Adds `/32` & `/128` underlay bypass host routes for every resolved relay and direct
///     peer IP, plus non-overlapping RFC 1918 LAN CIDRs (omitting any RFC 1918 range that
///     overlaps a shifted IPv4 overlay prefix).
/// - Configures per-interface split DNS (`~<domain>`) when `split_dns_enabled` is true.
pub fn build_route_plan(
    snapshot: &RouteSnapshot,
    dns_domain_override: Option<&str>,
    settings: &LinuxVpnSettings,
) -> LinuxRoutePlan {
    let tun = settings.tunnel();
    let exit_active = snapshot
        .exit_node_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    let ipv4_overlay_active = snapshot.cgnat_ipv4_enabled && snapshot.cgnat_ipv4_prefix.is_some();

    let (bypass_v4_hosts, bypass_v6_hosts) = if exit_active {
        partition_canonical_underlay_ips(
            &snapshot.underlay_excluded_ips,
            Some(snapshot.overlay_ipv6_prefix),
            if ipv4_overlay_active {
                snapshot.cgnat_ipv4_prefix
            } else {
                None
            },
        )
    } else {
        (Vec::new(), Vec::new())
    };

    let overlay_v6_routes = vec![snapshot.overlay_ipv6_prefix];
    let mut exit_v6_routes = Vec::new();
    let mut bypass_v6_routes = Vec::new();
    if exit_active {
        if let Some(low) = Ipv6Cidr::new(Ipv6Addr::UNSPECIFIED, 1) {
            exit_v6_routes.push(low);
        }
        if let Some(high) = Ipv6Cidr::new(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1) {
            exit_v6_routes.push(high);
        }
        for ip6 in bypass_v6_hosts {
            if let Some(host) = Ipv6Cidr::new(ip6, 128) {
                bypass_v6_routes.push(host);
            }
        }
    }

    let local_ipv4 = if ipv4_overlay_active {
        Some((snapshot.local_cgnat_ipv4, 32))
    } else if exit_active {
        Some((tun.fallback_exit_ipv4(), 32))
    } else {
        None
    };

    let mut overlay_v4_routes = Vec::new();
    let mut exit_v4_routes = Vec::new();
    let mut bypass_v4_routes = Vec::new();
    if ipv4_overlay_active && let Some(v4_cidr) = snapshot.cgnat_ipv4_prefix {
        overlay_v4_routes.push(v4_cidr);
    }
    if exit_active {
        if let Some(low) = Ipv4Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 1) {
            exit_v4_routes.push(low);
        }
        if let Some(high) = Ipv4Cidr::new(Ipv4Addr::new(128, 0, 0, 0), 1) {
            exit_v4_routes.push(high);
        }
        let active_v4 = if ipv4_overlay_active {
            snapshot.cgnat_ipv4_prefix
        } else {
            None
        };
        for raw_rfc1918 in tun.excluded_rfc1918_ipv4_cidrs() {
            let Some(rfc) = Ipv4Cidr::parse_cidr(raw_rfc1918) else {
                continue;
            };
            if active_v4.is_some_and(|ov| ov.overlaps(rfc)) {
                continue;
            }
            bypass_v4_routes.push(rfc);
        }
        for ip4 in bypass_v4_hosts {
            if let Some(host) = Ipv4Cidr::new(ip4, 32) {
                bypass_v4_routes.push(host);
            }
        }
    }

    let dns = if snapshot.split_dns_enabled {
        let mut servers = vec![IpAddr::V6(snapshot.dns_server_ipv6)];
        if ipv4_overlay_active && let Some(v4_dns) = snapshot.dns_server_ipv4 {
            servers.push(IpAddr::V4(v4_dns));
        }
        let domain = dns_domain_override
            .and_then(|d| sanitize_dns_domain(d).ok())
            .unwrap_or_else(|| tun.default_split_dns_domain().to_string());
        Some(LinuxDnsSpec { servers, domain })
    } else {
        None
    };

    LinuxRoutePlan {
        mtu_bytes: snapshot.mtu,
        local_ipv6: snapshot.local_overlay_ipv6,
        local_ipv6_prefix_len: 128,
        local_ipv4,
        overlay_v6_routes,
        overlay_v4_routes,
        exit_active,
        exit_v6_routes,
        exit_v4_routes,
        bypass_v6_routes,
        bypass_v4_routes,
        dns,
    }
}

/// Canonicalizes, filters, deduplicates, and sorts underlay IP literals into `(ipv4, ipv6)`.
///
/// Strips IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4 and excludes unspecified, loopback,
/// link-local, multicast/reserved, canonical overlays (`fd00::/16`, `100.64.0.0/10`), and
/// any active dynamic overlay prefixes.
pub fn partition_canonical_underlay_ips(
    raw_ips: &[String],
    active_overlay_v6: Option<Ipv6Cidr>,
    active_overlay_v4: Option<Ipv4Cidr>,
) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut v4_set = BTreeSet::new();
    let mut v6_set = BTreeSet::new();

    for raw in raw_ips {
        let mut s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if let Some(stripped) = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            s = stripped;
        }
        if let Some((head, _)) = s.split_once('%') {
            s = head;
        }
        let Ok(ip) = s.parse::<IpAddr>() else {
            continue;
        };
        match ip {
            IpAddr::V4(v4) => {
                if is_routable_underlay_v4(v4, active_overlay_v4) {
                    v4_set.insert(v4);
                }
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    if is_routable_underlay_v4(mapped, active_overlay_v4) {
                        v4_set.insert(mapped);
                    }
                } else if is_routable_underlay_v6(v6, active_overlay_v6) {
                    v6_set.insert(v6);
                }
            }
        }
    }

    (v4_set.into_iter().collect(), v6_set.into_iter().collect())
}

fn is_routable_underlay_v4(ip: Ipv4Addr, active_overlay_v4: Option<Ipv4Cidr>) -> bool {
    let [o0, o1, _, _] = ip.octets();
    if o0 == 0 || o0 == 127 || o0 >= 224 {
        return false;
    }
    if o0 == 169 && o1 == 254 {
        return false;
    }
    if o0 == 100 && (64..=127).contains(&o1) {
        return false;
    }
    if active_overlay_v4.is_some_and(|ov| ov.contains(ip)) {
        return false;
    }
    true
}

fn is_routable_underlay_v6(ip: Ipv6Addr, active_overlay_v6: Option<Ipv6Cidr>) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    let o = ip.octets();
    // Link-local fe80::/10
    if o[0] == 0xfe && (o[1] & 0xc0) == 0x80 {
        return false;
    }
    // Canonical mesh overlay fd00::/16
    if o[0] == 0xfd && o[1] == 0x00 {
        return false;
    }
    if active_overlay_v6.is_some_and(|ov| ov.contains(ip)) {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot() -> RouteSnapshot {
        RouteSnapshot {
            running: true,
            mtu: 1280,
            local_overlay_ipv6: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            local_cgnat_ipv4: Ipv4Addr::new(100, 64, 0, 2),
            overlay_ipv6_prefix: Ipv6Cidr::parse_cidr("fd00::/16").unwrap(),
            cgnat_ipv4_prefix: Some(Ipv4Cidr::parse_cidr("100.64.0.0/10").unwrap()),
            dns_server_ipv6: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x53),
            dns_server_ipv4: Some(Ipv4Addr::new(100, 64, 0, 53)),
            split_dns_enabled: true,
            cgnat_ipv4_enabled: true,
            exit_server: false,
            exit_node_id: None,
            underlay_excluded_ips: Vec::new(),
            probe_source_summary: "getifaddrs + netlink(RTM_GETROUTE)".to_string(),
            detected_conflicts: Vec::new(),
        }
    }

    #[test]
    fn mesh_only_plan_sets_overlay_routes_and_split_dns() {
        let settings = LinuxVpnSettings::default();
        let snap = sample_snapshot();
        let plan = build_route_plan(&snap, None, &settings);

        assert_eq!(plan.mtu_bytes, 1280);
        assert!(!plan.exit_active);
        assert_eq!(plan.local_ipv6_prefix_len, 128);
        assert_eq!(plan.local_ipv4, Some((Ipv4Addr::new(100, 64, 0, 2), 32)));
        assert_eq!(
            plan.overlay_v6_routes,
            vec![Ipv6Cidr::parse_cidr("fd00::/16").unwrap()]
        );
        assert_eq!(
            plan.overlay_v4_routes,
            vec![Ipv4Cidr::parse_cidr("100.64.0.0/10").unwrap()]
        );
        assert!(plan.exit_v6_routes.is_empty());
        assert!(plan.exit_v4_routes.is_empty());
        assert!(plan.bypass_v4_routes.is_empty());
        assert!(plan.bypass_v6_routes.is_empty());
        let dns = plan.dns.expect("expected split dns");
        assert_eq!(dns.domain, "mesh");
        assert_eq!(
            dns.servers,
            vec![
                IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x53)),
                IpAddr::V4(Ipv4Addr::new(100, 64, 0, 53)),
            ]
        );
    }

    #[test]
    fn exit_node_omits_overlapping_rfc1918_on_shifted_ipv4_and_filters_underlay() {
        let settings = LinuxVpnSettings::default();
        let mut snap = sample_snapshot();
        snap.cgnat_ipv4_prefix = Some(Ipv4Cidr::parse_cidr("172.31.0.0/16").unwrap());
        snap.local_cgnat_ipv4 = Ipv4Addr::new(172, 31, 0, 2);
        snap.dns_server_ipv4 = Some(Ipv4Addr::new(172, 31, 0, 53));
        snap.overlay_ipv6_prefix = Ipv6Cidr::parse_cidr("fd6e::/16").unwrap();
        snap.local_overlay_ipv6 = Ipv6Addr::new(0xfd6e, 0, 0, 0, 0, 0, 0, 1);
        snap.dns_server_ipv6 = Ipv6Addr::new(0xfd6e, 0, 0, 0, 0, 0, 0, 0x53);
        snap.exit_node_id = Some("deadbeef".to_string());
        snap.underlay_excluded_ips = vec![
            "::ffff:203.0.113.10".to_string(),
            "127.0.0.1".to_string(),
            "100.64.1.2".to_string(),
            "172.31.5.5".to_string(),
            "fd00::42".to_string(),
            "fd6e::42".to_string(),
            "[2001:db8::9%eth0]".to_string(),
            "fe80::1".to_string(),
        ];

        let plan = build_route_plan(&snap, None, &settings);
        assert!(plan.exit_active);
        assert_eq!(plan.exit_v4_routes.len(), 2);
        assert_eq!(plan.exit_v6_routes.len(), 2);
        // 172.16.0.0/12 overlaps shifted 172.31.0.0/16 and MUST be omitted; 10/8 & 192.168/16 stay.
        assert!(
            plan.bypass_v4_routes
                .contains(&Ipv4Cidr::parse_cidr("10.0.0.0/8").unwrap())
        );
        assert!(
            plan.bypass_v4_routes
                .contains(&Ipv4Cidr::parse_cidr("192.168.0.0/16").unwrap())
        );
        assert!(
            !plan
                .bypass_v4_routes
                .contains(&Ipv4Cidr::parse_cidr("172.16.0.0/12").unwrap())
        );
        // Mapped ::ffff:203.0.113.10 becomes 203.0.113.10/32; loopback/overlay IPs are dropped.
        assert!(
            plan.bypass_v4_routes
                .contains(&Ipv4Cidr::parse_cidr("203.0.113.10/32").unwrap())
        );
        assert_eq!(
            plan.bypass_v6_routes,
            vec![Ipv6Cidr::parse_cidr("2001:db8::9/128").unwrap()]
        );
    }

    #[test]
    fn exit_node_without_ipv4_overlay_uses_rfc5737_fallback_and_v6_only_dns() {
        let settings = LinuxVpnSettings::default();
        let mut snap = sample_snapshot();
        snap.cgnat_ipv4_prefix = None;
        snap.dns_server_ipv4 = None;
        snap.exit_node_id = Some("exit1".to_string());

        let plan = build_route_plan(&snap, None, &settings);
        assert_eq!(plan.local_ipv4, Some((Ipv4Addr::new(192, 0, 2, 2), 32)));
        assert!(plan.overlay_v4_routes.is_empty());
        assert_eq!(plan.exit_v4_routes.len(), 2);
        let dns = plan.dns.expect("expected ipv6-only split dns");
        assert_eq!(
            dns.servers,
            vec![IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x53))]
        );
    }

    #[test]
    fn route_delta_computes_minimal_add_and_delete_sets() {
        let settings = LinuxVpnSettings::default();
        let snap1 = sample_snapshot();
        let plan1 = build_route_plan(&snap1, None, &settings);

        let mut snap2 = sample_snapshot();
        snap2.exit_node_id = Some("exit1".to_string());
        snap2.underlay_excluded_ips = vec!["198.51.100.7".to_string()];
        let plan2 = build_route_plan(&snap2, None, &settings);

        let delta = RouteDelta::diff(Some(&plan1), &plan2, &settings);
        assert!(delta.v6_dev_del.is_empty());
        assert!(delta.v4_dev_del.is_empty());
        assert_eq!(delta.v6_dev_add.len(), 2);
        assert_eq!(delta.v4_dev_add.len(), 2);
        assert!(
            delta
                .v4_bypass_add
                .contains(&Ipv4Cidr::parse_cidr("198.51.100.7/32").unwrap())
        );

        let back = RouteDelta::diff(Some(&plan2), &plan1, &settings);
        assert_eq!(back.v6_dev_del.len(), 2);
        assert_eq!(back.v4_dev_del.len(), 2);
        assert!(back.v4_bypass_add.is_empty());
        assert!(!back.v4_bypass_del.is_empty());
    }

    #[test]
    fn interface_name_and_dns_domain_validation() {
        let settings = LinuxVpnSettings::default();
        assert!(validate_interface_name("ncmesh0", &settings).is_ok());
        assert!(validate_interface_name("ncmesh-work_1", &settings).is_ok());
        assert!(validate_interface_name("", &settings).is_err());
        assert!(validate_interface_name("0123456789abcdef", &settings).is_err());
        assert!(validate_interface_name("ncmesh/0", &settings).is_err());
        assert!(validate_interface_name("..", &settings).is_err());

        assert_eq!(sanitize_dns_domain("~mesh.").unwrap(), "mesh");
        assert_eq!(sanitize_dns_domain("Corp.Mesh").unwrap(), "corp.mesh");
        assert!(sanitize_dns_domain("").is_err());
        assert!(sanitize_dns_domain("-bad").is_err());
    }
}
