//! Per-interface Linux split-DNS management via `systemd-resolved` (`resolvectl`).
//!
//! Mirrors macOS `NEDNSSettings` (`matchDomains = ["mesh"]`) by installing a routing-only
//! domain (`~mesh`) scoped strictly to the TUN interface so non-`.mesh` DNS traffic never
//! enters the tunnel. Falls back non-destructively when `systemd-resolved` is not running
//! (never overwrites `/etc/resolv.conf`).

use std::net::IpAddr;

use log::debug;
#[cfg(not(target_os = "freebsd"))]
use log::warn;
#[cfg(not(target_os = "freebsd"))]
use tokio::process::Command;

use crate::route_plan::LinuxDnsSpec;
use crate::settings::LinuxVpnSettings;

/// Outcome of applying or reverting per-interface split DNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsApplyOutcome {
    Applied,
    Reverted,
    Unavailable(String),
}

/// Pure argument builder for `resolvectl dns <iface> <server>...`.
pub fn build_resolvectl_dns_args(iface: &str, servers: &[IpAddr]) -> Vec<String> {
    let mut args = Vec::with_capacity(2 + servers.len());
    args.push("dns".to_string());
    args.push(iface.to_string());
    for ip in servers {
        args.push(ip.to_string());
    }
    args
}

/// Pure argument builder for `resolvectl domain <iface> ~<domain>` (routing-only).
pub fn build_resolvectl_domain_args(iface: &str, domain: &str) -> Vec<String> {
    let clean = domain.trim().trim_start_matches('~').trim_matches('.');
    vec!["domain".to_string(), iface.to_string(), format!("~{clean}")]
}

/// Pure argument builder for `resolvectl revert <iface>`.
pub fn build_resolvectl_revert_args(iface: &str) -> Vec<String> {
    vec!["revert".to_string(), iface.to_string()]
}

#[cfg(not(target_os = "freebsd"))]
async fn run_resolvectl(args: &[String], settings: &LinuxVpnSettings) -> Result<(), String> {
    let timeout = settings.timers().resolvectl_timeout();
    let mut cmd = Command::new("resolvectl");
    cmd.args(args);
    cmd.kill_on_drop(true);
    let output = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| format!("resolvectl timed out after {}s", timeout.as_secs()))?
        .map_err(|err| format!("failed to spawn resolvectl: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            format!("resolvectl exited with {}", output.status)
        } else {
            stderr
        })
    }
}

/// Applies or reverts per-interface split DNS for `iface`.
pub async fn apply_split_dns(
    iface: &str,
    spec: Option<&LinuxDnsSpec>,
    settings: &LinuxVpnSettings,
) -> DnsApplyOutcome {
    #[cfg(target_os = "freebsd")]
    {
        let _ = (iface, spec, settings);
        debug!(
            "FreeBSD uses local_unbound/resolvconf; skipping resolvectl on {iface} (virtual *.mesh DNS active on TUN resolver IPs)"
        );
        return DnsApplyOutcome::Unavailable(
            "FreeBSD uses local_unbound/resolvconf; configure a forward-zone for .mesh".to_string(),
        );
    }

    #[cfg(not(target_os = "freebsd"))]
    {
        let Some(spec) = spec else {
            return revert_split_dns(iface, settings).await;
        };
        if spec.servers.is_empty() {
            return revert_split_dns(iface, settings).await;
        }

        let dns_args = build_resolvectl_dns_args(iface, &spec.servers);
        if let Err(err) = run_resolvectl(&dns_args, settings).await {
            warn!(
                "split DNS via systemd-resolved unavailable on {iface} ({err}); direct queries to {:?} still work",
                spec.servers
            );
            return DnsApplyOutcome::Unavailable(err);
        }

        let domain_args = build_resolvectl_domain_args(iface, &spec.domain);
        if let Err(err) = run_resolvectl(&domain_args, settings).await {
            warn!(
                "failed to set ~{} routing domain on {iface}: {err}",
                spec.domain
            );
            let _ = run_resolvectl(&build_resolvectl_revert_args(iface), settings).await;
            return DnsApplyOutcome::Unavailable(err);
        }

        debug!(
            "configured systemd-resolved split DNS on {iface}: servers={:?} domain=~{}",
            spec.servers, spec.domain
        );
        DnsApplyOutcome::Applied
    }
}

/// Reverts per-interface `systemd-resolved` settings on `iface`.
pub async fn revert_split_dns(iface: &str, settings: &LinuxVpnSettings) -> DnsApplyOutcome {
    #[cfg(target_os = "freebsd")]
    {
        let _ = (iface, settings);
        return DnsApplyOutcome::Unavailable("FreeBSD does not use resolvectl".to_string());
    }

    #[cfg(not(target_os = "freebsd"))]
    {
        let args = build_resolvectl_revert_args(iface);
        match run_resolvectl(&args, settings).await {
            Ok(()) => DnsApplyOutcome::Reverted,
            Err(err) => {
                debug!("resolvectl revert {iface} skipped: {err}");
                DnsApplyOutcome::Unavailable(err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn resolvectl_argument_builders_use_routing_only_tilde_domain() {
        let servers = vec![
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x53)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 53)),
        ];
        assert_eq!(
            build_resolvectl_dns_args("ncmesh0", &servers),
            vec!["dns", "ncmesh0", "fd00::53", "100.64.0.53"]
        );
        assert_eq!(
            build_resolvectl_domain_args("ncmesh0", "mesh"),
            vec!["domain", "ncmesh0", "~mesh"]
        );
        assert_eq!(
            build_resolvectl_domain_args("ncmesh1", "~corp.mesh."),
            vec!["domain", "ncmesh1", "~corp.mesh"]
        );
        assert_eq!(
            build_resolvectl_revert_args("ncmesh0"),
            vec!["revert", "ncmesh0"]
        );
    }
}
