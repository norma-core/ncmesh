//! Server-side Exit Node OS packet forwarding & NAT/masquerade (`--exit-server`).
//!
//! Provides pure, unit-tested rule/command builders and platform executors:
//! - **Linux**: Saves/enables `/proc/sys/net/ipv4/ip_forward` and
//!   `/proc/sys/net/ipv6/conf/all/forwarding`, applies an isolated `nftables` table
//!   (`table inet ncmesh_exit`) with `forward` isolation + `postrouting` masquerade
//!   scoped strictly to `<tun>` ↔ `<wan_iface>`, and cleanly deletes the table &
//!   restores prior sysctls on shutdown.
//! - **FreeBSD**: Saves/enables `net.inet.ip.forwarding` and `net.inet6.ip6.forwarding`
//!   via `/sbin/sysctl`, loads a scoped `pf` anchor (`ncmesh_exit`) via
//!   `/sbin/pfctl -a ncmesh_exit -f -`, and cleanly flushes the anchor & restores
//!   prior sysctls on shutdown.

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::Path;

use ncmesh_vpn_core::{Ipv4Cidr, Ipv6Cidr};

use crate::route_plan::validate_interface_name;
use crate::settings::LinuxVpnSettings;

/// Scoped specification for server-side Exit Node OS forwarding & NAT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitNatSpec {
    pub tun_iface: String,
    pub wan_iface: String,
    pub overlay_v6_cidr: Ipv6Cidr,
    pub overlay_v4_cidr: Option<Ipv4Cidr>,
}

impl ExitNatSpec {
    pub fn validate(&self, settings: &LinuxVpnSettings) -> Result<(), String> {
        validate_interface_name(&self.tun_iface, settings)?;
        validate_interface_name(&self.wan_iface, settings)?;
        if self.tun_iface == self.wan_iface {
            return Err(format!(
                "exit-server WAN interface '{}' must differ from TUN interface '{}'",
                self.wan_iface, self.tun_iface
            ));
        }
        Ok(())
    }
}

fn validate_firewall_ident(name: &str, label: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(format!("invalid {label} identifier '{name}'"));
    }
    Ok(())
}

/// Pure builder generating an isolated, atomic Linux `nftables` ruleset (`table inet ncmesh_exit`).
///
/// Enforces:
/// - Atomic replacement (`table inet <name>` + `delete table inet <name>` + definition).
/// - Drops lateral peer-to-peer forwarding (`iifname "<tun>" oifname "<tun>" drop`).
/// - Drops any forwarded traffic from `<tun>` destined for loopback, link-local, multicast,
///   canonical overlay (`100.64.0.0/10`, `fd00::/16`), or active shifted overlay prefixes.
/// - Allows forwarding strictly between `<tun>` and `<wan_iface>` (`ct state established,related`
///   for return traffic) and drops any other forwarding entering or leaving `<tun>`.
/// - Masquerades outbound egress in `postrouting` (`iifname "<tun>" oifname "<wan>" masquerade`).
pub fn build_linux_nft_ruleset(
    spec: &ExitNatSpec,
    settings: &LinuxVpnSettings,
) -> Result<String, String> {
    spec.validate(settings)?;
    let table = settings.exit_server().nft_table_name();
    validate_firewall_ident(table, "nftables table")?;

    let mut blocked_v4 = vec![
        "127.0.0.0/8".to_string(),
        "169.254.0.0/16".to_string(),
        "224.0.0.0/4".to_string(),
        "100.64.0.0/10".to_string(),
    ];
    if let Some(v4) = spec.overlay_v4_cidr {
        let s = v4.to_string();
        if !blocked_v4.contains(&s) {
            blocked_v4.push(s);
        }
    }

    let mut blocked_v6 = vec![
        "::1/128".to_string(),
        "fe80::/10".to_string(),
        "ff00::/8".to_string(),
        "fd00::/16".to_string(),
    ];
    let v6_str = spec.overlay_v6_cidr.to_string();
    if !blocked_v6.contains(&v6_str) {
        blocked_v6.push(v6_str);
    }

    let tun = &spec.tun_iface;
    let wan = &spec.wan_iface;
    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "table inet {table}");
    let _ = writeln!(out, "delete table inet {table}");
    let _ = writeln!(out, "table inet {table} {{");
    let _ = writeln!(out, "    chain forward {{");
    let _ = writeln!(
        out,
        "        type filter hook forward priority filter; policy accept;"
    );
    let _ = writeln!(out, "        iifname \"{tun}\" oifname \"{tun}\" drop");
    let _ = writeln!(
        out,
        "        iifname \"{tun}\" ip daddr {{ {} }} drop",
        blocked_v4.join(", ")
    );
    let _ = writeln!(
        out,
        "        iifname \"{tun}\" ip6 daddr {{ {} }} drop",
        blocked_v6.join(", ")
    );
    let _ = writeln!(out, "        iifname \"{tun}\" oifname \"{wan}\" accept");
    let _ = writeln!(
        out,
        "        iifname \"{wan}\" oifname \"{tun}\" ct state established,related accept"
    );
    let _ = writeln!(out, "        iifname \"{tun}\" drop");
    let _ = writeln!(out, "        oifname \"{tun}\" drop");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    chain postrouting {{");
    let _ = writeln!(
        out,
        "        type nat hook postrouting priority srcnat; policy accept;"
    );
    let _ = writeln!(
        out,
        "        iifname \"{tun}\" oifname \"{wan}\" masquerade"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    Ok(out)
}

/// Pure argument builder for applying a Linux `nftables` ruleset from stdin (`nft -f -`).
pub fn build_linux_nft_apply_args() -> Vec<String> {
    vec!["-f".to_string(), "-".to_string()]
}

/// Pure argument builder for deleting the isolated Linux `nftables` table on shutdown.
pub fn build_linux_nft_teardown_args(settings: &LinuxVpnSettings) -> Result<Vec<String>, String> {
    let table = settings.exit_server().nft_table_name();
    validate_firewall_ident(table, "nftables table")?;
    Ok(vec![
        "delete".to_string(),
        "table".to_string(),
        "inet".to_string(),
        table.to_string(),
    ])
}

/// Pure builder generating a scoped FreeBSD `pf` anchor ruleset (`ncmesh_exit`).
///
/// Translation (`nat`) rules precede filter (`block`/`pass`) rules per `pf.conf(5)`:
/// - `nat on <wan> from <tun>:network -> (<wan>)` plus explicit overlay CIDR NAT rules
///   (required because `/dev/tun` carries `/32` + `/128` host addresses with overlay
///   prefix device routes).
/// - Drops forwarded packets from `<tun>` targeting loopback, link-local, multicast,
///   canonical overlay, or active shifted overlay prefixes.
/// - Permits stateful egress from `<tun>` overlay prefixes out `<wan>`.
pub fn build_freebsd_pf_rules(
    spec: &ExitNatSpec,
    settings: &LinuxVpnSettings,
) -> Result<String, String> {
    spec.validate(settings)?;
    let anchor = settings.exit_server().pf_anchor_name();
    validate_firewall_ident(anchor, "pf anchor")?;

    let mut blocked_v4 = vec![
        "127.0.0.0/8".to_string(),
        "169.254.0.0/16".to_string(),
        "224.0.0.0/4".to_string(),
        "100.64.0.0/10".to_string(),
    ];
    if let Some(v4) = spec.overlay_v4_cidr {
        let s = v4.to_string();
        if !blocked_v4.contains(&s) {
            blocked_v4.push(s);
        }
    }

    let mut blocked_v6 = vec![
        "::1/128".to_string(),
        "fe80::/10".to_string(),
        "ff00::/8".to_string(),
        "fd00::/16".to_string(),
    ];
    let v6_str = spec.overlay_v6_cidr.to_string();
    if !blocked_v6.contains(&v6_str) {
        blocked_v6.push(v6_str);
    }

    let tun = &spec.tun_iface;
    let wan = &spec.wan_iface;
    let mut out = String::with_capacity(768);
    let _ = writeln!(out, "# ncmesh exit-server scoped pf anchor: {anchor}");
    let _ = writeln!(out, "nat on {wan} from {tun}:network -> ({wan})");
    if let Some(v4) = spec.overlay_v4_cidr {
        let _ = writeln!(out, "nat on {wan} inet from {v4} -> ({wan})");
    }
    let _ = writeln!(
        out,
        "nat on {wan} inet6 from {} -> ({wan})",
        spec.overlay_v6_cidr
    );
    let _ = writeln!(
        out,
        "block drop quick on {tun} inet from any to {{ {} }}",
        blocked_v4.join(", ")
    );
    let _ = writeln!(
        out,
        "block drop quick on {tun} inet6 from any to {{ {} }}",
        blocked_v6.join(", ")
    );
    if let Some(v4) = spec.overlay_v4_cidr {
        let _ = writeln!(
            out,
            "pass in quick on {tun} inet from {v4} to any keep state"
        );
    }
    let _ = writeln!(
        out,
        "pass in quick on {tun} inet6 from {} to any keep state",
        spec.overlay_v6_cidr
    );
    let _ = writeln!(out, "pass out quick on {wan} keep state");
    Ok(out)
}

/// Pure argument builder for loading the FreeBSD `pf` anchor from stdin.
pub fn build_freebsd_pfctl_load_args(settings: &LinuxVpnSettings) -> Result<Vec<String>, String> {
    let anchor = settings.exit_server().pf_anchor_name();
    validate_firewall_ident(anchor, "pf anchor")?;
    Ok(vec![
        "-a".to_string(),
        anchor.to_string(),
        "-f".to_string(),
        "-".to_string(),
    ])
}

/// Pure argument builder for flushing the FreeBSD `pf` anchor on shutdown.
pub fn build_freebsd_pfctl_flush_args(settings: &LinuxVpnSettings) -> Result<Vec<String>, String> {
    let anchor = settings.exit_server().pf_anchor_name();
    validate_firewall_ident(anchor, "pf anchor")?;
    Ok(vec![
        "-a".to_string(),
        anchor.to_string(),
        "-F".to_string(),
        "all".to_string(),
    ])
}

/// Pure argument builder for reading a FreeBSD sysctl value (`sysctl -n <mib>`).
pub fn build_freebsd_sysctl_read_args(mib: &str) -> Vec<String> {
    vec!["-n".to_string(), mib.to_string()]
}

/// Pure argument builder for setting a FreeBSD sysctl value (`sysctl <mib>=<val>`).
pub fn build_freebsd_sysctl_set_args(mib: &str, value: &str) -> Vec<String> {
    vec![format!("{mib}={value}")]
}

/// Reads a procfs sysctl file and enables forwarding (`"1"`) if not already enabled.
/// Returns `Ok(Some(previous_value))` when modified so shutdown can restore it cleanly,
/// or `Ok(None)` if it was already `"1"`.
pub fn enable_proc_sysctl_if_needed(path: &Path) -> io::Result<Option<String>> {
    let current = fs::read_to_string(path)?;
    let trimmed = current.trim().to_string();
    if trimmed == "1" {
        return Ok(None);
    }
    fs::write(path, b"1\n")?;
    Ok(Some(trimmed))
}

/// Restores a previously saved procfs sysctl value.
pub fn restore_proc_sysctl(path: &Path, prev: &str) -> io::Result<()> {
    fs::write(path, format!("{}\n", prev.trim()))
}

#[cfg(target_os = "linux")]
mod platform {
    use std::path::PathBuf;
    use std::process::Stdio;

    use log::{info, warn};
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    use super::{
        ExitNatSpec, build_linux_nft_apply_args, build_linux_nft_ruleset,
        build_linux_nft_teardown_args, enable_proc_sysctl_if_needed, restore_proc_sysctl,
    };
    use crate::settings::LinuxVpnSettings;

    /// Active Linux exit-server NAT + forwarding guard.
    ///
    /// Deletes `table inet ncmesh_exit` and restores any modified IP forwarding sysctls
    /// on [`Self::teardown`] or [`Drop`].
    pub struct ExitNatHandle {
        wan_iface: String,
        settings: LinuxVpnSettings,
        saved_sysctls: Vec<(PathBuf, String)>,
        nft_applied: bool,
        torn_down: bool,
    }

    impl ExitNatHandle {
        pub async fn activate(
            spec: &ExitNatSpec,
            settings: &LinuxVpnSettings,
        ) -> Result<Self, String> {
            let ruleset = build_linux_nft_ruleset(spec, settings)?;
            let mut handle = Self {
                wan_iface: spec.wan_iface.clone(),
                settings: settings.clone(),
                saved_sysctls: Vec::new(),
                nft_applied: false,
                torn_down: false,
            };

            let exit_cfg = settings.exit_server();
            if spec.overlay_v4_cidr.is_some() {
                let p = PathBuf::from(exit_cfg.linux_ipv4_forward_sysctl());
                match enable_proc_sysctl_if_needed(&p) {
                    Ok(Some(prev)) => handle.saved_sysctls.push((p, prev)),
                    Ok(None) => {}
                    Err(err) => {
                        handle.teardown().await;
                        return Err(format!(
                            "failed to enable IPv4 forwarding ({}): {err}",
                            p.display()
                        ));
                    }
                }
            }
            let v6_path = PathBuf::from(exit_cfg.linux_ipv6_forward_sysctl());
            match enable_proc_sysctl_if_needed(&v6_path) {
                Ok(Some(prev)) => handle.saved_sysctls.push((v6_path, prev)),
                Ok(None) => {}
                Err(err) => {
                    warn!(
                        "could not enable IPv6 forwarding ({}): {err}; IPv4 exit forwarding remains active",
                        v6_path.display()
                    );
                }
            }

            if let Err(err) = run_nft_stdin(
                exit_cfg.nft_bin(),
                &build_linux_nft_apply_args(),
                &ruleset,
                exit_cfg.command_timeout(),
            )
            .await
            {
                handle.teardown().await;
                return Err(err);
            }
            handle.nft_applied = true;

            info!(
                "Activated Linux exit-server NAT (table inet {}, tun={}, wan={})",
                exit_cfg.nft_table_name(),
                spec.tun_iface,
                spec.wan_iface
            );
            Ok(handle)
        }

        pub fn wan_iface(&self) -> &str {
            &self.wan_iface
        }

        pub async fn teardown(&mut self) {
            if self.torn_down {
                return;
            }
            self.torn_down = true;
            let exit_cfg = self.settings.exit_server();

            if self.nft_applied {
                if let Ok(args) = build_linux_nft_teardown_args(&self.settings) {
                    let _ =
                        run_nft_args(exit_cfg.nft_bin(), &args, exit_cfg.command_timeout()).await;
                }
                self.nft_applied = false;
            }

            for (path, prev) in self.saved_sysctls.drain(..).rev() {
                if let Err(err) = restore_proc_sysctl(&path, &prev) {
                    warn!("failed to restore sysctl '{}': {err}", path.display());
                }
            }
            info!(
                "Torn down Linux exit-server NAT (table inet {})",
                exit_cfg.nft_table_name()
            );
        }
    }

    impl Drop for ExitNatHandle {
        fn drop(&mut self) {
            if self.torn_down {
                return;
            }
            self.torn_down = true;
            let exit_cfg = self.settings.exit_server();
            if self.nft_applied
                && let Ok(args) = build_linux_nft_teardown_args(&self.settings)
            {
                let _ = std::process::Command::new(exit_cfg.nft_bin())
                    .args(&args)
                    .output();
            }
            for (path, prev) in self.saved_sysctls.drain(..).rev() {
                let _ = restore_proc_sysctl(&path, &prev);
            }
        }
    }

    async fn run_nft_stdin(
        bin: &str,
        args: &[String],
        stdin_payload: &str,
        timeout: std::time::Duration,
    ) -> Result<(), String> {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|err| format!("failed to spawn '{bin}': {err}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_payload.as_bytes())
                .await
                .map_err(|err| format!("failed to write nftables ruleset to '{bin}': {err}"))?;
            let _ = stdin.shutdown().await;
        }
        let output = tokio::time::timeout(timeout, child.wait_with_output())
            .await
            .map_err(|_| format!("'{bin}' timed out after {}s", timeout.as_secs()))?
            .map_err(|err| format!("failed awaiting '{bin}': {err}"))?;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(if stderr.is_empty() {
                format!("'{bin}' exited with {}", output.status)
            } else {
                format!("'{bin}' failed: {stderr}")
            })
        }
    }

    async fn run_nft_args(
        bin: &str,
        args: &[String],
        timeout: std::time::Duration,
    ) -> Result<(), String> {
        let mut cmd = Command::new(bin);
        cmd.args(args).kill_on_drop(true);
        let output = tokio::time::timeout(timeout, cmd.output())
            .await
            .map_err(|_| format!("'{bin}' timed out after {}s", timeout.as_secs()))?
            .map_err(|err| format!("failed to spawn '{bin}': {err}"))?;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(stderr)
        }
    }
}

#[cfg(target_os = "freebsd")]
mod platform {
    use std::process::Stdio;

    use log::{info, warn};
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    use super::{
        ExitNatSpec, build_freebsd_pf_rules, build_freebsd_pfctl_flush_args,
        build_freebsd_pfctl_load_args, build_freebsd_sysctl_read_args,
        build_freebsd_sysctl_set_args,
    };
    use crate::settings::LinuxVpnSettings;

    /// Active FreeBSD exit-server `pf` anchor + `sysctl` forwarding guard.
    pub struct ExitNatHandle {
        wan_iface: String,
        settings: LinuxVpnSettings,
        saved_sysctls: Vec<(String, String)>,
        pf_applied: bool,
        torn_down: bool,
    }

    impl ExitNatHandle {
        pub async fn activate(
            spec: &ExitNatSpec,
            settings: &LinuxVpnSettings,
        ) -> Result<Self, String> {
            let rules = build_freebsd_pf_rules(spec, settings)?;
            let load_args = build_freebsd_pfctl_load_args(settings)?;
            let mut handle = Self {
                wan_iface: spec.wan_iface.clone(),
                settings: settings.clone(),
                saved_sysctls: Vec::new(),
                pf_applied: false,
                torn_down: false,
            };

            let exit_cfg = settings.exit_server();
            let timeout = exit_cfg.command_timeout();

            if spec.overlay_v4_cidr.is_some() {
                let mib = exit_cfg.freebsd_ipv4_forward_sysctl();
                match enable_bsd_sysctl(exit_cfg.sysctl_bin(), mib, timeout).await {
                    Ok(Some(prev)) => handle.saved_sysctls.push((mib.to_string(), prev)),
                    Ok(None) => {}
                    Err(err) => {
                        handle.teardown().await;
                        return Err(format!("failed to enable FreeBSD {mib}: {err}"));
                    }
                }
            }
            let v6_mib = exit_cfg.freebsd_ipv6_forward_sysctl();
            match enable_bsd_sysctl(exit_cfg.sysctl_bin(), v6_mib, timeout).await {
                Ok(Some(prev)) => handle.saved_sysctls.push((v6_mib.to_string(), prev)),
                Ok(None) => {}
                Err(err) => {
                    warn!("could not enable FreeBSD {v6_mib}: {err}");
                }
            }

            if let Err(err) = run_cmd_stdin(exit_cfg.pfctl_bin(), &load_args, &rules, timeout).await
            {
                handle.teardown().await;
                return Err(err);
            }
            handle.pf_applied = true;

            info!(
                "Activated FreeBSD exit-server pf anchor '{}' (tun={}, wan={})",
                exit_cfg.pf_anchor_name(),
                spec.tun_iface,
                spec.wan_iface
            );
            Ok(handle)
        }

        pub fn wan_iface(&self) -> &str {
            &self.wan_iface
        }

        pub async fn teardown(&mut self) {
            if self.torn_down {
                return;
            }
            self.torn_down = true;
            let exit_cfg = self.settings.exit_server();
            let timeout = exit_cfg.command_timeout();

            if self.pf_applied {
                if let Ok(args) = build_freebsd_pfctl_flush_args(&self.settings) {
                    let _ = run_cmd_args(exit_cfg.pfctl_bin(), &args, timeout).await;
                }
                self.pf_applied = false;
            }
            for (mib, prev) in self.saved_sysctls.drain(..).rev() {
                let args = build_freebsd_sysctl_set_args(&mib, &prev);
                let _ = run_cmd_args(exit_cfg.sysctl_bin(), &args, timeout).await;
            }
            info!(
                "Flushed FreeBSD exit-server pf anchor '{}'",
                exit_cfg.pf_anchor_name()
            );
        }
    }

    impl Drop for ExitNatHandle {
        fn drop(&mut self) {
            if self.torn_down {
                return;
            }
            self.torn_down = true;
            let exit_cfg = self.settings.exit_server();
            if self.pf_applied
                && let Ok(args) = build_freebsd_pfctl_flush_args(&self.settings)
            {
                let _ = std::process::Command::new(exit_cfg.pfctl_bin())
                    .args(&args)
                    .output();
            }
            for (mib, prev) in self.saved_sysctls.drain(..).rev() {
                let args = build_freebsd_sysctl_set_args(&mib, &prev);
                let _ = std::process::Command::new(exit_cfg.sysctl_bin())
                    .args(&args)
                    .output();
            }
        }
    }

    async fn enable_bsd_sysctl(
        bin: &str,
        mib: &str,
        timeout: std::time::Duration,
    ) -> Result<Option<String>, String> {
        let current = run_cmd_args(bin, &build_freebsd_sysctl_read_args(mib), timeout).await?;
        let trimmed = current.trim().to_string();
        if trimmed == "1" {
            return Ok(None);
        }
        run_cmd_args(bin, &build_freebsd_sysctl_set_args(mib, "1"), timeout).await?;
        Ok(Some(trimmed))
    }

    async fn run_cmd_stdin(
        bin: &str,
        args: &[String],
        stdin_payload: &str,
        timeout: std::time::Duration,
    ) -> Result<(), String> {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|err| format!("failed to spawn '{bin}': {err}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_payload.as_bytes())
                .await
                .map_err(|err| format!("failed writing stdin to '{bin}': {err}"))?;
            let _ = stdin.shutdown().await;
        }
        let output = tokio::time::timeout(timeout, child.wait_with_output())
            .await
            .map_err(|_| format!("'{bin}' timed out after {}s", timeout.as_secs()))?
            .map_err(|err| format!("failed awaiting '{bin}': {err}"))?;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(if stderr.is_empty() {
                format!("'{bin}' exited with {}", output.status)
            } else {
                format!("'{bin}' failed: {stderr}")
            })
        }
    }

    async fn run_cmd_args(
        bin: &str,
        args: &[String],
        timeout: std::time::Duration,
    ) -> Result<String, String> {
        let mut cmd = Command::new(bin);
        cmd.args(args).kill_on_drop(true);
        let output = tokio::time::timeout(timeout, cmd.output())
            .await
            .map_err(|_| format!("'{bin}' timed out after {}s", timeout.as_secs()))?
            .map_err(|err| format!("failed to spawn '{bin}': {err}"))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(if stderr.is_empty() {
                format!("'{bin}' exited with {}", output.status)
            } else {
                format!("'{bin}' failed: {stderr}")
            })
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
mod platform {
    use super::ExitNatSpec;
    use crate::settings::LinuxVpnSettings;

    pub struct ExitNatHandle {
        wan_iface: String,
    }

    impl ExitNatHandle {
        pub async fn activate(
            spec: &ExitNatSpec,
            settings: &LinuxVpnSettings,
        ) -> Result<Self, String> {
            spec.validate(settings)?;
            Err(
                "exit-server OS NAT/masquerade requires Linux (nftables) or FreeBSD (pf)"
                    .to_string(),
            )
        }

        pub fn wan_iface(&self) -> &str {
            &self.wan_iface
        }

        pub async fn teardown(&mut self) {}
    }
}

pub use platform::ExitNatHandle;

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_spec(shifted: bool) -> ExitNatSpec {
        if shifted {
            ExitNatSpec {
                tun_iface: "ncmesh1".to_string(),
                wan_iface: "ens3".to_string(),
                overlay_v6_cidr: Ipv6Cidr::parse_cidr("fd6e::/16").unwrap(),
                overlay_v4_cidr: Some(Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap()),
            }
        } else {
            ExitNatSpec {
                tun_iface: "ncmesh0".to_string(),
                wan_iface: "eth0".to_string(),
                overlay_v6_cidr: Ipv6Cidr::parse_cidr("fd00::/16").unwrap(),
                overlay_v4_cidr: Some(Ipv4Cidr::parse_cidr("100.64.0.0/10").unwrap()),
            }
        }
    }

    #[test]
    fn builds_scoped_linux_nftables_ruleset_and_teardown_args() {
        let settings = LinuxVpnSettings::default();
        let rules = build_linux_nft_ruleset(&sample_spec(false), &settings).expect("nft rules");

        assert!(rules.starts_with("table inet ncmesh_exit\ndelete table inet ncmesh_exit\n"));
        assert!(rules.contains(r#"iifname "ncmesh0" oifname "ncmesh0" drop"#));
        assert!(rules.contains("127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 100.64.0.0/10"));
        assert!(rules.contains("::1/128, fe80::/10, ff00::/8, fd00::/16"));
        assert!(rules.contains(r#"iifname "ncmesh0" oifname "eth0" accept"#));
        assert!(
            rules.contains(
                r#"iifname "eth0" oifname "ncmesh0" ct state established,related accept"#
            )
        );
        assert!(rules.contains(r#"iifname "ncmesh0" oifname "eth0" masquerade"#));
        assert_eq!(build_linux_nft_apply_args(), vec!["-f", "-"]);
        assert_eq!(
            build_linux_nft_teardown_args(&settings).unwrap(),
            vec!["delete", "table", "inet", "ncmesh_exit"]
        );

        // Shifted prefixes are ALSO added to the blocked forward sets.
        let shifted_rules =
            build_linux_nft_ruleset(&sample_spec(true), &settings).expect("shifted nft rules");
        assert!(shifted_rules.contains("198.18.0.0/15"));
        assert!(shifted_rules.contains("fd6e::/16"));
    }

    #[test]
    fn builds_scoped_freebsd_pf_anchor_rules_and_commands() {
        let settings = LinuxVpnSettings::default();
        let rules = build_freebsd_pf_rules(&sample_spec(false), &settings).expect("pf rules");

        assert!(rules.contains("nat on eth0 from ncmesh0:network -> (eth0)"));
        assert!(rules.contains("nat on eth0 inet from 100.64.0.0/10 -> (eth0)"));
        assert!(rules.contains("nat on eth0 inet6 from fd00::/16 -> (eth0)"));
        assert!(rules.contains("block drop quick on ncmesh0 inet from any to { 127.0.0.0/8"));
        assert!(rules.contains("block drop quick on ncmesh0 inet6 from any to { ::1/128"));
        assert!(
            rules.contains("pass in quick on ncmesh0 inet from 100.64.0.0/10 to any keep state")
        );
        assert!(rules.contains("pass in quick on ncmesh0 inet6 from fd00::/16 to any keep state"));
        assert!(rules.contains("pass out quick on eth0 keep state"));

        // NAT rules must precede filter rules per pf.conf(5).
        let nat_pos = rules.find("nat on eth0").unwrap();
        let block_pos = rules.find("block drop quick").unwrap();
        assert!(nat_pos < block_pos);

        assert_eq!(
            build_freebsd_pfctl_load_args(&settings).unwrap(),
            vec!["-a", "ncmesh_exit", "-f", "-"]
        );
        assert_eq!(
            build_freebsd_pfctl_flush_args(&settings).unwrap(),
            vec!["-a", "ncmesh_exit", "-F", "all"]
        );
        assert_eq!(
            build_freebsd_sysctl_read_args(settings.exit_server().freebsd_ipv4_forward_sysctl()),
            vec!["-n", "net.inet.ip.forwarding"]
        );
        assert_eq!(
            build_freebsd_sysctl_set_args(
                settings.exit_server().freebsd_ipv6_forward_sysctl(),
                "1"
            ),
            vec!["net.inet6.ip6.forwarding=1"]
        );

        // IPv6-only mode omits inet NAT/pass rules cleanly.
        let mut v6_only = sample_spec(false);
        v6_only.overlay_v4_cidr = None;
        let v6_rules = build_freebsd_pf_rules(&v6_only, &settings).unwrap();
        assert!(!v6_rules.contains("nat on eth0 inet from"));
        assert!(v6_rules.contains("nat on eth0 inet6 from fd00::/16"));
    }

    #[test]
    fn rejects_invalid_or_self_looping_exit_nat_interfaces() {
        let settings = LinuxVpnSettings::default();
        let mut same = sample_spec(false);
        same.wan_iface = "ncmesh0".to_string();
        assert!(build_linux_nft_ruleset(&same, &settings).is_err());
        assert!(build_freebsd_pf_rules(&same, &settings).is_err());

        let mut injected = sample_spec(false);
        injected.wan_iface = "eth0; drop".to_string();
        assert!(build_linux_nft_ruleset(&injected, &settings).is_err());
        assert!(build_freebsd_pf_rules(&injected, &settings).is_err());
    }

    #[test]
    fn proc_sysctl_save_enable_and_restore_roundtrip() {
        let tmp = TempDir::new().expect("tempdir");
        let f_zero = tmp.path().join("ip_forward");
        fs::write(&f_zero, "0\n").unwrap();

        let prev = enable_proc_sysctl_if_needed(&f_zero).unwrap();
        assert_eq!(prev.as_deref(), Some("0"));
        assert_eq!(fs::read_to_string(&f_zero).unwrap().trim(), "1");

        restore_proc_sysctl(&f_zero, prev.as_deref().unwrap()).unwrap();
        assert_eq!(fs::read_to_string(&f_zero).unwrap().trim(), "0");

        // Already enabled ("1") returns None so shutdown leaves host forwarding untouched.
        let f_one = tmp.path().join("ip6_forward");
        fs::write(&f_one, "1\n").unwrap();
        assert_eq!(enable_proc_sysctl_if_needed(&f_one).unwrap(), None);
        assert_eq!(fs::read_to_string(&f_one).unwrap().trim(), "1");
    }
}
