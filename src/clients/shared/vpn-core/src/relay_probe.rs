//! Relay endpoint normalization, background DNS resolution, reachability probing
//! (TCP connect / QUIC-covered stateless UDP `RELAY_HELLO`), and live circuit metric correlation.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use ncmesh::cover::{Cover, Incoming, OUT_CAP, UDP_DATAGRAM_CAP};
use ncmesh::service::TransportKind;
use ncmesh::{
    DEFAULT_RELAY_HOSTS, DEFAULT_TCP_RELAY_HOSTS, NodeId, RELAY_HELLO_SIZE,
    canonicalize_socket_addr, random_bytes, relay_challenge_check, relay_hello_encode,
};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::engine::{EngineState, VpnError};
use crate::settings::VpnSettings;
use crate::workers::HotCounters;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayProbeState {
    Pending,
    Healthy,
    Unreachable,
    Unresolvable,
}

#[derive(Debug, Clone)]
pub(crate) struct RelayEntry {
    pub(crate) addr: String,
    pub(crate) is_tcp: bool,
    pub(crate) is_custom: bool,
    pub(crate) is_literal: bool,
    pub(crate) scope: String,
    pub(crate) ips: String,
    pub(crate) resolved_addrs: Vec<SocketAddr>,
    pub(crate) rtt_ms: Option<u64>,
    pub(crate) loss_pct: f64,
    pub(crate) healthy: bool,
    pub(crate) probe_state: RelayProbeState,
}

impl RelayEntry {
    pub(crate) fn from_endpoint(
        addr: String,
        is_tcp: bool,
        is_custom: bool,
        literal_sock: Option<SocketAddr>,
    ) -> Self {
        let canonical_sock = literal_sock.map(canonicalize_socket_addr);
        let is_literal = canonical_sock.is_some();
        Self {
            addr,
            is_tcp,
            is_custom,
            is_literal,
            scope: if is_literal {
                "Operator · Static".to_string()
            } else {
                "Operator · DNS Pool".to_string()
            },
            ips: canonical_sock
                .map(|s| s.ip().to_string())
                .unwrap_or_else(|| "Resolving…".to_string()),
            resolved_addrs: canonical_sock.into_iter().collect(),
            rtt_ms: None,
            loss_pct: 0.0,
            healthy: true,
            probe_state: RelayProbeState::Pending,
        }
    }
}

pub(crate) fn is_dual_stack_listener(local: SocketAddr) -> bool {
    local.is_ipv6() && local.ip().is_unspecified()
}

pub(crate) fn listener_reaches(local: SocketAddr, remote: SocketAddr) -> bool {
    let local = canonicalize_socket_addr(local);
    let remote = canonicalize_socket_addr(remote);
    local.is_ipv4() == remote.is_ipv4() || (remote.is_ipv4() && is_dual_stack_listener(local))
}

pub(crate) fn is_default_relay(addr: &str, is_tcp: bool) -> bool {
    let list = if is_tcp {
        DEFAULT_TCP_RELAY_HOSTS
    } else {
        DEFAULT_RELAY_HOSTS
    };
    list.iter().any(|&h| h.eq_ignore_ascii_case(addr))
}

struct InFlightQueryGuard {
    counters: Arc<HotCounters>,
}

impl InFlightQueryGuard {
    fn enter(counters: Arc<HotCounters>) -> Self {
        counters
            .in_flight_dns_queries
            .fetch_add(1, Ordering::Relaxed);
        Self { counters }
    }
}

impl Drop for InFlightQueryGuard {
    fn drop(&mut self) {
        self.counters
            .in_flight_dns_queries
            .fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct RelayProbeOutcome {
    pub(crate) addr: String,
    pub(crate) is_tcp: bool,
    pub(crate) is_literal: bool,
    pub(crate) resolved_addrs: Vec<SocketAddr>,
    pub(crate) total_unique_ips: usize,
    pub(crate) ips_text: String,
    pub(crate) rtt_ms: Option<u64>,
    pub(crate) loss_pct: f64,
    pub(crate) healthy: bool,
    pub(crate) probe_state: RelayProbeState,
}

/// Keyed by `(canonical_socket_addr, is_tcp)` so UDP and TCP relays on the same IP:port
/// (e.g. `mesh.normacore.dev:443`) never cross-contaminate reachability or RTT metrics.
pub(crate) type LiveRelayMetricsMap = HashMap<(SocketAddr, bool), (Option<u64>, Option<f64>)>;

/// Resolves and probes all configured relays once, updating `EngineState`, and returns
/// newly resolved `(SocketAddr, is_tcp)` endpoints for live hot-registration via `MeshHandle::add_relay`.
pub(crate) async fn refresh_relays_once(
    state: &Arc<RwLock<EngineState>>,
    counters: &Arc<HotCounters>,
    settings: &VpnSettings,
    listen_addr: SocketAddr,
) -> Vec<(SocketAddr, bool)> {
    let (targets, live_relay_metrics): (Vec<(String, bool, bool)>, LiveRelayMetricsMap) = {
        let Ok(st) = state.read() else {
            return Vec::new();
        };
        let targets = st
            .relays
            .iter()
            .map(|r| (r.addr.clone(), r.is_tcp, r.is_literal))
            .collect();
        let mut live: LiveRelayMetricsMap = HashMap::new();
        for peer in st.router.peers_ordered() {
            if !peer.connected {
                continue;
            }
            let relay_key = match peer.transport {
                Some(TransportKind::Relayed { relay, .. }) => {
                    Some((canonicalize_socket_addr(relay), false))
                }
                Some(TransportKind::RelayedTcp { relay, .. }) => {
                    Some((canonicalize_socket_addr(relay), true))
                }
                _ => None,
            };
            if let Some(key) = relay_key {
                live.entry(key).or_insert((peer.rtt_ms, peer.loss_pct()));
            }
        }
        (targets, live)
    };

    if targets.is_empty() {
        return Vec::new();
    }

    let concurrency = settings.limits().max_dns_concurrent_lookups().max(1);
    let sem = Arc::new(Semaphore::new(concurrency));
    let live_metrics = Arc::new(live_relay_metrics);
    let mut join_set: JoinSet<RelayProbeOutcome> = JoinSet::new();

    for (addr, is_tcp, is_literal) in targets {
        let permit = match Arc::clone(&sem).acquire_owned().await {
            Ok(p) => p,
            Err(_) => break,
        };
        let counters = Arc::clone(counters);
        let settings = settings.clone();
        let live_metrics = Arc::clone(&live_metrics);
        join_set.spawn(async move {
            let _permit = permit;
            let _in_flight = InFlightQueryGuard::enter(counters);
            resolve_and_probe_relay(
                addr,
                is_tcp,
                is_literal,
                listen_addr,
                &live_metrics,
                &settings,
            )
            .await
        });
    }

    let mut outcomes = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(outcome) = res {
            outcomes.push(outcome);
        }
    }

    let Ok(mut st) = state.write() else {
        return Vec::new();
    };

    let mut newly_resolved: Vec<(SocketAddr, bool)> = Vec::new();
    let mut seen_new: HashSet<(SocketAddr, bool)> = HashSet::new();
    let mut changed = 0usize;

    for outcome in outcomes {
        if let Some(entry) = st
            .relays
            .iter_mut()
            .find(|r| r.is_tcp == outcome.is_tcp && r.addr.eq_ignore_ascii_case(&outcome.addr))
        {
            let prev_state = entry.probe_state;
            let prev_ips = entry.ips.clone();

            for &sock in &outcome.resolved_addrs {
                if !entry.resolved_addrs.contains(&sock) && seen_new.insert((sock, outcome.is_tcp))
                {
                    newly_resolved.push((sock, outcome.is_tcp));
                }
            }

            entry.resolved_addrs = outcome.resolved_addrs;
            entry.ips = outcome.ips_text;
            entry.rtt_ms = outcome.rtt_ms;
            entry.loss_pct = outcome.loss_pct;
            entry.healthy = outcome.healthy;
            entry.probe_state = outcome.probe_state;
            entry.scope = if outcome.is_literal {
                "Operator · Static".to_string()
            } else if outcome.total_unique_ips > 0 {
                format!(
                    "Operator · DNS Pool ({} IP{})",
                    outcome.total_unique_ips,
                    if outcome.total_unique_ips == 1 {
                        ""
                    } else {
                        "s"
                    }
                )
            } else {
                "Operator · DNS Pool".to_string()
            };

            if prev_state != entry.probe_state
                || (!outcome.is_literal
                    && prev_ips != entry.ips
                    && entry.probe_state == RelayProbeState::Healthy)
            {
                changed += 1;
            }
        }
    }

    if changed > 0 && !st.relays.is_empty() {
        let total = st.relays.len();
        let healthy = st
            .relays
            .iter()
            .filter(|r| r.probe_state == RelayProbeState::Healthy)
            .count();
        let unresolvable = st
            .relays
            .iter()
            .filter(|r| r.probe_state == RelayProbeState::Unresolvable)
            .count();
        let unreachable = st
            .relays
            .iter()
            .filter(|r| r.probe_state == RelayProbeState::Unreachable)
            .count();
        if healthy == total {
            st.push_event(
                "route",
                "ok",
                "Relay pool healthy",
                format!("{healthy}/{total} relays resolved and reachable."),
                settings,
            );
        } else {
            st.push_event(
                "route",
                "warn",
                "Relay pool status updated",
                format!(
                    "{healthy}/{total} reachable · {unresolvable} unresolvable · {unreachable} unreachable."
                ),
                settings,
            );
        }
    }

    newly_resolved
}

pub(crate) async fn resolve_and_probe_relay(
    addr: String,
    is_tcp: bool,
    is_literal: bool,
    listen_addr: SocketAddr,
    live_metrics: &LiveRelayMetricsMap,
    settings: &VpnSettings,
) -> RelayProbeOutcome {
    let lookup_timeout = settings.timers().dns_lookup_timeout();
    let probe_timeout = settings.timers().relay_probe_timeout();
    let max_resolved = settings.limits().max_relay_resolved_ips().max(1);

    let mut all_addrs: Vec<SocketAddr> = Vec::new();
    let mut dns_timed_out = false;

    if let Ok(sock) = addr.parse::<SocketAddr>() {
        all_addrs.push(canonicalize_socket_addr(sock));
    } else {
        match tokio::time::timeout(lookup_timeout, tokio::net::lookup_host(addr.as_str())).await {
            Ok(Ok(iter)) => {
                for raw in iter {
                    let canon = canonicalize_socket_addr(raw);
                    if !canon.ip().is_unspecified() && !all_addrs.contains(&canon) {
                        all_addrs.push(canon);
                    }
                }
            }
            Ok(Err(_)) => {}
            Err(_) => {
                dns_timed_out = true;
            }
        }
    }

    if all_addrs.is_empty() {
        return RelayProbeOutcome {
            addr,
            is_tcp,
            is_literal,
            resolved_addrs: Vec::new(),
            total_unique_ips: 0,
            ips_text: if dns_timed_out {
                "DNS timeout".to_string()
            } else {
                "Unresolvable".to_string()
            },
            rtt_ms: None,
            loss_pct: 100.0,
            healthy: false,
            probe_state: RelayProbeState::Unresolvable,
        };
    }

    // Order addresses so dual-stack listeners preserve both IPv4 and IPv6 candidates,
    // while single-family listeners prefer their matching address family first.
    if is_dual_stack_listener(listen_addr) || is_tcp {
        let mut v4: Vec<SocketAddr> = all_addrs
            .iter()
            .copied()
            .filter(SocketAddr::is_ipv4)
            .collect();
        let mut v6: Vec<SocketAddr> = all_addrs
            .iter()
            .copied()
            .filter(SocketAddr::is_ipv6)
            .collect();
        let mut interleaved = Vec::with_capacity(all_addrs.len());
        let max_len = v4.len().max(v6.len());
        for i in 0..max_len {
            if i < v4.len() {
                interleaved.push(v4[i]);
            }
            if i < v6.len() {
                interleaved.push(v6[i]);
            }
        }
        v4.clear();
        v6.clear();
        all_addrs = interleaved;
    } else {
        let listen_is_v4 = listen_addr.is_ipv4();
        all_addrs.sort_by_key(|s| s.is_ipv4() != listen_is_v4);
    }

    let mut unique_ips: Vec<IpAddr> = Vec::new();
    for s in &all_addrs {
        if !unique_ips.contains(&s.ip()) {
            unique_ips.push(s.ip());
        }
    }
    let total_unique_ips = unique_ips.len();
    let ips_text = format_resolved_ips(&unique_ips, max_resolved, settings);
    let resolved_addrs: Vec<SocketAddr> = all_addrs.into_iter().take(max_resolved).collect();

    // Prefer real live MeshService circuit metrics if any connected peer is using THIS
    // relay with the matching transport protocol `(sock, is_tcp)`.
    for sock in &resolved_addrs {
        if let Some(&(live_rtt, live_loss)) = live_metrics.get(&(*sock, is_tcp)) {
            return RelayProbeOutcome {
                addr,
                is_tcp,
                is_literal,
                resolved_addrs,
                total_unique_ips,
                ips_text,
                rtt_ms: live_rtt,
                loss_pct: live_loss.unwrap_or(0.0),
                healthy: true,
                probe_state: RelayProbeState::Healthy,
            };
        }
    }

    let probe_rtt = if is_tcp {
        probe_tcp_relay(&resolved_addrs, probe_timeout).await
    } else {
        probe_udp_relay(&resolved_addrs, listen_addr, probe_timeout).await
    };

    match probe_rtt {
        Some(rtt_ms) => RelayProbeOutcome {
            addr,
            is_tcp,
            is_literal,
            resolved_addrs,
            total_unique_ips,
            ips_text,
            rtt_ms: Some(rtt_ms),
            loss_pct: 0.0,
            healthy: true,
            probe_state: RelayProbeState::Healthy,
        },
        None => RelayProbeOutcome {
            addr,
            is_tcp,
            is_literal,
            resolved_addrs,
            total_unique_ips,
            ips_text,
            rtt_ms: None,
            loss_pct: 100.0,
            healthy: false,
            probe_state: RelayProbeState::Unreachable,
        },
    }
}

pub(crate) async fn probe_tcp_relay(addrs: &[SocketAddr], timeout_dur: Duration) -> Option<u64> {
    if addrs.is_empty() {
        return None;
    }
    let started = Instant::now();
    let mut set = JoinSet::new();
    for &sock in addrs {
        set.spawn(async move {
            let conn_start = Instant::now();
            let stream = TcpStream::connect(sock).await.ok()?;
            drop(stream);
            Some(
                u64::try_from(conn_start.elapsed().as_millis())
                    .unwrap_or(u64::MAX)
                    .max(1),
            )
        });
    }
    let deadline = started + timeout_dur;
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, set.join_next()).await {
            Ok(Some(Ok(Some(rtt_ms)))) => {
                set.abort_all();
                return Some(rtt_ms);
            }
            Ok(Some(_)) => continue,
            Ok(None) | Err(_) => break,
        }
    }
    set.abort_all();
    None
}

pub(crate) async fn probe_udp_relay(
    addrs: &[SocketAddr],
    listen_addr: SocketAddr,
    timeout_dur: Duration,
) -> Option<u64> {
    let mut reachable: Vec<SocketAddr> = addrs
        .iter()
        .map(|&s| canonicalize_socket_addr(s))
        .filter(|&s| listener_reaches(listen_addr, s))
        .collect();
    if reachable.is_empty() {
        reachable = addrs.iter().map(|&s| canonicalize_socket_addr(s)).collect();
    }
    reachable.sort_unstable();
    reachable.dedup();
    if reachable.is_empty() {
        return None;
    }

    let v4_targets: Vec<SocketAddr> = reachable
        .iter()
        .copied()
        .filter(SocketAddr::is_ipv4)
        .collect();
    let v6_targets: Vec<SocketAddr> = reachable
        .iter()
        .copied()
        .filter(SocketAddr::is_ipv6)
        .collect();

    match (v4_targets.is_empty(), v6_targets.is_empty()) {
        (false, true) => probe_udp_family(v4_targets, timeout_dur).await,
        (true, false) => probe_udp_family(v6_targets, timeout_dur).await,
        (false, false) => {
            let started = Instant::now();
            let mut set = JoinSet::new();
            set.spawn(probe_udp_family(v4_targets, timeout_dur));
            set.spawn(probe_udp_family(v6_targets, timeout_dur));
            let deadline = started + timeout_dur;
            while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, set.join_next()).await {
                    Ok(Some(Ok(Some(rtt_ms)))) => {
                        set.abort_all();
                        return Some(rtt_ms);
                    }
                    Ok(Some(_)) => continue,
                    Ok(None) | Err(_) => break,
                }
            }
            set.abort_all();
            None
        }
        (true, true) => None,
    }
}

async fn probe_udp_family(targets: Vec<SocketAddr>, timeout_dur: Duration) -> Option<u64> {
    if targets.is_empty() {
        return None;
    }

    let bind_addr = if targets[0].is_ipv4() {
        if targets.iter().all(|t| t.ip().is_loopback()) {
            "127.0.0.1:0"
        } else {
            "0.0.0.0:0"
        }
    } else if targets.iter().all(|t| t.ip().is_loopback()) {
        "[::1]:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    let mut cover = Cover::new(targets.len().max(1));
    let mut wire_out = [0u8; OUT_CAP];

    // Use a random ephemeral probe NodeId + nonce so stateless RELAY_HELLO never touches
    // any live MeshService relay binding.
    let mut probe_id_bytes = [0u8; 48];
    let mut nonce = [0u8; 16];
    random_bytes(&mut probe_id_bytes).ok()?;
    random_bytes(&mut nonce).ok()?;
    if probe_id_bytes.iter().all(|&b| b == 0) {
        probe_id_bytes[0] = 1;
    }
    let probe_id = NodeId(probe_id_bytes);

    let mut hello = [0u8; RELAY_HELLO_SIZE];
    relay_hello_encode(&probe_id, &nonce, &mut hello);

    let started = Instant::now();
    let mut sent_targets: Vec<SocketAddr> = Vec::with_capacity(targets.len());
    for target in targets {
        let now_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let out = cover.outgoing(target, &hello, now_ms, &mut wire_out);
        let mut sent_any = false;
        for dgram in out.datagrams(&wire_out) {
            if sock.send_to(dgram, target).await.is_ok() {
                sent_any = true;
            }
        }
        if sent_any {
            sent_targets.push(target);
        }
    }
    if sent_targets.is_empty() {
        return None;
    }

    let mut buf = [0u8; UDP_DATAGRAM_CAP];
    let deadline = started + timeout_dur;
    loop {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        if remaining.is_zero() {
            return None;
        }
        match tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                let canon_from = canonicalize_socket_addr(from);
                if !sent_targets.contains(&canon_from) {
                    continue;
                }
                let now_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                match cover.incoming(canon_from, &buf[..n], now_ms) {
                    Incoming::Packet(packet)
                        if relay_challenge_check(&packet, &probe_id, &nonce).is_ok() =>
                    {
                        return Some(
                            u64::try_from(started.elapsed().as_millis())
                                .unwrap_or(u64::MAX)
                                .max(1),
                        );
                    }
                    Incoming::Reply(reply) => {
                        let _ = sock.send_to(&reply, from).await;
                    }
                    Incoming::Packet(_) | Incoming::Ignore => {}
                }
            }
            Ok(Err(err))
                if ncmesh::stream::udp_datagram_error(&err)
                    || matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                    ) =>
            {
                continue;
            }
            Ok(Err(_)) | Err(_) => return None,
        }
    }
}

fn strip_ascii_prefix<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len()
        && input.is_char_boundary(prefix.len())
        && input[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

pub(crate) fn normalize_relay_endpoint(
    endpoint: &str,
    default_is_tcp: bool,
    settings: &VpnSettings,
) -> Result<(String, bool), VpnError> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed.len() > settings.limits().max_ffi_ident_len() {
        return Err(VpnError::InvalidArgument("invalid relay endpoint length"));
    }

    let (effective_is_tcp, raw_host) = if let Some(rest) = strip_ascii_prefix(trimmed, "tcp://") {
        (true, rest.trim())
    } else if let Some(rest) = strip_ascii_prefix(trimmed, "udp://") {
        (false, rest.trim())
    } else {
        (default_is_tcp, trimmed)
    };

    if raw_host.is_empty() {
        return Err(VpnError::InvalidArgument("empty relay host"));
    }

    let default_port = if effective_is_tcp {
        settings.tunnel().default_tcp_relay_port()
    } else {
        settings.tunnel().default_udp_relay_port()
    };

    let normalized = if raw_host.parse::<SocketAddr>().is_ok() {
        raw_host.to_string()
    } else if let Ok(ip) = raw_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => format!("{v4}:{default_port}"),
            IpAddr::V6(v6) => format!("[{v6}]:{default_port}"),
        }
    } else if raw_host.starts_with('[') && raw_host.ends_with(']') {
        let inner = &raw_host[1..raw_host.len() - 1];
        if inner.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("{raw_host}:{default_port}")
        } else {
            raw_host.to_string()
        }
    } else if !raw_host.contains(':') {
        format!("{raw_host}:{default_port}")
    } else {
        raw_host.to_string()
    };

    Ok((normalized, effective_is_tcp))
}

pub(crate) fn format_resolved_ips(
    unique_ips: &[IpAddr],
    max_resolved: usize,
    settings: &VpnSettings,
) -> String {
    let display_cap = max_resolved.clamp(1, settings.limits().max_relay_displayed_ips().max(1));
    if unique_ips.len() <= display_cap {
        unique_ips
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" · ")
    } else {
        let head = unique_ips[..display_cap]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" · ");
        format!("{head} (+{})", unique_ips.len() - display_cap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ncmesh::{EncodedPath, RelayState};

    #[test]
    fn normalize_relay_endpoint_handles_bare_hosts_ips_and_schemes() {
        let settings = VpnSettings::default();
        assert_eq!(settings.tunnel().default_listen_addr(), "[::]:0");
        assert_eq!(settings.tunnel().default_udp_relay_port(), 443);
        assert_eq!(settings.tunnel().default_tcp_relay_port(), 443);

        assert_eq!(
            normalize_relay_endpoint("  mesh.normacore.dev  ", false, &settings).unwrap(),
            ("mesh.normacore.dev:443".to_string(), false)
        );
        assert_eq!(
            normalize_relay_endpoint("mesh.normacore.dev", true, &settings).unwrap(),
            ("mesh.normacore.dev:443".to_string(), true)
        );
        assert_eq!(
            normalize_relay_endpoint("157.230.241.17", false, &settings).unwrap(),
            ("157.230.241.17:443".to_string(), false)
        );
        assert_eq!(
            normalize_relay_endpoint("157.230.241.17", true, &settings).unwrap(),
            ("157.230.241.17:443".to_string(), true)
        );
        assert_eq!(
            normalize_relay_endpoint("2001:db8::1", false, &settings).unwrap(),
            ("[2001:db8::1]:443".to_string(), false)
        );
        assert_eq!(
            normalize_relay_endpoint("2001:db8::1", true, &settings).unwrap(),
            ("[2001:db8::1]:443".to_string(), true)
        );
        assert_eq!(
            normalize_relay_endpoint("[2001:db8::1]", true, &settings).unwrap(),
            ("[2001:db8::1]:443".to_string(), true)
        );
        assert_eq!(
            normalize_relay_endpoint("tcp://mesh.normacore.dev", false, &settings).unwrap(),
            ("mesh.normacore.dev:443".to_string(), true)
        );
        assert_eq!(
            normalize_relay_endpoint("TCP://mesh.normacore.dev:8443", false, &settings).unwrap(),
            ("mesh.normacore.dev:8443".to_string(), true)
        );
        assert_eq!(
            normalize_relay_endpoint("udp://mesh.normacore.dev", true, &settings).unwrap(),
            ("mesh.normacore.dev:443".to_string(), false)
        );
        assert_eq!(
            normalize_relay_endpoint("UDP://157.230.241.17:47611", true, &settings).unwrap(),
            ("157.230.241.17:47611".to_string(), false)
        );
        assert!(normalize_relay_endpoint("   ", false, &settings).is_err());
        assert!(normalize_relay_endpoint("tcp://", false, &settings).is_err());
    }

    #[tokio::test]
    async fn live_relay_metrics_separates_udp_and_tcp_on_same_socket_addr() {
        let settings = VpnSettings::default()
            .with_dns_lookup_timeout(Duration::from_millis(100))
            .with_relay_probe_timeout(Duration::from_millis(120));

        // Bind a UDP socket that blackholes traffic on a port with no TCP listener.
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let shared_addr = blackhole.local_addr().unwrap();

        // Populate live metrics ONLY for UDP (is_tcp = false) on shared_addr.
        let mut live: LiveRelayMetricsMap = HashMap::new();
        live.insert((shared_addr, false), (Some(19), Some(0.5)));

        let listen_v4: SocketAddr = "127.0.0.1:0".parse().unwrap();

        // UDP lookup hits live_metrics -> Healthy with RTT 19ms.
        let udp_out = resolve_and_probe_relay(
            shared_addr.to_string(),
            false,
            true,
            listen_v4,
            &live,
            &settings,
        )
        .await;
        assert_eq!(udp_out.probe_state, RelayProbeState::Healthy);
        assert_eq!(udp_out.rtt_ms, Some(19));

        // TCP lookup on the SAME ip:port MUST NOT inherit UDP's live metrics; it probes TCP and fails!
        let tcp_out = resolve_and_probe_relay(
            shared_addr.to_string(),
            true,
            true,
            listen_v4,
            &live,
            &settings,
        )
        .await;
        assert_eq!(tcp_out.probe_state, RelayProbeState::Unreachable);
        assert!(!tcp_out.healthy);
        assert_eq!(tcp_out.rtt_ms, None);
    }

    #[tokio::test]
    async fn probe_udp_relay_succeeds_when_first_ip_blackholes_and_second_ip_responds() {
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();
        let blackhole_task = tokio::spawn(async move {
            let mut buf = [0u8; UDP_DATAGRAM_CAP];
            while blackhole.recv_from(&mut buf).await.is_ok() {}
        });

        let responder = ncmesh::cover::Socket::bind("127.0.0.1:0").await.unwrap();
        let responder_addr = responder.local_addr().unwrap();
        let responder_task = tokio::spawn(async move {
            let mut relay = RelayState::new(16, 4, 64, 1, 0).unwrap();
            let mut rx = [0u8; ncmesh::UDP_CAP];
            let mut tx = [0u8; ncmesh::UDP_CAP];
            while let Ok((n, from)) = responder.recv_from(&mut rx).await {
                if let Ok(path) =
                    EncodedPath::from_sockets(&[1u8; 16], 1, responder_addr, from, &[])
                    && let Ok((written, _dst)) = relay.receive(&rx[..n], &path, &mut tx, 1)
                    && written > 0
                {
                    let _ = responder.send_to(&tx[..written], from).await;
                }
            }
        });

        let listen_v4: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let rtt = probe_udp_relay(
            &[blackhole_addr, responder_addr],
            listen_v4,
            Duration::from_millis(800),
        )
        .await;
        assert!(rtt.is_some());

        let listen_dual: SocketAddr = "[::]:0".parse().unwrap();
        let rtt_dual = probe_udp_relay(
            &[blackhole_addr, responder_addr],
            listen_dual,
            Duration::from_millis(800),
        )
        .await;
        assert!(rtt_dual.is_some());

        let none_rtt =
            probe_udp_relay(&[blackhole_addr], listen_dual, Duration::from_millis(120)).await;
        assert!(none_rtt.is_none());

        blackhole_task.abort();
        responder_task.abort();
    }
}
