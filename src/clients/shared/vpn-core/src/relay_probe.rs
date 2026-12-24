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

impl RelayProbeState {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Healthy => "healthy",
            Self::Unreachable => "unreachable",
            Self::Unresolvable => "unresolvable",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RelayEndpointProbe {
    pub(crate) addr: SocketAddr,
    pub(crate) rtt_ms: Option<u64>,
    pub(crate) loss_pct: Option<f64>,
    pub(crate) status: RelayProbeState,
    pub(crate) live: bool,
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
    pub(crate) resolved_endpoints: Vec<RelayEndpointProbe>,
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
        let resolved_endpoints = canonical_sock
            .into_iter()
            .map(|sock| RelayEndpointProbe {
                addr: sock,
                rtt_ms: None,
                loss_pct: None,
                status: RelayProbeState::Pending,
                live: false,
            })
            .collect();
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
            resolved_endpoints,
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
    pub(crate) resolved_endpoints: Vec<RelayEndpointProbe>,
    pub(crate) total_unique_ips: usize,
    pub(crate) reachable_ips: usize,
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
            entry.resolved_endpoints = outcome.resolved_endpoints;
            entry.ips = outcome.ips_text;
            entry.rtt_ms = outcome.rtt_ms;
            entry.loss_pct = outcome.loss_pct;
            entry.healthy = outcome.healthy;
            entry.probe_state = outcome.probe_state;
            entry.scope = if outcome.is_literal {
                "Operator · Static".to_string()
            } else if outcome.total_unique_ips > 0 {
                let unit = if outcome.total_unique_ips == 1 {
                    "IP"
                } else {
                    "IPs"
                };
                if outcome.reachable_ips == outcome.total_unique_ips {
                    format!("Operator · DNS Pool ({} {unit})", outcome.total_unique_ips)
                } else {
                    format!(
                        "Operator · DNS Pool ({}/{} {unit})",
                        outcome.reachable_ips, outcome.total_unique_ips
                    )
                }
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
        let mut summaries: Vec<String> = Vec::with_capacity(st.relays.len());
        let mut total_ips = 0usize;
        let mut reachable_ips = 0usize;
        for r in &st.relays {
            let proto = if r.is_tcp { "TCP" } else { "UDP" };
            let ep_count = r.resolved_endpoints.len();
            let ok_count = r
                .resolved_endpoints
                .iter()
                .filter(|ep| ep.status == RelayProbeState::Healthy)
                .count();
            total_ips += ep_count;
            reachable_ips += ok_count;
            if ep_count == 0 {
                summaries.push(format!("{} {proto} ({})", r.addr, r.ips));
            } else {
                let ip_parts: Vec<String> = r
                    .resolved_endpoints
                    .iter()
                    .take(4)
                    .map(|ep| match (ep.status, ep.rtt_ms) {
                        (RelayProbeState::Healthy, Some(ms)) => {
                            format!("{} ({ms}ms)", ep.addr.ip())
                        }
                        (RelayProbeState::Healthy, None) => format!("{} (live)", ep.addr.ip()),
                        _ => format!("{} (down)", ep.addr.ip()),
                    })
                    .collect();
                let overflow = if ep_count > 4 {
                    format!(" +{}", ep_count - 4)
                } else {
                    String::new()
                };
                summaries.push(format!(
                    "{} {proto} -> {}{overflow}",
                    r.addr,
                    ip_parts.join(", ")
                ));
            }
        }
        let added_note = if newly_resolved.is_empty() {
            String::new()
        } else {
            format!(" · +{} IP(s) registered", newly_resolved.len())
        };
        let detail = format!("{}{added_note}.", summaries.join(" · "));
        if healthy == total && reachable_ips == total_ips {
            st.push_event(
                "route",
                "ok",
                format!("Relay DNS resolved ({reachable_ips}/{total_ips} IPs reachable)"),
                detail,
                settings,
            );
        } else {
            st.push_event(
                "route",
                "warn",
                format!(
                    "Relay pool degraded ({healthy}/{total} endpoints · {reachable_ips}/{total_ips} IPs)"
                ),
                detail,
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
            resolved_endpoints: Vec::new(),
            total_unique_ips: 0,
            reachable_ips: 0,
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
    let resolved_addrs: Vec<SocketAddr> = all_addrs.into_iter().take(max_resolved).collect();

    // Probe all resolved IPs not already backed by a live peer circuit so multi-IP
    // domains expose accurate per-IP reachability and RTT across every POP / family.
    let to_probe: Vec<SocketAddr> = resolved_addrs
        .iter()
        .copied()
        .filter(|sock| !live_metrics.contains_key(&(*sock, is_tcp)))
        .collect();

    let probed_rtts = if to_probe.is_empty() {
        HashMap::new()
    } else if is_tcp {
        probe_tcp_relay_all(&to_probe, probe_timeout).await
    } else {
        probe_udp_relay_all(&to_probe, listen_addr, probe_timeout).await
    };

    let mut resolved_endpoints: Vec<RelayEndpointProbe> = Vec::with_capacity(resolved_addrs.len());
    for &sock in &resolved_addrs {
        if let Some(&(live_rtt, live_loss)) = live_metrics.get(&(sock, is_tcp)) {
            resolved_endpoints.push(RelayEndpointProbe {
                addr: sock,
                rtt_ms: live_rtt,
                loss_pct: live_loss,
                status: RelayProbeState::Healthy,
                live: true,
            });
        } else if let Some(&rtt_ms) = probed_rtts.get(&sock) {
            resolved_endpoints.push(RelayEndpointProbe {
                addr: sock,
                rtt_ms: Some(rtt_ms),
                loss_pct: Some(0.0),
                status: RelayProbeState::Healthy,
                live: false,
            });
        } else {
            resolved_endpoints.push(RelayEndpointProbe {
                addr: sock,
                rtt_ms: None,
                loss_pct: Some(100.0),
                status: RelayProbeState::Unreachable,
                live: false,
            });
        }
    }

    // Order endpoints deterministically: live active circuits first, then reachable
    // by lowest RTT, then unreachable.
    resolved_endpoints.sort_by(|a, b| {
        b.live
            .cmp(&a.live)
            .then_with(|| {
                (a.status != RelayProbeState::Healthy).cmp(&(b.status != RelayProbeState::Healthy))
            })
            .then_with(|| {
                a.rtt_ms
                    .unwrap_or(u64::MAX)
                    .cmp(&b.rtt_ms.unwrap_or(u64::MAX))
            })
            .then_with(|| a.addr.ip().cmp(&b.addr.ip()))
    });

    let sorted_addrs: Vec<SocketAddr> = resolved_endpoints.iter().map(|e| e.addr).collect();
    let mut sorted_unique_ips: Vec<IpAddr> = Vec::with_capacity(total_unique_ips);
    for ep in &resolved_endpoints {
        if !sorted_unique_ips.contains(&ep.addr.ip()) {
            sorted_unique_ips.push(ep.addr.ip());
        }
    }
    for ip in unique_ips {
        if !sorted_unique_ips.contains(&ip) {
            sorted_unique_ips.push(ip);
        }
    }
    let ips_text = format_resolved_ips(&sorted_unique_ips, max_resolved, settings);

    let reachable_ips = resolved_endpoints
        .iter()
        .filter(|e| e.status == RelayProbeState::Healthy)
        .count();
    let healthy = reachable_ips > 0;
    let probe_state = if healthy {
        RelayProbeState::Healthy
    } else {
        RelayProbeState::Unreachable
    };

    let live_ep = resolved_endpoints.iter().find(|e| e.live);
    let rtt_ms = live_ep.and_then(|e| e.rtt_ms).or_else(|| {
        resolved_endpoints
            .iter()
            .filter(|e| e.status == RelayProbeState::Healthy)
            .filter_map(|e| e.rtt_ms)
            .min()
    });
    let loss_pct = if let Some(ep) = live_ep {
        ep.loss_pct.unwrap_or(0.0)
    } else if reachable_ips == 0 {
        100.0
    } else if reachable_ips == resolved_endpoints.len() {
        0.0
    } else {
        ((resolved_endpoints.len() - reachable_ips) as f64 / resolved_endpoints.len() as f64)
            * 100.0
    };

    RelayProbeOutcome {
        addr,
        is_tcp,
        is_literal,
        resolved_addrs: sorted_addrs,
        resolved_endpoints,
        total_unique_ips,
        reachable_ips,
        ips_text,
        rtt_ms,
        loss_pct,
        healthy,
        probe_state,
    }
}

pub(crate) async fn probe_tcp_relay_all(
    addrs: &[SocketAddr],
    timeout_dur: Duration,
) -> HashMap<SocketAddr, u64> {
    let mut results = HashMap::new();
    if addrs.is_empty() {
        return results;
    }
    let started = Instant::now();
    let mut set = JoinSet::new();
    for &sock in addrs {
        set.spawn(async move {
            let conn_start = Instant::now();
            let stream = TcpStream::connect(sock).await.ok()?;
            drop(stream);
            let rtt = u64::try_from(conn_start.elapsed().as_millis())
                .unwrap_or(u64::MAX)
                .max(1);
            Some((sock, rtt))
        });
    }
    let deadline = started + timeout_dur;
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, set.join_next()).await {
            Ok(Some(Ok(Some((sock, rtt_ms))))) => {
                results.insert(sock, rtt_ms);
            }
            Ok(Some(_)) => continue,
            Ok(None) | Err(_) => break,
        }
    }
    set.abort_all();
    results
}

#[cfg(test)]
pub(crate) async fn probe_udp_relay(
    addrs: &[SocketAddr],
    listen_addr: SocketAddr,
    timeout_dur: Duration,
) -> Option<u64> {
    probe_udp_relay_all(addrs, listen_addr, timeout_dur)
        .await
        .into_values()
        .min()
}

pub(crate) async fn probe_udp_relay_all(
    addrs: &[SocketAddr],
    listen_addr: SocketAddr,
    timeout_dur: Duration,
) -> HashMap<SocketAddr, u64> {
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
        return HashMap::new();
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
        (false, true) => probe_udp_family_all(v4_targets, timeout_dur).await,
        (true, false) => probe_udp_family_all(v6_targets, timeout_dur).await,
        (false, false) => {
            let (v4_res, v6_res) = tokio::join!(
                probe_udp_family_all(v4_targets, timeout_dur),
                probe_udp_family_all(v6_targets, timeout_dur)
            );
            let mut merged = v4_res;
            merged.extend(v6_res);
            merged
        }
        (true, true) => HashMap::new(),
    }
}

async fn probe_udp_family_all(
    targets: Vec<SocketAddr>,
    timeout_dur: Duration,
) -> HashMap<SocketAddr, u64> {
    let mut results = HashMap::new();
    if targets.is_empty() {
        return results;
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
    let Ok(sock) = UdpSocket::bind(bind_addr).await else {
        return results;
    };
    let mut cover = Cover::new(targets.len().max(1));
    let mut wire_out = [0u8; OUT_CAP];

    // Use a random ephemeral probe NodeId + nonce so stateless RELAY_HELLO never touches
    // any live MeshService relay binding.
    let mut probe_id_bytes = [0u8; 48];
    let mut nonce = [0u8; 16];
    if random_bytes(&mut probe_id_bytes).is_err() || random_bytes(&mut nonce).is_err() {
        return results;
    }
    if probe_id_bytes.iter().all(|&b| b == 0) {
        probe_id_bytes[0] = 1;
    }
    let probe_id = NodeId(probe_id_bytes);

    let mut hello = [0u8; RELAY_HELLO_SIZE];
    relay_hello_encode(&probe_id, &nonce, &mut hello);

    let started = Instant::now();
    let mut sent_at: HashMap<SocketAddr, Instant> = HashMap::with_capacity(targets.len());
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
            sent_at.insert(target, Instant::now());
        }
    }
    if sent_at.is_empty() {
        return results;
    }

    let mut buf = [0u8; UDP_DATAGRAM_CAP];
    let deadline = started + timeout_dur;
    while results.len() < sent_at.len() {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                let canon_from = canonicalize_socket_addr(from);
                let Some(&target_sent_at) = sent_at.get(&canon_from) else {
                    continue;
                };
                let now_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                match cover.incoming(canon_from, &buf[..n], now_ms) {
                    Incoming::Packet(packet)
                        if relay_challenge_check(&packet, &probe_id, &nonce).is_ok() =>
                    {
                        let rtt = u64::try_from(target_sent_at.elapsed().as_millis())
                            .unwrap_or(u64::MAX)
                            .max(1);
                        results.entry(canon_from).or_insert(rtt);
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
            Ok(Err(_)) | Err(_) => break,
        }
    }
    results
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

        // Verify multi-IP probing collects per-IP RTTs across multiple responsive targets
        // while distinguishing unreachable siblings.
        let responder2 = ncmesh::cover::Socket::bind("127.0.0.1:0").await.unwrap();
        let responder2_addr = responder2.local_addr().unwrap();
        let responder2_task = tokio::spawn(async move {
            let mut relay = RelayState::new(16, 4, 64, 1, 0).unwrap();
            let mut rx = [0u8; ncmesh::UDP_CAP];
            let mut tx = [0u8; ncmesh::UDP_CAP];
            while let Ok((n, from)) = responder2.recv_from(&mut rx).await {
                if let Ok(path) =
                    EncodedPath::from_sockets(&[2u8; 16], 1, responder2_addr, from, &[])
                    && let Ok((written, _dst)) = relay.receive(&rx[..n], &path, &mut tx, 1)
                    && written > 0
                {
                    let _ = responder2.send_to(&tx[..written], from).await;
                }
            }
        });

        let udp_map = probe_udp_relay_all(
            &[blackhole_addr, responder_addr, responder2_addr],
            listen_dual,
            Duration::from_millis(300),
        )
        .await;
        assert!(!udp_map.contains_key(&blackhole_addr));
        assert!(udp_map.contains_key(&responder_addr));
        assert!(udp_map.contains_key(&responder2_addr));

        // Verify multi-IP TCP probing collects every responsive endpoint concurrently.
        let tcp1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp1_addr = tcp1.local_addr().unwrap();
        let tcp2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp2_addr = tcp2.local_addr().unwrap();
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let tcp_map = probe_tcp_relay_all(
            &[tcp1_addr, closed_addr, tcp2_addr],
            Duration::from_millis(400),
        )
        .await;
        assert!(tcp_map.contains_key(&tcp1_addr));
        assert!(tcp_map.contains_key(&tcp2_addr));
        assert!(!tcp_map.contains_key(&closed_addr));

        responder2_task.abort();
        blackhole_task.abort();
        responder_task.abort();
    }
}
