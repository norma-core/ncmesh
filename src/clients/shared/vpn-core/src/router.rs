//! Bidirectional overlay IPv6 + deterministic CGNAT IPv4 routing table,
//! exit-node authorization policy, peer metadata, and 0.1.5 `ncmesh://` URI
//! parsing/building with automatic secret redaction.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

use ncmesh::service::{PeerStatus, TransportKind};
use ncmesh::{MeshAddress, MeshError, NodeId, RelayTrace, RelayTransport};

use crate::addr_space::AddressSpacePlan;
use crate::json::JsonWriter;
use crate::packet::{DnsLookup, is_valid_exit_ip};
use crate::persistence::{PersistedDnsAlias, PersistedPeer};
use crate::settings::VpnSettings;

/// Explicit custom `*.mesh` DNS name binding mapped to a paired peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsBinding {
    pub label: String,
    pub fqdn: String,
    pub node_id: NodeId,
    pub overlay_ipv6: Ipv6Addr,
    pub cgnat_ipv4: Ipv4Addr,
}

/// Strictly validates and normalizes a custom `*.mesh` DNS binding label per RFC 1035.
///
/// - Strips optional trailing `.mesh` (or `.mesh.`) suffix (case-insensitive).
/// - Normalizes to lowercase ASCII.
/// - Requires 1..=`max_binding_sublabels()` `.`-separated labels, each 1..=63 bytes of
///   `[a-z0-9-]` not starting or ending with `-`, total length <= `max_binding_name_len()`.
pub fn validate_dns_binding_label(
    raw: &str,
    settings: &VpnSettings,
) -> Result<String, crate::engine::VpnError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.is_ascii() {
        return Err(crate::engine::VpnError::InvalidArgument(
            "DNS label must be non-empty ASCII",
        ));
    }
    let lowered = trimmed.to_ascii_lowercase();
    let dcfg = settings.dns();
    let suffix_dot = format!(".{}", dcfg.suffix());
    let suffix_dot_root = format!("{suffix_dot}.");
    let base = lowered
        .strip_suffix(&suffix_dot_root)
        .or_else(|| lowered.strip_suffix(&suffix_dot))
        .unwrap_or(&lowered);

    if base.is_empty() || base.len() > dcfg.max_binding_name_len() {
        return Err(crate::engine::VpnError::InvalidArgument(
            "DNS label is empty or exceeds maximum length",
        ));
    }

    let mut sublabel_count = 0usize;
    for part in base.split('.') {
        sublabel_count += 1;
        if sublabel_count > dcfg.max_binding_sublabels() {
            return Err(crate::engine::VpnError::InvalidArgument(
                "DNS label exceeds maximum sub-label count",
            ));
        }
        let bytes = part.as_bytes();
        if bytes.is_empty() || bytes.len() > dcfg.max_label_len() {
            return Err(crate::engine::VpnError::InvalidArgument(
                "DNS sub-label must be 1..=63 characters",
            ));
        }
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(crate::engine::VpnError::InvalidArgument(
                "DNS sub-label cannot start or end with '-'",
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(crate::engine::VpnError::InvalidArgument(
                "DNS label may contain only lowercase [a-z0-9-] and '.' separators",
            ));
        }
    }

    Ok(base.to_string())
}

/// Sanitize a human-friendly peer/node label (lowercase DNS-safe label without `.mesh`).
pub fn sanitize_label(raw: &str, settings: &VpnSettings) -> String {
    let trimmed = raw.trim();
    let suffix = format!(".{}", settings.dns().suffix());
    let base = trimmed
        .strip_suffix(&suffix)
        .or_else(|| trimmed.strip_suffix(&suffix.to_ascii_uppercase()))
        .unwrap_or(trimmed);
    let clean: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(settings.limits().max_name_len())
        .collect::<String>()
        .to_ascii_lowercase();
    clean.trim_matches('-').to_string()
}

/// Returns the compact hex short identifier for a `NodeId` (8 hex chars by default).
pub fn short_node_id(node_id: &NodeId, settings: &VpnSettings) -> String {
    let full = node_id.to_string();
    let take = settings.limits().short_id_hex_len().min(full.len());
    full[..take].to_string()
}

/// Computes a deterministic canonical CGNAT IPv4 address in `100.64.0.0/10` from a `NodeId`.
///
/// Avoids `.0` (network), `.1` (gateway), `.53` (split-DNS server), and `.255` (broadcast).
pub fn deterministic_cgnat_ipv4(node_id: &NodeId, settings: &VpnSettings) -> Ipv4Addr {
    AddressSpacePlan::canonical_ipv4_cidr().derive_host_ip(node_id, settings)
}

/// Redacts secrets from any `ncmesh://` URI for logs, events, and diagnostics.
///
/// Specifically:
/// 1. Replaces any `?query` component with `?[REDACTED]`.
/// 2. Redacts permanent private two-key shares (`authority` longer than a public NodeId,
///    or any `priv_...` token) down to a short prefix + `...`.
pub fn redact_uri(raw: &str, settings: &VpnSettings) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let has_scheme = trimmed.starts_with("ncmesh://");
    let body = trimmed.strip_prefix("ncmesh://").unwrap_or(trimmed);

    let (before_frag, frag_opt) = match body.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (body, None),
    };
    let (authority, query_opt) = match before_frag.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (before_frag, None),
    };
    let (id_part, at_relay_opt) = match authority.split_once('@') {
        Some((id_s, r_s)) => (id_s, Some(r_s)),
        None => (authority, None),
    };

    let prefix_len = settings.limits().redacted_prefix_chars();
    let redacted_id = if id_part.len() > settings.limits().public_id_max_chars()
        || id_part.starts_with("priv_")
    {
        if let Ok(parsed) = MeshAddress::parse(trimmed) {
            format!("priv_{}...", short_node_id(&parsed.node_id, settings))
        } else {
            let safe_prefix: String = id_part
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .take(prefix_len)
                .collect();
            if safe_prefix.starts_with("priv_") {
                format!("{safe_prefix}...")
            } else {
                format!("priv_{safe_prefix}...")
            }
        }
    } else {
        id_part.to_string()
    };

    let mut out = String::with_capacity(
        trimmed
            .len()
            .min(settings.limits().redacted_uri_initial_capacity()),
    );
    if has_scheme {
        out.push_str("ncmesh://");
    }
    out.push_str(&redacted_id);
    if let Some(relay) = at_relay_opt {
        out.push('@');
        out.push_str(relay);
    }
    if query_opt.is_some() {
        out.push_str("?[REDACTED]");
    }
    if let Some(frag) = frag_opt {
        out.push('#');
        let clean_frag = sanitize_label(frag, settings);
        if !clean_frag.is_empty() {
            out.push_str(&clean_frag);
        }
    }
    out
}

/// Structured result of parsing an `ncmesh://` URI for live UI previews (secret-safe).
#[derive(Debug, Clone)]
pub struct UriPreview {
    pub valid: bool,
    pub peer_name: Option<String>,
    pub fqdn: Option<String>,
    pub node_id: Option<String>,
    pub short_id: Option<String>,
    pub overlay_ipv6: Option<String>,
    pub cgnat_ipv4: Option<String>,
    pub is_permanent_private: bool,
    pub embedded_relay: Option<String>,
    pub has_query_params: bool,
    pub redacted_uri: String,
    pub error: Option<String>,
}

impl UriPreview {
    pub fn parse(raw: &str, settings: &VpnSettings) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self {
                valid: false,
                peer_name: None,
                fqdn: None,
                node_id: None,
                short_id: None,
                overlay_ipv6: None,
                cgnat_ipv4: None,
                is_permanent_private: false,
                embedded_relay: None,
                has_query_params: false,
                redacted_uri: String::new(),
                error: Some("URI is empty".to_string()),
            };
        }
        if trimmed.len() > settings.limits().max_ffi_uri_len() {
            return Self {
                valid: false,
                peer_name: None,
                fqdn: None,
                node_id: None,
                short_id: None,
                overlay_ipv6: None,
                cgnat_ipv4: None,
                is_permanent_private: false,
                embedded_relay: None,
                has_query_params: false,
                redacted_uri: String::new(),
                error: Some("URI exceeds maximum allowed length".to_string()),
            };
        }
        let redacted_uri = redact_uri(trimmed, settings);
        let has_query_params = trimmed.contains('?');
        match MeshAddress::parse(trimmed) {
            Ok(addr) => {
                let short_id = short_node_id(&addr.node_id, settings);
                let peer_name = addr
                    .name
                    .as_deref()
                    .map(|n| sanitize_label(n, settings))
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| format!("peer-{short_id}"));
                let fqdn = format!("{peer_name}.{}", settings.dns().suffix());
                let overlay_ipv6 = addr.node_id.overlay_ipv6().to_string();
                let cgnat_ipv4 = deterministic_cgnat_ipv4(&addr.node_id, settings).to_string();
                let embedded_relay = addr
                    .relays
                    .first()
                    .map(SocketAddr::to_string)
                    .or_else(|| addr.hosts.udp.first().cloned())
                    .or_else(|| addr.tcp_relays.first().map(SocketAddr::to_string))
                    .or_else(|| addr.hosts.tcp.first().cloned());
                Self {
                    valid: true,
                    peer_name: Some(peer_name),
                    fqdn: Some(fqdn),
                    node_id: Some(addr.node_id.to_string()),
                    short_id: Some(short_id),
                    overlay_ipv6: Some(overlay_ipv6),
                    cgnat_ipv4: Some(cgnat_ipv4),
                    is_permanent_private: addr.invite.is_some(),
                    embedded_relay,
                    has_query_params,
                    redacted_uri,
                    error: None,
                }
            }
            Err(_) => Self {
                valid: false,
                peer_name: None,
                fqdn: None,
                node_id: None,
                short_id: None,
                overlay_ipv6: None,
                cgnat_ipv4: None,
                is_permanent_private: false,
                embedded_relay: None,
                has_query_params,
                redacted_uri,
                error: Some("Invalid ncmesh:// peer URI".to_string()),
            },
        }
    }

    pub fn to_json(&self) -> String {
        let cap = VpnSettings::default()
            .limits()
            .uri_preview_json_initial_capacity();
        let mut w = JsonWriter::with_capacity(cap);
        w.begin_object();
        w.field_bool("valid", self.valid, true);
        w.field_opt_str("peer_name", self.peer_name.as_deref(), false);
        w.field_opt_str("fqdn", self.fqdn.as_deref(), false);
        w.field_opt_str("node_id", self.node_id.as_deref(), false);
        w.field_opt_str("short_id", self.short_id.as_deref(), false);
        w.field_opt_str("overlay_ipv6", self.overlay_ipv6.as_deref(), false);
        w.field_opt_str("cgnat_ipv4", self.cgnat_ipv4.as_deref(), false);
        w.field_bool("is_permanent_private", self.is_permanent_private, false);
        w.field_opt_str("embedded_relay", self.embedded_relay.as_deref(), false);
        w.field_bool("has_query_params", self.has_query_params, false);
        w.field_str("redacted_uri", &self.redacted_uri, false);
        w.field_opt_str("error", self.error.as_deref(), false);
        w.end_object();
        w.finish()
    }
}

/// Parses an `ncmesh://` URI using `ncmesh` 0.1.5 rules, returning an error without echoing secrets.
pub fn parse_mesh_uri(raw: &str, settings: &VpnSettings) -> Result<MeshAddress, MeshError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > settings.limits().max_ffi_uri_len() {
        return Err(MeshError::InvalidArgument("invalid URI length"));
    }
    MeshAddress::parse(trimmed)
}

/// Outbound L3 routing decision for a packet read from TUN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundRoute {
    /// Destination matches this local node's overlay address.
    Local,
    /// Destination matches a known mesh peer's overlay IPv6 or CGNAT IPv4.
    Peer(NodeId),
    /// Non-overlay destination routed through the active authorized Exit Node.
    ExitNode(NodeId),
    /// No matching route (drop silently).
    Drop,
}

/// Local node overlay identity.
#[derive(Debug, Clone)]
pub struct LocalIdentity {
    pub node_id: NodeId,
    pub short_id: String,
    pub name: String,
    pub canonical_ipv6: Ipv6Addr,
    pub overlay_ipv6: Ipv6Addr,
    pub canonical_ipv4: Ipv4Addr,
    pub cgnat_ipv4: Ipv4Addr,
    pub listen_addr: String,
}

impl LocalIdentity {
    pub fn placeholder(name: &str, listen_addr: &str, settings: &VpnSettings) -> Self {
        Self::placeholder_with_plan(name, listen_addr, &AddressSpacePlan::canonical(), settings)
    }

    pub fn placeholder_with_plan(
        name: &str,
        listen_addr: &str,
        plan: &AddressSpacePlan,
        settings: &VpnSettings,
    ) -> Self {
        let node_id = NodeId::ZERO;
        let clean = sanitize_label(name, settings);
        let final_name = if clean.is_empty() {
            "local-node".to_string()
        } else {
            clean
        };
        let canonical_ipv6 = node_id.overlay_ipv6();
        let overlay_ipv6 = plan.ipv6_prefix.map_canonical_ipv6(canonical_ipv6);
        let canonical_ipv4 = deterministic_cgnat_ipv4(&node_id, settings);
        let cgnat_ipv4 = plan
            .ipv4_prefix
            .map(|c| c.derive_host_ip(&node_id, settings))
            .unwrap_or(canonical_ipv4);
        Self {
            short_id: short_node_id(&node_id, settings),
            name: final_name,
            canonical_ipv6,
            overlay_ipv6,
            canonical_ipv4,
            cgnat_ipv4,
            node_id,
            listen_addr: listen_addr.to_string(),
        }
    }

    pub fn from_node_id(
        node_id: NodeId,
        name: Option<&str>,
        listen_addr: SocketAddr,
        settings: &VpnSettings,
    ) -> Self {
        Self::from_node_id_with_plan(
            node_id,
            name,
            listen_addr,
            &AddressSpacePlan::canonical(),
            settings,
        )
    }

    pub fn from_node_id_with_plan(
        node_id: NodeId,
        name: Option<&str>,
        listen_addr: SocketAddr,
        plan: &AddressSpacePlan,
        settings: &VpnSettings,
    ) -> Self {
        let short_id = short_node_id(&node_id, settings);
        let clean_name = name
            .map(|n| sanitize_label(n, settings))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("node-{short_id}"));
        let canonical_ipv6 = node_id.overlay_ipv6();
        let overlay_ipv6 = plan.ipv6_prefix.map_canonical_ipv6(canonical_ipv6);
        let canonical_ipv4 = deterministic_cgnat_ipv4(&node_id, settings);
        let cgnat_ipv4 = plan
            .ipv4_prefix
            .map(|c| c.derive_host_ip(&node_id, settings))
            .unwrap_or(canonical_ipv4);
        Self {
            canonical_ipv6,
            overlay_ipv6,
            canonical_ipv4,
            cgnat_ipv4,
            node_id,
            short_id,
            name: clean_name,
            listen_addr: listen_addr.to_string(),
        }
    }

    pub fn fqdn(&self, settings: &VpnSettings) -> String {
        format!("{}.{}", self.name, settings.dns().suffix())
    }
}

/// Per-peer metadata, live transport status, and telemetry history.
#[derive(Clone)]
pub struct PeerEntry {
    pub node_id: NodeId,
    pub short_id: String,
    pub name: String,
    pub canonical_ipv6: Ipv6Addr,
    pub overlay_ipv6: Ipv6Addr,
    pub canonical_ipv4: Ipv4Addr,
    pub cgnat_ipv4: Ipv4Addr,
    pub can_exit: bool,
    pub relay_only: bool,
    pub connected: bool,
    pub reconnecting: bool,
    pub is_initiator: bool,
    pub floor: u64,
    pub transport: Option<TransportKind>,
    pub relay_trace: Option<RelayTrace>,
    pub rtt_ms: Option<u64>,
    pub last_ping_rtt_ms: Option<u64>,
    pub pending_ping: Option<(u64, Instant)>,
    pub rtt_min_ms: Option<u64>,
    pub rtt_max_ms: Option<u64>,
    pub rtt_avg_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub rtt_samples: VecDeque<u64>,
    pub loss_bp: Option<u32>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_messages: u64,
    pub rx_raw_bytes: u64,
    pub prev_rx_bytes: u64,
    pub prev_tx_bytes: u64,
    pub rx_mbps: f64,
    pub tx_mbps: f64,
    pub spoof_drops: u64,
    pub non_ip_drops: u64,
    pub tx_drops: u64,
    pub connected_since: Option<Instant>,
    pub last_rx_at: Option<Instant>,
    pub last_tx_at: Option<Instant>,
    pub last_record_seq: Option<u64>,
    pub last_record_num: Option<u64>,
    pub migrations_total: u64,
    pub rekeys_total: u64,
    pub reconnects_total: u64,
    pub history_rtt: VecDeque<f64>,
    pub history_mbps: VecDeque<f64>,
    pub note: String,
    pub saved_address: Option<MeshAddress>,
}

impl std::fmt::Debug for PeerEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerEntry")
            .field("node_id", &self.node_id)
            .field("short_id", &self.short_id)
            .field("name", &self.name)
            .field("overlay_ipv6", &self.overlay_ipv6)
            .field("cgnat_ipv4", &self.cgnat_ipv4)
            .field("can_exit", &self.can_exit)
            .field("connected", &self.connected)
            .field("has_saved_address", &self.saved_address.is_some())
            .finish()
    }
}

impl PeerEntry {
    pub fn new(
        node_id: NodeId,
        name: Option<&str>,
        cgnat_ipv4: Ipv4Addr,
        settings: &VpnSettings,
    ) -> Self {
        let short_id = short_node_id(&node_id, settings);
        let clean = name
            .map(|n| sanitize_label(n, settings))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("peer-{short_id}"));
        let hist_len = settings.queues().telemetry_history_len();
        let rtt_win_len = settings.queues().rtt_sample_window_len();
        let mut history_rtt = VecDeque::with_capacity(hist_len);
        let mut history_mbps = VecDeque::with_capacity(hist_len);
        history_rtt.resize(hist_len, 0.0);
        history_mbps.resize(hist_len, 0.0);
        let canonical_ipv6 = node_id.overlay_ipv6();
        let canonical_ipv4 = deterministic_cgnat_ipv4(&node_id, settings);
        Self {
            node_id,
            short_id,
            name: clean,
            canonical_ipv6,
            overlay_ipv6: canonical_ipv6,
            canonical_ipv4,
            cgnat_ipv4,
            can_exit: false,
            relay_only: false,
            connected: false,
            reconnecting: false,
            is_initiator: true,
            floor: 0,
            transport: None,
            relay_trace: None,
            rtt_ms: None,
            last_ping_rtt_ms: None,
            pending_ping: None,
            rtt_min_ms: None,
            rtt_max_ms: None,
            rtt_avg_ms: None,
            jitter_ms: None,
            rtt_samples: VecDeque::with_capacity(rtt_win_len),
            loss_bp: None,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_packets: 0,
            tx_packets: 0,
            rx_messages: 0,
            rx_raw_bytes: 0,
            prev_rx_bytes: 0,
            prev_tx_bytes: 0,
            rx_mbps: 0.0,
            tx_mbps: 0.0,
            spoof_drops: 0,
            non_ip_drops: 0,
            tx_drops: 0,
            connected_since: None,
            last_rx_at: None,
            last_tx_at: None,
            last_record_seq: None,
            last_record_num: None,
            migrations_total: 0,
            rekeys_total: 0,
            reconnects_total: 0,
            history_rtt,
            history_mbps,
            note: "Awaiting mesh session establishment.".to_string(),
            saved_address: None,
        }
    }

    pub fn fqdn(&self, settings: &VpnSettings) -> String {
        format!("{}.{}", self.name, settings.dns().suffix())
    }

    pub fn loss_pct(&self) -> Option<f64> {
        self.loss_bp.map(|bp| f64::from(bp) / 100.0)
    }

    pub fn status_str(&self) -> &'static str {
        if self.reconnecting {
            "reconnecting"
        } else if self.connected {
            "connected"
        } else {
            "offline"
        }
    }

    pub fn transport_kind_str(&self) -> &'static str {
        if !self.connected && !self.reconnecting {
            return "offline";
        }
        match &self.transport {
            Some(TransportKind::Direct(_)) => "direct_udp",
            Some(TransportKind::Relayed { .. }) => "relayed_udp",
            Some(TransportKind::RelayedTcp { .. }) => "relayed_tcp",
            None => "offline",
        }
    }

    pub fn transport_label(&self) -> String {
        if self.reconnecting {
            return "Reconnecting…".to_string();
        }
        if !self.connected {
            return "Offline".to_string();
        }
        let is_webrtc_peer = self
            .relay_trace
            .is_some_and(|t| t.client_transport() == RelayTransport::WebRtc);
        match &self.transport {
            Some(TransportKind::Direct(_)) => "Direct UDP".to_string(),
            Some(TransportKind::Relayed { .. }) => {
                let hop_count = self
                    .relay_trace
                    .map(|t| t.links().len())
                    .unwrap_or(1)
                    .max(1);
                if is_webrtc_peer {
                    if hop_count == 1 {
                        "Relayed · WebRTC".to_string()
                    } else {
                        format!("Relayed · {hop_count} Hops · WebRTC")
                    }
                } else if hop_count == 1 {
                    "Relayed · 1 Hop".to_string()
                } else {
                    format!("Relayed · {hop_count} Hops")
                }
            }
            Some(TransportKind::RelayedTcp { .. }) => {
                if is_webrtc_peer {
                    "TCP/443 · WebRTC".to_string()
                } else {
                    "TCP/443 Fallback".to_string()
                }
            }
            None => "Offline".to_string(),
        }
    }

    pub fn endpoint_str(&self) -> Option<String> {
        match &self.transport {
            Some(TransportKind::Direct(addr)) => Some(addr.to_string()),
            Some(TransportKind::Relayed { relay, .. }) => Some(relay.to_string()),
            Some(TransportKind::RelayedTcp { relay, .. }) => Some(relay.to_string()),
            None => None,
        }
    }

    /// Elapsed seconds since this peer entered the connected state (`0` when disconnected).
    pub fn session_uptime_sec(&self) -> u64 {
        if !self.connected {
            return 0;
        }
        self.connected_since
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0)
    }

    /// Elapsed seconds since the last authenticated `MessageReceived` from this peer.
    pub fn last_rx_age_sec(&self) -> Option<u64> {
        self.last_rx_at.map(|t| t.elapsed().as_secs())
    }

    /// Elapsed seconds since the last outbound datagram sent to this peer.
    pub fn last_tx_age_sec(&self) -> Option<u64> {
        self.last_tx_at.map(|t| t.elapsed().as_secs())
    }

    /// Number of relay hops observed in `relay_trace` (`0` if direct, disconnected, or unknown).
    pub fn hop_count(&self) -> u8 {
        if !self.connected && !self.reconnecting {
            return 0;
        }
        match &self.transport {
            Some(TransportKind::Direct(_)) | None => 0,
            Some(TransportKind::Relayed { .. }) | Some(TransportKind::RelayedTcp { .. }) => self
                .relay_trace
                .map(|t| u8::try_from(t.links().len()).unwrap_or(u8::MAX))
                .unwrap_or(0),
        }
    }

    /// Remote peer ingress transport (`"direct"`, `"udp"`, `"tcp"`, `"webrtc"`, or `None`).
    pub fn client_transport(&self) -> Option<&'static str> {
        if !self.connected && !self.reconnecting {
            return None;
        }
        match &self.transport {
            Some(TransportKind::Direct(_)) => Some("direct"),
            Some(TransportKind::Relayed { .. }) | Some(TransportKind::RelayedTcp { .. }) => {
                let trace = self.relay_trace?;
                match trace.client_transport() {
                    RelayTransport::Udp => Some("udp"),
                    RelayTransport::Tcp => Some("tcp"),
                    RelayTransport::WebRtc => Some("webrtc"),
                    RelayTransport::Unknown => None,
                }
            }
            None => None,
        }
    }

    /// Records a real RTT sample into the bounded window and updates min/max/avg/jitter stats.
    pub fn record_rtt_sample(&mut self, rtt_ms: u64, settings: &VpnSettings) {
        let cap = settings.queues().rtt_sample_window_len().max(1);
        while self.rtt_samples.len() >= cap {
            self.rtt_samples.pop_front();
        }
        self.rtt_samples.push_back(rtt_ms);
        self.recompute_rtt_stats();
    }

    fn recompute_rtt_stats(&mut self) {
        if self.rtt_samples.is_empty() {
            self.rtt_min_ms = None;
            self.rtt_max_ms = None;
            self.rtt_avg_ms = None;
            self.jitter_ms = None;
            return;
        }
        let mut min_v = u64::MAX;
        let mut max_v = 0u64;
        let mut sum: u128 = 0;
        let mut diff_sum: u128 = 0;
        let mut prev: Option<u64> = None;
        for &s in &self.rtt_samples {
            if s < min_v {
                min_v = s;
            }
            if s > max_v {
                max_v = s;
            }
            sum += u128::from(s);
            if let Some(p) = prev {
                diff_sum += u128::from(s.abs_diff(p));
            }
            prev = Some(s);
        }
        let count = self.rtt_samples.len();
        self.rtt_min_ms = Some(min_v);
        self.rtt_max_ms = Some(max_v);
        self.rtt_avg_ms = Some(sum as f64 / count as f64);
        self.jitter_ms = if count > 1 {
            Some(diff_sum as f64 / (count - 1) as f64)
        } else {
            Some(0.0)
        };
    }

    /// Applies a `PeerStatus` snapshot from `MeshService`.
    /// Returns `true` if `status.floor` advanced above a previously observed non-zero floor (rekey).
    pub fn apply_mesh_status(
        &mut self,
        status: &PeerStatus,
        global_relay_only: bool,
        settings: &VpnSettings,
    ) -> bool {
        let prev_floor = self.floor;
        let rekeyed = prev_floor > 0 && status.floor > prev_floor;
        if rekeyed {
            self.rekeys_total = self.rekeys_total.saturating_add(1);
        }

        self.connected = status.connected;
        if status.connected {
            self.reconnecting = false;
            if self.connected_since.is_none() {
                self.connected_since = Some(Instant::now());
            }
        } else {
            self.connected_since = None;
        }
        self.is_initiator = status.is_initiator;
        self.floor = status.floor;
        self.transport = status.transport.clone();
        self.relay_trace = status.relay_trace;
        self.rtt_ms = status.rtt_ms;
        if status.connected
            && let Some(rtt) = status.rtt_ms
        {
            self.record_rtt_sample(rtt, settings);
        }
        self.loss_bp = status.loss_bp;
        self.relay_only = global_relay_only;
        let is_webrtc_peer = self
            .relay_trace
            .is_some_and(|t| t.client_transport() == RelayTransport::WebRtc);
        self.note = match (
            &self.transport,
            self.connected,
            self.reconnecting,
            global_relay_only,
        ) {
            (_, _, true, _) => "Re-probing active circuits via PATH_CHALLENGE.".to_string(),
            (Some(TransportKind::Direct(addr)), true, false, _) => {
                format!("Direct UDP path active ({addr}).")
            }
            (Some(TransportKind::Relayed { relay, .. }), true, false, true) => {
                if is_webrtc_peer {
                    format!("Relay-only active via {relay} (remote browser peer via WebRTC).")
                } else {
                    format!("Relay-only active via {relay}: direct UDP probes suppressed.")
                }
            }
            (Some(TransportKind::Relayed { relay, .. }), true, false, false) => {
                let hops = self
                    .relay_trace
                    .map(|t| t.links().len())
                    .unwrap_or(1)
                    .max(1);
                if is_webrtc_peer {
                    format!(
                        "Relayed UDP path active via {relay} ({hops} hop{}, remote peer via WebRTC).",
                        if hops == 1 { "" } else { "s" }
                    )
                } else {
                    format!(
                        "Relayed UDP path active via {relay} ({hops} hop{}).",
                        if hops == 1 { "" } else { "s" }
                    )
                }
            }
            (Some(TransportKind::RelayedTcp { relay, .. }), true, false, _) => {
                if is_webrtc_peer {
                    format!("Tier-3 TCP/443 relay active via {relay} (remote peer via WebRTC).")
                } else {
                    format!("Tier-3 TCP/443 relay active via {relay}.")
                }
            }
            _ => "Peer offline; awaiting discovery or handshake.".to_string(),
        };
        rekeyed
    }

    /// Samples one telemetry tick (`interval_secs` elapsed since last sample).
    pub fn sample_telemetry(&mut self, interval_secs: f64, settings: &VpnSettings) {
        const BITS_PER_BYTE: f64 = 8.0;
        const BITS_PER_MEGABIT: f64 = 1_000_000.0;

        let dt = interval_secs.max(settings.timers().min_telemetry_dt_secs());
        let rx_effective = self.rx_raw_bytes.max(self.rx_bytes);
        let d_rx = rx_effective.saturating_sub(self.prev_rx_bytes);
        let d_tx = self.tx_bytes.saturating_sub(self.prev_tx_bytes);
        self.prev_rx_bytes = rx_effective;
        self.prev_tx_bytes = self.tx_bytes;

        self.rx_mbps = (d_rx as f64 * BITS_PER_BYTE) / (dt * BITS_PER_MEGABIT);
        self.tx_mbps = (d_tx as f64 * BITS_PER_BYTE) / (dt * BITS_PER_MEGABIT);

        let cap = settings.queues().telemetry_history_len();
        while self.history_rtt.len() >= cap {
            self.history_rtt.pop_front();
        }
        while self.history_mbps.len() >= cap {
            self.history_mbps.pop_front();
        }
        let rtt_sample = if self.connected {
            self.rtt_ms.unwrap_or(0) as f64
        } else {
            0.0
        };
        let mbps_sample = if self.connected {
            self.rx_mbps + self.tx_mbps
        } else {
            0.0
        };
        self.history_rtt.push_back(rtt_sample);
        self.history_mbps.push_back(mbps_sample);
    }
}

/// Bidirectional L3 overlay routing table & peer registry.
#[derive(Debug)]
pub struct Router {
    settings: VpnSettings,
    address_space: AddressSpacePlan,
    local: LocalIdentity,
    peers: HashMap<NodeId, PeerEntry>,
    peer_order: Vec<NodeId>,
    ipv6_to_node: HashMap<Ipv6Addr, NodeId>,
    ipv4_to_node: HashMap<Ipv4Addr, NodeId>,
    name_to_node: HashMap<String, NodeId>,
    dns_aliases: BTreeMap<String, NodeId>,
    active_exit_node: Option<NodeId>,
    exit_server: bool,
}

impl Router {
    pub fn new(local: LocalIdentity, settings: VpnSettings) -> Self {
        Self::with_address_space(local, AddressSpacePlan::canonical(), settings)
    }

    pub fn with_address_space(
        mut local: LocalIdentity,
        address_space: AddressSpacePlan,
        settings: VpnSettings,
    ) -> Self {
        local.overlay_ipv6 = address_space
            .ipv6_prefix
            .map_canonical_ipv6(local.canonical_ipv6);
        local.cgnat_ipv4 = address_space
            .ipv4_prefix
            .map(|c| c.derive_host_ip(&local.node_id, &settings))
            .unwrap_or(local.canonical_ipv4);
        let exit_server = settings.exit_server().default_enabled();
        Self {
            settings,
            address_space,
            local,
            peers: HashMap::new(),
            peer_order: Vec::new(),
            ipv6_to_node: HashMap::new(),
            ipv4_to_node: HashMap::new(),
            name_to_node: HashMap::new(),
            dns_aliases: BTreeMap::new(),
            active_exit_node: None,
            exit_server,
        }
    }

    pub fn address_space(&self) -> &AddressSpacePlan {
        &self.address_space
    }

    pub fn local(&self) -> &LocalIdentity {
        &self.local
    }

    pub fn set_local(&mut self, mut local: LocalIdentity) {
        local.overlay_ipv6 = self
            .address_space
            .ipv6_prefix
            .map_canonical_ipv6(local.canonical_ipv6);
        local.cgnat_ipv4 = self
            .address_space
            .ipv4_prefix
            .map(|c| c.derive_host_ip(&local.node_id, &self.settings))
            .unwrap_or(local.canonical_ipv4);
        self.local = local;
        // Re-check peer invariants in case the real local identity collides with a restored peer.
        let local_v4 = self.local.cgnat_ipv4;
        let local_name = self.local.name.clone();
        if let Some(colliding_id) = self.ipv4_to_node.remove(&local_v4) {
            let new_v4 = self.allocate_cgnat_ipv4(&colliding_id);
            if let Some(peer) = self.peers.get_mut(&colliding_id) {
                peer.cgnat_ipv4 = new_v4;
                self.ipv4_to_node.insert(new_v4, colliding_id);
            }
        }
        if let Some(colliding_id) = self.name_to_node.remove(&local_name)
            && let Some(short_id) = self.peers.get(&colliding_id).map(|p| p.short_id.clone())
        {
            let target = self.resolve_unique_peer_name(&local_name, &short_id, colliding_id);
            if let Some(peer) = self.peers.get_mut(&colliding_id) {
                peer.name = target.clone();
                self.name_to_node.insert(target, colliding_id);
            }
        }
        let local_short = self.local.short_id.clone();
        self.dns_aliases.remove(&local_name);
        self.dns_aliases.remove(&local_short);
    }

    /// Exports non-secret peer metadata (`node_id`, friendly name, `can_exit`, active exit)
    /// for crash-atomic desktop persistence.
    pub fn export_persisted_peers(&self) -> Vec<PersistedPeer> {
        let active = self.active_exit_node;
        self.peers_ordered()
            .map(|p| PersistedPeer {
                node_id: p.node_id,
                name: p.name.clone(),
                can_exit: p.can_exit,
                is_active_exit: p.can_exit && active == Some(p.node_id),
            })
            .collect()
    }

    /// Restores persisted non-secret peer metadata (`node_id`, friendly name, `can_exit`,
    /// active exit) into the routing table while enforcing all bounds and exit-node invariants.
    pub fn restore_persisted_peers(&mut self, peers: &[PersistedPeer], global_relay_only: bool) {
        for p in peers {
            let name_opt = (!p.name.is_empty()).then_some(p.name.as_str());
            if let Ok(entry) = self.upsert_peer(p.node_id, name_opt, None) {
                entry.relay_only = global_relay_only;
                if p.can_exit {
                    let _ = self.set_peer_exit_allowed(p.node_id, true);
                    if p.is_active_exit && self.active_exit_node.is_none() {
                        let _ = self.set_active_exit_node(Some(p.node_id));
                    }
                }
            }
        }
    }

    /// Exports explicit custom `*.mesh` DNS aliases for crash-atomic desktop persistence.
    pub fn export_persisted_dns_aliases(&self) -> Vec<PersistedDnsAlias> {
        self.dns_aliases
            .iter()
            .filter(|(_, nid)| self.peers.contains_key(*nid))
            .take(self.settings.dns().max_dns_bindings())
            .map(|(label, &node_id)| PersistedDnsAlias {
                label: label.clone(),
                node_id,
            })
            .collect()
    }

    /// Restores persisted custom `*.mesh` DNS aliases for known peers, enforcing
    /// RFC 1035 label validation, collision protection, and `max_dns_bindings()`.
    pub fn restore_persisted_dns_aliases(&mut self, aliases: &[PersistedDnsAlias]) {
        for alias in aliases {
            let ident = alias.node_id.to_string();
            let _ = self.bind_dns_name(&alias.label, &ident);
        }
    }

    /// Binds a custom `*.mesh` DNS label (e.g. `api`, `db.staging`) to a paired peer.
    ///
    /// Replaces an existing binding with the same label; rejects collisions with the local
    /// hostname or another peer's primary hostname / short_id.
    pub fn bind_dns_name(
        &mut self,
        label: &str,
        peer_ident: &str,
    ) -> Result<DnsBinding, crate::engine::VpnError> {
        let clean = validate_dns_binding_label(label, &self.settings)?;
        let peer_id = self
            .find_peer_id(peer_ident)
            .ok_or(crate::engine::VpnError::NotFound)?;

        if clean == self.local.name || clean == self.local.short_id {
            return Err(crate::engine::VpnError::InvalidArgument(
                "DNS name collides with local hostname",
            ));
        }
        if self
            .name_to_node
            .get(&clean)
            .is_some_and(|&owner| owner != peer_id)
            || self
                .peers
                .values()
                .any(|p| p.node_id != peer_id && p.short_id == clean)
        {
            return Err(crate::engine::VpnError::InvalidArgument(
                "DNS name collides with another peer's primary hostname",
            ));
        }

        if !self.dns_aliases.contains_key(&clean)
            && self.dns_aliases.len() >= self.settings.dns().max_dns_bindings()
        {
            return Err(crate::engine::VpnError::Busy);
        }

        self.dns_aliases.insert(clean.clone(), peer_id);
        let peer = self
            .peers
            .get(&peer_id)
            .ok_or(crate::engine::VpnError::NotFound)?;
        Ok(DnsBinding {
            fqdn: format!("{clean}.{}", self.settings.dns().suffix()),
            label: clean,
            node_id: peer.node_id,
            overlay_ipv6: peer.overlay_ipv6,
            cgnat_ipv4: peer.cgnat_ipv4,
        })
    }

    /// Removes an explicit custom `*.mesh` DNS binding by label (with or without `.mesh`).
    /// Returns the normalized label on success, or `VpnError::NotFound` if unbound.
    pub fn unbind_dns_name(&mut self, label: &str) -> Result<String, crate::engine::VpnError> {
        let clean = validate_dns_binding_label(label, &self.settings)?;
        if self.dns_aliases.remove(&clean).is_none() {
            return Err(crate::engine::VpnError::NotFound);
        }
        Ok(clean)
    }

    /// Lists all active custom `*.mesh` DNS bindings in deterministic label order,
    /// resolved dynamically to each target peer's active overlay IPv6 & CGNAT IPv4.
    pub fn list_dns_bindings(&self) -> Vec<DnsBinding> {
        let suffix = self.settings.dns().suffix();
        self.dns_aliases
            .iter()
            .filter_map(|(label, nid)| {
                let peer = self.peers.get(nid)?;
                Some(DnsBinding {
                    label: label.clone(),
                    fqdn: format!("{label}.{suffix}"),
                    node_id: peer.node_id,
                    overlay_ipv6: peer.overlay_ipv6,
                    cgnat_ipv4: peer.cgnat_ipv4,
                })
            })
            .collect()
    }

    /// Counts active custom `*.mesh` DNS bindings whose target peer is still registered.
    pub(crate) fn dns_binding_count(&self) -> usize {
        self.dns_aliases
            .values()
            .filter(|nid| self.peers.contains_key(*nid))
            .count()
    }

    /// Resolves ONLY an exact explicit custom `*.mesh` DNS alias (never falling back to
    /// rightmost labels or primary hostnames). Used by `MultiIdentityHub` split-DNS.
    pub(crate) fn resolve_dns_exact_alias(&self, host_label: &str) -> Option<(Ipv6Addr, Ipv4Addr)> {
        let trimmed = host_label.trim();
        if trimmed.is_empty() || !trimmed.is_ascii() {
            return None;
        }
        let lowered = trimmed.to_ascii_lowercase();
        let suffix_dot = format!(".{}", self.settings.dns().suffix());
        let suffix_dot_root = format!("{suffix_dot}.");
        let without_suffix = lowered
            .strip_suffix(&suffix_dot_root)
            .or_else(|| lowered.strip_suffix(&suffix_dot))
            .unwrap_or(&lowered);

        if without_suffix.is_empty() || without_suffix.split('.').any(str::is_empty) {
            return None;
        }
        let &nid = self.dns_aliases.get(without_suffix)?;
        let peer = self.peers.get(&nid)?;
        Some((peer.overlay_ipv6, peer.cgnat_ipv4))
    }

    /// Resolves a `*.mesh` hostname (explicit DNS binding, local node, peer primary hostname,
    /// or peer short_id) to `(overlay_ipv6, cgnat_ipv4)`.
    pub fn resolve_dns(&self, host_label: &str) -> Option<(Ipv6Addr, Ipv4Addr)> {
        let trimmed = host_label.trim();
        if trimmed.is_empty() || !trimmed.is_ascii() {
            return None;
        }
        let lowered = trimmed.to_ascii_lowercase();
        let suffix_dot = format!(".{}", self.settings.dns().suffix());
        let suffix_dot_root = format!("{suffix_dot}.");
        let without_suffix = lowered
            .strip_suffix(&suffix_dot_root)
            .or_else(|| lowered.strip_suffix(&suffix_dot))
            .unwrap_or(&lowered);

        if without_suffix.is_empty() || without_suffix.split('.').any(str::is_empty) {
            return None;
        }

        // 1. Exact explicit custom DNS binding (supports single-label `api` and multi-label `db.staging`).
        if let Some(&nid) = self.dns_aliases.get(without_suffix)
            && let Some(peer) = self.peers.get(&nid)
        {
            return Some((peer.overlay_ipv6, peer.cgnat_ipv4));
        }

        // 2. Rightmost label lookup (never collapses `sub.host` into `subhost`).
        let rightmost = match without_suffix.rsplit_once('.') {
            Some((_, label)) => label,
            None => without_suffix,
        };
        if rightmost.is_empty() {
            return None;
        }
        if let Some(&nid) = self.dns_aliases.get(rightmost)
            && let Some(peer) = self.peers.get(&nid)
        {
            return Some((peer.overlay_ipv6, peer.cgnat_ipv4));
        }
        let clean = sanitize_label(rightmost, &self.settings);
        if clean.is_empty() {
            return None;
        }
        if clean == self.local.name || clean == self.local.short_id {
            return Some((self.local.overlay_ipv6, self.local.cgnat_ipv4));
        }
        if let Some(&nid) = self.name_to_node.get(&clean)
            && let Some(peer) = self.peers.get(&nid)
        {
            return Some((peer.overlay_ipv6, peer.cgnat_ipv4));
        }
        self.peers
            .values()
            .find(|p| p.short_id == clean)
            .map(|p| (p.overlay_ipv6, p.cgnat_ipv4))
    }

    pub fn active_exit_node(&self) -> Option<NodeId> {
        self.active_exit_node
    }

    pub fn exit_server(&self) -> bool {
        self.exit_server
    }

    pub fn set_exit_server(&mut self, enabled: bool) {
        self.exit_server = enabled;
    }

    pub fn peer(&self, node_id: &NodeId) -> Option<&PeerEntry> {
        self.peers.get(node_id)
    }

    pub fn peer_mut(&mut self, node_id: &NodeId) -> Option<&mut PeerEntry> {
        self.peers.get_mut(node_id)
    }

    pub fn peers_ordered(&self) -> impl Iterator<Item = &PeerEntry> {
        self.peer_order.iter().filter_map(|id| self.peers.get(id))
    }

    pub fn peers_mut(&mut self) -> impl Iterator<Item = &mut PeerEntry> {
        self.peers.values_mut()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    fn allocate_cgnat_ipv4(&self, node_id: &NodeId) -> Ipv4Addr {
        let cidr = self
            .address_space
            .ipv4_prefix
            .unwrap_or_else(AddressSpacePlan::canonical_ipv4_cidr);
        let mut candidate = cidr.derive_host_ip(node_id, &self.settings);
        let limit = self.settings.tunnel().cgnat_collision_probe_limit();
        let step_cap = self.settings.tunnel().ipv4_host_probe_step_cap();
        for _ in 0..limit {
            let collides_local = candidate == self.local.cgnat_ipv4;
            let collides_peer = self
                .ipv4_to_node
                .get(&candidate)
                .is_some_and(|existing| existing != node_id);
            if !collides_local && !collides_peer {
                return candidate;
            }
            candidate = cidr.next_host_ip(candidate, step_cap);
        }
        candidate
    }

    fn resolve_unique_peer_name(&self, clean: &str, short_id: &str, owner_id: NodeId) -> String {
        let collides_local = clean == self.local.name;
        let collides_other = self
            .name_to_node
            .get(clean)
            .is_some_and(|&existing| existing != owner_id);
        let collides_alias = self
            .dns_aliases
            .get(clean)
            .is_some_and(|&existing| existing != owner_id);
        if collides_local || collides_other || collides_alias {
            format!("{clean}-{short_id}")
        } else {
            clean.to_string()
        }
    }

    /// Inserts or updates a peer in the routing table, respecting `max_peers()`.
    pub fn upsert_peer(
        &mut self,
        node_id: NodeId,
        name: Option<&str>,
        saved_address: Option<MeshAddress>,
    ) -> Result<&mut PeerEntry, MeshError> {
        if node_id == NodeId::ZERO {
            return Err(MeshError::InvalidArgument("cannot register zero NodeId"));
        }
        if self.peers.contains_key(&node_id) {
            if let Some(new_name) = name {
                let clean = sanitize_label(new_name, &self.settings);
                if !clean.is_empty() {
                    let short_id = self
                        .peers
                        .get(&node_id)
                        .map(|e| e.short_id.clone())
                        .unwrap_or_default();
                    let target_name = self.resolve_unique_peer_name(&clean, &short_id, node_id);
                    if let Some(entry) = self.peers.get_mut(&node_id)
                        && entry.name != target_name
                    {
                        if self.name_to_node.get(&entry.name) == Some(&node_id) {
                            self.name_to_node.remove(&entry.name);
                        }
                        entry.name = target_name.clone();
                        self.name_to_node.insert(target_name, node_id);
                    }
                }
            }
            if let Some(addr) = saved_address
                && let Some(entry) = self.peers.get_mut(&node_id)
            {
                entry.saved_address = Some(addr);
            }
            return Ok(self.peers.get_mut(&node_id).unwrap());
        }

        if self.peers.len() >= self.settings.limits().max_peers() {
            return Err(MeshError::Busy);
        }

        let cgnat = self.allocate_cgnat_ipv4(&node_id);
        let mut entry = PeerEntry::new(node_id, name, cgnat, &self.settings);
        entry.overlay_ipv6 = self
            .address_space
            .ipv6_prefix
            .map_canonical_ipv6(entry.canonical_ipv6);
        entry.saved_address = saved_address;

        // Disambiguate duplicate human names deterministically with short_id.
        entry.name = self.resolve_unique_peer_name(&entry.name, &entry.short_id, node_id);

        let overlay_v6 = entry.overlay_ipv6;
        let label = entry.name.clone();
        self.ipv6_to_node.insert(overlay_v6, node_id);
        self.ipv4_to_node.insert(cgnat, node_id);
        self.name_to_node.insert(label, node_id);
        self.peer_order.push(node_id);
        self.peers.insert(node_id, entry);
        Ok(self.peers.get_mut(&node_id).unwrap())
    }

    /// Resolves a peer by full NodeId (hex/b64url), short_id prefix, or name (with or without `.mesh`).
    pub fn find_peer_id(&self, ident: &str) -> Option<NodeId> {
        let trimmed = ident.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(nid) = NodeId::from_b64url_or_hex(trimmed)
            && self.peers.contains_key(&nid)
        {
            return Some(nid);
        }
        let clean = sanitize_label(trimmed, &self.settings);
        if let Some(&nid) = self.name_to_node.get(&clean) {
            return Some(nid);
        }
        let lower = trimmed.to_ascii_lowercase();
        self.peers
            .values()
            .find(|p| p.short_id == lower || p.name == lower)
            .map(|p| p.node_id)
    }

    /// Renames an existing peer with collision-safe unique naming (updates `name_to_node`).
    /// Returns `(node_id, old_name, new_unique_name)` on success.
    pub fn rename_peer(
        &mut self,
        ident: &str,
        new_name: &str,
    ) -> Result<(NodeId, String, String), crate::engine::VpnError> {
        let clean = sanitize_label(new_name, &self.settings);
        if clean.is_empty() {
            return Err(crate::engine::VpnError::InvalidArgument(
                "peer name cannot be empty",
            ));
        }
        let node_id = self
            .find_peer_id(ident)
            .ok_or(crate::engine::VpnError::NotFound)?;
        let (old_name, short_id) = {
            let entry = self
                .peers
                .get(&node_id)
                .ok_or(crate::engine::VpnError::NotFound)?;
            (entry.name.clone(), entry.short_id.clone())
        };
        let target_name = self.resolve_unique_peer_name(&clean, &short_id, node_id);
        if old_name != target_name {
            if self.name_to_node.get(&old_name) == Some(&node_id) {
                self.name_to_node.remove(&old_name);
            }
            if let Some(entry) = self.peers.get_mut(&node_id) {
                entry.name = target_name.clone();
            }
            self.name_to_node.insert(target_name.clone(), node_id);
        }
        Ok((node_id, old_name, target_name))
    }

    /// Removes a peer from all routing/lookup tables and clears `active_exit_node` if matched.
    pub fn remove_peer(&mut self, ident: &str) -> Option<PeerEntry> {
        let node_id = self.find_peer_id(ident)?;
        let entry = self.peers.remove(&node_id)?;
        self.peer_order.retain(|id| id != &node_id);
        if self.ipv6_to_node.get(&entry.overlay_ipv6) == Some(&node_id) {
            self.ipv6_to_node.remove(&entry.overlay_ipv6);
        }
        if self.ipv4_to_node.get(&entry.cgnat_ipv4) == Some(&node_id) {
            self.ipv4_to_node.remove(&entry.cgnat_ipv4);
        }
        if self.name_to_node.get(&entry.name) == Some(&node_id) {
            self.name_to_node.remove(&entry.name);
        }
        self.dns_aliases.retain(|_, nid| *nid != node_id);
        if self.active_exit_node == Some(node_id) {
            self.active_exit_node = None;
        }
        Some(entry)
    }

    /// Grants or revokes exit-node authorization for a peer.
    /// Revoking permission automatically clears `active_exit_node` if that peer was active.
    pub fn set_peer_exit_allowed(&mut self, node_id: NodeId, allowed: bool) -> bool {
        let Some(peer) = self.peers.get_mut(&node_id) else {
            return false;
        };
        peer.can_exit = allowed;
        if !allowed && self.active_exit_node == Some(node_id) {
            self.active_exit_node = None;
        }
        true
    }

    /// Selects or clears the active exit node. Fails if the target peer is unknown or lacks `can_exit`.
    pub fn set_active_exit_node(&mut self, target: Option<NodeId>) -> Result<(), MeshError> {
        match target {
            None => {
                self.active_exit_node = None;
                Ok(())
            }
            Some(nid) => {
                let Some(peer) = self.peers.get(&nid) else {
                    return Err(MeshError::InvalidArgument("unknown exit peer"));
                };
                if !peer.can_exit {
                    return Err(MeshError::Rejected);
                }
                self.active_exit_node = Some(nid);
                Ok(())
            }
        }
    }

    /// Returns whether `sender` is BOTH authorized (`can_exit`) and currently active as Exit Node.
    pub fn is_authorized_active_exit(&self, sender: &NodeId) -> bool {
        self.active_exit_node == Some(*sender) && self.peers.get(sender).is_some_and(|p| p.can_exit)
    }

    /// Returns whether `peer_id` is authorized to forward exit traffic through this node
    /// when server-side Exit Node mode (`exit_server`) is enabled.
    pub fn is_authorized_exit_client(&self, peer_id: &NodeId) -> bool {
        self.exit_server && self.peers.get(peer_id).is_some_and(|p| p.can_exit)
    }

    /// Resolves the outbound route for an IP packet read from the local TUN device,
    /// enforcing exit-server return-traffic authorization when `exit_server` is enabled.
    ///
    /// When `exit_server == false`, behaves identically to [`Self::resolve_outbound`].
    /// When `exit_server == true`:
    /// - Local-origin traffic (`src_ip == local.overlay_ipv6 / local.cgnat_ipv4`) routes to any
    ///   known mesh peer as usual.
    /// - External return traffic (`is_valid_exit_ip(src_ip)`) addressed to a known peer's
    ///   overlay IP is forwarded ONLY if that peer is explicitly authorized (`can_exit == true`).
    /// - Peer-to-peer lateral traffic, loopback/link-local/DNS-spoofed sources, or return traffic
    ///   for unauthorized/unknown peers is dropped.
    pub fn resolve_outbound_with_src(
        &self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        cgnat_enabled: bool,
    ) -> OutboundRoute {
        if !self.exit_server {
            return self.resolve_outbound(dst_ip, cgnat_enabled);
        }

        let is_local_src = match src_ip {
            IpAddr::V6(v6) => v6 == self.local.overlay_ipv6,
            IpAddr::V4(v4) => cgnat_enabled && v4 == self.local.cgnat_ipv4,
        };

        match dst_ip {
            IpAddr::V6(v6) => {
                if v6 == self.local.overlay_ipv6 {
                    return OutboundRoute::Local;
                }
                if let Some(&peer_id) = self.ipv6_to_node.get(&v6) {
                    if is_local_src
                        || (self.is_authorized_exit_client(&peer_id)
                            && is_valid_exit_ip(src_ip, &self.address_space, &self.settings))
                    {
                        return OutboundRoute::Peer(peer_id);
                    }
                    return OutboundRoute::Drop;
                }
                if is_local_src
                    && is_routable_exit_dst(dst_ip, &self.address_space, &self.settings)
                    && let Some(exit_id) = self.active_exit_node
                    && self.is_authorized_active_exit(&exit_id)
                {
                    return OutboundRoute::ExitNode(exit_id);
                }
                OutboundRoute::Drop
            }
            IpAddr::V4(v4) => {
                if cgnat_enabled && v4 == self.local.cgnat_ipv4 {
                    return OutboundRoute::Local;
                }
                if cgnat_enabled && let Some(&peer_id) = self.ipv4_to_node.get(&v4) {
                    if is_local_src
                        || (self.is_authorized_exit_client(&peer_id)
                            && is_valid_exit_ip(src_ip, &self.address_space, &self.settings))
                    {
                        return OutboundRoute::Peer(peer_id);
                    }
                    return OutboundRoute::Drop;
                }
                if is_local_src
                    && is_routable_exit_dst(dst_ip, &self.address_space, &self.settings)
                    && let Some(exit_id) = self.active_exit_node
                    && self.is_authorized_active_exit(&exit_id)
                {
                    return OutboundRoute::ExitNode(exit_id);
                }
                OutboundRoute::Drop
            }
        }
    }

    /// Resolves the outbound route for an IP packet read from the local TUN device.
    pub fn resolve_outbound(&self, dst_ip: IpAddr, cgnat_enabled: bool) -> OutboundRoute {
        match dst_ip {
            IpAddr::V6(v6) => {
                if v6 == self.local.overlay_ipv6 {
                    return OutboundRoute::Local;
                }
                if let Some(&peer_id) = self.ipv6_to_node.get(&v6) {
                    return OutboundRoute::Peer(peer_id);
                }
                if is_routable_exit_dst(dst_ip, &self.address_space, &self.settings)
                    && let Some(exit_id) = self.active_exit_node
                    && self.is_authorized_active_exit(&exit_id)
                {
                    return OutboundRoute::ExitNode(exit_id);
                }
                OutboundRoute::Drop
            }
            IpAddr::V4(v4) => {
                if cgnat_enabled && v4 == self.local.cgnat_ipv4 {
                    return OutboundRoute::Local;
                }
                if cgnat_enabled && let Some(&peer_id) = self.ipv4_to_node.get(&v4) {
                    return OutboundRoute::Peer(peer_id);
                }
                if is_routable_exit_dst(dst_ip, &self.address_space, &self.settings)
                    && let Some(exit_id) = self.active_exit_node
                    && self.is_authorized_active_exit(&exit_id)
                {
                    return OutboundRoute::ExitNode(exit_id);
                }
                OutboundRoute::Drop
            }
        }
    }
}

fn is_routable_exit_dst(ip: IpAddr, plan: &AddressSpacePlan, settings: &VpnSettings) -> bool {
    let tun = settings.tunnel();
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_link_local()
                && !tun.is_overlay_ipv4_in_plan(v4, plan)
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && (seg0 & 0xffc0) != 0xfe80
                && !tun.is_overlay_ipv6_in_plan(v6, plan)
        }
    }
}

impl DnsLookup for Router {
    fn lookup_mesh_host(&self, host_label: &str) -> Option<(Ipv6Addr, Ipv4Addr)> {
        self.resolve_dns(host_label)
    }
}
