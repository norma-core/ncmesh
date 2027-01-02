//! Pure, bounded IPv4/IPv6 header parser, strict L3 anti-spoof filter,
//! and minimal RFC 1035 UDP/53 split-DNS responder for `*.mesh`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::addr_space::AddressSpacePlan;
use crate::settings::VpnSettings;

const IP_PROTO_IPV6_HOPOPTS: u8 = 0;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const IP_PROTO_IPV6_ROUTING: u8 = 43;
const IP_PROTO_IPV6_FRAG: u8 = 44;
const IP_PROTO_ICMPV6: u8 = 58;
const IP_PROTO_IPV6_DSTOPTS: u8 = 60;
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;
const DNS_RCODE_NOERROR: u16 = 0;
const DNS_RCODE_NXDOMAIN: u16 = 3;
const DNS_RCODE_REFUSED: u16 = 5;
const DNS_NAME_POINTER_QNAME: [u8; 2] = [0xc0, 0x0c];

/// IP address family version parsed from packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    V4,
    V6,
}

impl IpVersion {
    pub const fn af_code(self) -> u8 {
        match self {
            Self::V4 => 4,
            Self::V6 => 6,
        }
    }
}

/// Zero-allocation parsed view of an IPv4 or IPv6 L3 packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedPacket {
    pub version: IpVersion,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub protocol: u8,
    pub payload_offset: usize,
    pub total_len: usize,
    pub is_non_initial_fragment: bool,
}

/// Reason a raw L3 packet failed header validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketError {
    Empty,
    TooLarge,
    UnsupportedVersion(u8),
    TruncatedHeader,
    InvalidHeaderLength,
    LengthMismatch,
}

/// Parses and validates an IPv4 or IPv6 packet header without heap allocation.
pub fn parse_ip_packet(packet: &[u8], settings: &VpnSettings) -> Result<ParsedPacket, PacketError> {
    let tun = settings.tunnel();
    if packet.is_empty() {
        return Err(PacketError::Empty);
    }
    if packet.len() > tun.max_ip_packet_len() {
        return Err(PacketError::TooLarge);
    }
    let version = packet[0] >> 4;
    match version {
        4 => {
            let min_hdr = tun.ipv4_min_header_len();
            if packet.len() < min_hdr {
                return Err(PacketError::TruncatedHeader);
            }
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < min_hdr || ihl > packet.len() {
                return Err(PacketError::InvalidHeaderLength);
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total_len < ihl || total_len > packet.len() {
                return Err(PacketError::LengthMismatch);
            }
            let frag_offset = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
            let protocol = packet[9];
            let src_ip = IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            Ok(ParsedPacket {
                version: IpVersion::V4,
                src_ip,
                dst_ip,
                protocol,
                payload_offset: ihl,
                total_len,
                is_non_initial_fragment: frag_offset != 0,
            })
        }
        6 => {
            let hdr_len = tun.ipv6_header_len();
            if packet.len() < hdr_len {
                return Err(PacketError::TruncatedHeader);
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let total_len = hdr_len
                .checked_add(payload_len)
                .ok_or(PacketError::LengthMismatch)?;
            if total_len > packet.len() {
                return Err(PacketError::LengthMismatch);
            }
            let mut next_hdr = packet[6];
            let mut payload_offset = hdr_len;
            let mut is_non_initial_fragment = false;
            let max_ext = tun.max_ipv6_ext_headers();
            for _ in 0..max_ext {
                match next_hdr {
                    IP_PROTO_IPV6_HOPOPTS | IP_PROTO_IPV6_ROUTING | IP_PROTO_IPV6_DSTOPTS => {
                        if payload_offset + 8 > total_len {
                            return Err(PacketError::TruncatedHeader);
                        }
                        let ext_next = packet[payload_offset];
                        let ext_len = (usize::from(packet[payload_offset + 1]) + 1) * 8;
                        let next_off = payload_offset
                            .checked_add(ext_len)
                            .ok_or(PacketError::InvalidHeaderLength)?;
                        if next_off > total_len {
                            return Err(PacketError::TruncatedHeader);
                        }
                        next_hdr = ext_next;
                        payload_offset = next_off;
                    }
                    IP_PROTO_IPV6_FRAG => {
                        if payload_offset + 8 > total_len {
                            return Err(PacketError::TruncatedHeader);
                        }
                        let ext_next = packet[payload_offset];
                        let frag_field = u16::from_be_bytes([
                            packet[payload_offset + 2],
                            packet[payload_offset + 3],
                        ]);
                        let frag_offset = frag_field >> 3;
                        payload_offset += 8;
                        next_hdr = ext_next;
                        if frag_offset != 0 {
                            is_non_initial_fragment = true;
                            break;
                        }
                    }
                    _ => break,
                }
            }
            let mut src_octets = [0u8; 16];
            let mut dst_octets = [0u8; 16];
            src_octets.copy_from_slice(&packet[8..24]);
            dst_octets.copy_from_slice(&packet[24..40]);
            Ok(ParsedPacket {
                version: IpVersion::V6,
                src_ip: IpAddr::V6(Ipv6Addr::from(src_octets)),
                dst_ip: IpAddr::V6(Ipv6Addr::from(dst_octets)),
                protocol: next_hdr,
                payload_offset,
                total_len,
                is_non_initial_fragment,
            })
        }
        other => Err(PacketError::UnsupportedVersion(other)),
    }
}

/// Decision of the strict inbound L3 anti-spoof filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AntiSpoofVerdict {
    Allow,
    DropSpoofed,
}

/// Strict L3 anti-spoof validation for inbound packets from an authenticated mesh peer.
///
/// Enforces:
/// - `packet.src_ip == peer_overlay_ipv6`, OR
/// - `cgnat_enabled && packet.src_ip == peer_cgnat_ipv4`, OR
/// - `peer_is_active_authorized_exit` AND `packet.src_ip` is a valid non-local, non-multicast,
///   non-overlay IP (excluding canonical `fd00::/16` / `100.64.0.0/10`, active shifted prefixes,
///   and local split-DNS server IPs).
pub fn validate_inbound_source(
    parsed: &ParsedPacket,
    peer_overlay_ipv6: Ipv6Addr,
    peer_cgnat_ipv4: Option<Ipv4Addr>,
    peer_is_active_authorized_exit: bool,
    plan: &AddressSpacePlan,
    settings: &VpnSettings,
) -> AntiSpoofVerdict {
    match parsed.src_ip {
        IpAddr::V6(src_v6) if src_v6 == peer_overlay_ipv6 => AntiSpoofVerdict::Allow,
        IpAddr::V4(src_v4) if peer_cgnat_ipv4 == Some(src_v4) => AntiSpoofVerdict::Allow,
        other if peer_is_active_authorized_exit && is_valid_exit_ip(other, plan, settings) => {
            AntiSpoofVerdict::Allow
        }
        _ => AntiSpoofVerdict::DropSpoofed,
    }
}

/// Validates whether an inbound packet's destination IP from an authenticated peer is
/// permitted to enter the local TUN device.
///
/// Enforces:
/// - Packets addressed to this node's own canonical overlay IPv6 or CGNAT IPv4 are always allowed.
/// - Packets from this client's active authorized Exit Node (e.g. RFC 5737 fallback IPv4 replies
///   when IPv4 overlay is disabled) are allowed for non-local, non-overlay, non-DNS destinations.
/// - When `exit_server_enabled && peer_exit_authorized`, external routable IPv4/IPv6 destinations
///   (excluding loopback, unspecified, link-local, multicast, broadcast, overlay prefixes, local
///   split-DNS servers, and IPv4-mapped IPv6) are allowed for OS NAT/egress.
/// - All other destinations (including peer-to-peer lateral targets, loopback, link-local,
///   split-DNS servers, or external traffic from unauthorized peers) are dropped.
#[allow(clippy::too_many_arguments)]
pub fn validate_inbound_destination(
    parsed: &ParsedPacket,
    local_canonical_ipv6: Ipv6Addr,
    local_canonical_ipv4: Option<Ipv4Addr>,
    peer_is_active_authorized_exit: bool,
    exit_server_enabled: bool,
    peer_exit_authorized: bool,
    plan: &AddressSpacePlan,
    settings: &VpnSettings,
) -> AntiSpoofVerdict {
    match parsed.dst_ip {
        IpAddr::V6(dst_v6) if dst_v6 == local_canonical_ipv6 => AntiSpoofVerdict::Allow,
        IpAddr::V4(dst_v4) if local_canonical_ipv4 == Some(dst_v4) => AntiSpoofVerdict::Allow,
        other if peer_is_active_authorized_exit && is_valid_exit_ip(other, plan, settings) => {
            AntiSpoofVerdict::Allow
        }
        other
            if exit_server_enabled
                && peer_exit_authorized
                && (parsed.version == IpVersion::V6 || local_canonical_ipv4.is_some())
                && is_valid_exit_ip(other, plan, settings) =>
        {
            AntiSpoofVerdict::Allow
        }
        _ => AntiSpoofVerdict::DropSpoofed,
    }
}

/// Returns whether `ip` is a valid non-local, non-overlay, non-DNS external exit address
/// (suitable as an Exit Node inbound `src_ip`, exit-server inbound `dst_ip`, or exit-server
/// return `src_ip`).
pub fn is_valid_exit_ip(ip: IpAddr, plan: &AddressSpacePlan, settings: &VpnSettings) -> bool {
    let tun = settings.tunnel();
    if settings.dns().is_local_dns_server(ip) || plan.is_local_dns_server(ip) {
        return false;
    }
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
            if v6.to_ipv4_mapped().is_some() {
                return false;
            }
            let seg0 = v6.segments()[0];
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && (seg0 & 0xffc0) != 0xfe80
                && !tun.is_overlay_ipv6_in_plan(v6, plan)
        }
    }
}

/// Lookup interface used by the pure split-DNS responder to resolve `<host>.mesh`.
pub trait DnsLookup {
    fn lookup_mesh_host(&self, host_label: &str) -> Option<(Ipv6Addr, Ipv4Addr)>;

    /// Whether `maybe_answer_mesh_dns` should fall back to looking up the rightmost label
    /// when a multi-label `host_part` misses. Implementations that perform their own
    /// multi-label & identity-scoped resolution (such as `MultiIdentityHub`) return `false`
    /// so `<unknown>.<identity>.mesh` returns `NXDOMAIN` instead of `<identity>`'s own IP.
    fn allow_rightmost_fallback(&self, _host_part: &str) -> bool {
        true
    }
}

/// Outcome of inspecting an outbound packet for local `*.mesh` UDP/53 split-DNS interception.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitDnsOutcome {
    /// Not a UDP/53 query for `*.mesh`; continue normal L3 routing.
    NotMeshDns,
    /// Answered locally; inject this complete L3 reply packet back into TUN.
    Reply { packet: Vec<u8>, af: u8 },
}

/// Inspects an outbound IP packet and, if it is a UDP/53 RFC 1035 query for `*.mesh`,
/// synthesizes a complete IPv4/IPv6 UDP DNS response packet directly from `lookup`.
///
/// Non-`.mesh` queries sent directly to the active local split-DNS server (`dns_v6` or `dns_v4`)
/// receive an immediate local `REFUSED` reply so OS resolvers never hang or leak them.
pub fn maybe_answer_mesh_dns<L: DnsLookup>(
    raw_packet: &[u8],
    parsed: &ParsedPacket,
    lookup: &L,
    cgnat_ipv4_enabled: bool,
    dns_v6: Ipv6Addr,
    dns_v4: Option<Ipv4Addr>,
    settings: &VpnSettings,
) -> SplitDnsOutcome {
    let dns_cfg = settings.dns();
    let tun_cfg = settings.tunnel();
    if parsed.protocol != IP_PROTO_UDP || parsed.is_non_initial_fragment {
        return SplitDnsOutcome::NotMeshDns;
    }
    if parsed.version == IpVersion::V4 {
        if raw_packet.len() < 8 {
            return SplitDnsOutcome::NotMeshDns;
        }
        let flags_frag = u16::from_be_bytes([raw_packet[6], raw_packet[7]]);
        if (flags_frag & 0x3fff) != 0 {
            return SplitDnsOutcome::NotMeshDns;
        }
    }
    let udp_start = parsed.payload_offset;
    let udp_end = parsed.total_len;
    if udp_end.saturating_sub(udp_start) < tun_cfg.udp_header_len() {
        return SplitDnsOutcome::NotMeshDns;
    }
    let udp = &raw_packet[udp_start..udp_end];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if dst_port != dns_cfg.port() || udp_len < tun_cfg.udp_header_len() || udp_len > udp.len() {
        return SplitDnsOutcome::NotMeshDns;
    }

    let dns_payload = &udp[tun_cfg.udp_header_len()..udp_len];
    if dns_payload.len() < dns_cfg.header_len() || dns_payload.len() > dns_cfg.max_payload_len() {
        return SplitDnsOutcome::NotMeshDns;
    }

    let flags = u16::from_be_bytes([dns_payload[2], dns_payload[3]]);
    let is_response = (flags & 0x8000) != 0;
    let opcode = (flags >> 11) & 0x0f;
    let qdcount = u16::from_be_bytes([dns_payload[4], dns_payload[5]]);
    if is_response || opcode != 0 || qdcount == 0 {
        return SplitDnsOutcome::NotMeshDns;
    }

    let Some((qname_lower, qend, qtype, qclass)) = parse_dns_question(dns_payload, settings) else {
        return SplitDnsOutcome::NotMeshDns;
    };
    if qclass != DNS_CLASS_IN {
        return SplitDnsOutcome::NotMeshDns;
    }

    let suffix_dot = format!(".{}", dns_cfg.suffix());
    let is_local_dns_dst = match parsed.dst_ip {
        IpAddr::V6(v6) => v6 == dns_v6,
        IpAddr::V4(v4) => dns_v4 == Some(v4),
    };

    let dns_reply = match qname_lower.strip_suffix(&suffix_dot) {
        Some(host_part) if !host_part.is_empty() => {
            // Try exact full `host_part` first (supports explicit multi-label bindings like
            // `db.staging` -> `db.staging.mesh`), then fall back to the rightmost label if
            // `host_part` contains `.` (so `sub.host.mesh` resolves to `host` without ever
            // collapsing `sub.host` into `subhost`).
            let resolved = if host_part.split('.').any(str::is_empty) {
                None
            } else {
                lookup.lookup_mesh_host(host_part).or_else(|| {
                    if !lookup.allow_rightmost_fallback(host_part) {
                        return None;
                    }
                    host_part
                        .rsplit_once('.')
                        .and_then(|(_, rightmost)| (!rightmost.is_empty()).then_some(rightmost))
                        .and_then(|rightmost| lookup.lookup_mesh_host(rightmost))
                })
            };
            build_dns_response(
                dns_payload,
                qend,
                qtype,
                resolved,
                cgnat_ipv4_enabled,
                settings,
            )
        }
        _ if is_local_dns_dst => {
            // Queries sent directly to the local split-DNS server (fd00::53 / 100.64.0.53)
            // for non-`.mesh` domains get an immediate local REFUSED so OS resolvers never
            // hang or leak them to an exit node.
            build_dns_error_response(dns_payload, qend, DNS_RCODE_REFUSED, settings)
        }
        _ => return SplitDnsOutcome::NotMeshDns,
    };

    let ttl_hops = tun_cfg.default_ttl_hops();
    let reply_packet = match (parsed.src_ip, parsed.dst_ip) {
        (IpAddr::V6(client_ip), IpAddr::V6(server_ip)) => build_ipv6_udp_packet_with_ttl(
            server_ip, client_ip, dst_port, src_port, &dns_reply, ttl_hops,
        ),
        (IpAddr::V4(client_ip), IpAddr::V4(server_ip)) => build_ipv4_udp_packet_with_ttl(
            server_ip, client_ip, dst_port, src_port, &dns_reply, ttl_hops,
        ),
        _ => return SplitDnsOutcome::NotMeshDns,
    };

    SplitDnsOutcome::Reply {
        packet: reply_packet,
        af: parsed.version.af_code(),
    }
}

fn parse_dns_question(dns: &[u8], settings: &VpnSettings) -> Option<(String, usize, u16, u16)> {
    let cfg = settings.dns();
    let mut pos = cfg.header_len();
    let mut name = String::new();
    let mut labels = 0usize;

    loop {
        let len_byte = *dns.get(pos)?;
        pos += 1;
        if len_byte == 0 {
            break;
        }
        // Reject compression pointers in query QNAME (not valid in standard questions).
        if (len_byte & 0xc0) != 0 {
            return None;
        }
        let label_len = usize::from(len_byte);
        if label_len > cfg.max_label_len() || labels >= cfg.max_labels() {
            return None;
        }
        let end = pos.checked_add(label_len)?;
        let label_bytes = dns.get(pos..end)?;
        if !name.is_empty() {
            name.push('.');
        }
        if name.len() + label_len > cfg.max_qname_len() {
            return None;
        }
        for &b in label_bytes {
            if !b.is_ascii_graphic() {
                return None;
            }
            name.push(char::from(b).to_ascii_lowercase());
        }
        pos = end;
        labels += 1;
    }

    let qend = pos.checked_add(4)?;
    if qend > dns.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([dns[pos], dns[pos + 1]]);
    let qclass = u16::from_be_bytes([dns[pos + 2], dns[pos + 3]]);
    Some((name, qend, qtype, qclass))
}

fn build_dns_response(
    query: &[u8],
    qend: usize,
    qtype: u16,
    resolved: Option<(Ipv6Addr, Ipv4Addr)>,
    cgnat_ipv4_enabled: bool,
    settings: &VpnSettings,
) -> Vec<u8> {
    let rd_bit = u16::from_be_bytes([query[2], query[3]]) & 0x0100;
    let ttl = settings.dns().ttl_secs();

    let (rcode, rdata): (u16, Option<(u16, Vec<u8>)>) = match resolved {
        None => (DNS_RCODE_NXDOMAIN, None),
        Some((v6, v4)) => match qtype {
            DNS_TYPE_AAAA => (
                DNS_RCODE_NOERROR,
                Some((DNS_TYPE_AAAA, v6.octets().to_vec())),
            ),
            DNS_TYPE_A if cgnat_ipv4_enabled => {
                (DNS_RCODE_NOERROR, Some((DNS_TYPE_A, v4.octets().to_vec())))
            }
            _ => (DNS_RCODE_NOERROR, None),
        },
    };

    let ancount: u16 = u16::from(rdata.is_some());
    // QR=1 (0x8000), AA=1 (0x0400), RA=1 (0x0080), preserve RD, set RCODE.
    let resp_flags: u16 = 0x8480 | rd_bit | (rcode & 0x000f);

    let mut out = Vec::with_capacity(qend + settings.dns().reply_capacity_slack());
    out.extend_from_slice(&query[0..2]); // Transaction ID
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&query[settings.dns().header_len()..qend]);

    if let Some((rtype, bytes)) = rdata {
        out.extend_from_slice(&DNS_NAME_POINTER_QNAME);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(&bytes);
    }
    out
}

fn build_dns_error_response(
    query: &[u8],
    qend: usize,
    rcode: u16,
    settings: &VpnSettings,
) -> Vec<u8> {
    let rd_bit = u16::from_be_bytes([query[2], query[3]]) & 0x0100;
    // QR=1 (0x8000), RA=1 (0x0080), preserve RD, set RCODE (e.g. REFUSED = 5).
    let resp_flags: u16 = 0x8080 | rd_bit | (rcode & 0x000f);

    let mut out = Vec::with_capacity(qend);
    out.extend_from_slice(&query[0..2]); // Transaction ID
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    out.extend_from_slice(&query[settings.dns().header_len()..qend]);
    out
}

fn checksum_accumulate(mut sum: u32, data: &[u8]) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([data[i], data[i + 1]])));
        i += 2;
    }
    if i < data.len() {
        sum = sum.wrapping_add(u32::from(data[i]) << 8);
    }
    sum
}

fn checksum_finalize(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a complete IPv4 + UDP packet with valid IPv4 header and UDP checksums.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    build_ipv4_udp_packet_with_ttl(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload,
        VpnSettings::default().tunnel().default_ttl_hops(),
    )
}

fn build_ipv4_udp_packet_with_ttl(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    ttl: u8,
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = (20 + usize::from(udp_len)) as u16;
    let mut pkt = Vec::with_capacity(usize::from(total_len));

    // IPv4 header (20 bytes)
    pkt.push(0x45); // Version=4, IHL=5
    pkt.push(0x00); // DSCP/ECN
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Identification
    pkt.extend_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    pkt.push(ttl);
    pkt.push(IP_PROTO_UDP);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Header checksum placeholder
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());

    let hdr_csum = checksum_finalize(checksum_accumulate(0, &pkt[0..20]));
    pkt[10..12].copy_from_slice(&hdr_csum.to_be_bytes());

    // UDP header + payload
    let udp_start = pkt.len();
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // UDP checksum placeholder
    pkt.extend_from_slice(payload);

    let mut sum = 0u32;
    sum = checksum_accumulate(sum, &src_ip.octets());
    sum = checksum_accumulate(sum, &dst_ip.octets());
    sum = checksum_accumulate(sum, &[0, IP_PROTO_UDP]);
    sum = checksum_accumulate(sum, &udp_len.to_be_bytes());
    sum = checksum_accumulate(sum, &pkt[udp_start..]);
    let mut udp_csum = checksum_finalize(sum);
    if udp_csum == 0 {
        udp_csum = 0xffff;
    }
    pkt[udp_start + 6..udp_start + 8].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

/// Builds a complete IPv6 + UDP packet with mandatory RFC 8200 UDP checksum.
pub fn build_ipv6_udp_packet(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    build_ipv6_udp_packet_with_ttl(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload,
        VpnSettings::default().tunnel().default_ttl_hops(),
    )
}

fn build_ipv6_udp_packet_with_ttl(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    hop_limit: u8,
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(40 + usize::from(udp_len));

    // IPv6 header (40 bytes)
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // Version=6
    pkt.extend_from_slice(&udp_len.to_be_bytes()); // Payload length
    pkt.push(IP_PROTO_UDP); // Next header = UDP
    pkt.push(hop_limit); // Hop limit
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());

    let udp_start = pkt.len();
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // UDP checksum placeholder
    pkt.extend_from_slice(payload);

    let mut sum = 0u32;
    sum = checksum_accumulate(sum, &src_ip.octets());
    sum = checksum_accumulate(sum, &dst_ip.octets());
    sum = checksum_accumulate(sum, &(u32::from(udp_len)).to_be_bytes());
    sum = checksum_accumulate(sum, &[0, 0, 0, IP_PROTO_UDP]);
    sum = checksum_accumulate(sum, &pkt[udp_start..]);
    let mut udp_csum = checksum_finalize(sum);
    if udp_csum == 0 {
        udp_csum = 0xffff;
    }
    pkt[udp_start + 6..udp_start + 8].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

#[derive(Default, Clone, Copy)]
struct ChecksumDelta(u32);

impl ChecksumDelta {
    fn add_slice(&mut self, old: &[u8], new: &[u8]) {
        debug_assert_eq!(old.len(), new.len());
        let mut i = 0;
        while i + 1 < old.len() {
            let old_w = u16::from_be_bytes([old[i], old[i + 1]]);
            let new_w = u16::from_be_bytes([new[i], new[i + 1]]);
            self.0 = self.0.wrapping_add(u32::from(!old_w));
            self.0 = self.0.wrapping_add(u32::from(new_w));
            i += 2;
        }
    }

    fn apply(self, old_csum: u16) -> u16 {
        let mut sum = u32::from(!old_csum).wrapping_add(self.0);
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
}

/// Stateless 1:1 in-place IPv4 `src`/`dst` translation with exact RFC 1624 incremental
/// checksum updates for the IPv4 header and L4 TCP/UDP pseudo-headers.
///
/// Respects IPv4 fragment offset (`== 0`) before touching L4 headers, and preserves `0x0000`
/// for IPv4 UDP packets whose checksum was omitted per RFC 768.
pub fn translate_ipv4_packet(
    pkt: &mut [u8],
    parsed: &ParsedPacket,
    new_src: Option<Ipv4Addr>,
    new_dst: Option<Ipv4Addr>,
) {
    if parsed.version != IpVersion::V4
        || parsed.payload_offset < 20
        || parsed.total_len > pkt.len()
        || parsed.payload_offset > parsed.total_len
    {
        return;
    }

    let mut delta = ChecksumDelta::default();
    let mut changed = false;

    if let Some(src) = new_src {
        let new_octets = src.octets();
        if pkt[12..16] != new_octets {
            delta.add_slice(&pkt[12..16], &new_octets);
            pkt[12..16].copy_from_slice(&new_octets);
            changed = true;
        }
    }
    if let Some(dst) = new_dst {
        let new_octets = dst.octets();
        if pkt[16..20] != new_octets {
            delta.add_slice(&pkt[16..20], &new_octets);
            pkt[16..20].copy_from_slice(&new_octets);
            changed = true;
        }
    }
    if !changed {
        return;
    }

    // Update IPv4 header checksum (RFC 1624).
    let old_ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
    let new_ip_csum = delta.apply(old_ip_csum);
    pkt[10..12].copy_from_slice(&new_ip_csum.to_be_bytes());

    // Only update L4 header checksum on initial (or unfragmented) IPv4 fragments.
    let frag_offset = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
    if frag_offset != 0 {
        return;
    }

    // Only update L4 header checksum on initial (or unfragmented) IPv6 packets.
    if parsed.is_non_initial_fragment {
        return;
    }

    let l4_off = parsed.payload_offset;
    let l4_len = parsed.total_len - l4_off;
    match parsed.protocol {
        IP_PROTO_TCP if l4_len >= 18 => {
            let old_csum = u16::from_be_bytes([pkt[l4_off + 16], pkt[l4_off + 17]]);
            let new_csum = delta.apply(old_csum);
            pkt[l4_off + 16..l4_off + 18].copy_from_slice(&new_csum.to_be_bytes());
        }
        IP_PROTO_UDP if l4_len >= 8 => {
            let old_csum = u16::from_be_bytes([pkt[l4_off + 6], pkt[l4_off + 7]]);
            // RFC 768: 0x0000 means UDP checksum was omitted on IPv4; preserve it.
            if old_csum != 0 {
                let mut new_csum = delta.apply(old_csum);
                if new_csum == 0 {
                    new_csum = 0xffff;
                }
                pkt[l4_off + 6..l4_off + 8].copy_from_slice(&new_csum.to_be_bytes());
            }
        }
        _ => {}
    }
}

/// Stateless 1:1 in-place IPv6 `src`/`dst` translation with exact RFC 1624 incremental
/// checksum updates for L4 TCP, UDP (RFC 8200 mandatory checksum), and ICMPv6 pseudo-headers.
pub fn translate_ipv6_packet(
    pkt: &mut [u8],
    parsed: &ParsedPacket,
    new_src: Option<Ipv6Addr>,
    new_dst: Option<Ipv6Addr>,
) {
    if parsed.version != IpVersion::V6
        || parsed.payload_offset < 40
        || parsed.total_len > pkt.len()
        || parsed.payload_offset > parsed.total_len
    {
        return;
    }

    let mut delta = ChecksumDelta::default();
    let mut changed = false;

    if let Some(src) = new_src {
        let new_octets = src.octets();
        if pkt[8..24] != new_octets {
            delta.add_slice(&pkt[8..24], &new_octets);
            pkt[8..24].copy_from_slice(&new_octets);
            changed = true;
        }
    }
    if let Some(dst) = new_dst {
        let new_octets = dst.octets();
        if pkt[24..40] != new_octets {
            delta.add_slice(&pkt[24..40], &new_octets);
            pkt[24..40].copy_from_slice(&new_octets);
            changed = true;
        }
    }
    if !changed {
        return;
    }

    // Only update L4 header checksum on initial (or unfragmented) IPv6 packets.
    if parsed.is_non_initial_fragment {
        return;
    }

    let l4_off = parsed.payload_offset;
    let l4_len = parsed.total_len - l4_off;
    match parsed.protocol {
        IP_PROTO_TCP if l4_len >= 18 => {
            let old_csum = u16::from_be_bytes([pkt[l4_off + 16], pkt[l4_off + 17]]);
            let new_csum = delta.apply(old_csum);
            pkt[l4_off + 16..l4_off + 18].copy_from_slice(&new_csum.to_be_bytes());
        }
        IP_PROTO_UDP if l4_len >= 8 => {
            let old_csum = u16::from_be_bytes([pkt[l4_off + 6], pkt[l4_off + 7]]);
            let mut new_csum = delta.apply(old_csum);
            if new_csum == 0 {
                new_csum = 0xffff;
            }
            pkt[l4_off + 6..l4_off + 8].copy_from_slice(&new_csum.to_be_bytes());
        }
        IP_PROTO_ICMPV6 if l4_len >= 4 => {
            let old_csum = u16::from_be_bytes([pkt[l4_off + 2], pkt[l4_off + 3]]);
            let new_csum = delta.apply(old_csum);
            pkt[l4_off + 2..l4_off + 4].copy_from_slice(&new_csum.to_be_bytes());
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_ipv4_hdr_csum(pkt: &[u8]) -> u16 {
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        let mut hdr = pkt[..ihl].to_vec();
        hdr[10] = 0;
        hdr[11] = 0;
        checksum_finalize(checksum_accumulate(0, &hdr))
    }

    fn full_ipv4_l4_csum(pkt: &[u8], proto: u8, csum_off: usize, map_zero_to_ffff: bool) -> u16 {
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
        let mut l4 = pkt[ihl..total].to_vec();
        l4[csum_off] = 0;
        l4[csum_off + 1] = 0;
        let l4_len = l4.len() as u16;
        let mut sum = 0u32;
        sum = checksum_accumulate(sum, &pkt[12..16]);
        sum = checksum_accumulate(sum, &pkt[16..20]);
        sum = checksum_accumulate(sum, &[0, proto]);
        sum = checksum_accumulate(sum, &l4_len.to_be_bytes());
        sum = checksum_accumulate(sum, &l4);
        let mut c = checksum_finalize(sum);
        if map_zero_to_ffff && c == 0 {
            c = 0xffff;
        }
        c
    }

    fn full_ipv6_l4_csum(pkt: &[u8], proto: u8, csum_off: usize, map_zero_to_ffff: bool) -> u16 {
        let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
        let mut l4 = pkt[40..40 + payload_len].to_vec();
        l4[csum_off] = 0;
        l4[csum_off + 1] = 0;
        let mut sum = 0u32;
        sum = checksum_accumulate(sum, &pkt[8..24]);
        sum = checksum_accumulate(sum, &pkt[24..40]);
        sum = checksum_accumulate(sum, &(payload_len as u32).to_be_bytes());
        sum = checksum_accumulate(sum, &[0, 0, 0, proto]);
        sum = checksum_accumulate(sum, &l4);
        let mut c = checksum_finalize(sum);
        if map_zero_to_ffff && c == 0 {
            c = 0xffff;
        }
        c
    }

    fn build_ipv4_tcp(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let tcp_len = (20 + payload.len()) as u16;
        let total_len = 20 + tcp_len;
        let mut pkt = Vec::with_capacity(usize::from(total_len));
        pkt.push(0x45);
        pkt.push(0x00);
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&0x4000u16.to_be_bytes());
        pkt.push(64);
        pkt.push(IP_PROTO_TCP);
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        let ip_csum = full_ipv4_hdr_csum(&pkt);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        // 20-byte TCP header
        pkt.extend_from_slice(&44321u16.to_be_bytes()); // src port
        pkt.extend_from_slice(&443u16.to_be_bytes()); // dst port
        pkt.extend_from_slice(&0x01020304u32.to_be_bytes()); // seq
        pkt.extend_from_slice(&0x05060708u32.to_be_bytes()); // ack
        pkt.push(0x50); // data offset = 5 words
        pkt.push(0x18); // PSH+ACK
        pkt.extend_from_slice(&65535u16.to_be_bytes()); // window
        pkt.extend_from_slice(&0u16.to_be_bytes()); // csum placeholder
        pkt.extend_from_slice(&0u16.to_be_bytes()); // urg ptr
        pkt.extend_from_slice(payload);

        let tcp_csum = full_ipv4_l4_csum(&pkt, IP_PROTO_TCP, 16, false);
        pkt[20 + 16..20 + 18].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    fn build_ipv6_tcp(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let tcp_len = (20 + payload.len()) as u16;
        let mut pkt = Vec::with_capacity(40 + usize::from(tcp_len));
        pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&tcp_len.to_be_bytes());
        pkt.push(IP_PROTO_TCP);
        pkt.push(64);
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());

        pkt.extend_from_slice(&50000u16.to_be_bytes());
        pkt.extend_from_slice(&8080u16.to_be_bytes());
        pkt.extend_from_slice(&0xdeadbeefu32.to_be_bytes());
        pkt.extend_from_slice(&0x11223344u32.to_be_bytes());
        pkt.push(0x50);
        pkt.push(0x18);
        pkt.extend_from_slice(&32768u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(payload);

        let tcp_csum = full_ipv6_l4_csum(&pkt, IP_PROTO_TCP, 16, false);
        pkt[40 + 16..40 + 18].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    fn build_ipv6_icmpv6(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let icmp_len = (8 + payload.len()) as u16;
        let mut pkt = Vec::with_capacity(40 + usize::from(icmp_len));
        pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&icmp_len.to_be_bytes());
        pkt.push(IP_PROTO_ICMPV6);
        pkt.push(64);
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());

        pkt.push(128); // Echo Request
        pkt.push(0);
        pkt.extend_from_slice(&0u16.to_be_bytes()); // csum placeholder
        pkt.extend_from_slice(&0x4242u16.to_be_bytes()); // id
        pkt.extend_from_slice(&1u16.to_be_bytes()); // seq
        pkt.extend_from_slice(payload);

        let csum = full_ipv6_l4_csum(&pkt, IP_PROTO_ICMPV6, 2, false);
        pkt[40 + 2..40 + 4].copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    #[test]
    fn translate_ipv4_udp_tcp_and_fragments_match_full_recomputed_checksums() {
        let settings = VpnSettings::default();
        let src_old = Ipv4Addr::new(198, 18, 42, 10);
        let dst_old = Ipv4Addr::new(198, 19, 7, 99);
        let src_new = Ipv4Addr::new(100, 77, 12, 34);
        let dst_new = Ipv4Addr::new(100, 120, 200, 88);

        // 1. IPv4 UDP (odd payload length to exercise padding too)
        let mut udp = build_ipv4_udp_packet(src_old, dst_old, 51234, 5353, b"hello-odd");
        let parsed = parse_ip_packet(&udp, &settings).unwrap();
        translate_ipv4_packet(&mut udp, &parsed, Some(src_new), Some(dst_new));
        let p2 = parse_ip_packet(&udp, &settings).unwrap();
        assert_eq!(p2.src_ip, IpAddr::V4(src_new));
        assert_eq!(p2.dst_ip, IpAddr::V4(dst_new));
        assert_eq!(
            u16::from_be_bytes([udp[10], udp[11]]),
            full_ipv4_hdr_csum(&udp)
        );
        assert_eq!(
            u16::from_be_bytes([udp[26], udp[27]]),
            full_ipv4_l4_csum(&udp, IP_PROTO_UDP, 6, true)
        );

        // 2. IPv4 UDP with omitted checksum (0x0000) MUST remain 0x0000
        let mut udp_zero = build_ipv4_udp_packet(src_old, dst_old, 1000, 2000, b"no-csum");
        udp_zero[26] = 0;
        udp_zero[27] = 0;
        let parsed_z = parse_ip_packet(&udp_zero, &settings).unwrap();
        translate_ipv4_packet(&mut udp_zero, &parsed_z, Some(src_new), Some(dst_new));
        assert_eq!(u16::from_be_bytes([udp_zero[26], udp_zero[27]]), 0);
        assert_eq!(
            u16::from_be_bytes([udp_zero[10], udp_zero[11]]),
            full_ipv4_hdr_csum(&udp_zero)
        );

        // 3. IPv4 TCP
        let mut tcp = build_ipv4_tcp(src_old, dst_old, b"GET / HTTP/1.1\r\n");
        let parsed_t = parse_ip_packet(&tcp, &settings).unwrap();
        translate_ipv4_packet(&mut tcp, &parsed_t, Some(src_new), Some(dst_new));
        assert_eq!(
            u16::from_be_bytes([tcp[10], tcp[11]]),
            full_ipv4_hdr_csum(&tcp)
        );
        assert_eq!(
            u16::from_be_bytes([tcp[36], tcp[37]]),
            full_ipv4_l4_csum(&tcp, IP_PROTO_TCP, 16, false)
        );

        // 4. Non-zero IPv4 fragment offset MUST NOT corrupt L4 payload bytes
        let mut frag = build_ipv4_udp_packet(src_old, dst_old, 1000, 2000, b"frag-body");
        frag[6] = 0x00;
        frag[7] = 0x08; // fragment offset = 8 (64 bytes)
        let ip_csum = full_ipv4_hdr_csum(&frag);
        frag[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        let orig_l4 = frag[20..].to_vec();
        let parsed_f = parse_ip_packet(&frag, &settings).unwrap();
        translate_ipv4_packet(&mut frag, &parsed_f, Some(src_new), Some(dst_new));
        assert_eq!(
            u16::from_be_bytes([frag[10], frag[11]]),
            full_ipv4_hdr_csum(&frag)
        );
        assert_eq!(
            &frag[20..],
            &orig_l4[..],
            "non-zero fragment body must stay untouched"
        );
    }

    #[test]
    fn translate_ipv6_udp_tcp_and_icmpv6_match_full_recomputed_checksums() {
        let settings = VpnSettings::default();
        let src_old: Ipv6Addr = "fd6e:1122:3344:5566:7788:99aa:bbcc:ddee".parse().unwrap();
        let dst_old: Ipv6Addr = "fd6e:aabb:ccdd:eeff:1020:3040:5060:7080".parse().unwrap();
        let src_new: Ipv6Addr = "fd00:1122:3344:5566:7788:99aa:bbcc:ddee".parse().unwrap();
        let dst_new: Ipv6Addr = "fd00:aabb:ccdd:eeff:1020:3040:5060:7080".parse().unwrap();

        // 1. IPv6 UDP
        let mut udp = build_ipv6_udp_packet(src_old, dst_old, 54321, 9000, b"ipv6-udp-test");
        let parsed_u = parse_ip_packet(&udp, &settings).unwrap();
        translate_ipv6_packet(&mut udp, &parsed_u, Some(src_new), Some(dst_new));
        assert_eq!(
            u16::from_be_bytes([udp[46], udp[47]]),
            full_ipv6_l4_csum(&udp, IP_PROTO_UDP, 6, true)
        );

        // 2. IPv6 TCP
        let mut tcp = build_ipv6_tcp(src_old, dst_old, b"ipv6-tcp-stream-chunk");
        let parsed_t = parse_ip_packet(&tcp, &settings).unwrap();
        translate_ipv6_packet(&mut tcp, &parsed_t, Some(src_new), Some(dst_new));
        assert_eq!(
            u16::from_be_bytes([tcp[56], tcp[57]]),
            full_ipv6_l4_csum(&tcp, IP_PROTO_TCP, 16, false)
        );

        // 3. IPv6 ICMPv6
        let mut icmp = build_ipv6_icmpv6(src_old, dst_old, b"ping-payload-12345");
        let parsed_i = parse_ip_packet(&icmp, &settings).unwrap();
        translate_ipv6_packet(&mut icmp, &parsed_i, Some(src_new), Some(dst_new));
        assert_eq!(
            u16::from_be_bytes([icmp[42], icmp[43]]),
            full_ipv6_l4_csum(&icmp, IP_PROTO_ICMPV6, 2, false)
        );

        // 4. Round-trip back to shifted addresses restores exact original bytes
        let parsed_i2 = parse_ip_packet(&icmp, &settings).unwrap();
        translate_ipv6_packet(&mut icmp, &parsed_i2, Some(src_old), Some(dst_old));
        assert_eq!(
            u16::from_be_bytes([icmp[42], icmp[43]]),
            full_ipv6_l4_csum(&icmp, IP_PROTO_ICMPV6, 2, false)
        );
    }

    struct EmptyLookup;
    impl DnsLookup for EmptyLookup {
        fn lookup_mesh_host(&self, _host_label: &str) -> Option<(Ipv6Addr, Ipv4Addr)> {
            None
        }
    }

    #[test]
    fn shifted_dns_servers_return_refused_for_non_mesh_queries() {
        let settings = VpnSettings::default();
        let dns_v6: Ipv6Addr = "fd6e::53".parse().unwrap();
        let dns_v4 = Ipv4Addr::new(198, 18, 0, 53);

        // Minimal DNS query for example.com (AAAA)
        let mut q = vec![
            0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        q.push(7);
        q.extend_from_slice(b"example");
        q.push(3);
        q.extend_from_slice(b"com");
        q.push(0);
        q.extend_from_slice(&28u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());

        let pkt6 = build_ipv6_udp_packet("fd6e::1".parse().unwrap(), dns_v6, 55000, 53, &q);
        let p6 = parse_ip_packet(&pkt6, &settings).unwrap();
        let SplitDnsOutcome::Reply { packet: rep6, af } = maybe_answer_mesh_dns(
            &pkt6,
            &p6,
            &EmptyLookup,
            true,
            dns_v6,
            Some(dns_v4),
            &settings,
        ) else {
            panic!("expected REFUSED for shifted IPv6 DNS server fd6e::53");
        };
        assert_eq!(af, 6);
        assert_eq!(
            u16::from_be_bytes([rep6[50], rep6[51]]) & 0x000f,
            DNS_RCODE_REFUSED
        );

        let pkt4 = build_ipv4_udp_packet(Ipv4Addr::new(198, 18, 0, 2), dns_v4, 55001, 53, &q);
        let p4 = parse_ip_packet(&pkt4, &settings).unwrap();
        let SplitDnsOutcome::Reply {
            packet: rep4,
            af: af4,
        } = maybe_answer_mesh_dns(
            &pkt4,
            &p4,
            &EmptyLookup,
            true,
            dns_v6,
            Some(dns_v4),
            &settings,
        )
        else {
            panic!("expected REFUSED for shifted IPv4 DNS server 198.18.0.53");
        };
        assert_eq!(af4, 4);
        assert_eq!(
            u16::from_be_bytes([rep4[30], rep4[31]]) & 0x000f,
            DNS_RCODE_REFUSED
        );
    }

    fn full_ipv6_l4_csum_at(
        pkt: &[u8],
        l4_off: usize,
        proto: u8,
        csum_off: usize,
        map_zero_to_ffff: bool,
    ) -> u16 {
        let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
        let total = 40 + payload_len;
        let mut l4 = pkt[l4_off..total].to_vec();
        l4[csum_off] = 0;
        l4[csum_off + 1] = 0;
        let l4_len = l4.len() as u32;
        let mut sum = 0u32;
        sum = checksum_accumulate(sum, &pkt[8..24]);
        sum = checksum_accumulate(sum, &pkt[24..40]);
        sum = checksum_accumulate(sum, &l4_len.to_be_bytes());
        sum = checksum_accumulate(sum, &[0, 0, 0, proto]);
        sum = checksum_accumulate(sum, &l4);
        let mut c = checksum_finalize(sum);
        if map_zero_to_ffff && c == 0 {
            c = 0xffff;
        }
        c
    }

    #[test]
    fn ipv6_extension_headers_and_fragment0_update_l4_checksums_cleanly() {
        let settings = VpnSettings::default();
        let src_old: Ipv6Addr = "fd6e:1122:3344:5566:7788:99aa:bbcc:ddee".parse().unwrap();
        let dst_old: Ipv6Addr = "fd6e:aabb:ccdd:eeff:1020:3040:5060:7080".parse().unwrap();
        let src_new: Ipv6Addr = "fd00:1122:3344:5566:7788:99aa:bbcc:ddee".parse().unwrap();
        let dst_new: Ipv6Addr = "fd00:aabb:ccdd:eeff:1020:3040:5060:7080".parse().unwrap();

        // 1. Hop-by-Hop (8B) + DestOpts (16B) + TCP (20B + payload)
        let tcp_payload = b"ext-hdr-tcp-data";
        let tcp_len = 20 + tcp_payload.len();
        let ext_len = 8 + 16;
        let total_payload_len = (ext_len + tcp_len) as u16;
        let mut pkt = Vec::with_capacity(40 + usize::from(total_payload_len));
        pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&total_payload_len.to_be_bytes());
        pkt.push(IP_PROTO_IPV6_HOPOPTS);
        pkt.push(64);
        pkt.extend_from_slice(&src_old.octets());
        pkt.extend_from_slice(&dst_old.octets());
        // Hop-by-Hop (next = DestOpts, hdr_ext_len = 0 => 8B)
        pkt.extend_from_slice(&[IP_PROTO_IPV6_DSTOPTS, 0, 1, 4, 0, 0, 0, 0]);
        // DestOpts (next = TCP, hdr_ext_len = 1 => 16B)
        pkt.extend_from_slice(&[IP_PROTO_TCP, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let l4_off = pkt.len();
        assert_eq!(l4_off, 64);
        pkt.extend_from_slice(&50000u16.to_be_bytes());
        pkt.extend_from_slice(&443u16.to_be_bytes());
        pkt.extend_from_slice(&0x01020304u32.to_be_bytes());
        pkt.extend_from_slice(&0x05060708u32.to_be_bytes());
        pkt.push(0x50);
        pkt.push(0x18);
        pkt.extend_from_slice(&65535u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(tcp_payload);
        let init_csum = full_ipv6_l4_csum_at(&pkt, l4_off, IP_PROTO_TCP, 16, false);
        pkt[l4_off + 16..l4_off + 18].copy_from_slice(&init_csum.to_be_bytes());

        let parsed = parse_ip_packet(&pkt, &settings).unwrap();
        assert_eq!(parsed.protocol, IP_PROTO_TCP);
        assert_eq!(parsed.payload_offset, 64);
        assert!(!parsed.is_non_initial_fragment);
        translate_ipv6_packet(&mut pkt, &parsed, Some(src_new), Some(dst_new));
        assert_eq!(
            u16::from_be_bytes([pkt[l4_off + 16], pkt[l4_off + 17]]),
            full_ipv6_l4_csum_at(&pkt, l4_off, IP_PROTO_TCP, 16, false)
        );

        // 2. Fragment-0 header (frag_offset=0, M=1) + UDP -> MUST update UDP checksum!
        let udp_payload = b"frag0-udp-data";
        let udp_len = (8 + udp_payload.len()) as u16;
        let frag0_payload_len = 8 + udp_len;
        let mut frag0 = Vec::with_capacity(40 + usize::from(frag0_payload_len));
        frag0.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        frag0.extend_from_slice(&frag0_payload_len.to_be_bytes());
        frag0.push(IP_PROTO_IPV6_FRAG);
        frag0.push(64);
        frag0.extend_from_slice(&src_old.octets());
        frag0.extend_from_slice(&dst_old.octets());
        // Fragment header: next=UDP, res=0, offset=0 | M=1 (0x0001), id=0x11223344
        frag0.extend_from_slice(&[IP_PROTO_UDP, 0, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44]);
        let f0_l4 = frag0.len();
        assert_eq!(f0_l4, 48);
        frag0.extend_from_slice(&12345u16.to_be_bytes());
        frag0.extend_from_slice(&54321u16.to_be_bytes());
        frag0.extend_from_slice(&udp_len.to_be_bytes());
        frag0.extend_from_slice(&0u16.to_be_bytes());
        frag0.extend_from_slice(udp_payload);
        let init_u = full_ipv6_l4_csum_at(&frag0, f0_l4, IP_PROTO_UDP, 6, true);
        frag0[f0_l4 + 6..f0_l4 + 8].copy_from_slice(&init_u.to_be_bytes());

        let parsed_f0 = parse_ip_packet(&frag0, &settings).unwrap();
        assert_eq!(parsed_f0.protocol, IP_PROTO_UDP);
        assert_eq!(parsed_f0.payload_offset, 48);
        assert!(!parsed_f0.is_non_initial_fragment);
        translate_ipv6_packet(&mut frag0, &parsed_f0, Some(src_new), Some(dst_new));
        assert_eq!(
            u16::from_be_bytes([frag0[f0_l4 + 6], frag0[f0_l4 + 7]]),
            full_ipv6_l4_csum_at(&frag0, f0_l4, IP_PROTO_UDP, 6, true)
        );

        // 3. Non-initial IPv6 fragment (frag_offset = 16, M = 0) -> MUST NOT touch payload bytes!
        let mut frag_cont = frag0.clone();
        // Set frag_offset = 16 (16 << 3 = 0x0080), M = 0.
        frag_cont[42] = 0x00;
        frag_cont[43] = 0x80;
        let orig_body = frag_cont[48..].to_vec();
        let parsed_fc = parse_ip_packet(&frag_cont, &settings).unwrap();
        assert!(parsed_fc.is_non_initial_fragment);
        translate_ipv6_packet(&mut frag_cont, &parsed_fc, Some(src_old), Some(dst_old));
        assert_eq!(
            &frag_cont[48..],
            &orig_body[..],
            "non-initial IPv6 fragment payload must not be modified"
        );
    }

    #[test]
    fn ipv4_fragments_are_skipped_by_split_dns() {
        struct SinglePeerLookup;
        impl DnsLookup for SinglePeerLookup {
            fn lookup_mesh_host(&self, host_label: &str) -> Option<(Ipv6Addr, Ipv4Addr)> {
                (host_label == "peer")
                    .then_some(("fd00::2".parse().unwrap(), Ipv4Addr::new(100, 64, 0, 2)))
            }
        }

        let settings = VpnSettings::default();
        let dns_v6: Ipv6Addr = "fd00::53".parse().unwrap();
        let dns_v4 = Ipv4Addr::new(100, 64, 0, 53);

        let mut q = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        q.push(4);
        q.extend_from_slice(b"peer");
        q.push(4);
        q.extend_from_slice(b"mesh");
        q.push(0);
        q.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        q.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

        // Unfragmented IPv4 query -> answered normally.
        let base_pkt = build_ipv4_udp_packet(Ipv4Addr::new(100, 64, 0, 9), dns_v4, 40000, 53, &q);
        let p_base = parse_ip_packet(&base_pkt, &settings).unwrap();
        assert!(matches!(
            maybe_answer_mesh_dns(
                &base_pkt,
                &p_base,
                &SinglePeerLookup,
                true,
                dns_v6,
                Some(dns_v4),
                &settings
            ),
            SplitDnsOutcome::Reply { af: 4, .. }
        ));

        // MF=1 (More Fragments, offset=0) -> MUST be skipped!
        let mut mf_pkt = base_pkt.clone();
        mf_pkt[6] = 0x20;
        mf_pkt[7] = 0x00;
        let csum = full_ipv4_hdr_csum(&mf_pkt);
        mf_pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        let p_mf = parse_ip_packet(&mf_pkt, &settings).unwrap();
        assert_eq!(
            maybe_answer_mesh_dns(
                &mf_pkt,
                &p_mf,
                &SinglePeerLookup,
                true,
                dns_v6,
                Some(dns_v4),
                &settings
            ),
            SplitDnsOutcome::NotMeshDns
        );

        // Non-zero fragment offset (offset=8) -> MUST be skipped!
        let mut off_pkt = base_pkt.clone();
        off_pkt[6] = 0x00;
        off_pkt[7] = 0x08;
        let csum2 = full_ipv4_hdr_csum(&off_pkt);
        off_pkt[10..12].copy_from_slice(&csum2.to_be_bytes());
        let p_off = parse_ip_packet(&off_pkt, &settings).unwrap();
        assert_eq!(
            maybe_answer_mesh_dns(
                &off_pkt,
                &p_off,
                &SinglePeerLookup,
                true,
                dns_v6,
                Some(dns_v4),
                &settings
            ),
            SplitDnsOutcome::NotMeshDns
        );
    }
}
