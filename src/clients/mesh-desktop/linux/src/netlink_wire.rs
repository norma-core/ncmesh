//! Pure, cross-platform binary encoder and decoder for Linux `NETLINK_ROUTE` messages.
//!
//! Kept OS-independent so all Netlink message construction, ACK decoding, default-gateway
//! discovery, and underlay path-event classification are unit-tested on every platform.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const NLMSG_HDR_LEN: usize = 16;
pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_ROOT: u16 = 0x0100;
pub const NLM_F_MATCH: u16 = 0x0200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub const NLM_F_REPLACE: u16 = 0x0100;
pub const NLM_F_CREATE: u16 = 0x0400;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_SETLINK: u16 = 19;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;

pub const IFF_UP: u32 = 0x1;
pub const IFLA_MTU: u16 = 4;

pub const IFA_LOCAL: u16 = 2;
pub const IFA_ADDRESS: u16 = 1;
pub const IFA_FLAGS: u16 = 8;
pub const IFA_F_NODAD: u32 = 0x02;

pub const RT_TABLE_MAIN: u8 = 254;
pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_LINK: u8 = 253;
pub const RTN_UNICAST: u8 = 1;

pub const RTA_DST: u16 = 1;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_TABLE: u16 = 15;

pub const LINUX_AF_UNSPEC: u8 = 0;
pub const LINUX_AF_INET: u8 = 2;
pub const LINUX_AF_INET6: u8 = 10;

pub const RTMGRP_LINK: u32 = 0x1;
pub const RTMGRP_IPV4_IFADDR: u32 = 0x10;
pub const RTMGRP_IPV4_ROUTE: u32 = 0x40;
pub const RTMGRP_IPV6_IFADDR: u32 = 0x100;
pub const RTMGRP_IPV6_ROUTE: u32 = 0x400;

/// Active physical underlay default route chosen for Exit Node bypass routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultGateway<A> {
    pub gateway: Option<A>,
    pub oif: u32,
    pub metric: u32,
}

/// Active physical IPv4 and IPv6 default routes on the Linux host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefaultGateways {
    pub v4: Option<DefaultGateway<Ipv4Addr>>,
    pub v6: Option<DefaultGateway<Ipv6Addr>>,
}

#[inline]
pub const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

fn push_nl_header(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes()); // length patched at finish
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
}

fn push_rta(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = nlmsg_align(buf.len()) - buf.len();
    buf.resize(buf.len() + pad, 0);
}

fn finish_nl_msg(buf: &mut [u8]) {
    let total = buf.len() as u32;
    buf[0..4].copy_from_slice(&total.to_ne_bytes());
}

/// Encodes an `RTM_SETLINK` message that brings `ifindex` UP and sets its MTU.
pub fn encode_set_link_up_mtu(seq: u32, ifindex: u32, mtu: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    push_nl_header(&mut buf, RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    // struct ifinfomsg (16 bytes): family(1), pad(1), type(2), index(4), flags(4), change(4)
    buf.push(LINUX_AF_UNSPEC);
    buf.push(0);
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    buf.extend_from_slice(&IFF_UP.to_ne_bytes());
    buf.extend_from_slice(&IFF_UP.to_ne_bytes());
    push_rta(&mut buf, IFLA_MTU, &u32::from(mtu).to_ne_bytes());
    finish_nl_msg(&mut buf);
    buf
}

/// Encodes an `RTM_NEWADDR` (replace/create) or `RTM_DELADDR` message for an IPv4/IPv6 address.
pub fn encode_addr_msg(seq: u32, add: bool, ifindex: u32, ip: IpAddr, prefix_len: u8) -> Vec<u8> {
    let (msg_type, flags) = if add {
        (
            RTM_NEWADDR,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        )
    } else {
        (RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK)
    };
    let family = match ip {
        IpAddr::V4(_) => LINUX_AF_INET,
        IpAddr::V6(_) => LINUX_AF_INET6,
    };

    let mut buf = Vec::with_capacity(64);
    push_nl_header(&mut buf, msg_type, flags, seq);
    // struct ifaddrmsg (8 bytes): family(1), prefixlen(1), flags(1), scope(1), index(4)
    buf.push(family);
    buf.push(prefix_len);
    buf.push(0);
    buf.push(RT_SCOPE_UNIVERSE);
    buf.extend_from_slice(&ifindex.to_ne_bytes());

    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            push_rta(&mut buf, IFA_LOCAL, &octets);
            push_rta(&mut buf, IFA_ADDRESS, &octets);
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            push_rta(&mut buf, IFA_LOCAL, &octets);
            push_rta(&mut buf, IFA_ADDRESS, &octets);
            if add {
                // Skip Duplicate Address Detection on point-to-point TUN interfaces for instant readiness.
                push_rta(&mut buf, IFA_FLAGS, &IFA_F_NODAD.to_ne_bytes());
            }
        }
    }
    finish_nl_msg(&mut buf);
    buf
}

/// Encodes an `RTM_NEWROUTE` / `RTM_DELROUTE` device-scoped route (`RTA_OIF`, no gateway).
pub fn encode_device_route_msg(
    seq: u32,
    add: bool,
    ifindex: u32,
    dst: IpAddr,
    prefix_len: u8,
    protocol: u8,
    metric: u32,
) -> Vec<u8> {
    encode_route_inner(
        seq,
        add,
        dst,
        prefix_len,
        None,
        Some(ifindex),
        protocol,
        RT_SCOPE_LINK,
        metric,
    )
}

/// Encodes an `RTM_NEWROUTE` / `RTM_DELROUTE` bypass route via an underlay gateway/interface.
#[allow(clippy::too_many_arguments)]
pub fn encode_gateway_route_msg(
    seq: u32,
    add: bool,
    dst: IpAddr,
    prefix_len: u8,
    gateway: Option<IpAddr>,
    oif: u32,
    protocol: u8,
    metric: u32,
) -> Vec<u8> {
    let scope = if gateway.is_some() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    };
    encode_route_inner(
        seq,
        add,
        dst,
        prefix_len,
        gateway,
        Some(oif),
        protocol,
        scope,
        metric,
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_route_inner(
    seq: u32,
    add: bool,
    dst: IpAddr,
    prefix_len: u8,
    gateway: Option<IpAddr>,
    oif: Option<u32>,
    protocol: u8,
    scope: u8,
    metric: u32,
) -> Vec<u8> {
    let (msg_type, flags) = if add {
        (
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        )
    } else {
        (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK)
    };
    let family = match dst {
        IpAddr::V4(_) => LINUX_AF_INET,
        IpAddr::V6(_) => LINUX_AF_INET6,
    };

    let mut buf = Vec::with_capacity(96);
    push_nl_header(&mut buf, msg_type, flags, seq);
    // struct rtmsg (12 bytes):
    // family(1), dst_len(1), src_len(1), tos(1), table(1), protocol(1), scope(1), type(1), flags(4)
    buf.push(family);
    buf.push(prefix_len);
    buf.push(0);
    buf.push(0);
    buf.push(RT_TABLE_MAIN);
    buf.push(protocol);
    buf.push(scope);
    buf.push(RTN_UNICAST);
    buf.extend_from_slice(&0u32.to_ne_bytes());

    if prefix_len > 0 {
        match dst {
            IpAddr::V4(v4) => push_rta(&mut buf, RTA_DST, &v4.octets()),
            IpAddr::V6(v6) => push_rta(&mut buf, RTA_DST, &v6.octets()),
        }
    }
    if let Some(gw) = gateway {
        match gw {
            IpAddr::V4(v4) => push_rta(&mut buf, RTA_GATEWAY, &v4.octets()),
            IpAddr::V6(v6) => push_rta(&mut buf, RTA_GATEWAY, &v6.octets()),
        }
    }
    if let Some(idx) = oif {
        push_rta(&mut buf, RTA_OIF, &idx.to_ne_bytes());
    }
    push_rta(&mut buf, RTA_PRIORITY, &metric.to_ne_bytes());
    finish_nl_msg(&mut buf);
    buf
}

/// Encodes an `RTM_GETROUTE` dump request for `LINUX_AF_INET` or `LINUX_AF_INET6`.
pub fn encode_get_route_dump(seq: u32, family: u8) -> Vec<u8> {
    let mut buf = Vec::with_capacity(28);
    push_nl_header(&mut buf, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    buf.push(family);
    buf.resize(NLMSG_HDR_LEN + 12, 0);
    finish_nl_msg(&mut buf);
    buf
}

/// Parses an `NLMSG_ERROR` response for `expected_seq`.
///
/// Returns `Ok(Some(0))` for ACK, `Ok(Some(errno_pos))` for a kernel error, or `Ok(None)`
/// if no matching `NLMSG_ERROR` was present in `data`.
pub fn parse_ack(data: &[u8], expected_seq: u32) -> Result<Option<i32>, &'static str> {
    let mut off = 0usize;
    while off + NLMSG_HDR_LEN <= data.len() {
        let len =
            u32::from_ne_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
        let ty = u16::from_ne_bytes([data[off + 4], data[off + 5]]);
        let seq =
            u32::from_ne_bytes([data[off + 8], data[off + 9], data[off + 10], data[off + 11]]);
        if len < NLMSG_HDR_LEN || off + len > data.len() {
            return Err("truncated netlink message");
        }
        if ty == NLMSG_ERROR && seq == expected_seq {
            if len < NLMSG_HDR_LEN + 4 {
                return Err("truncated NLMSG_ERROR payload");
            }
            let raw_err = i32::from_ne_bytes([
                data[off + NLMSG_HDR_LEN],
                data[off + NLMSG_HDR_LEN + 1],
                data[off + NLMSG_HDR_LEN + 2],
                data[off + NLMSG_HDR_LEN + 3],
            ]);
            return Ok(Some(raw_err.saturating_neg()));
        }
        off = off.saturating_add(nlmsg_align(len));
    }
    Ok(None)
}

/// Extracts lowest-metric physical default gateways from an `RTM_NEWROUTE` dump buffer,
/// ignoring routes on `exclude_ifindexes` or tagged with `exclude_protocol`.
///
/// Returns `true` when `NLMSG_DONE` or a fatal `NLMSG_ERROR` is seen.
pub fn parse_default_gateways_chunk(
    data: &[u8],
    exclude_ifindexes: &HashSet<u32>,
    exclude_protocol: u8,
    gateways: &mut DefaultGateways,
    entries: &mut usize,
    max_entries: usize,
) -> Result<bool, i32> {
    let mut off = 0usize;
    while off + NLMSG_HDR_LEN <= data.len() {
        let len =
            u32::from_ne_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
        let ty = u16::from_ne_bytes([data[off + 4], data[off + 5]]);
        if len < NLMSG_HDR_LEN || off + len > data.len() {
            break;
        }
        let msg_end = off + len;
        let next = off.saturating_add(nlmsg_align(len));

        match ty {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                if msg_end >= off + NLMSG_HDR_LEN + 4 {
                    let raw = i32::from_ne_bytes([
                        data[off + NLMSG_HDR_LEN],
                        data[off + NLMSG_HDR_LEN + 1],
                        data[off + NLMSG_HDR_LEN + 2],
                        data[off + NLMSG_HDR_LEN + 3],
                    ]);
                    if raw != 0 {
                        return Err(raw.saturating_neg());
                    }
                }
                off = next;
                continue;
            }
            RTM_NEWROUTE => {}
            _ => {
                off = next;
                continue;
            }
        }

        if *entries >= max_entries {
            return Ok(true);
        }
        *entries += 1;

        let rt_off = off + NLMSG_HDR_LEN;
        if rt_off + 12 > msg_end {
            off = next;
            continue;
        }
        let family = data[rt_off];
        let dst_len = data[rt_off + 1];
        let table_u8 = data[rt_off + 4];
        let protocol = data[rt_off + 5];
        let rtm_type = data[rt_off + 7];

        // Only default routes (dst_len == 0) in main table not owned by us.
        if dst_len != 0 || rtm_type != RTN_UNICAST || protocol == exclude_protocol {
            off = next;
            continue;
        }

        let mut table_id = u32::from(table_u8);
        let mut oif: Option<u32> = None;
        let mut gw_bytes: Option<&[u8]> = None;
        let mut metric: u32 = 0;

        let mut aoff = rt_off + 12;
        while aoff + 4 <= msg_end {
            let alen = u16::from_ne_bytes([data[aoff], data[aoff + 1]]) as usize;
            let aty = u16::from_ne_bytes([data[aoff + 2], data[aoff + 3]]) & 0x3fff;
            if alen < 4 || aoff + alen > msg_end {
                break;
            }
            let val = &data[aoff + 4..aoff + alen];
            match aty {
                RTA_OIF if val.len() >= 4 => {
                    oif = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                }
                RTA_GATEWAY => gw_bytes = Some(val),
                RTA_PRIORITY if val.len() >= 4 => {
                    metric = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                }
                RTA_TABLE if val.len() >= 4 => {
                    table_id = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                }
                _ => {}
            }
            aoff = aoff.saturating_add(nlmsg_align(alen));
        }

        if table_id != u32::from(RT_TABLE_MAIN) {
            off = next;
            continue;
        }
        let Some(oif_idx) = oif else {
            off = next;
            continue;
        };
        if oif_idx == 0 || exclude_ifindexes.contains(&oif_idx) {
            off = next;
            continue;
        }

        match family {
            LINUX_AF_INET => {
                let gw = gw_bytes
                    .filter(|b| b.len() >= 4)
                    .map(|b| Ipv4Addr::new(b[0], b[1], b[2], b[3]));
                let replace = gateways.v4.is_none_or(|cur| metric < cur.metric);
                if replace {
                    gateways.v4 = Some(DefaultGateway {
                        gateway: gw,
                        oif: oif_idx,
                        metric,
                    });
                }
            }
            LINUX_AF_INET6 => {
                let gw = gw_bytes.filter(|b| b.len() >= 16).map(|b| {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&b[..16]);
                    Ipv6Addr::from(octets)
                });
                let replace = gateways.v6.is_none_or(|cur| metric < cur.metric);
                if replace {
                    gateways.v6 = Some(DefaultGateway {
                        gateway: gw,
                        oif: oif_idx,
                        metric,
                    });
                }
            }
            _ => {}
        }

        off = next;
    }
    Ok(false)
}

/// Classifies a Netlink multicast batch to decide whether an external underlay link/address/route
/// change occurred (ignoring events caused by our own TUN interfaces or `own_protocol` routes).
pub fn is_external_underlay_event(
    data: &[u8],
    own_ifindexes: &HashSet<u32>,
    own_protocol: u8,
) -> bool {
    let mut off = 0usize;
    while off + NLMSG_HDR_LEN <= data.len() {
        let len =
            u32::from_ne_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
        let ty = u16::from_ne_bytes([data[off + 4], data[off + 5]]);
        if len < NLMSG_HDR_LEN || off + len > data.len() {
            break;
        }
        let msg_end = off + len;
        let next = off.saturating_add(nlmsg_align(len));
        let body = off + NLMSG_HDR_LEN;

        match ty {
            RTM_NEWLINK | RTM_DELLINK if body + 16 <= msg_end => {
                let ifindex = i32::from_ne_bytes([
                    data[body + 4],
                    data[body + 5],
                    data[body + 6],
                    data[body + 7],
                ]);
                if ifindex > 0 && !own_ifindexes.contains(&(ifindex as u32)) {
                    return true;
                }
            }
            RTM_NEWADDR | RTM_DELADDR if body + 8 <= msg_end => {
                let ifindex = u32::from_ne_bytes([
                    data[body + 4],
                    data[body + 5],
                    data[body + 6],
                    data[body + 7],
                ]);
                if ifindex > 0 && !own_ifindexes.contains(&ifindex) {
                    return true;
                }
            }
            RTM_NEWROUTE | RTM_DELROUTE if body + 12 <= msg_end => {
                let protocol = data[body + 5];
                if protocol == own_protocol {
                    off = next;
                    continue;
                }
                let mut oif: Option<u32> = None;
                let mut aoff = body + 12;
                while aoff + 4 <= msg_end {
                    let alen = u16::from_ne_bytes([data[aoff], data[aoff + 1]]) as usize;
                    let aty = u16::from_ne_bytes([data[aoff + 2], data[aoff + 3]]) & 0x3fff;
                    if alen < 4 || aoff + alen > msg_end {
                        break;
                    }
                    let val = &data[aoff + 4..aoff + alen];
                    if aty == RTA_OIF && val.len() >= 4 {
                        oif = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                    }
                    aoff = aoff.saturating_add(nlmsg_align(alen));
                }
                if oif.is_none_or(|idx| !own_ifindexes.contains(&idx)) {
                    return true;
                }
            }
            _ => {}
        }

        off = next;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_link_addr_route_messages_have_valid_aligned_lengths() {
        let link = encode_set_link_up_mtu(1, 7, 1280);
        assert_eq!(link.len(), nlmsg_align(link.len()));
        assert_eq!(
            u32::from_ne_bytes(link[0..4].try_into().unwrap()) as usize,
            link.len()
        );
        assert_eq!(
            u16::from_ne_bytes(link[4..6].try_into().unwrap()),
            RTM_SETLINK
        );

        let addr6 = encode_addr_msg(2, true, 7, IpAddr::V6(Ipv6Addr::LOCALHOST), 128);
        assert_eq!(
            u32::from_ne_bytes(addr6[0..4].try_into().unwrap()) as usize,
            addr6.len()
        );
        assert_eq!(
            u16::from_ne_bytes(addr6[4..6].try_into().unwrap()),
            RTM_NEWADDR
        );

        let rt = encode_gateway_route_msg(
            3,
            true,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            32,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            2,
            99,
            20,
        );
        assert_eq!(
            u32::from_ne_bytes(rt[0..4].try_into().unwrap()) as usize,
            rt.len()
        );
        assert_eq!(
            u16::from_ne_bytes(rt[4..6].try_into().unwrap()),
            RTM_NEWROUTE
        );
    }

    #[test]
    fn parse_ack_extracts_zero_and_errno() {
        let mut msg = vec![0u8; 36];
        msg[0..4].copy_from_slice(&36u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        msg[8..12].copy_from_slice(&42u32.to_ne_bytes());
        msg[16..20].copy_from_slice(&(-17i32).to_ne_bytes()); // -EEXIST

        assert_eq!(parse_ack(&msg, 42), Ok(Some(17)));
        assert_eq!(parse_ack(&msg, 99), Ok(None));

        msg[16..20].copy_from_slice(&0i32.to_ne_bytes());
        assert_eq!(parse_ack(&msg, 42), Ok(Some(0)));
    }

    #[test]
    fn default_gateway_parser_prefers_lowest_metric_physical_route() {
        let mut buf = Vec::new();
        // Own TUN default route on ifindex 9 -> excluded.
        buf.extend_from_slice(&encode_gateway_route_msg(
            1,
            true,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
            Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))),
            9,
            3,
            10,
        ));
        // Secondary physical route (metric 200) on ifindex 3.
        buf.extend_from_slice(&encode_gateway_route_msg(
            2,
            true,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            3,
            3,
            200,
        ));
        // Primary physical route (metric 50) on ifindex 2.
        buf.extend_from_slice(&encode_gateway_route_msg(
            3,
            true,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            2,
            3,
            50,
        ));
        // NLMSG_DONE
        let done_off = buf.len();
        buf.resize(done_off + 16, 0);
        buf[done_off..done_off + 4].copy_from_slice(&16u32.to_ne_bytes());
        buf[done_off + 4..done_off + 6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());

        let mut exclude = HashSet::new();
        exclude.insert(9);
        let mut gws = DefaultGateways::default();
        let mut entries = 0;
        let done =
            parse_default_gateways_chunk(&buf, &exclude, 99, &mut gws, &mut entries, 1024).unwrap();
        assert!(done);
        assert_eq!(
            gws.v4,
            Some(DefaultGateway {
                gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
                oif: 2,
                metric: 50,
            })
        );
    }

    #[test]
    fn monitor_classifier_ignores_own_tunnels_and_routes() {
        let mut own = HashSet::new();
        own.insert(9);

        let own_addr = encode_addr_msg(1, true, 9, IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)), 32);
        assert!(!is_external_underlay_event(&own_addr, &own, 99));

        let own_route = encode_gateway_route_msg(
            2,
            true,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            32,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            2,
            99,
            20,
        );
        assert!(!is_external_underlay_event(&own_route, &own, 99));

        let ext_addr = encode_addr_msg(3, true, 2, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 24);
        assert!(is_external_underlay_event(&ext_addr, &own, 99));
    }
}
