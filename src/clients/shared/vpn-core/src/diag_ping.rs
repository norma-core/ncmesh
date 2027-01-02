//! Bounded diagnostic E2E ping/pong frame codec for `MeshHandle::send_message`.
//!
//! Uses a distinct magic prefix whose first byte (`0x9d`) has high nibble `9`
//! (never `4` or `6`), guaranteeing zero collision with IPv4/IPv6 L3 packets.

use crate::settings::VpnSettings;

/// Magic prefix for an authenticated diagnostic ping request (13 bytes, nibble 9 != 4/6).
pub const PING_PREFIX: &[u8; 13] = b"\x9dNCMESH_PING\x01";

/// Magic prefix for an authenticated diagnostic pong reply (13 bytes, nibble 9 != 4/6).
pub const PONG_PREFIX: &[u8; 13] = b"\x9dNCMESH_PONG\x01";

/// Exact wire byte length of a diagnostic ping/pong frame:
/// 13-byte magic prefix + 8-byte big-endian nonce + 8-byte big-endian monotonic timestamp (ms).
pub const DIAG_FRAME_LEN: usize = 13 + 8 + 8;

/// Decoded diagnostic ping/pong frame exchanged over an authenticated `ncmesh` peer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagFrame {
    Ping { nonce: u64, timestamp_ms: u64 },
    Pong { nonce: u64, timestamp_ms: u64 },
}

/// Encodes a bounded diagnostic ping request frame.
pub fn encode_ping(nonce: u64, timestamp_ms: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(DIAG_FRAME_LEN);
    out.extend_from_slice(PING_PREFIX);
    out.extend_from_slice(&nonce.to_be_bytes());
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out
}

/// Encodes a bounded diagnostic pong reply frame echoing the peer's nonce and timestamp.
pub fn encode_pong(nonce: u64, timestamp_ms: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(DIAG_FRAME_LEN);
    out.extend_from_slice(PONG_PREFIX);
    out.extend_from_slice(&nonce.to_be_bytes());
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out
}

/// Decodes a diagnostic ping/pong frame if the payload matches exact length and magic bounds.
pub fn decode_frame(payload: &[u8], settings: &VpnSettings) -> Option<DiagFrame> {
    let max_len = settings.diag_ping().max_frame_len();
    if payload.len() != DIAG_FRAME_LEN || payload.len() > max_len {
        return None;
    }
    let nonce = u64::from_be_bytes(payload[13..21].try_into().ok()?);
    let timestamp_ms = u64::from_be_bytes(payload[21..29].try_into().ok()?);
    if &payload[..13] == PING_PREFIX {
        Some(DiagFrame::Ping {
            nonce,
            timestamp_ms,
        })
    } else if &payload[..13] == PONG_PREFIX {
        Some(DiagFrame::Pong {
            nonce,
            timestamp_ms,
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{PacketError, parse_ip_packet};

    #[test]
    fn diag_ping_and_pong_round_trip_and_never_collide_with_ip() {
        let settings = VpnSettings::default();
        let ping = encode_ping(0x0123_4567_89ab_cdef, 42_000);
        let pong = encode_pong(0xfedc_ba98_7654_3210, 99_123);

        assert_eq!(ping.len(), DIAG_FRAME_LEN);
        assert_eq!(pong.len(), DIAG_FRAME_LEN);
        assert_ne!(ping[0] >> 4, 4);
        assert_ne!(ping[0] >> 4, 6);
        assert_ne!(pong[0] >> 4, 4);
        assert_ne!(pong[0] >> 4, 6);

        assert_eq!(
            parse_ip_packet(&ping, &settings),
            Err(PacketError::UnsupportedVersion(9))
        );
        assert_eq!(
            parse_ip_packet(&pong, &settings),
            Err(PacketError::UnsupportedVersion(9))
        );

        assert_eq!(
            decode_frame(&ping, &settings),
            Some(DiagFrame::Ping {
                nonce: 0x0123_4567_89ab_cdef,
                timestamp_ms: 42_000,
            })
        );
        assert_eq!(
            decode_frame(&pong, &settings),
            Some(DiagFrame::Pong {
                nonce: 0xfedc_ba98_7654_3210,
                timestamp_ms: 99_123,
            })
        );

        // Reject truncated, oversized, or corrupted magic frames.
        assert_eq!(decode_frame(&ping[..DIAG_FRAME_LEN - 1], &settings), None);
        let mut extra = ping.clone();
        extra.push(0);
        assert_eq!(decode_frame(&extra, &settings), None);
        let mut bad_magic = ping.clone();
        bad_magic[12] = 0x02;
        assert_eq!(decode_frame(&bad_magic, &settings), None);
    }
}
