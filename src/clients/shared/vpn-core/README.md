# `ncmesh-vpn-core` (Work in Progress)

> **Status: Work in Progress** — Shared Rust L3 VPN engine and C99 FFI static
> library built on `ncmesh`. Currently consumed by the
> [macOS desktop VPN client](../../mesh-desktop/macos/README.md).

`ncmesh-vpn-core` wraps `ncmesh::MeshService` into an L3 IPv6/IPv4 overlay
tunnel engine with a stable C ABI (`include/ncmesh_vpn.h`), designed for
embedding in desktop and mobile VPN extensions without modifying
`src/shared/mesh/`.

## Module Layout

| Module | Responsibility |
| --- | --- |
| `src/settings.rs` | Centralized, context-scoped `VpnSettings` (caps, timeouts, candidate CIDRs, MTU, queue bounds) |
| `src/addr_space.rs` | Host interface (`getifaddrs`) & macOS routing-table (`sysctl`) probing, host-route handoff parsing/formatting, conflict-free prefix selection, and self-interface/`lo0` exclusion |
| `src/packet.rs` | IPv6/IPv4 header validation, RFC 1624 edge address translation (including IPv6 extension headers & Fragment 0), and in-process `*.mesh` split DNS responder |
| `src/router.rs` | Peer routing tables, canonical wire anti-spoofing (including Exit Node overlay/DNS spoofing defense), exit-node policy, and `ncmesh://` URI parsing/redaction |
| `src/diag_ping.rs` | App-layer diagnostic ping/pong frames (disjoint from IPv4/IPv6 version nibbles) |
| `src/relay_probe.rs` | Non-blocking background DNS resolution, bare-hostname normalization, and UDP/TCP relay RTT probing |
| `src/persistence.rs` | Crash-atomic (`0600`, symlink-safe) metadata persistence (never writes raw pairing secrets; preserves `.seq`/`.floor` anti-replay state) |
| `src/engine.rs`, `src/workers.rs` | Async Tokio runtime, serialized lifecycle, bounded TX queues, and inbound/outbound dataplane loops |
| `src/snapshot.rs`, `src/json.rs` | Structured JSON telemetry snapshots, per-peer counters, and redacted diagnostics |
| `src/ffi.rs`, `include/ncmesh_vpn.h` | C99 ABI (`ncmesh_vpn_*`), `catch_unwind` FFI guards, and `mesh_crypto_wipe` secret zeroization |

## Key C ABI Entry Points

- `ncmesh_vpn_probe_host_occupied_cidrs()` — Probes the host's occupied IPv4/IPv6 interface and kernel route CIDRs (`<iface>\t<cidr>\n`) for handoff into a sandboxed tunnel extension.
- `ncmesh_vpn_create()` / `ncmesh_vpn_create_with_host_routes()` — Initializes an opaque `NcmeshVpnHandle` with optional host-probed occupied CIDRs.
- `ncmesh_vpn_start()` / `ncmesh_vpn_stop()` / `ncmesh_vpn_destroy()` — Lifecycle management with bounded shutdown draining.
- `ncmesh_vpn_inject_outbound_packet()` / `ncmesh_vpn_set_inbound_callback()` — Non-blocking TUN dataplane hooks.
- `ncmesh_vpn_pair_uri()`, `ncmesh_vpn_preview_uri()`, `ncmesh_vpn_rename_peer()`, `ncmesh_vpn_remove_peer()`, `ncmesh_vpn_ping_peer()`, `ncmesh_vpn_add_relay()`, `ncmesh_vpn_remove_relay()`, `ncmesh_vpn_restore_default_relays()`, `ncmesh_vpn_set_exit_node()`, `ncmesh_vpn_snapshot_json()`, `ncmesh_vpn_diagnostics_text()`.

## Build & Test

From the repository root:

```sh
cargo test --locked -p ncmesh-vpn-core
cargo clippy --locked -p ncmesh-vpn-core --all-targets -- -D warnings
clang -std=c99 -Wall -Wextra -Werror -pedantic -fsyntax-only src/clients/shared/vpn-core/include/ncmesh_vpn.h
```

When changing `include/ncmesh_vpn.h`, keep
`src/clients/mesh-desktop/macos/Sources/CNcmeshVpn/ncmesh_vpn.h` byte-identical.
See [src/clients/AGENTS.md](../AGENTS.md) for all enforced invariants.
