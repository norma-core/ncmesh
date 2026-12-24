# ncmesh Linux Kernel VPN Daemon (`ncmesh-vpnd`)

Linux kernel TUN service and CLI controller reflecting the macOS `MeshTunnelExtension`
(`NEPacketTunnelProvider`) architecture on top of [`ncmesh-vpn-core`](../../shared/vpn-core/README.md)
and `ncmesh` (`src/shared/mesh/` is untouched).

## Kernel Parity with macOS

| macOS (`MeshTunnelExtension`) | Linux (`ncmesh-vpnd` + `ncmesh-vpnctl`) |
| --- | --- |
| `utunN` (`NEPacketTunnelProvider`) | `/dev/net/tun` (`IFF_TUN \| IFF_NO_PI`), 1..16 concurrent interfaces |
| `sysctl(NET_RT_DUMP)` + `getifaddrs` | `AF_NETLINK` (`RTM_GETROUTE`) + `getifaddrs` inside `ncmesh-vpn-core` |
| `NEPacketTunnelNetworkSettings` (MTU 1280, IPv6/IPv4 overlay, Exit Node + `/32` & `/128` underlay loop guard) | Pure-Rust `NETLINK_ROUTE` link/addr/route management tagged with `rtm_protocol = 99` (`RTPROT_NCMESH`), `/1` split-default Exit Node routes, dynamic `/32` & `/128` underlay bypasses via physical gateway |
| `NEDNSSettings` (`matchDomains = ["mesh"]`) | Per-interface `systemd-resolved` routing domain (`resolvectl domain <iface> ~mesh`), non-destructive fallback when `systemd-resolved` is absent |
| `NWPathMonitor` | Live `AF_NETLINK` `RTMGRP_LINK \| RTMGRP_IPV4_* \| RTMGRP_IPV6_*` path monitor triggering `notify_wake()` and gateway bypass re-sync |
| `sendProviderMessage` / `handleAppMessage` JSON IPC | Unix domain socket (`/run/ncmesh/vpnd.sock`, `0600`) with identical JSON actions plus `list_tunnels` and `--interface` targeting |

## Build

```sh
cargo build --release --locked -p ncmesh-vpn-linux
```

Produces `target/release/ncmesh-vpnd` and `target/release/ncmesh-vpnctl`.

## Single & Multiple Concurrent Interfaces

### Single interface
```sh
sudo target/release/ncmesh-vpnd \
  --interface ncmesh0 \
  --state-dir /var/lib/ncmesh/ncmesh0 \
  --socket /run/ncmesh/vpnd.sock
```

### Multiple interfaces in one daemon
```sh
sudo target/release/ncmesh-vpnd \
  --socket /run/ncmesh/vpnd.sock \
  --tunnel ncmesh0:/var/lib/ncmesh/personal:mesh \
  --tunnel ncmesh1:/var/lib/ncmesh/work:work.mesh
```

Tunnels start sequentially so `ncmesh1` probes live kernel routes after `ncmesh0` is up and
automatically shifts away from `ncmesh0`'s occupied prefixes (for example `ncmesh0` on
`fd00::/16` + `100.64.0.0/10`, `ncmesh1` on `fd6e::/16` + `198.18.0.0/15`) while translating
at the tunnel edge via RFC 1624 so peers remain interoperable.

### Controlling the daemon
```sh
sudo target/release/ncmesh-vpnctl list
sudo target/release/ncmesh-vpnctl -i ncmesh0 info
sudo target/release/ncmesh-vpnctl -i ncmesh0 share
sudo target/release/ncmesh-vpnctl -i ncmesh0 pair 'ncmesh://...'
sudo target/release/ncmesh-vpnctl -i ncmesh0 exit <peer>
sudo target/release/ncmesh-vpnctl -i ncmesh0 exit --clear
```

## RAM-Only Ephemeral Exit Server (`--exit-server --ephemeral`)

Run a stateless, RAM-only Exit Node that never writes `.crypto_seed` to persistent disk,
enables Linux IP forwarding + scoped `nftables` masquerade (`table inet ncmesh_exit`), and
cleanly deletes its rules, restores sysctls, and securely wipes its ephemeral identity on
shutdown:

```sh
sudo target/release/ncmesh-vpnd \
  --interface ncmesh0 \
  --exit-server \
  --ephemeral \
  --socket /run/ncmesh/vpnd.sock
# Optional: pin WAN egress interface explicitly via --exit-wan-iface eth0
```

- **RAM-only identity (`--ephemeral`)**: creates a `0700` per-run directory under
  `/run/ncmesh-ephemeral`, verifies `tmpfs`/`ramfs` via `statfs` (refusing persistent disk),
  generates a fresh `ncmesh` identity purely in RAM, and overwrites + unlinks `.crypto_seed`
  and removes the directory on shutdown or drop.
- **Scoped forwarding & NAT (`--exit-server`)**: saves and enables
  `/proc/sys/net/ipv4/ip_forward` and `/proc/sys/net/ipv6/conf/all/forwarding`, loads an
  isolated `table inet ncmesh_exit` (`iifname "<tun>" oifname "<wan>" masquerade`, strict
  `<tun>` ↔ `<wan>` forward accept, and drops for peer-to-peer / loopback / link-local /
  overlay ranges), and deletes `table inet ncmesh_exit` + restores prior sysctls on shutdown.
- **Per-peer authorization**: `vpn-core` enforces strict canonical `src_ip` anti-spoof and
  only forwards external egress/return traffic for explicitly authorized peers:
  ```sh
  sudo target/release/ncmesh-vpnctl info
  sudo target/release/ncmesh-vpnctl share
  sudo target/release/ncmesh-vpnctl allow-exit <peer> true
  ```

## Systemd Units

- Single/multi-interface daemon: `systemd/ncmesh-vpnd.service`
- Per-interface independent instances: `systemd/ncmesh-vpnd@.service`
  ```sh
  sudo install -m 0755 target/release/ncmesh-vpnd target/release/ncmesh-vpnctl /usr/local/bin/
  sudo install -m 0644 systemd/ncmesh-vpnd.service systemd/ncmesh-vpnd@.service /etc/systemd/system/
  sudo systemctl daemon-reload
  sudo systemctl enable --now ncmesh-vpnd
  # or per-interface instances:
  sudo systemctl enable --now ncmesh-vpnd@ncmesh0
  sudo systemctl enable --now ncmesh-vpnd@work
  ```

## OpenRC Service (Gentoo / Alpine / Non-Systemd)

- Init script: `openrc/ncmesh-vpnd` (uses `supervise-daemon`, supports symlinked multi-interface instances)
- Config defaults: `openrc/ncmesh-vpnd.confd`
  ```sh
  install -m 0755 target/release/ncmesh-vpnd target/release/ncmesh-vpnctl /usr/local/bin/
  install -m 0755 openrc/ncmesh-vpnd /etc/init.d/ncmesh-vpnd
  install -m 0644 openrc/ncmesh-vpnd.confd /etc/conf.d/ncmesh-vpnd
  rc-update add ncmesh-vpnd default
  rc-service ncmesh-vpnd start
  # optional second interface:
  ln -s ncmesh-vpnd /etc/init.d/ncmesh-vpnd.work
  rc-update add ncmesh-vpnd.work default
  rc-service ncmesh-vpnd.work start
  ```

## Verification

```sh
# Unit tests (cross-platform) + clippy
cargo test --locked -p ncmesh-vpn-linux
cargo clippy --locked -p ncmesh-vpn-linux --all-targets -- -D warnings

# Live Linux kernel TUN + Netlink + multi-interface prefix shifting + split-DNS test
# inside an unprivileged user+network namespace (no root needed on kernels allowing userns):
unshare -Urn cargo test --locked -p ncmesh-vpn-linux --test linux_kernel_tests -- --nocapture
```
