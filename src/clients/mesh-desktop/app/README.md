# ncmesh Desktop UI (`ncmesh-desktop`)

Cross-platform native Rust desktop GUI (`eframe`/`egui` over Wayland, X11, Windows, and macOS)
mirroring the macOS SwiftUI `NcmeshApp`.

## Modes

- **Kernel Daemon (TUN)** — Automatically attaches to Linux [`ncmesh-vpnd`](../linux/README.md)
  over `/run/ncmesh/vpnd.sock` when running, including a multi-interface switcher (`ncmesh0`,
  `ncmesh1`, …) without needing root privileges for the GUI.
- **Live Mesh (In-Process)** — Runs `ncmesh-vpn-core` directly in-process when no kernel daemon
  is running, supporting live peer pairing, QR codes, relay probing, and diagnostics on Linux,
  Windows, and macOS.

## Views

- **Peers & Paths** — Live KPI strip, peer table, hop-topology strip, RTT & throughput sparklines,
  Ping, Re-probe, Exit Node selection/authorization, Rename, and Remove.
- **Relays** — UDP & TCP/443 relay health/RTT/loss, add/remove custom relays, restore defaults.
- **Pair & Share** — Stateless redacted `ncmesh://` URI preview, one-click Pair, share URI options,
  and cached QR code rendering.
- **Live Events** — Filterable (`All` / `Routes` / `Security`) live event stream.
- **Tunnel & Security** — Active interface/Netlink route-probe provenance, automatic prefix-shift
  notices, Split DNS / IPv4 overlay / Relay-only toggles, and redacted diagnostics copy.

## Build & Run

```sh
cargo build --release --locked -p ncmesh-desktop
./target/release/ncmesh-desktop
```

To target a custom `ncmesh-vpnd` socket or specific interface:

```sh
./target/release/ncmesh-desktop --socket /run/ncmesh/vpnd.sock --interface ncmesh0
```
