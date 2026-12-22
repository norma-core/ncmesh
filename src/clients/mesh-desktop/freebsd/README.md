# ncmesh Headless VPN Daemon on FreeBSD

Headless FreeBSD support provides the kernel TUN daemon (`ncmesh-vpnd`) and CLI controller
(`ncmesh-vpnctl`) without any desktop GUI dependencies.

Both binaries live in the `ncmesh-vpn-linux` crate (`src/clients/mesh-desktop/linux`) and use
native FreeBSD kernel primitives when compiled on FreeBSD:

- **Kernel TUN**: cloned `/dev/tun` with `TUNSIFHEAD` (dual-stack IPv4 + IPv6 over one interface)
  and `ifconfig <tun> name <iface>` / `destroy` lifecycle cleanup.
- **Address Space & Conflict Shifting**: `getifaddrs(3)` + `sysctl(NET_RT_DUMP)` route-table
  probing in `ncmesh-vpn-core` automatically shifts overlapping IPv6 (`fd00::/16`) and IPv4
  (`100.64.0.0/10`) prefixes when other VPNs or concurrent `ncmesh` interfaces exist.
- **Routing & Path Monitor**: native `/sbin/ifconfig` (`inet6 -ifdisabled`), `/sbin/route`,
  and a live `PF_ROUTE` socket waking the engine on physical gateway/interface changes.
- **Split DNS**: virtual `*.mesh` DNS responder listens directly on the tunnel resolver IPs
  (e.g. `fd00::53` and `100.64.0.53`). FreeBSD's `/etc/resolv.conf` is never overwritten.

## Building (Headless, No GUI)

Install FreeBSD build prerequisites (FreeBSD 14/15):

```sh
pkg install -y cmake ninja nasm llvm rust-bindgen-cli
```

Build only the headless daemon and control binaries from the repository root:

```sh
export LIBCLANG_PATH="$(dirname "$(find /usr/local -name 'libclang.so' -print -quit)")"
cargo build --release --locked -p ncmesh-vpn-linux
```

Install the binaries and `rc.d` script:

```sh
install -m 0755 target/release/ncmesh-vpnd /usr/local/bin/ncmesh-vpnd
install -m 0755 target/release/ncmesh-vpnctl /usr/local/bin/ncmesh-vpnctl
install -m 0555 src/clients/mesh-desktop/freebsd/rc.d/ncmesh_vpnd /usr/local/etc/rc.d/ncmesh_vpnd
```

## Enabling via `rc.d`

```sh
sysrc ncmesh_vpnd_enable="YES"
sysrc ncmesh_vpnd_node_name="$(hostname -s)"
service ncmesh_vpnd start
```

Check status, share a pairing URI, and pair peers (defaults to `/var/run/ncmesh/vpnd.sock`):

```sh
ncmesh-vpnctl info
ncmesh-vpnctl status
ncmesh-vpnctl share
ncmesh-vpnctl pair "ncmesh://..."
```

Multiple concurrent interfaces can be configured in `/etc/rc.conf`:

```sh
ncmesh_vpnd_flags="--tunnel ncmesh0:/var/db/ncmesh/ncmesh0:mesh --tunnel ncmesh1:/var/db/ncmesh/ncmesh1:corp.mesh"
```

## RAM-Only Ephemeral Exit Server (`--exit-server --ephemeral`)

FreeBSD supports server-side Exit Node NAT via a scoped `pf` anchor (`ncmesh_exit`) and
RAM-only ephemeral identities under `/var/run/ncmesh-ephemeral`:

1. Mount a `tmpfs` at `/var/run/ncmesh-ephemeral` (required by `--ephemeral` so `.crypto_seed`
   never touches persistent UFS/ZFS storage):
   ```sh
   mkdir -p /var/run/ncmesh-ephemeral
   mount -t tmpfs -o mode=0700 tmpfs /var/run/ncmesh-ephemeral
   ```
2. Reference the `ncmesh_exit` anchor in `/etc/pf.conf` and reload `pf`:
   ```pf
   nat-anchor "ncmesh_exit"
   anchor "ncmesh_exit"
   ```
   ```sh
   service pf reload
   ```
3. Enable via `rc.conf` (or launch `ncmesh-vpnd --exit-server --ephemeral` directly):
   ```sh
   sysrc ncmesh_vpnd_enable="YES"
   sysrc ncmesh_vpnd_exit_server="YES"
   sysrc ncmesh_vpnd_ephemeral="YES"
   # Optional: sysrc ncmesh_vpnd_exit_wan_iface="vtnet0"
   service ncmesh_vpnd start
   ```
4. Authorize client peers to egress through this server:
   ```sh
   ncmesh-vpnctl info
   ncmesh-vpnctl share
   ncmesh-vpnctl allow-exit <peer> true
   ```

On shutdown, `ncmesh-vpnd` flushes the `ncmesh_exit` `pf` anchor (`pfctl -a ncmesh_exit -F all`),
restores `net.inet.ip.forwarding` / `net.inet6.ip6.forwarding` if changed, and securely wipes
and removes `.crypto_seed` and the ephemeral runtime directory.

## Optional: `*.mesh` Resolution via `local_unbound`

Add a forward zone in `/var/unbound/conf.d/ncmesh.conf` (adjust the resolver IP if `ncmesh-vpnctl info`
shows a shifted overlay prefix):

```conf
forward-zone:
    name: "mesh."
    forward-addr: fd00::53
    forward-addr: 100.64.0.53
```

Then reload `local_unbound`:

```sh
service local_unbound reload
```
