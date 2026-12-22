//! Linux `AF_NETLINK` (`NETLINK_ROUTE`) kernel client and live underlay path monitor.
//!
//! Mirrors macOS `NEPacketTunnelNetworkSettings` + `NWPathMonitor`:
//! - Brings TUN interfaces UP with MTU 1280 and installs IPv6/IPv4 addresses (`IFA_F_NODAD`).
//! - Installs/deletes overlay device routes, Exit Node `/1` split-default routes, and
//!   `/32` & `/128` underlay bypass routes tagged with `RTPROT_NCMESH`.
//! - Watches `RTMGRP_LINK | RTMGRP_IPV4_* | RTMGRP_IPV6_*` events to trigger `notify_wake()`
//!   and underlay route re-sync whenever physical interfaces or gateways change.

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::HashSet;
    use std::io;
    use std::net::IpAddr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicU32, Ordering};

    use log::debug;
    use tokio::io::unix::AsyncFd;

    use crate::netlink_wire::{
        DefaultGateways, LINUX_AF_INET, LINUX_AF_INET6, RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE,
        RTMGRP_IPV6_IFADDR, RTMGRP_IPV6_ROUTE, RTMGRP_LINK, encode_addr_msg,
        encode_device_route_msg, encode_gateway_route_msg, encode_get_route_dump,
        encode_set_link_up_mtu, is_external_underlay_event, parse_ack,
        parse_default_gateways_chunk,
    };
    use crate::settings::LinuxVpnSettings;

    /// Synchronous `NETLINK_ROUTE` control client.
    pub struct NetlinkClient {
        fd: OwnedFd,
        seq: AtomicU32,
        settings: LinuxVpnSettings,
    }

    impl NetlinkClient {
        pub fn open(settings: LinuxVpnSettings) -> io::Result<Self> {
            let raw = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    libc::NETLINK_ROUTE,
                )
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };

            let timeout = settings.timers().netlink_io_timeout();
            let tv = libc::timeval {
                tv_sec: timeout.as_secs() as libc::time_t,
                tv_usec: timeout.subsec_micros() as libc::suseconds_t,
            };
            unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw const tv).cast(),
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                );
            }

            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            if unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&raw const addr).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }

            Ok(Self {
                fd,
                seq: AtomicU32::new(1),
                settings,
            })
        }

        fn next_seq(&self) -> u32 {
            self.seq.fetch_add(1, Ordering::Relaxed)
        }

        fn send_and_wait_ack(&self, msg: &[u8], seq: u32) -> io::Result<()> {
            let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;

            loop {
                let sent = unsafe {
                    libc::sendto(
                        self.fd.as_raw_fd(),
                        msg.as_ptr().cast(),
                        msg.len(),
                        0,
                        (&raw const kernel).cast(),
                        std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                    )
                };
                if sent >= 0 {
                    break;
                }
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }

            let mut buf = vec![0u8; self.settings.netlink().recv_buf_bytes()];
            loop {
                let n = unsafe {
                    libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0)
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(err);
                }
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "netlink socket closed awaiting ACK",
                    ));
                }
                match parse_ack(&buf[..n as usize], seq) {
                    Ok(Some(0)) => return Ok(()),
                    Ok(Some(errno)) => return Err(io::Error::from_raw_os_error(errno)),
                    Ok(None) => continue,
                    Err(msg) => return Err(io::Error::new(io::ErrorKind::InvalidData, msg)),
                }
            }
        }

        pub fn set_link_up_and_mtu(&self, ifindex: u32, mtu: u16) -> io::Result<()> {
            let seq = self.next_seq();
            let msg = encode_set_link_up_mtu(seq, ifindex, mtu);
            self.send_and_wait_ack(&msg, seq)
        }

        pub fn replace_addr(&self, ifindex: u32, ip: IpAddr, prefix_len: u8) -> io::Result<()> {
            let seq = self.next_seq();
            let msg = encode_addr_msg(seq, true, ifindex, ip, prefix_len);
            match self.send_and_wait_ack(&msg, seq) {
                Ok(()) => Ok(()),
                Err(err) if err.raw_os_error() == Some(libc::EEXIST) => Ok(()),
                Err(err) => Err(err),
            }
        }

        pub fn del_addr(&self, ifindex: u32, ip: IpAddr, prefix_len: u8) -> io::Result<()> {
            let seq = self.next_seq();
            let msg = encode_addr_msg(seq, false, ifindex, ip, prefix_len);
            match self.send_and_wait_ack(&msg, seq) {
                Ok(()) => Ok(()),
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EADDRNOTAVAIL | libc::ENOENT | libc::ENODEV)
                    ) =>
                {
                    Ok(())
                }
                Err(err) => Err(err),
            }
        }

        pub fn replace_device_route(
            &self,
            ifindex: u32,
            dst: IpAddr,
            prefix_len: u8,
            metric: u32,
        ) -> io::Result<()> {
            let seq = self.next_seq();
            let proto = self.settings.tunnel().route_protocol_tag();
            let msg = encode_device_route_msg(seq, true, ifindex, dst, prefix_len, proto, metric);
            match self.send_and_wait_ack(&msg, seq) {
                Ok(()) => Ok(()),
                Err(err) if err.raw_os_error() == Some(libc::EEXIST) => Ok(()),
                Err(err) => Err(err),
            }
        }

        pub fn del_device_route(
            &self,
            ifindex: u32,
            dst: IpAddr,
            prefix_len: u8,
            metric: u32,
        ) -> io::Result<()> {
            let seq = self.next_seq();
            let proto = self.settings.tunnel().route_protocol_tag();
            let msg = encode_device_route_msg(seq, false, ifindex, dst, prefix_len, proto, metric);
            match self.send_and_wait_ack(&msg, seq) {
                Ok(()) => Ok(()),
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ESRCH | libc::ENOENT | libc::ENODEV)
                    ) =>
                {
                    Ok(())
                }
                Err(err) => Err(err),
            }
        }

        pub fn replace_gateway_route(
            &self,
            dst: IpAddr,
            prefix_len: u8,
            gateway: Option<IpAddr>,
            oif: u32,
            metric: u32,
        ) -> io::Result<()> {
            let seq = self.next_seq();
            let proto = self.settings.tunnel().route_protocol_tag();
            let msg =
                encode_gateway_route_msg(seq, true, dst, prefix_len, gateway, oif, proto, metric);
            match self.send_and_wait_ack(&msg, seq) {
                Ok(()) => Ok(()),
                Err(err) if err.raw_os_error() == Some(libc::EEXIST) => Ok(()),
                Err(err) => Err(err),
            }
        }

        pub fn del_gateway_route(
            &self,
            dst: IpAddr,
            prefix_len: u8,
            gateway: Option<IpAddr>,
            oif: u32,
            metric: u32,
        ) -> io::Result<()> {
            let seq = self.next_seq();
            let proto = self.settings.tunnel().route_protocol_tag();
            let msg =
                encode_gateway_route_msg(seq, false, dst, prefix_len, gateway, oif, proto, metric);
            match self.send_and_wait_ack(&msg, seq) {
                Ok(()) => Ok(()),
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ESRCH | libc::ENOENT | libc::ENODEV)
                    ) =>
                {
                    Ok(())
                }
                Err(err) => Err(err),
            }
        }

        /// Queries active physical IPv4 and IPv6 default routes, excluding `exclude_ifindexes`
        /// and routes tagged with `RTPROT_NCMESH`.
        pub fn query_default_gateways(
            &self,
            exclude_ifindexes: &HashSet<u32>,
        ) -> io::Result<DefaultGateways> {
            let mut gateways = DefaultGateways::default();
            let proto = self.settings.tunnel().route_protocol_tag();
            let max_entries = self.settings.netlink().max_route_entries();
            let max_bytes = self.settings.netlink().max_dump_bytes();
            let mut entries = 0usize;

            for family in [LINUX_AF_INET, LINUX_AF_INET6] {
                let seq = self.next_seq();
                let req = encode_get_route_dump(seq, family);
                let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
                kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;

                let sent = unsafe {
                    libc::sendto(
                        self.fd.as_raw_fd(),
                        req.as_ptr().cast(),
                        req.len(),
                        0,
                        (&raw const kernel).cast(),
                        std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                    )
                };
                if sent < 0 {
                    debug!(
                        "netlink RTM_GETROUTE dump send(af={family}) failed: {}",
                        io::Error::last_os_error()
                    );
                    continue;
                }

                let mut buf = vec![0u8; self.settings.netlink().recv_buf_bytes()];
                let mut total = 0usize;
                while total < max_bytes {
                    let n = unsafe {
                        libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0)
                    };
                    if n < 0 {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        break;
                    }
                    if n == 0 {
                        break;
                    }
                    let n = n as usize;
                    total = total.saturating_add(n);
                    match parse_default_gateways_chunk(
                        &buf[..n],
                        exclude_ifindexes,
                        proto,
                        &mut gateways,
                        &mut entries,
                        max_entries,
                    ) {
                        Ok(true) => break,
                        Ok(false) => continue,
                        Err(errno) => {
                            debug!(
                                "netlink RTM_GETROUTE dump error(af={family}): {}",
                                io::Error::from_raw_os_error(errno)
                            );
                            break;
                        }
                    }
                }
            }

            Ok(gateways)
        }
    }

    /// Async Linux Netlink multicast listener watching physical link, address, and route changes.
    pub struct NetlinkPathMonitor {
        async_fd: AsyncFd<OwnedFd>,
        buf: Vec<u8>,
        own_protocol: u8,
    }

    impl NetlinkPathMonitor {
        pub fn open(settings: &LinuxVpnSettings) -> io::Result<Self> {
            let raw = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                    libc::NETLINK_ROUTE,
                )
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };

            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            addr.nl_groups = RTMGRP_LINK
                | RTMGRP_IPV4_IFADDR
                | RTMGRP_IPV4_ROUTE
                | RTMGRP_IPV6_IFADDR
                | RTMGRP_IPV6_ROUTE;
            if unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&raw const addr).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: `fd` is an `OwnedFd` kept open for the entire lifetime of `AsyncFd`.
            let async_fd = unsafe { AsyncFd::register(fd) }?;
            Ok(Self {
                async_fd,
                buf: vec![0u8; settings.netlink().recv_buf_bytes()],
                own_protocol: settings.tunnel().route_protocol_tag(),
            })
        }

        /// Waits until an external underlay link/address/route change arrives.
        pub async fn wait_external_change(
            &mut self,
            own_ifindexes: &HashSet<u32>,
        ) -> io::Result<()> {
            loop {
                let mut guard = self.async_fd.readable().await?;
                let fd = self.async_fd.get_ref().as_raw_fd();
                let res = guard.try_io(|_| {
                    let n =
                        unsafe { libc::recv(fd, self.buf.as_mut_ptr().cast(), self.buf.len(), 0) };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                });
                match res {
                    Ok(Ok(n)) if n > 0 => {
                        if is_external_underlay_event(
                            &self.buf[..n],
                            own_ifindexes,
                            self.own_protocol,
                        ) {
                            return Ok(());
                        }
                    }
                    Ok(Ok(_)) => continue,
                    Ok(Err(err))
                        if matches!(err.raw_os_error(), Some(libc::EINTR | libc::ENOBUFS)) =>
                    {
                        if err.raw_os_error() == Some(libc::ENOBUFS) {
                            // Kernel dropped multicast messages due to burst; treat as change.
                            return Ok(());
                        }
                        continue;
                    }
                    Ok(Err(err)) => return Err(err),
                    Err(_would_block) => continue,
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use std::collections::HashSet;
    use std::io;
    use std::net::IpAddr;

    use crate::netlink_wire::DefaultGateways;
    use crate::settings::LinuxVpnSettings;

    pub struct NetlinkClient;

    impl NetlinkClient {
        pub fn open(_settings: LinuxVpnSettings) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Netlink is only supported on Linux",
            ))
        }

        pub fn set_link_up_and_mtu(&self, _ifindex: u32, _mtu: u16) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "Linux only"))
        }

        pub fn replace_addr(&self, _ifindex: u32, _ip: IpAddr, _prefix_len: u8) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "Linux only"))
        }

        pub fn del_addr(&self, _ifindex: u32, _ip: IpAddr, _prefix_len: u8) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "Linux only"))
        }

        pub fn replace_device_route(
            &self,
            _ifindex: u32,
            _dst: IpAddr,
            _prefix_len: u8,
            _metric: u32,
        ) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "Linux only"))
        }

        pub fn del_device_route(
            &self,
            _ifindex: u32,
            _dst: IpAddr,
            _prefix_len: u8,
            _metric: u32,
        ) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "Linux only"))
        }

        pub fn replace_gateway_route(
            &self,
            _dst: IpAddr,
            _prefix_len: u8,
            _gateway: Option<IpAddr>,
            _oif: u32,
            _metric: u32,
        ) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "Linux only"))
        }

        pub fn del_gateway_route(
            &self,
            _dst: IpAddr,
            _prefix_len: u8,
            _gateway: Option<IpAddr>,
            _oif: u32,
            _metric: u32,
        ) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "Linux only"))
        }

        pub fn query_default_gateways(
            &self,
            _exclude_ifindexes: &HashSet<u32>,
        ) -> io::Result<DefaultGateways> {
            Ok(DefaultGateways::default())
        }
    }

    pub struct NetlinkPathMonitor;

    impl NetlinkPathMonitor {
        pub fn open(_settings: &LinuxVpnSettings) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Netlink is only supported on Linux",
            ))
        }

        pub async fn wait_external_change(
            &mut self,
            _own_ifindexes: &HashSet<u32>,
        ) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "Linux only"))
        }
    }
}

pub use platform::{NetlinkClient, NetlinkPathMonitor};
