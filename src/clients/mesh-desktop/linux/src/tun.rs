//! Linux `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`) non-blocking dataplane wrapper.
//!
//! Uses a shared `Arc<SharedTunFd>` with an atomic `is_stopping` guard so:
//! - Outbound reads run asynchronously via `tokio::io::unix::AsyncFd` without blocking control IPC.
//! - Inbound writes from `ncmesh-vpn-core`'s callback execute directly without lock contention
//!   against control operations and stop cleanly before the fd closes.

use std::io;

#[cfg(target_os = "linux")]
mod platform {
    use std::ffi::{CStr, CString, c_char, c_int, c_short, c_ulong};
    use std::io;
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use log::trace;
    use tokio::io::unix::AsyncFd;

    const TUN_DEVICE_PATH: &str = "/dev/net/tun";
    const IFNAMSIZ: usize = 16;
    const IFF_TUN: c_short = 0x0001;
    const IFF_NO_PI: c_short = 0x1000;
    // _IOW('T', 202, int) on Linux across x86_64/aarch64/riscv64/arm.
    const TUNSETIFF: c_ulong = 0x4004_54ca;

    #[repr(C)]
    struct IfReq {
        ifr_name: [c_char; IFNAMSIZ],
        ifr_flags: c_short,
        _pad: [u8; 22],
    }

    pub struct SharedTunFd(OwnedFd);

    impl AsRawFd for SharedTunFd {
        fn as_raw_fd(&self) -> RawFd {
            self.0.as_raw_fd()
        }
    }

    impl AsFd for SharedTunFd {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.0.as_fd()
        }
    }

    /// Opened Linux kernel TUN device ready to be split into async reader and inbound writer.
    pub struct TunDevice {
        fd: Arc<SharedTunFd>,
        name: String,
        ifindex: u32,
    }

    /// Non-blocking inbound writer invoked from `ncmesh-vpn-core`'s inbound packet callback.
    #[derive(Clone)]
    pub struct TunWriter {
        fd: Arc<SharedTunFd>,
        stopping: Arc<AtomicBool>,
    }

    /// Async outbound reader driven by a dedicated Tokio task per interface.
    pub struct TunReader {
        async_fd: AsyncFd<Arc<SharedTunFd>>,
        stopping: Arc<AtomicBool>,
    }

    impl TunDevice {
        /// Opens `/dev/net/tun`, creates or attaches the named `IFF_TUN | IFF_NO_PI` device,
        /// and resolves its kernel `ifindex`.
        pub fn open(requested_name: &str) -> io::Result<Self> {
            if requested_name.len() >= IFNAMSIZ {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TUN interface name exceeds IFNAMSIZ - 1",
                ));
            }
            let path = CString::new(TUN_DEVICE_PATH).expect("static path has no NUL");
            let raw_fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if raw_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: raw_fd was just opened and is owned exclusively here.
            let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

            let mut ifr = IfReq {
                ifr_name: [0; IFNAMSIZ],
                ifr_flags: IFF_TUN | IFF_NO_PI,
                _pad: [0; 22],
            };
            for (i, b) in requested_name.bytes().enumerate() {
                ifr.ifr_name[i] = b as c_char;
            }

            #[allow(clippy::useless_conversion)]
            let rc = unsafe {
                libc::ioctl(
                    owned.as_raw_fd(),
                    TUNSETIFF as libc::Ioctl,
                    &mut ifr as *mut IfReq,
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }

            let actual_name = unsafe { CStr::from_ptr(ifr.ifr_name.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            let c_name = CString::new(actual_name.as_str())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ifname"))?;
            let ifindex = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
            if ifindex == 0 {
                return Err(io::Error::last_os_error());
            }

            Ok(Self {
                fd: Arc::new(SharedTunFd(owned)),
                name: actual_name,
                ifindex,
            })
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        pub const fn ifindex(&self) -> u32 {
            self.ifindex
        }

        /// Splits the TUN device into a paired async reader, non-blocking writer, and stop flag.
        pub fn into_parts(self) -> io::Result<(TunReader, TunWriter, Arc<AtomicBool>)> {
            let stopping = Arc::new(AtomicBool::new(false));
            let writer = TunWriter {
                fd: Arc::clone(&self.fd),
                stopping: Arc::clone(&stopping),
            };
            // SAFETY: `self.fd` owns the underlying `OwnedFd` for the entire lifetime of `AsyncFd`.
            let async_fd = unsafe { AsyncFd::register(self.fd) }?;
            let reader = TunReader {
                async_fd,
                stopping: Arc::clone(&stopping),
            };
            Ok((reader, writer, stopping))
        }
    }

    impl TunWriter {
        /// Writes a single raw L3 IPv4/IPv6 packet into the Linux TUN device (non-blocking).
        /// Drops cleanly on `EAGAIN`/`EWOULDBLOCK` or once shutdown begins.
        pub fn write_packet(&self, packet: &[u8]) {
            if packet.is_empty() || self.stopping.load(Ordering::Acquire) {
                return;
            }
            let fd = self.fd.as_raw_fd();
            loop {
                let n = unsafe { libc::write(fd, packet.as_ptr().cast(), packet.len()) };
                if n >= 0 {
                    return;
                }
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EAGAIN | libc::ENOBUFS) => {
                        trace!("dropping inbound packet on congested TUN fd={fd}");
                        return;
                    }
                    _ => {
                        trace!("TUN write failed on fd={fd}: {err}");
                        return;
                    }
                }
            }
        }
    }

    impl TunReader {
        /// Awaits the next outbound raw L3 packet from `/dev/net/tun`.
        /// Returns `Ok(0)` once `stopping` is set.
        pub async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                if self.stopping.load(Ordering::Acquire) {
                    return Ok(0);
                }
                let mut guard = self.async_fd.readable().await?;
                if self.stopping.load(Ordering::Acquire) {
                    return Ok(0);
                }
                let fd = self.async_fd.get_ref().as_raw_fd();
                let res = guard.try_io(|_| {
                    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                });
                match res {
                    Ok(Ok(n)) => return Ok(n),
                    Ok(Err(err)) if err.raw_os_error() == Some(libc::EINTR) => continue,
                    Ok(Err(err)) => return Err(err),
                    Err(_would_block) => continue,
                }
            }
        }
    }

    /// Resolves an interface name to its Linux kernel index (`None` if absent).
    pub fn lookup_ifindex(name: &str) -> Option<u32> {
        let c_name = CString::new(name).ok()?;
        let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if idx == 0 { None } else { Some(idx) }
    }

    /// Resolves a kernel interface index to its Linux interface name (`None` if absent).
    pub fn lookup_ifname(ifindex: u32) -> Option<String> {
        let mut buf = [0 as c_char; IFNAMSIZ + 1];
        // SAFETY: `buf` has IFNAMSIZ + 1 bytes as required by POSIX `if_indextoname`.
        let ptr = unsafe { libc::if_indextoname(ifindex, buf.as_mut_ptr()) };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `if_indextoname` NUL-terminates `buf` on success.
        Some(
            unsafe { CStr::from_ptr(buf.as_ptr()) }
                .to_string_lossy()
                .into_owned(),
        )
    }

    #[allow(dead_code)]
    fn _assert_c_int(_: c_int) {}
}

#[cfg(target_os = "freebsd")]
mod platform {
    use std::ffi::{CStr, CString, c_char, c_int, c_ulong, c_void};
    use std::io;
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use log::trace;
    use tokio::io::unix::AsyncFd;

    const TUN_CLONE_PATH: &str = "/dev/tun";
    // FreeBSD <net/if_tun.h>: _IOW('t', 96, int) -> enables 4-byte network-byte-order
    // address family header so one /dev/tun device carries both IPv4 and IPv6.
    const TUNSIFHEAD: c_ulong = 0x8004_7460;

    unsafe extern "C" {
        fn fdevname_r(fd: c_int, buf: *mut c_char, len: c_int) -> *mut c_char;
    }

    pub struct SharedTunFd {
        fd: Option<OwnedFd>,
        name: String,
    }

    impl Drop for SharedTunFd {
        fn drop(&mut self) {
            // Close the cloned /dev/tun fd first, then destroy the kernel interface.
            self.fd.take();
            if !self.name.is_empty() {
                let _ = Command::new("/sbin/ifconfig")
                    .args([self.name.as_str(), "destroy"])
                    .output();
            }
        }
    }

    impl AsRawFd for SharedTunFd {
        fn as_raw_fd(&self) -> RawFd {
            self.fd.as_ref().map_or(-1, AsRawFd::as_raw_fd)
        }
    }

    impl AsFd for SharedTunFd {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.fd
                .as_ref()
                .expect("TUN fd open while borrowed")
                .as_fd()
        }
    }

    /// Opened FreeBSD `/dev/tun` device (`TUNSIFHEAD`) ready to be split into async reader & writer.
    pub struct TunDevice {
        fd: Arc<SharedTunFd>,
        name: String,
        ifindex: u32,
    }

    /// Non-blocking inbound writer invoked from `ncmesh-vpn-core`'s inbound packet callback.
    #[derive(Clone)]
    pub struct TunWriter {
        fd: Arc<SharedTunFd>,
        stopping: Arc<AtomicBool>,
    }

    /// Async outbound reader driven by Tokio's `AsyncFd`.
    pub struct TunReader {
        async_fd: AsyncFd<Arc<SharedTunFd>>,
        stopping: Arc<AtomicBool>,
    }

    impl TunDevice {
        /// Opens a cloned FreeBSD `/dev/tun` interface with `TUNSIFHEAD` enabled and renames it
        /// to `requested_name`.
        pub fn open(requested_name: &str) -> io::Result<Self> {
            if requested_name.is_empty() || requested_name.len() >= 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "interface name must be 1..15 ASCII bytes",
                ));
            }
            let cpath = CString::new(TUN_CLONE_PATH).expect("static path has no NUL");
            // SAFETY: cpath is NUL-terminated; open returns a fresh fd or -1.
            let raw_fd = unsafe {
                libc::open(
                    cpath.as_ptr(),
                    libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if raw_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: raw_fd is a valid newly opened descriptor.
            let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

            let one: c_int = 1;
            // SAFETY: TUNSIFHEAD expects a pointer to c_int on a /dev/tun fd.
            let rc = unsafe { libc::ioctl(owned.as_raw_fd(), TUNSIFHEAD, &one) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut dev_buf = [0 as c_char; 64];
            // SAFETY: dev_buf is valid writable storage for fdevname_r.
            let dev_ptr = unsafe {
                fdevname_r(
                    owned.as_raw_fd(),
                    dev_buf.as_mut_ptr(),
                    dev_buf.len() as c_int,
                )
            };
            if dev_ptr.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fdevname_r NUL-terminates dev_buf on success.
            let raw_dev_name = unsafe { CStr::from_ptr(dev_buf.as_ptr()) }
                .to_string_lossy()
                .into_owned();

            let mut final_name = raw_dev_name.clone();
            if raw_dev_name != requested_name {
                let out = Command::new("/sbin/ifconfig")
                    .args([raw_dev_name.as_str(), "name", requested_name])
                    .output()?;
                if !out.status.success() {
                    drop(owned);
                    let _ = Command::new("/sbin/ifconfig")
                        .args([raw_dev_name.as_str(), "destroy"])
                        .output();
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(io::Error::other(format!(
                        "ifconfig {raw_dev_name} name {requested_name} failed: {}",
                        stderr.trim()
                    )));
                }
                final_name = requested_name.to_string();
            }

            let Some(ifindex) = lookup_ifindex(&final_name) else {
                drop(owned);
                let _ = Command::new("/sbin/ifconfig")
                    .args([final_name.as_str(), "destroy"])
                    .output();
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("if_nametoindex('{final_name}') returned 0"),
                ));
            };

            Ok(Self {
                fd: Arc::new(SharedTunFd {
                    fd: Some(owned),
                    name: final_name.clone(),
                }),
                name: final_name,
                ifindex,
            })
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        pub const fn ifindex(&self) -> u32 {
            self.ifindex
        }

        pub fn into_parts(self) -> io::Result<(TunReader, TunWriter, Arc<AtomicBool>)> {
            let stopping = Arc::new(AtomicBool::new(false));
            let writer = TunWriter {
                fd: Arc::clone(&self.fd),
                stopping: Arc::clone(&stopping),
            };
            // SAFETY: self.fd is valid, non-blocking, and lives inside Arc<SharedTunFd>.
            let async_fd = unsafe { AsyncFd::register(self.fd)? };
            let reader = TunReader {
                async_fd,
                stopping: Arc::clone(&stopping),
            };
            Ok((reader, writer, stopping))
        }
    }

    impl TunWriter {
        /// Writes a validated inbound IPv4/IPv6 packet with FreeBSD's 4-byte AF header via `writev`.
        pub fn write_packet(&self, packet: &[u8]) {
            if packet.is_empty() || self.stopping.load(Ordering::Relaxed) {
                return;
            }
            let af: u32 = match packet[0] >> 4 {
                4 => libc::AF_INET as u32,
                6 => libc::AF_INET6 as u32,
                _ => return,
            };
            let hdr = af.to_be_bytes();
            let iov = [
                libc::iovec {
                    iov_base: hdr.as_ptr().cast::<c_void>().cast_mut(),
                    iov_len: hdr.len(),
                },
                libc::iovec {
                    iov_base: packet.as_ptr().cast::<c_void>().cast_mut(),
                    iov_len: packet.len(),
                },
            ];
            let raw_fd = self.fd.as_raw_fd();
            if raw_fd < 0 {
                return;
            }
            // SAFETY: iov points to valid hdr and packet buffers for the duration of writev.
            let n = unsafe { libc::writev(raw_fd, iov.as_ptr(), 2) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::WouldBlock {
                    trace!("FreeBSD TUN write dropped packet: {err}");
                }
            }
        }
    }

    impl TunReader {
        /// Reads one outbound IP packet from `/dev/tun`, stripping FreeBSD's 4-byte AF header.
        pub async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
            let mut scratch = vec![0u8; buf.len().saturating_add(4)];
            loop {
                if self.stopping.load(Ordering::Relaxed) {
                    return Ok(0);
                }
                let mut guard = self.async_fd.readable().await?;
                match guard.try_io(|inner| {
                    let raw_fd = inner.as_raw_fd();
                    // SAFETY: scratch is valid writable storage of scratch.len() bytes.
                    let n = unsafe {
                        libc::read(raw_fd, scratch.as_mut_ptr().cast::<c_void>(), scratch.len())
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(n)) => {
                        if n <= 4 {
                            continue;
                        }
                        let payload_len = (n - 4).min(buf.len());
                        buf[..payload_len].copy_from_slice(&scratch[4..4 + payload_len]);
                        return Ok(payload_len);
                    }
                    Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(err)) => return Err(err),
                    Err(_would_block) => continue,
                }
            }
        }
    }

    pub fn lookup_ifindex(name: &str) -> Option<u32> {
        let cname = CString::new(name).ok()?;
        // SAFETY: cname is NUL-terminated.
        let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if idx == 0 { None } else { Some(idx) }
    }

    pub fn lookup_ifname(ifindex: u32) -> Option<String> {
        let mut buf = [0 as c_char; 17];
        // SAFETY: `buf` has IF_NAMESIZE + 1 bytes as required by POSIX `if_indextoname`.
        let ptr = unsafe { libc::if_indextoname(ifindex, buf.as_mut_ptr()) };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `if_indextoname` NUL-terminates `buf` on success.
        Some(
            unsafe { CStr::from_ptr(buf.as_ptr()) }
                .to_string_lossy()
                .into_owned(),
        )
    }
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
mod platform {
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    pub struct TunDevice;

    #[derive(Clone)]
    pub struct TunWriter;

    pub struct TunReader;

    impl TunDevice {
        pub fn open(_requested_name: &str) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "/dev/net/tun is only supported on Linux",
            ))
        }

        pub fn name(&self) -> &str {
            ""
        }

        pub const fn ifindex(&self) -> u32 {
            0
        }

        pub fn into_parts(self) -> io::Result<(TunReader, TunWriter, Arc<AtomicBool>)> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "/dev/net/tun is only supported on Linux",
            ))
        }
    }

    impl TunWriter {
        pub fn write_packet(&self, _packet: &[u8]) {}
    }

    impl TunReader {
        pub async fn read_packet(&self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    pub fn lookup_ifindex(_name: &str) -> Option<u32> {
        None
    }

    pub fn lookup_ifname(_ifindex: u32) -> Option<String> {
        None
    }
}

pub use platform::{TunDevice, TunReader, TunWriter, lookup_ifindex, lookup_ifname};

/// Helper returning an `Unsupported` I/O error on non-Linux hosts.
#[allow(dead_code)]
pub fn unsupported_platform_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux kernel TUN/Netlink operations require target_os = \"linux\"",
    )
}
