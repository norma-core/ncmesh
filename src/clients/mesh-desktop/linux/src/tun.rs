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

    #[allow(dead_code)]
    fn _assert_c_int(_: c_int) {}
}

#[cfg(not(target_os = "linux"))]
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
}

pub use platform::{TunDevice, TunReader, TunWriter, lookup_ifindex};

/// Helper returning an `Unsupported` I/O error on non-Linux hosts.
#[allow(dead_code)]
pub fn unsupported_platform_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux kernel TUN/Netlink operations require target_os = \"linux\"",
    )
}
