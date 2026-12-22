//! RAM-only ephemeral identity directory lifecycle (`--ephemeral`).
//!
//! Creates a `0700` per-interface state directory under a RAM-backed filesystem
//! (`tmpfs`/`ramfs` on Linux, `tmpfs`/`mfs` on FreeBSD), refuses persistent disk
//! unless explicitly overridden in tests, and securely wipes + unlinks `.crypto_seed`
//! and all state files on graceful shutdown or [`Drop`].

use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use log::{debug, info, warn};

use crate::route_plan::validate_interface_name;
use crate::settings::LinuxVpnSettings;

/// Linux `statfs.f_type` magic for `tmpfs`.
pub const LINUX_TMPFS_MAGIC: i64 = 0x0102_1994;
/// Linux `statfs.f_type` magic for `ramfs`.
pub const LINUX_RAMFS_MAGIC: i64 = 0x8584_58f6;

static EPHEMERAL_SEQ: AtomicU64 = AtomicU64::new(1);

/// Classification of the backing filesystem for an ephemeral state directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RamFsStatus {
    /// Confirmed in-memory filesystem (`tmpfs`, `ramfs`, `mfs`).
    RamBacked(&'static str),
    /// Persistent or non-RAM filesystem (must be rejected when `require_ramfs` is enabled).
    Persistent(String),
    /// Could not determine filesystem type on this platform or due to an OS error.
    Unknown(String),
}

impl RamFsStatus {
    pub fn is_ram_backed(&self) -> bool {
        matches!(self, Self::RamBacked(_))
    }
}

/// Pure classifier for Linux `statfs.f_type` magic values.
pub fn classify_linux_fs_magic(magic: i64) -> RamFsStatus {
    match magic {
        LINUX_TMPFS_MAGIC => RamFsStatus::RamBacked("tmpfs"),
        LINUX_RAMFS_MAGIC => RamFsStatus::RamBacked("ramfs"),
        other => RamFsStatus::Persistent(format!("linux-fs-magic(0x{other:x})")),
    }
}

/// Pure classifier for BSD/macOS `statfs.f_fstypename` strings.
pub fn classify_bsd_fs_name(fstype: &str) -> RamFsStatus {
    let lower = fstype.trim().to_ascii_lowercase();
    match lower.as_str() {
        "tmpfs" => RamFsStatus::RamBacked("tmpfs"),
        "mfs" => RamFsStatus::RamBacked("mfs"),
        "memfs" => RamFsStatus::RamBacked("memfs"),
        "" => RamFsStatus::Unknown("empty fstype".to_string()),
        _ => RamFsStatus::Persistent(lower),
    }
}

/// Probes whether `path` resides on a RAM-backed filesystem (`tmpfs`/`ramfs`/`mfs`).
#[cfg(target_os = "linux")]
pub fn check_ramfs(path: &Path) -> RamFsStatus {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return RamFsStatus::Unknown("path contains NUL byte".to_string());
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `cpath` is a valid NUL-terminated path and `st` is valid writable storage.
    let rc = unsafe { libc::statfs(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        return RamFsStatus::Unknown(io::Error::last_os_error().to_string());
    }
    #[allow(clippy::unnecessary_cast)]
    classify_linux_fs_magic(st.f_type as i64)
}

/// Probes whether `path` resides on a RAM-backed filesystem (`tmpfs`/`mfs`) on FreeBSD/macOS.
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
pub fn check_ramfs(path: &Path) -> RamFsStatus {
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;

    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return RamFsStatus::Unknown("path contains NUL byte".to_string());
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `cpath` is a valid NUL-terminated path and `st` is valid writable storage.
    let rc = unsafe { libc::statfs(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        return RamFsStatus::Unknown(io::Error::last_os_error().to_string());
    }
    // SAFETY: `f_fstypename` is NUL-terminated by the kernel on success.
    let fstype = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) }.to_string_lossy();
    classify_bsd_fs_name(&fstype)
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
pub fn check_ramfs(_path: &Path) -> RamFsStatus {
    RamFsStatus::Unknown("statfs ramfs probe unsupported on this platform".to_string())
}

/// Pure helper constructing a unique per-run ephemeral directory path under `base_dir`.
pub fn ephemeral_interface_dir(base_dir: &Path, iface: &str, pid: u32, seq: u64) -> PathBuf {
    base_dir.join(format!("{iface}-{pid}-{seq:04x}"))
}

/// RAII handle for a `0700` RAM-only ephemeral state directory.
///
/// Securely wipes and unlinks `.crypto_seed` (and every regular file created inside
/// the directory) and removes the directory tree on [`Self::cleanup`] or [`Drop`].
#[derive(Debug)]
pub struct EphemeralStateDir {
    path: PathBuf,
    fs_kind: String,
    crypto_seed_filename: String,
    max_wipe_file_bytes: u64,
    max_wipe_depth: usize,
    cleaned: bool,
}

impl EphemeralStateDir {
    /// Creates an exclusive `0700` ephemeral directory for `iface` under `base_dir`.
    ///
    /// Refuses to proceed if `settings.ephemeral().require_ramfs()` is true and `base_dir`
    /// (or the created directory) does not reside on a RAM-backed filesystem.
    pub fn create(
        base_dir: &Path,
        iface: &str,
        settings: &LinuxVpnSettings,
    ) -> Result<Self, String> {
        validate_interface_name(iface, settings)?;
        let eph = settings.ephemeral();

        if let Ok(meta) = fs::symlink_metadata(base_dir)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "refusing to use symlink '{}' as ephemeral RAM directory",
                base_dir.display()
            ));
        }

        fs::create_dir_all(base_dir).map_err(|err| {
            format!(
                "failed to create ephemeral base directory '{}': {err}",
                base_dir.display()
            )
        })?;
        set_dir_mode(base_dir, eph.dir_mode())?;

        let base_fs = check_ramfs(base_dir);
        if eph.require_ramfs() && !base_fs.is_ram_backed() {
            return Err(format!(
                "refusing --ephemeral on non-RAM filesystem at '{}' ({base_fs:?}); mount tmpfs/ramfs (e.g. {} on Linux or `mount -t tmpfs tmpfs /var/run/ncmesh-ephemeral` on FreeBSD)",
                base_dir.display(),
                eph.default_base_dir()
            ));
        }

        let pid = std::process::id();
        let seq = EPHEMERAL_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = ephemeral_interface_dir(base_dir, iface, pid, seq);

        fs::create_dir(&dir).map_err(|err| {
            format!(
                "failed to create exclusive ephemeral directory '{}': {err}",
                dir.display()
            )
        })?;
        if let Err(err) = set_dir_mode(&dir, eph.dir_mode()) {
            let _ = fs::remove_dir(&dir);
            return Err(err);
        }

        // Re-verify filesystem type on the created child directory to close mountpoint races.
        let child_fs = check_ramfs(&dir);
        if eph.require_ramfs() && !child_fs.is_ram_backed() {
            let _ = fs::remove_dir(&dir);
            return Err(format!(
                "ephemeral directory '{}' is not on RAM-backed storage ({child_fs:?})",
                dir.display()
            ));
        }

        let fs_kind = match child_fs {
            RamFsStatus::RamBacked(kind) => kind.to_string(),
            RamFsStatus::Persistent(kind) => format!("non-ramfs:{kind}"),
            RamFsStatus::Unknown(reason) => format!("unknown:{reason}"),
        };

        info!(
            "Created RAM-only ephemeral state directory '{}' (fs={fs_kind}, mode=0700)",
            dir.display()
        );

        Ok(Self {
            path: dir,
            fs_kind,
            crypto_seed_filename: eph.crypto_seed_filename().to_string(),
            max_wipe_file_bytes: eph.max_wipe_file_bytes(),
            max_wipe_depth: eph.max_wipe_depth(),
            cleaned: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn fs_kind(&self) -> &str {
        &self.fs_kind
    }

    /// Securely overwrites & unlinks `.crypto_seed` and all files in the ephemeral
    /// directory tree, then removes the directory itself (idempotent).
    pub fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;

        let seed_path = self.path.join(&self.crypto_seed_filename);
        if seed_path.exists() {
            if let Err(err) = secure_wipe_and_unlink(&seed_path, self.max_wipe_file_bytes) {
                warn!(
                    "failed to securely wipe ephemeral seed '{}': {err}",
                    seed_path.display()
                );
            } else {
                debug!(
                    "Securely wiped and unlinked ephemeral seed '{}'",
                    seed_path.display()
                );
            }
        }

        if let Err(err) =
            wipe_and_remove_tree(&self.path, self.max_wipe_file_bytes, self.max_wipe_depth, 0)
        {
            warn!(
                "failed to fully remove ephemeral directory '{}': {err}",
                self.path.display()
            );
        } else {
            info!(
                "Wiped and removed ephemeral state directory '{}'",
                self.path.display()
            );
        }
    }
}

impl Drop for EphemeralStateDir {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn set_dir_mode(dir: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(mode)).map_err(|err| {
            format!(
                "failed to chmod ephemeral directory '{}' to {:o}: {err}",
                dir.display(),
                mode
            )
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, mode);
        Ok(())
    }
}

/// Overwrites a regular file in-place with zeros (never following symlinks), syncs,
/// truncates to zero length, and unlinks it.
pub fn secure_wipe_and_unlink(path: &Path, max_bytes: u64) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() {
        // Remove the symlink itself without touching its target.
        return fs::remove_file(path);
    }
    if !meta.file_type().is_file() {
        return Ok(());
    }

    let len = meta.len().min(max_bytes);
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    if let Ok(mut file) = opts.open(path) {
        let _ = file.seek(SeekFrom::Start(0));
        let zeros = [0u8; 4096];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = (remaining as usize).min(zeros.len());
            if file.write_all(&zeros[..chunk]).is_err() {
                break;
            }
            remaining -= chunk as u64;
        }
        let _ = file.sync_all();
        let _ = file.set_len(0);
        let _ = file.sync_all();
    }

    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn wipe_and_remove_tree(
    dir: &Path,
    max_wipe_bytes: u64,
    max_depth: usize,
    depth: usize,
) -> io::Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() {
        return fs::remove_file(dir);
    }
    if !meta.file_type().is_dir() {
        return secure_wipe_and_unlink(dir, max_wipe_bytes);
    }

    if depth < max_depth {
        for entry_res in fs::read_dir(dir)? {
            let entry = entry_res?;
            let child = entry.path();
            let child_meta = match fs::symlink_metadata(&child) {
                Ok(m) => m,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            if child_meta.file_type().is_symlink() {
                let _ = fs::remove_file(&child);
            } else if child_meta.file_type().is_dir() {
                wipe_and_remove_tree(&child, max_wipe_bytes, max_depth, depth + 1)?;
            } else {
                let _ = secure_wipe_and_unlink(&child, max_wipe_bytes);
            }
        }
    }

    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn classifies_linux_and_bsd_ramfs_correctly() {
        assert_eq!(
            classify_linux_fs_magic(LINUX_TMPFS_MAGIC),
            RamFsStatus::RamBacked("tmpfs")
        );
        assert_eq!(
            classify_linux_fs_magic(LINUX_RAMFS_MAGIC),
            RamFsStatus::RamBacked("ramfs")
        );
        assert!(matches!(
            classify_linux_fs_magic(0xef53), // ext4
            RamFsStatus::Persistent(_)
        ));

        assert_eq!(
            classify_bsd_fs_name("tmpfs"),
            RamFsStatus::RamBacked("tmpfs")
        );
        assert_eq!(classify_bsd_fs_name("MFS"), RamFsStatus::RamBacked("mfs"));
        assert_eq!(
            classify_bsd_fs_name("zfs"),
            RamFsStatus::Persistent("zfs".to_string())
        );
        assert_eq!(
            classify_bsd_fs_name("apfs"),
            RamFsStatus::Persistent("apfs".to_string())
        );
    }

    #[test]
    fn refuses_persistent_disk_when_require_ramfs_is_enabled() {
        let tmp = TempDir::new().expect("tempdir");
        // Skip only if the test runner's tempdir itself happens to be mounted on tmpfs/ramfs.
        if check_ramfs(tmp.path()).is_ram_backed() {
            return;
        }
        let settings = LinuxVpnSettings::default();
        assert!(settings.ephemeral().require_ramfs());
        let err = EphemeralStateDir::create(tmp.path(), "ncmesh0", &settings)
            .expect_err("must refuse persistent disk for --ephemeral");
        assert!(
            err.contains("non-RAM filesystem"),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn creates_0700_dir_and_securely_wipes_seed_and_tree_on_drop() {
        let tmp = TempDir::new().expect("tempdir");
        let base = tmp.path().join("ram-base");
        let settings = LinuxVpnSettings::default().with_require_ramfs(false);

        let eph_path: PathBuf;
        let seed_path: PathBuf;
        let peer_file: PathBuf;
        let outside_secret = tmp.path().join("outside_do_not_touch.txt");
        fs::write(&outside_secret, b"keep-me-intact").unwrap();

        {
            let eph = EphemeralStateDir::create(&base, "ncmesh0", &settings)
                .expect("create ephemeral dir with test override");
            eph_path = eph.path().to_path_buf();
            assert!(eph_path.starts_with(&base));
            assert!(eph_path.is_dir());

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&eph_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700);
            }

            seed_path = eph_path.join(settings.ephemeral().crypto_seed_filename());
            fs::write(&seed_path, b"super-secret-ephemeral-seed-material").unwrap();

            let peers_dir = eph_path.join("peers");
            fs::create_dir(&peers_dir).unwrap();
            peer_file = peers_dir.join("abcd.contact");
            fs::write(&peer_file, b"peer-contact-data").unwrap();

            // Place a symlink pointing outside the ephemeral dir to ensure cleanup never
            // wipes or unlinks files outside the ephemeral tree.
            #[cfg(unix)]
            std::os::unix::fs::symlink(&outside_secret, eph_path.join("escape-link")).unwrap();
        } // Drop runs cleanup!

        assert!(
            !seed_path.exists(),
            ".crypto_seed must be wiped and removed"
        );
        assert!(!peer_file.exists(), "nested peer files must be removed");
        assert!(
            !eph_path.exists(),
            "ephemeral directory must be removed on Drop"
        );
        assert_eq!(
            fs::read(&outside_secret).unwrap(),
            b"keep-me-intact",
            "symlink target outside ephemeral dir must never be modified or deleted"
        );
    }
}
