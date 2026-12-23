//! Safe C ABI for Swift / macOS (`include/ncmesh_vpn.h`).
//!
//! Every `extern "C"` entrypoint:
//! - Wraps execution in `std::panic::catch_unwind`.
//! - Validates pointers, lengths, and UTF-8 strings up front.
//! - Never leaks private keys, invite secrets, or `?query` values into logs/errors.

use std::ffi::{CStr, CString, c_char, c_void};
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;

use crate::addr_space::{format_occupied_cidrs, probe_host_occupied_ranges};
use crate::engine::{InboundCallback, VpnConfig, VpnEngine, VpnError};
use crate::identity_backup::{
    ExportIdentityResult, ImportIdentityResult, export_identity_backup, import_identity_backup,
};
use crate::router::UriPreview;
use crate::settings::VpnSettings;

/// Opaque C handle type matching `typedef struct NcmeshVpnHandle NcmeshVpnHandle;`.
pub struct NcmeshVpnHandle {
    engine: VpnEngine,
}

/// C status codes matching `enum NcmeshVpnStatus` in `include/ncmesh_vpn.h`.
pub const NCMESH_VPN_OK: i32 = 0;
pub const NCMESH_VPN_ERR_INVALID_ARG: i32 = -1;
pub const NCMESH_VPN_ERR_NOT_STARTED: i32 = -2;
pub const NCMESH_VPN_ERR_ALREADY_STARTED: i32 = -3;
pub const NCMESH_VPN_ERR_BUSY: i32 = -4;
pub const NCMESH_VPN_ERR_NOT_FOUND: i32 = -5;
pub const NCMESH_VPN_ERR_IO: i32 = -6;
pub const NCMESH_VPN_ERR_INTERNAL: i32 = -7;
pub const NCMESH_VPN_ERR_PANIC: i32 = -8;

/// C callback signature matching `NcmeshInboundPacketCallback` in `include/ncmesh_vpn.h`.
pub type NcmeshInboundPacketCallback =
    Option<extern "C" fn(context: *mut c_void, packet: *const u8, len: usize, af: u8)>;

fn map_err(err: VpnError) -> i32 {
    match err {
        VpnError::InvalidArgument(_) => NCMESH_VPN_ERR_INVALID_ARG,
        VpnError::NotStarted => NCMESH_VPN_ERR_NOT_STARTED,
        VpnError::AlreadyStarted => NCMESH_VPN_ERR_ALREADY_STARTED,
        VpnError::Busy => NCMESH_VPN_ERR_BUSY,
        VpnError::NotFound => NCMESH_VPN_ERR_NOT_FOUND,
        VpnError::Io(_) => NCMESH_VPN_ERR_IO,
        VpnError::Internal(_) => NCMESH_VPN_ERR_INTERNAL,
    }
}

unsafe fn read_required_str<'a>(ptr: *const c_char, max_len: usize) -> Result<&'a str, i32> {
    if ptr.is_null() {
        return Err(NCMESH_VPN_ERR_INVALID_ARG);
    }
    let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(NCMESH_VPN_ERR_INVALID_ARG);
    }
    std::str::from_utf8(bytes).map_err(|_| NCMESH_VPN_ERR_INVALID_ARG)
}

unsafe fn read_optional_str<'a>(
    ptr: *const c_char,
    max_len: usize,
) -> Result<Option<&'a str>, i32> {
    if ptr.is_null() {
        return Ok(None);
    }
    let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() > max_len {
        return Err(NCMESH_VPN_ERR_INVALID_ARG);
    }
    std::str::from_utf8(bytes)
        .map(Some)
        .map_err(|_| NCMESH_VPN_ERR_INVALID_ARG)
}

/// Preserves pointer provenance for opaque C callback `context` across threads.
struct SendContextPtr(*mut c_void);

impl SendContextPtr {
    #[inline]
    fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

// SAFETY: `ncmesh_vpn.h` requires the caller's `context` pointer to remain valid and
// thread-safe for concurrent callback invocations until cleared or `ncmesh_vpn_stop` /
// `ncmesh_vpn_destroy` returns.
unsafe impl Send for SendContextPtr {}
unsafe impl Sync for SendContextPtr {}

fn wipe_bytes(bytes: &mut [u8]) {
    if bytes.is_empty() {
        return;
    }
    const MAX_CHUNK: usize = u32::MAX as usize;
    let mut offset = 0usize;
    while offset < bytes.len() {
        let chunk_len = (bytes.len() - offset).min(MAX_CHUNK);
        unsafe {
            ncmesh::sys::mesh_crypto_wipe(bytes.as_mut_ptr().add(offset), chunk_len as u32);
        }
        offset += chunk_len;
    }
}

fn into_c_string(s: String) -> *mut c_char {
    let mut src = s.into_bytes();
    // Allocate exact capacity (`non_nul_len + 1`) so `CString::from_vec_with_nul` converts
    // via `into_boxed_slice` without shrinking/reallocating an unwiped copy of secret URIs,
    // and wipe the original `String` heap buffer before freeing it.
    let non_nul_len = src.iter().filter(|&&b| b != 0).count();
    let mut exact = Vec::with_capacity(non_nul_len.saturating_add(1));
    for &b in &src {
        if b != 0 {
            exact.push(b);
        }
    }
    exact.push(0);
    wipe_bytes(&mut src);
    drop(src);

    match CString::from_vec_with_nul(exact) {
        Ok(cs) => cs.into_raw(),
        Err(err) => {
            let mut leftover = err.into_bytes();
            wipe_bytes(&mut leftover);
            std::ptr::null_mut()
        }
    }
}

unsafe fn handle_ref<'a>(handle: *mut NcmeshVpnHandle) -> Result<&'a VpnEngine, i32> {
    if handle.is_null() {
        return Err(NCMESH_VPN_ERR_INVALID_ARG);
    }
    Ok(&unsafe { &*handle }.engine)
}

unsafe fn create_engine_handle(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    node_name: *const c_char,
    listen_addr: *const c_char,
    use_default_relays: bool,
    relay_only: bool,
    extra_occupied_cidrs: *const c_char,
) -> *mut NcmeshVpnHandle {
    let settings = VpnSettings::default();
    let limits = settings.limits();

    let state_dir_str = match unsafe { read_required_str(state_dir, limits.max_ffi_path_len()) } {
        Ok(s) => s,
        Err(_) => return std::ptr::null_mut(),
    };
    let seed_dir_opt = match unsafe { read_optional_str(seed_dir, limits.max_ffi_path_len()) } {
        Ok(opt) => opt.map(PathBuf::from),
        Err(_) => return std::ptr::null_mut(),
    };
    let node_name_opt = match unsafe { read_optional_str(node_name, limits.max_name_len()) } {
        Ok(opt) => opt.map(str::to_string),
        Err(_) => return std::ptr::null_mut(),
    };
    let listen_str = match unsafe { read_optional_str(listen_addr, limits.max_ffi_ident_len()) } {
        Ok(Some(s)) => s,
        Ok(None) => settings.tunnel().default_listen_addr(),
        Err(_) => return std::ptr::null_mut(),
    };
    let parsed_listen: SocketAddr = match listen_str.parse() {
        Ok(addr) => addr,
        Err(_) => return std::ptr::null_mut(),
    };
    let extra_cidrs_opt = match unsafe {
        read_optional_str(
            extra_occupied_cidrs,
            settings.addr_space().max_handoff_cidrs_bytes(),
        )
    } {
        Ok(opt) => opt.map(str::to_string),
        Err(_) => return std::ptr::null_mut(),
    };

    let mut cfg = VpnConfig::new(PathBuf::from(state_dir_str), parsed_listen);
    cfg.seed_dir = seed_dir_opt;
    cfg.node_name = node_name_opt;
    cfg.use_default_relays = use_default_relays;
    cfg.relay_only = relay_only;
    cfg.extra_occupied_cidrs = extra_cidrs_opt;
    cfg.settings = settings;

    match VpnEngine::new(cfg) {
        Ok(engine) => Box::into_raw(Box::new(NcmeshVpnHandle { engine })),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Creates a new stopped VPN engine handle.
///
/// # Safety
/// Every non-null C string argument must point to a valid NUL-terminated UTF-8 string
/// for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_create(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    node_name: *const c_char,
    listen_addr: *const c_char,
    use_default_relays: bool,
    relay_only: bool,
) -> *mut NcmeshVpnHandle {
    let result = catch_unwind(AssertUnwindSafe(|| unsafe {
        create_engine_handle(
            state_dir,
            seed_dir,
            node_name,
            listen_addr,
            use_default_relays,
            relay_only,
            std::ptr::null(),
        )
    }));

    result.unwrap_or(std::ptr::null_mut())
}

/// Probes live host interfaces and routing tables and returns a heap-allocated
/// `"<iface>\t<cidr>\n"` UTF-8 string; free with `ncmesh_vpn_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_vpn_probe_host_occupied_cidrs() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let settings = VpnSettings::default();
        let occupied = probe_host_occupied_ranges(&[], &[], &settings);
        let serialized = format_occupied_cidrs(&occupied, &settings);
        into_c_string(serialized)
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Creates a new stopped VPN engine handle with an optional serialized host-route handoff.
///
/// # Safety
/// Every non-null C string argument must point to a valid NUL-terminated UTF-8 string
/// for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_create_with_host_routes(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    node_name: *const c_char,
    listen_addr: *const c_char,
    use_default_relays: bool,
    relay_only: bool,
    extra_occupied_cidrs: *const c_char,
) -> *mut NcmeshVpnHandle {
    let result = catch_unwind(AssertUnwindSafe(|| unsafe {
        create_engine_handle(
            state_dir,
            seed_dir,
            node_name,
            listen_addr,
            use_default_relays,
            relay_only,
            extra_occupied_cidrs,
        )
    }));

    result.unwrap_or(std::ptr::null_mut())
}

/// Starts the VPN engine and underlying `ncmesh::MeshService`.
///
/// # Safety
/// `handle` must be null or a valid pointer returned by `ncmesh_vpn_create` and not yet destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_start(handle: *mut NcmeshVpnHandle) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        match engine.start_blocking() {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Gracefully stops the VPN engine (idempotent).
///
/// # Safety
/// `handle` must be null or a valid pointer returned by `ncmesh_vpn_create` and not yet destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_stop(handle: *mut NcmeshVpnHandle) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        match engine.stop_blocking() {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Stops and frees a VPN engine handle.
///
/// # Safety
/// `handle` must be null or a unique, live pointer returned by `ncmesh_vpn_create`
/// with no concurrent calls still using it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_destroy(handle: *mut NcmeshVpnHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return;
        }
        let boxed = unsafe { Box::from_raw(handle) };
        let _ = boxed.engine.stop_blocking();
        drop(boxed);
    }));
}

/// Injects an outbound raw IPv4/IPv6 packet from TUN into the bounded TX queue.
///
/// # Safety
/// `handle` must be a valid live handle and `packet` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_inject_outbound_packet(
    handle: *mut NcmeshVpnHandle,
    packet: *const u8,
    len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        if packet.is_null() || len == 0 || len > engine.settings().tunnel().max_ip_packet_len() {
            return NCMESH_VPN_ERR_INVALID_ARG;
        }
        let slice = unsafe { std::slice::from_raw_parts(packet, len) };
        match engine.inject_outbound_packet(slice) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Registers or clears the inbound L3 packet callback.
///
/// # Safety
/// `handle` must be a valid live handle, and `context` must remain valid until the callback
/// is cleared or the engine is stopped/destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_inbound_callback(
    handle: *mut NcmeshVpnHandle,
    callback: NcmeshInboundPacketCallback,
    context: *mut c_void,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        let wrapped: Option<InboundCallback> = callback.map(|cb_fn| {
            let ctx = SendContextPtr(context);
            let f: InboundCallback = Arc::new(move |packet: &[u8], af: u8| {
                if packet.is_empty() {
                    return;
                }
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    cb_fn(ctx.as_ptr(), packet.as_ptr(), packet.len(), af);
                }));
            });
            f
        });
        engine.set_inbound_callback(wrapped);
        NCMESH_VPN_OK
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Returns a heap-allocated JSON snapshot string; free with `ncmesh_vpn_free_string`.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_snapshot_json(handle: *mut NcmeshVpnHandle) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(_) => return std::ptr::null_mut(),
        };
        into_c_string(engine.snapshot_json())
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Returns a heap-allocated redacted diagnostics bundle; free with `ncmesh_vpn_free_string`.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_diagnostics_text(handle: *mut NcmeshVpnHandle) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(_) => return std::ptr::null_mut(),
        };
        into_c_string(engine.diagnostics_text())
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Toggles relay-only privacy mode at runtime.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_relay_only(
    handle: *mut NcmeshVpnHandle,
    relay_only: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        match engine.set_relay_only_blocking(relay_only) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Sets or clears the active Exit Node.
///
/// # Safety
/// `handle` must be a valid live handle; if non-null, `peer_id_or_name` must be a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_exit_node(
    handle: *mut NcmeshVpnHandle,
    peer_id_or_name: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        let target = match unsafe {
            read_optional_str(
                peer_id_or_name,
                engine.settings().limits().max_ffi_ident_len(),
            )
        } {
            Ok(opt) => opt,
            Err(code) => return code,
        };
        match engine.set_exit_node(target) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Grants or revokes exit-node anti-spoof authorization for a peer.
///
/// # Safety
/// `handle` must be a valid live handle and `peer_id_or_name` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_peer_exit_allowed(
    handle: *mut NcmeshVpnHandle,
    peer_id_or_name: *const c_char,
    allowed: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        let ident = match unsafe {
            read_required_str(
                peer_id_or_name,
                engine.settings().limits().max_ffi_ident_len(),
            )
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match engine.set_peer_exit_allowed(ident, allowed) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Toggles local `*.mesh` split-DNS interception.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_split_dns(
    handle: *mut NcmeshVpnHandle,
    enabled: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        match engine.set_split_dns(enabled) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Toggles deterministic `100.64.0.0/10` CGNAT IPv4 overlay mapping.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_cgnat_ipv4(
    handle: *mut NcmeshVpnHandle,
    enabled: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        match engine.set_cgnat_ipv4(enabled) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Pairs/connects to a peer via an `ncmesh://` URI.
///
/// # Safety
/// `handle` must be a valid live handle and `uri` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_pair_uri(
    handle: *mut NcmeshVpnHandle,
    uri: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        let uri_str =
            match unsafe { read_required_str(uri, engine.settings().limits().max_ffi_uri_len()) } {
                Ok(s) => s,
                Err(code) => return code,
            };
        match engine.pair_uri_blocking(uri_str) {
            Ok(_) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Builds this node's shareable `ncmesh://` URI; free with `ncmesh_vpn_free_string`.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_share_uri(
    handle: *mut NcmeshVpnHandle,
    permanent_private: bool,
    include_relays: bool,
    include_direct: bool,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(_) => return std::ptr::null_mut(),
        };
        match engine.share_uri_blocking(permanent_private, include_relays, include_direct) {
            Ok(uri) => into_c_string(uri),
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Parses an `ncmesh://` URI into a redacted JSON preview; free with `ncmesh_vpn_free_string`.
///
/// # Safety
/// If non-null, `uri` must be a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_parse_uri_preview_json(uri: *const c_char) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if uri.is_null() {
            return std::ptr::null_mut();
        }
        let settings = VpnSettings::default();
        let raw_bytes = unsafe { CStr::from_ptr(uri) }.to_bytes();
        let Ok(raw_str) = std::str::from_utf8(raw_bytes) else {
            let invalid = UriPreview {
                valid: false,
                peer_name: None,
                fqdn: None,
                node_id: None,
                short_id: None,
                overlay_ipv6: None,
                cgnat_ipv4: None,
                is_permanent_private: false,
                embedded_relay: None,
                has_query_params: false,
                redacted_uri: String::new(),
                error: Some("URI is not valid UTF-8".to_string()),
            };
            return into_c_string(invalid.to_json());
        };
        into_c_string(UriPreview::parse(raw_str, &settings).to_json())
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Adds a UDP or TCP/443 relay endpoint.
///
/// # Safety
/// `handle` must be a valid live handle and `endpoint` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_add_relay(
    handle: *mut NcmeshVpnHandle,
    endpoint: *const c_char,
    is_tcp: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        let ep = match unsafe {
            read_required_str(endpoint, engine.settings().limits().max_ffi_ident_len())
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match engine.add_relay_blocking(ep, is_tcp) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Removes a configured relay endpoint.
///
/// # Safety
/// `handle` must be a valid live handle and `endpoint` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_remove_relay(
    handle: *mut NcmeshVpnHandle,
    endpoint: *const c_char,
    is_tcp: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        let ep = match unsafe {
            read_required_str(endpoint, engine.settings().limits().max_ffi_ident_len())
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match engine.remove_relay_blocking(ep, is_tcp) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Restores default operator UDP/TCP relays, clears removed-default suppressions, and triggers DNS refresh.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_restore_default_relays(handle: *mut NcmeshVpnHandle) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        match engine.restore_default_relays_blocking() {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Triggers a manual path re-probe for a peer.
///
/// # Safety
/// `handle` must be a valid live handle and `peer_id_or_name` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_reprobe_peer(
    handle: *mut NcmeshVpnHandle,
    peer_id_or_name: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        let ident = match unsafe {
            read_required_str(
                peer_id_or_name,
                engine.settings().limits().max_ffi_ident_len(),
            )
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match engine.reprobe_peer_blocking(ident) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Renames a peer in the local routing table and persists desktop metadata (no restart).
///
/// # Safety
/// `handle` must be a valid live handle; `peer_id_or_name` and `new_name` must be valid NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_rename_peer(
    handle: *mut NcmeshVpnHandle,
    peer_id_or_name: *const c_char,
    new_name: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        let max_ident = engine.settings().limits().max_ffi_ident_len();
        let ident = match unsafe { read_required_str(peer_id_or_name, max_ident) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let name = match unsafe { read_required_str(new_name, max_ident) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match engine.rename_peer(ident, name) {
            Ok(_) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Binds a custom `*.mesh` DNS name to a paired peer immediately with zero restart.
///
/// # Safety
/// `handle` must be a valid live handle; `label` and `peer_id_or_name` must be valid NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_bind_dns_name(
    handle: *mut NcmeshVpnHandle,
    label: *const c_char,
    peer_id_or_name: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        let max_ident = engine.settings().limits().max_ffi_ident_len();
        let label_str = match unsafe { read_required_str(label, max_ident) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let peer_str = match unsafe { read_required_str(peer_id_or_name, max_ident) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match engine.bind_dns_name(label_str, peer_str) {
            Ok(_) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Removes a custom `*.mesh` DNS name binding immediately with zero restart.
///
/// # Safety
/// `handle` must be a valid live handle and `label` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_unbind_dns_name(
    handle: *mut NcmeshVpnHandle,
    label: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        let max_ident = engine.settings().limits().max_ffi_ident_len();
        let label_str = match unsafe { read_required_str(label, max_ident) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match engine.unbind_dns_name(label_str) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Unpairs/removes a peer, deleting only its `.contact` and `.meta` files while preserving `.seq`/`.floor`.
///
/// # Safety
/// `handle` must be a valid live handle and `peer_id_or_name` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_remove_peer(
    handle: *mut NcmeshVpnHandle,
    peer_id_or_name: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        let ident = match unsafe {
            read_required_str(
                peer_id_or_name,
                engine.settings().limits().max_ffi_ident_len(),
            )
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match engine.remove_peer_blocking(ident) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Sends an authenticated E2E diagnostic ping frame to a connected peer.
///
/// # Safety
/// `handle` must be a valid live handle and `peer_id_or_name` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_ping_peer(
    handle: *mut NcmeshVpnHandle,
    peer_id_or_name: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        let ident = match unsafe {
            read_required_str(
                peer_id_or_name,
                engine.settings().limits().max_ffi_ident_len(),
            )
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match engine.ping_peer_blocking(ident) {
            Ok(_) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Notifies the engine of OS wake or network interface change.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_notify_wake(handle: *mut NcmeshVpnHandle) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let engine = match unsafe { handle_ref(handle) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        match engine.notify_wake_blocking() {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Exports `<seed_dir>/.crypto_seed`, `<state_dir>/peers/*`, and optional desktop state
/// into an ASCII-armored, passphrase-encrypted `.ncmesh-id` JSON result.
///
/// # Safety
/// Every non-null C string argument must point to a valid NUL-terminated UTF-8 string
/// for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_export_identity_backup_json(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    passphrase: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let settings = VpnSettings::default();
        let limits = settings.limits();
        let bcfg = settings.identity_backup();

        let state_dir_str = match unsafe { read_required_str(state_dir, limits.max_ffi_path_len()) }
        {
            Ok(s) => s,
            Err(_) => {
                return into_c_string(ExportIdentityResult::error_json(
                    "invalid or empty state_dir",
                ));
            }
        };
        let seed_dir_opt = match unsafe { read_optional_str(seed_dir, limits.max_ffi_path_len()) } {
            Ok(opt) => opt.map(PathBuf::from),
            Err(_) => {
                return into_c_string(ExportIdentityResult::error_json("invalid seed_dir"));
            }
        };
        let passphrase_str =
            match unsafe { read_required_str(passphrase, bcfg.max_passphrase_bytes()) } {
                Ok(s) => s,
                Err(_) => {
                    return into_c_string(ExportIdentityResult::error_json(
                        "passphrase is missing, empty, or exceeds maximum length",
                    ));
                }
            };

        match export_identity_backup(
            PathBuf::from(state_dir_str).as_path(),
            seed_dir_opt.as_deref(),
            passphrase_str,
            &settings,
        ) {
            Ok(res) => into_c_string(res.to_ok_json()),
            Err(err) => into_c_string(ExportIdentityResult::error_json(&err.to_string())),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Verifies, decrypts, and atomically restores an ASCII-armored `.ncmesh-id` backup
/// into `state_dir` / `seed_dir`, returning a structured JSON result.
///
/// # Safety
/// Every non-null C string argument must point to a valid NUL-terminated UTF-8 string
/// for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_import_identity_backup_json(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    armored_backup: *const c_char,
    passphrase: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let settings = VpnSettings::default();
        let limits = settings.limits();
        let bcfg = settings.identity_backup();

        let state_dir_str = match unsafe { read_required_str(state_dir, limits.max_ffi_path_len()) }
        {
            Ok(s) => s,
            Err(_) => {
                return into_c_string(ImportIdentityResult::error_json(
                    "invalid or empty state_dir",
                ));
            }
        };
        let seed_dir_opt = match unsafe { read_optional_str(seed_dir, limits.max_ffi_path_len()) } {
            Ok(opt) => opt.map(PathBuf::from),
            Err(_) => {
                return into_c_string(ImportIdentityResult::error_json("invalid seed_dir"));
            }
        };
        let armored_str =
            match unsafe { read_required_str(armored_backup, bcfg.max_armored_bytes()) } {
                Ok(s) => s,
                Err(_) => {
                    return into_c_string(ImportIdentityResult::error_json(
                        "backup payload is missing, empty, or exceeds maximum allowed size",
                    ));
                }
            };
        let passphrase_str =
            match unsafe { read_required_str(passphrase, bcfg.max_passphrase_bytes()) } {
                Ok(s) => s,
                Err(_) => {
                    return into_c_string(ImportIdentityResult::error_json(
                        "passphrase is missing, empty, or exceeds maximum length",
                    ));
                }
            };

        match import_identity_backup(
            PathBuf::from(state_dir_str).as_path(),
            seed_dir_opt.as_deref(),
            armored_str,
            passphrase_str,
            &settings,
        ) {
            Ok(res) => into_c_string(res.to_ok_json()),
            Err(err) => into_c_string(ImportIdentityResult::error_json(&err.to_string())),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Wipes and frees a string returned by `ncmesh_vpn_*`.
///
/// # Safety
/// `ptr` must be null or a unique pointer previously returned by `ncmesh_vpn_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_free_string(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        let cstr = unsafe { CString::from_raw(ptr) };
        let mut bytes = cstr.into_bytes_with_nul();
        // Wipe freed buffers in case the caller held a private share URI.
        wipe_bytes(&mut bytes);
    }));
}
