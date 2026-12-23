#ifndef NCMESH_VPN_H
#define NCMESH_VPN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handle to an ncmesh VPN core engine instance. */
typedef struct NcmeshVpnHandle NcmeshVpnHandle;

/* Status codes returned by ncmesh_vpn_* functions. */
typedef enum NcmeshVpnStatus {
    NCMESH_VPN_OK = 0,
    NCMESH_VPN_ERR_INVALID_ARG = -1,
    NCMESH_VPN_ERR_NOT_STARTED = -2,
    NCMESH_VPN_ERR_ALREADY_STARTED = -3,
    NCMESH_VPN_ERR_BUSY = -4,
    NCMESH_VPN_ERR_NOT_FOUND = -5,
    NCMESH_VPN_ERR_IO = -6,
    NCMESH_VPN_ERR_INTERNAL = -7,
    NCMESH_VPN_ERR_PANIC = -8,
} NcmeshVpnStatus;

/*
 * Callback invoked on a background engine thread when an authenticated,
 * anti-spoof-validated inbound IP packet (or synthesized *.mesh DNS reply)
 * is ready to be written into the OS TUN / NEPacketTunnelFlow.
 *
 * - context: opaque pointer passed to ncmesh_vpn_set_inbound_callback.
 * - packet:  raw IPv4 or IPv6 packet bytes (valid only during the callback).
 * - len:     byte length of packet.
 * - af:      address family: 4 for IPv4, 6 for IPv6.
 */
typedef void (*NcmeshInboundPacketCallback)(
    void *context,
    const uint8_t *packet,
    size_t len,
    uint8_t af
);

/*
 * Creates a new VPN engine handle without starting sockets yet.
 *
 * - state_dir:          required UTF-8 path to durable peer/floor state directory.
 * - seed_dir:           optional UTF-8 path to external .crypto_seed dir (NULL => state_dir).
 * - node_name:          optional UTF-8 human node label without .mesh suffix (NULL => default).
 * - listen_addr:        optional UTF-8 UDP bind address (NULL => "[::]:0").
 * - use_default_relays: if true, includes default ncmesh 0.1.5 operator UDP/TCP relays.
 * - relay_only:         if true, disables direct UDP probes and address hints.
 *
 * Returns NULL on invalid arguments or internal failure.
 * Caller owns the returned handle and must free it via ncmesh_vpn_destroy.
 */
NcmeshVpnHandle *ncmesh_vpn_create(
    const char *state_dir,
    const char *seed_dir,
    const char *node_name,
    const char *listen_addr,
    bool use_default_relays,
    bool relay_only
);

/*
 * Probes the host's live interfaces and kernel routing table and returns a newly
 * allocated UTF-8 string of "<iface>\t<cidr>\n" lines (bounded and deduplicated)
 * suitable for handing off to a sandboxed Network Extension via
 * ncmesh_vpn_create_with_host_routes.
 *
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on panic.
 */
char *ncmesh_vpn_probe_host_occupied_cidrs(void);

/*
 * Creates a new VPN engine handle with an optional serialized host-route handoff
 * ("<iface>\t<cidr>\n" lines produced by ncmesh_vpn_probe_host_occupied_cidrs).
 *
 * - extra_occupied_cidrs: optional UTF-8 host-route lines (NULL or "" => none).
 *
 * Returns NULL on invalid arguments or internal failure.
 * Caller owns the returned handle and must free it via ncmesh_vpn_destroy.
 */
NcmeshVpnHandle *ncmesh_vpn_create_with_host_routes(
    const char *state_dir,
    const char *seed_dir,
    const char *node_name,
    const char *listen_addr,
    bool use_default_relays,
    bool relay_only,
    const char *extra_occupied_cidrs
);

/* Starts the underlying ncmesh MeshService (start_observed) and L3 packet loops. */
int32_t ncmesh_vpn_start(NcmeshVpnHandle *handle);

/* Gracefully stops the engine and closes active sessions (idempotent). */
int32_t ncmesh_vpn_stop(NcmeshVpnHandle *handle);

/* Stops (if running) and destroys the handle. Safe to pass NULL. */
void ncmesh_vpn_destroy(NcmeshVpnHandle *handle);

/*
 * Injects an outbound raw L3 IPv4/IPv6 packet read from utun / NEPacketTunnelFlow.
 * Non-blocking: drops at edge and returns NCMESH_VPN_ERR_BUSY if the TX queue is full.
 * UDP/53 queries for *.mesh are answered locally via the inbound callback.
 */
int32_t ncmesh_vpn_inject_outbound_packet(
    NcmeshVpnHandle *handle,
    const uint8_t *packet,
    size_t len
);

/*
 * Registers (or clears when callback == NULL) the inbound L3 packet callback.
 * Must remain valid until cleared or until ncmesh_vpn_stop / ncmesh_vpn_destroy returns.
 *
 * IMPORTANT: Do NOT re-enter ncmesh_vpn_set_inbound_callback (or call ncmesh_vpn_stop /
 * ncmesh_vpn_destroy) from inside the callback itself; the engine holds the callback
 * synchronization mutex across invocation to guarantee safe teardown, so re-entry
 * will self-deadlock.
 */
int32_t ncmesh_vpn_set_inbound_callback(
    NcmeshVpnHandle *handle,
    NcmeshInboundPacketCallback callback,
    void *context
);

/*
 * Returns a newly allocated UTF-8 JSON string containing the full VPN state snapshot.
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on error.
 */
char *ncmesh_vpn_snapshot_json(NcmeshVpnHandle *handle);

/*
 * Returns a newly allocated UTF-8 redacted diagnostics bundle string.
 * Never exposes private seeds, invite credentials, or ?query secrets.
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on error.
 */
char *ncmesh_vpn_diagnostics_text(NcmeshVpnHandle *handle);

/* Toggles relay-only privacy mode at runtime. */
int32_t ncmesh_vpn_set_relay_only(NcmeshVpnHandle *handle, bool relay_only);

/*
 * Sets or clears the active Exit Node by peer NodeId (hex/b64url), short_id, or name.
 * Pass NULL or "" to return to mesh-only overlay routing.
 */
int32_t ncmesh_vpn_set_exit_node(NcmeshVpnHandle *handle, const char *peer_id_or_name);

/* Grants or revokes exit-node L3 anti-spoof authorization for a specific peer. */
int32_t ncmesh_vpn_set_peer_exit_allowed(
    NcmeshVpnHandle *handle,
    const char *peer_id_or_name,
    bool allowed
);

/* Toggles local *.mesh split-DNS responder (default: true). */
int32_t ncmesh_vpn_set_split_dns(NcmeshVpnHandle *handle, bool enabled);

/* Toggles deterministic 100.64.0.0/10 CGNAT IPv4 overlay mapping (default: true). */
int32_t ncmesh_vpn_set_cgnat_ipv4(NcmeshVpnHandle *handle, bool enabled);

/*
 * Pairs or connects to a peer using an ncmesh:// URI (supports 0.1.5 permanent private addresses).
 * Never logs raw credentials or ?query values.
 */
int32_t ncmesh_vpn_pair_uri(NcmeshVpnHandle *handle, const char *uri);

/*
 * Returns this node's shareable ncmesh:// URI.
 * - permanent_private: true => 0.1.5 permanent private address; false => public NodeId URI.
 * - include_relays:    true => embed configured operator relays.
 * - include_direct:    true => include direct LAN hint (suppressed when relay_only is enabled).
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on error.
 */
char *ncmesh_vpn_share_uri(
    NcmeshVpnHandle *handle,
    bool permanent_private,
    bool include_relays,
    bool include_direct
);

/*
 * Parses an ncmesh:// URI without mutating engine state and returns a JSON preview
 * with automatic ?query / credential redaction.
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on null input or panic.
 */
char *ncmesh_vpn_parse_uri_preview_json(const char *uri);

/* Adds a UDP (is_tcp=false) or TCP/443 (is_tcp=true) relay endpoint ("host", "host:port", "ip", "ip:port", or tcp:///udp://). */
int32_t ncmesh_vpn_add_relay(NcmeshVpnHandle *handle, const char *endpoint, bool is_tcp);

/* Removes a configured relay endpoint ("host:port" or "ip:port"). */
int32_t ncmesh_vpn_remove_relay(NcmeshVpnHandle *handle, const char *endpoint, bool is_tcp);

/* Restores default operator UDP/TCP relays, clears removed-default suppressions, and triggers DNS refresh. */
int32_t ncmesh_vpn_restore_default_relays(NcmeshVpnHandle *handle);

/* Triggers a manual path re-probe / reconnect nudge for a peer (by NodeId, short_id, or name). */
int32_t ncmesh_vpn_reprobe_peer(NcmeshVpnHandle *handle, const char *peer_id_or_name);

/* Renames a peer (collision-safe, updates split-DNS & persisted metadata without restart). */
int32_t ncmesh_vpn_rename_peer(
    NcmeshVpnHandle *handle,
    const char *peer_id_or_name,
    const char *new_name
);

/*
 * Binds a custom *.mesh DNS name (e.g. "api" or "db.staging", optional ".mesh" suffix)
 * to a paired peer (by NodeId hex/b64url, short_id, or primary name).
 * Answers split-DNS queries immediately without restart and persists atomically.
 * Replaces an existing alias with the same label; rejects collisions with local or
 * another peer's primary hostname.
 */
int32_t ncmesh_vpn_bind_dns_name(
    NcmeshVpnHandle *handle,
    const char *label,
    const char *peer_id_or_name
);

/*
 * Removes a custom *.mesh DNS name binding (optional ".mesh" suffix) immediately
 * without restart and persists atomically. Returns NCMESH_VPN_ERR_NOT_FOUND if unbound.
 */
int32_t ncmesh_vpn_unbind_dns_name(
    NcmeshVpnHandle *handle,
    const char *label
);

/*
 * Unpairs and removes a peer (by NodeId, short_id, or name).
 * Closes active session, removes routing/metadata, deletes only <peer>.contact and <peer>.meta
 * (preserving .seq/.floor anti-replay files), and restarts MeshService if running.
 */
int32_t ncmesh_vpn_remove_peer(NcmeshVpnHandle *handle, const char *peer_id_or_name);

/* Sends an authenticated E2E diagnostic ping to a connected peer; reply updates last_ping_rtt_ms. */
int32_t ncmesh_vpn_ping_peer(NcmeshVpnHandle *handle, const char *peer_id_or_name);

/* Notifies the engine of OS wake or underlay interface change to trigger liveness recovery. */
int32_t ncmesh_vpn_notify_wake(NcmeshVpnHandle *handle);

/*
 * Exports <seed_dir>/.crypto_seed, <state_dir>/peers/ files, and optional desktop state
 * into a cross-OS passphrase-encrypted, ASCII-armored .ncmesh-id JSON result:
 *   {"ok":true,"node_id":"...","short_id":"...","peer_files":N,"has_desktop_state":bool,
 *    "armored":"-----BEGIN NCMESH ENCRYPTED IDENTITY-----...","error":null}
 *
 * - state_dir:  required UTF-8 path to durable state directory.
 * - seed_dir:   optional UTF-8 path to external .crypto_seed dir (NULL => state_dir).
 * - passphrase: required UTF-8 passphrase (>= 8 bytes).
 *
 * Caller must release with ncmesh_vpn_free_string (which wipes memory before freeing).
 * Returns NULL only on unexpected panic.
 */
char *ncmesh_vpn_export_identity_backup_json(
    const char *state_dir,
    const char *seed_dir,
    const char *passphrase
);

/*
 * Verifies, decrypts, and atomically restores an ASCII-armored .ncmesh-id backup into
 * state_dir / seed_dir, returning a structured JSON result:
 *   {"ok":true,"node_id":"...","short_id":"...","peer_files":N,
 *    "restored_desktop_state":bool,"same_identity":bool,"error":null}
 *
 * Refuses to overwrite while another ncmesh process holds <state_dir>/.store.lock.
 * Caller must release with ncmesh_vpn_free_string. Returns NULL only on unexpected panic.
 */
char *ncmesh_vpn_import_identity_backup_json(
    const char *state_dir,
    const char *seed_dir,
    const char *armored_backup,
    const char *passphrase
);

/* Frees a heap-allocated UTF-8 string returned by ncmesh_vpn_*. Safe to pass NULL. */
void ncmesh_vpn_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* NCMESH_VPN_H */
