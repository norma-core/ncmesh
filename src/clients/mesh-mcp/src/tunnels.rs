//! PQ-encrypted TCP tunnels over `ncmesh::stream::MeshStreamMux`.
//!
//! - `forward_tcp`: binds a local loopback TCP listener (unless `--allow-non-loopback-bind`
//!   is explicitly enabled) and proxies accepted TCP connections over
//!   `MeshStreamMux::connect_timeout(peer_id, remote_port)`.
//! - `expose_tcp`: strictly **DENY BY DEFAULT** unless `local_target` matches an explicit
//!   `--allow-expose` rule; accepts incoming `MeshStreamMux` streams on `mesh_port` from
//!   paired peers of this identity and proxies them to `local_target`.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use log::{debug, warn};
use ncmesh::NodeId;
use ncmesh::stream::MeshStreamMux;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::allowlist::{ExposeAllowlist, ExposeTarget, validate_forward_bind};
use crate::settings::McpSettings;

/// Direction and binding metadata for an active tunnel.
#[derive(Debug, Clone)]
pub enum TunnelSpec {
    ForwardTcp {
        local_bind: SocketAddr,
        peer_id: NodeId,
        peer_name: String,
        remote_port: u16,
    },
    ExposeTcp {
        mesh_port: u16,
        local_target: String,
    },
}

/// Public snapshot of an active tunnel returned by `tunnel_list` / `tunnel_forward_tcp` / `tunnel_expose_tcp`.
#[derive(Debug, Clone)]
pub struct TunnelInfo {
    pub id: String,
    pub identity: String,
    pub spec: TunnelSpec,
    pub active_connections: u64,
    pub total_connections: u64,
}

impl TunnelInfo {
    pub fn to_json(&self) -> Value {
        match &self.spec {
            TunnelSpec::ForwardTcp {
                local_bind,
                peer_id,
                peer_name,
                remote_port,
            } => json!({
                "tunnel_id": self.id,
                "identity": self.identity,
                "kind": "forward_tcp",
                "local_bind": local_bind.to_string(),
                "peer_id": peer_id.to_string(),
                "peer_name": peer_name,
                "remote_port": remote_port,
                "active_connections": self.active_connections,
                "total_connections": self.total_connections,
            }),
            TunnelSpec::ExposeTcp {
                mesh_port,
                local_target,
            } => json!({
                "tunnel_id": self.id,
                "identity": self.identity,
                "kind": "expose_tcp",
                "mesh_port": mesh_port,
                "local_target": local_target,
                "active_connections": self.active_connections,
                "total_connections": self.total_connections,
            }),
        }
    }
}

struct TunnelCounters {
    active: AtomicU64,
    total: AtomicU64,
}

impl TunnelCounters {
    fn new() -> Self {
        Self {
            active: AtomicU64::new(0),
            total: AtomicU64::new(0),
        }
    }
}

struct ActiveTunnel {
    id: String,
    identity: String,
    spec: TunnelSpec,
    counters: Arc<TunnelCounters>,
    cancel_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl ActiveTunnel {
    fn info(&self) -> TunnelInfo {
        TunnelInfo {
            id: self.id.clone(),
            identity: self.identity.clone(),
            spec: self.spec.clone(),
            active_connections: self.counters.active.load(Ordering::Relaxed),
            total_connections: self.counters.total.load(Ordering::Relaxed),
        }
    }
}

/// Manages active forward and expose TCP tunnels for a single running identity.
pub struct TunnelManager {
    identity: String,
    next_id: u64,
    tunnels: BTreeMap<String, ActiveTunnel>,
}

impl TunnelManager {
    pub fn new(identity: impl Into<String>) -> Self {
        Self {
            identity: identity.into(),
            next_id: 1,
            tunnels: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.tunnels.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tunnels.is_empty()
    }

    pub fn list(&self) -> Vec<TunnelInfo> {
        self.tunnels.values().map(ActiveTunnel::info).collect()
    }

    /// Starts a local TCP listener forwarding connections over PQ-encrypted `MeshStreamMux`.
    pub async fn forward_tcp(
        &mut self,
        mux: MeshStreamMux,
        peer_id: NodeId,
        peer_name: String,
        remote_port: u16,
        local_bind: Option<&str>,
        settings: &McpSettings,
    ) -> Result<TunnelInfo, String> {
        if remote_port == 0 {
            return Err("remote_port must be non-zero".to_string());
        }
        let max_tunnels = settings.tunnels().max_tunnels_per_identity();
        if self.tunnels.len() >= max_tunnels {
            return Err(format!(
                "tunnel limit reached for identity '{}' (max {max_tunnels})",
                self.identity
            ));
        }

        let requested_bind = validate_forward_bind(local_bind, settings)?;
        let listener = TcpListener::bind(requested_bind)
            .await
            .map_err(|err| format!("failed to bind local TCP listener {requested_bind}: {err}"))?;
        let actual_bind = listener
            .local_addr()
            .map_err(|err| format!("failed to query bound local_addr: {err}"))?;

        let id = format!("fwd-{}", self.next_id);
        self.next_id = self.next_id.saturating_add(1);

        let counters = Arc::new(TunnelCounters::new());
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let max_conns = settings.tunnels().max_connections_per_tunnel().max(1);
        let connect_timeout = settings.tunnels().stream_connect_timeout();
        let shutdown_timeout = settings.tunnels().stream_shutdown_timeout();
        let accept_backoff = settings.tunnels().accept_error_backoff();

        let counters_task = Arc::clone(&counters);
        let tunnel_id_log = id.clone();
        let task = tokio::spawn(async move {
            let sem = Arc::new(Semaphore::new(max_conns));
            let mut conns = JoinSet::new();
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        if *cancel_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    Some(_) = conns.join_next(), if !conns.is_empty() => continue,
                    res = listener.accept() => res,
                };
                let (mut tcp_stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!("tunnel {tunnel_id_log} TCP accept error: {err}");
                        tokio::time::sleep(accept_backoff).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    debug!("tunnel {tunnel_id_log} connection cap reached; dropping socket");
                    drop(tcp_stream);
                    continue;
                };
                let _ = tcp_stream.set_nodelay(true);
                let mux_conn = mux.clone();
                let counters_conn = Arc::clone(&counters_task);
                conns.spawn(async move {
                    let _permit = permit;
                    counters_conn.total.fetch_add(1, Ordering::Relaxed);
                    counters_conn.active.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut mesh_stream) = mux_conn
                        .connect_timeout(peer_id, remote_port, connect_timeout)
                        .await
                    {
                        let _ =
                            tokio::io::copy_bidirectional(&mut tcp_stream, &mut mesh_stream).await;
                        let _ =
                            tokio::time::timeout(shutdown_timeout, mesh_stream.shutdown()).await;
                        let _ = tcp_stream.shutdown().await;
                    }
                    counters_conn.active.fetch_sub(1, Ordering::Relaxed);
                });
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let entry = ActiveTunnel {
            id: id.clone(),
            identity: self.identity.clone(),
            spec: TunnelSpec::ForwardTcp {
                local_bind: actual_bind,
                peer_id,
                peer_name,
                remote_port,
            },
            counters,
            cancel_tx,
            task,
        };
        let info = entry.info();
        self.tunnels.insert(id, entry);
        Ok(info)
    }

    /// Exposes a local TCP service on `mesh_port` to paired peers ONLY if `local_target`
    /// matches an explicit `--allow-expose` rule in `allowlist`.
    pub async fn expose_tcp(
        &mut self,
        mux: MeshStreamMux,
        mesh_port: u16,
        local_target: &str,
        allowlist: &ExposeAllowlist,
        paired_peers: Arc<RwLock<HashSet<NodeId>>>,
        settings: &McpSettings,
    ) -> Result<TunnelInfo, String> {
        if mesh_port == 0 {
            return Err("mesh_port must be non-zero".to_string());
        }
        let parsed_target = ExposeTarget::parse(local_target)?;
        if !allowlist.is_allowed(&parsed_target) {
            return Err(format!(
                "expose denied by default: target '{}' is not permitted by --allow-expose allowlist",
                parsed_target
            ));
        }

        let max_tunnels = settings.tunnels().max_tunnels_per_identity();
        if self.tunnels.len() >= max_tunnels {
            return Err(format!(
                "tunnel limit reached for identity '{}' (max {max_tunnels})",
                self.identity
            ));
        }
        if self.tunnels.values().any(|t| {
            matches!(
                t.spec,
                TunnelSpec::ExposeTcp { mesh_port: p, .. } if p == mesh_port
            )
        }) {
            return Err(format!(
                "mesh_port {mesh_port} is already exposed on identity '{}'",
                self.identity
            ));
        }

        let mut mesh_listener = mux
            .listen(mesh_port)
            .await
            .map_err(|err| format!("failed to listen on mesh_port {mesh_port}: {err}"))?;

        let id = format!("exp-{}", self.next_id);
        self.next_id = self.next_id.saturating_add(1);

        let counters = Arc::new(TunnelCounters::new());
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let max_conns = settings.tunnels().max_connections_per_tunnel().max(1);
        let dial_timeout = settings.tunnels().local_tcp_connect_timeout();
        let shutdown_timeout = settings.tunnels().stream_shutdown_timeout();
        let dial_addr = parsed_target.dial_string();

        let counters_task = Arc::clone(&counters);
        let tunnel_id_log = id.clone();
        let dial_addr_task = dial_addr.clone();
        let task = tokio::spawn(async move {
            let sem = Arc::new(Semaphore::new(max_conns));
            let mut conns = JoinSet::new();
            loop {
                let incoming = tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        if *cancel_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    Some(_) = conns.join_next(), if !conns.is_empty() => continue,
                    accepted = mesh_listener.accept() => accepted,
                };
                let Some((peer_id, mut mesh_stream)) = incoming else {
                    break;
                };
                let is_paired = paired_peers
                    .read()
                    .map(|set| set.contains(&peer_id))
                    .unwrap_or(false);
                if !is_paired {
                    debug!("tunnel {tunnel_id_log} rejected stream from unpaired peer {peer_id}");
                    drop(mesh_stream);
                    continue;
                }
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    debug!("tunnel {tunnel_id_log} connection cap reached; dropping stream");
                    drop(mesh_stream);
                    continue;
                };
                let target_clone = dial_addr_task.clone();
                let counters_conn = Arc::clone(&counters_task);
                conns.spawn(async move {
                    let _permit = permit;
                    counters_conn.total.fetch_add(1, Ordering::Relaxed);
                    counters_conn.active.fetch_add(1, Ordering::Relaxed);
                    match tokio::time::timeout(dial_timeout, TcpStream::connect(&target_clone))
                        .await
                    {
                        Ok(Ok(mut tcp_stream)) => {
                            let _ = tcp_stream.set_nodelay(true);
                            let _ =
                                tokio::io::copy_bidirectional(&mut mesh_stream, &mut tcp_stream)
                                    .await;
                            let _ = tokio::time::timeout(shutdown_timeout, mesh_stream.shutdown())
                                .await;
                            let _ = tcp_stream.shutdown().await;
                        }
                        Ok(Err(err)) => {
                            debug!("expose target {target_clone} connect error: {err}");
                        }
                        Err(_) => {
                            debug!("expose target {target_clone} connect timed out");
                        }
                    }
                    counters_conn.active.fetch_sub(1, Ordering::Relaxed);
                });
            }
            drop(mesh_listener);
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let entry = ActiveTunnel {
            id: id.clone(),
            identity: self.identity.clone(),
            spec: TunnelSpec::ExposeTcp {
                mesh_port,
                local_target: dial_addr,
            },
            counters,
            cancel_tx,
            task,
        };
        let info = entry.info();
        self.tunnels.insert(id, entry);
        Ok(info)
    }

    /// Closes a single tunnel by `tunnel_id` and waits briefly for its listener to drop.
    pub async fn close(&mut self, tunnel_id: &str, settings: &McpSettings) -> Result<(), String> {
        let Some(entry) = self.tunnels.remove(tunnel_id) else {
            return Err(format!("tunnel '{tunnel_id}' not found"));
        };
        let timeout = settings.tunnels().stream_shutdown_timeout();
        stop_tunnel_entry(entry, timeout).await;
        Ok(())
    }

    /// Closes all `ForwardTcp` tunnels targeting `peer_id` and returns how many were closed.
    pub async fn close_for_peer(&mut self, peer_id: NodeId, settings: &McpSettings) -> usize {
        let matching_ids: Vec<String> = self
            .tunnels
            .iter()
            .filter_map(|(id, entry)| match &entry.spec {
                TunnelSpec::ForwardTcp { peer_id: pid, .. } if *pid == peer_id => Some(id.clone()),
                _ => None,
            })
            .collect();
        let timeout = settings.tunnels().stream_shutdown_timeout();
        let mut closed = 0usize;
        for id in matching_ids {
            if let Some(entry) = self.tunnels.remove(&id) {
                stop_tunnel_entry(entry, timeout).await;
                closed = closed.saturating_add(1);
            }
        }
        closed
    }

    /// Closes all active tunnels on this identity cleanly.
    pub async fn close_all(&mut self, settings: &McpSettings) {
        let drained: Vec<ActiveTunnel> = std::mem::take(&mut self.tunnels).into_values().collect();
        let timeout = settings.tunnels().stream_shutdown_timeout();
        for entry in drained {
            stop_tunnel_entry(entry, timeout).await;
        }
    }
}

async fn stop_tunnel_entry(mut entry: ActiveTunnel, timeout: std::time::Duration) {
    let _ = entry.cancel_tx.send(true);
    if tokio::time::timeout(timeout, &mut entry.task)
        .await
        .is_err()
    {
        warn!(
            "tunnel '{}' did not finish within shutdown timeout; aborting task",
            entry.id
        );
        entry.task.abort();
    }
}
