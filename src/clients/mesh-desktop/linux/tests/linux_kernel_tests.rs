//! Integration tests for `ncmesh-vpn-linux`:
//! - Unix domain socket IPC server/client permissions, framing, and error handling.
//! - Live Linux kernel `/dev/net/tun` + `AF_NETLINK` multi-interface coexistence,
//!   automatic conflict-free prefix shifting, and real kernel UDP/53 `*.mesh` split DNS
//!   (runs live when `CAP_NET_ADMIN` + `/dev/net/tun` are available, e.g. via `unshare -Urn`).

#[cfg(unix)]
#[tokio::test]
async fn unix_ipc_server_roundtrip_permissions_and_cleanup() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    use ncmesh_vpn_linux::LinuxVpnSettings;
    use ncmesh_vpn_linux::ipc::unix_socket::{UnixIpcServer, send_ipc_request};
    use ncmesh_vpn_linux::ipc::{IpcRequest, JsonValue, encode_object};
    use tempfile::TempDir;

    let tmp = TempDir::new().expect("tempdir");
    let sock_path = tmp.path().join("vpnd.sock");
    let settings = LinuxVpnSettings::default();

    let server = UnixIpcServer::bind(sock_path.clone(), settings.clone()).expect("bind unix sock");
    let mode = std::fs::metadata(&sock_path)
        .expect("socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, settings.ipc().socket_mode());

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handler = Arc::new(|req: IpcRequest| async move {
        encode_object(&[
            ("ok", JsonValue::Bool(true)),
            ("echo_action", JsonValue::String(req.action)),
            (
                "echo_iface",
                match req.interface {
                    Some(i) => JsonValue::String(i),
                    None => JsonValue::Null,
                },
            ),
        ])
    });

    let srv_task = tokio::spawn(async move { server.serve(handler, shutdown_rx).await });

    let req = encode_object(&[
        ("action", JsonValue::String("get_tunnel_info".to_string())),
        ("interface", JsonValue::String("ncmesh1".to_string())),
    ]);
    let resp = send_ipc_request(&sock_path, &req, &settings)
        .await
        .expect("ipc roundtrip");
    assert!(resp.contains(r#""ok":true"#));
    assert!(resp.contains(r#""echo_action":"get_tunnel_info""#));
    assert!(resp.contains(r#""echo_iface":"ncmesh1""#));

    // Malformed JSON returns structured {"ok":false,...} without dropping the server.
    let bad = send_ipc_request(&sock_path, "{not-json", &settings)
        .await
        .expect("malformed ipc reply");
    assert!(bad.contains(r#""ok":false"#));

    let _ = shutdown_tx.send(true);
    let res = srv_task.await.expect("server join");
    assert!(res.is_ok());
    assert!(
        !sock_path.exists(),
        "UnixIpcServer Drop must remove socket file"
    );
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_kernel_multi_interface_tun_netlink_shifting_and_dns() {
    use std::net::{Ipv6Addr, SocketAddrV6};
    use std::time::Duration;

    use ncmesh_vpn_linux::ipc::IpcRequest;
    use ncmesh_vpn_linux::tun::{TunDevice, lookup_ifindex};
    use ncmesh_vpn_linux::{DaemonManager, LinuxVpnSettings, TunnelSpec};
    use tempfile::TempDir;
    use tokio::net::UdpSocket;

    // Probe whether this environment has /dev/net/tun + CAP_NET_ADMIN (e.g. `unshare -Urn`).
    match TunDevice::open("ncmprobe0") {
        Ok(probe) => drop(probe),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
            ) =>
        {
            eprintln!(
                "skipping live Linux kernel TUN test (run under `unshare -Urn` or with CAP_NET_ADMIN): {err}"
            );
            return;
        }
        Err(err) => panic!("unexpected /dev/net/tun open error: {err}"),
    }

    let tmp = TempDir::new().expect("tempdir");
    let settings = LinuxVpnSettings::default();

    let mut spec0 = TunnelSpec::new("ncm0", tmp.path().join("ncm0"));
    spec0.node_name = Some("alpha".to_string());
    spec0.use_default_relays = false;
    spec0.manage_dns = false;

    let mut spec1 = TunnelSpec::new("ncm1", tmp.path().join("ncm1"));
    spec1.node_name = Some("beta".to_string());
    spec1.use_default_relays = false;
    spec1.manage_dns = false;

    let mgr = DaemonManager::start_all(vec![spec0, spec1], settings)
        .await
        .expect("start two concurrent Linux TUN interfaces");

    assert!(
        lookup_ifindex("ncm0").is_some(),
        "ncm0 must exist in kernel"
    );
    assert!(
        lookup_ifindex("ncm1").is_some(),
        "ncm1 must exist in kernel"
    );

    let summaries = mgr.list_summaries();
    assert_eq!(summaries.len(), 2);
    assert_eq!(summaries[0].interface, "ncm0");
    assert_eq!(summaries[1].interface, "ncm1");
    #[cfg(target_os = "linux")]
    let expected_probe = "netlink(RTM_GETROUTE)";
    #[cfg(target_os = "freebsd")]
    let expected_probe = "sysctl(NET_RT_DUMP)";
    assert!(
        summaries[0].probe_source.contains(expected_probe),
        "expected {expected_probe} probe source, got: {}",
        summaries[0].probe_source
    );
    // Second interface must see ncm0's live kernel routes and shift to non-overlapping prefixes!
    assert_ne!(
        summaries[0].overlay_ipv6_prefix, summaries[1].overlay_ipv6_prefix,
        "concurrent interfaces must automatically select distinct IPv6 prefixes"
    );
    assert_ne!(
        summaries[0].cgnat_ipv4_prefix, summaries[1].cgnat_ipv4_prefix,
        "concurrent interfaces must automatically select distinct IPv4 prefixes"
    );

    // Send a REAL Linux kernel UDP/53 DNS query to ncm0's IPv6 DNS address (fd00::53 or shifted::53)
    // and verify the packet traverses the Linux kernel TUN -> vpn-core -> TUN -> UdpSocket!
    let dns0_ip: Ipv6Addr = derive_dns_from_prefix(&summaries[0].overlay_ipv6_prefix);
    let expected0_ip: Ipv6Addr = summaries[0].local_overlay_ipv6.parse().expect("v6 addr");
    let reply0 = query_dns_aaaa_over_kernel(dns0_ip, "alpha.mesh").await;
    assert_eq!(
        reply0, expected0_ip,
        "alpha.mesh AAAA must match ncm0 local IPv6"
    );

    let dns1_ip: Ipv6Addr = derive_dns_from_prefix(&summaries[1].overlay_ipv6_prefix);
    let expected1_ip: Ipv6Addr = summaries[1].local_overlay_ipv6.parse().expect("v6 addr");
    let reply1 = query_dns_aaaa_over_kernel(dns1_ip, "beta.mesh").await;
    assert_eq!(
        reply1, expected1_ip,
        "beta.mesh AAAA must match ncm1 shifted local IPv6"
    );

    // Verify IPC actions against both targeted interfaces.
    let list_json = mgr
        .handle_ipc(IpcRequest::parse(r#"{"action":"list_tunnels"}"#).unwrap())
        .await;
    assert!(list_json.contains(r#""interface":"ncm0""#));
    assert!(list_json.contains(r#""interface":"ncm1""#));

    let toggle_off = mgr
        .handle_ipc(
            IpcRequest::parse(r#"{"action":"set_cgnat_ipv4","interface":"ncm1","enabled":false}"#)
                .unwrap(),
        )
        .await;
    assert_eq!(toggle_off, r#"{"ok":true}"#);

    let toggle_on = mgr
        .handle_ipc(
            IpcRequest::parse(r#"{"action":"set_cgnat_ipv4","interface":"ncm1","enabled":true}"#)
                .unwrap(),
        )
        .await;
    assert_eq!(toggle_on, r#"{"ok":true}"#);

    let share = mgr
        .handle_ipc(IpcRequest::parse(r#"{"action":"share_uri","interface":"ncm0"}"#).unwrap())
        .await;
    assert!(share.contains(r#""uri":"ncmesh://"#));

    mgr.shutdown().await;
    // Allow kernel a brief moment to finalize TUN device removal after fd close.
    for _ in 0..20 {
        if lookup_ifindex("ncm0").is_none() && lookup_ifindex("ncm1").is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        lookup_ifindex("ncm0").is_none(),
        "ncm0 must be removed from kernel on shutdown"
    );
    assert!(
        lookup_ifindex("ncm1").is_none(),
        "ncm1 must be removed from kernel on shutdown"
    );

    fn derive_dns_from_prefix(prefix_cidr: &str) -> Ipv6Addr {
        let base: Ipv6Addr = prefix_cidr
            .split('/')
            .next()
            .expect("cidr")
            .parse()
            .expect("ipv6 prefix");
        let mut o = base.octets();
        o[15] = 0x53;
        Ipv6Addr::from(o)
    }

    async fn query_dns_aaaa_over_kernel(dns_ip: Ipv6Addr, name: &str) -> Ipv6Addr {
        let sock = UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
            .await
            .expect("bind ipv6 udp socket");
        let mut q = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&28u16.to_be_bytes()); // QTYPE=AAAA
        q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN

        let target = SocketAddrV6::new(dns_ip, 53, 0, 0);
        let mut buf = [0u8; 512];
        // Retry briefly in case IPv6 route/socket activation settles.
        for _ in 0..5 {
            let _ = sock.send_to(&q, target).await;
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(400), sock.recv_from(&mut buf)).await
            {
                assert!(n >= 16, "DNS reply too short: {n}");
                assert_eq!(&buf[0..2], &[0x12, 0x34]);
                let ancount = u16::from_be_bytes([buf[6], buf[7]]);
                assert_eq!(ancount, 1, "expected 1 AAAA answer for {name}");
                let mut ip_bytes = [0u8; 16];
                ip_bytes.copy_from_slice(&buf[n - 16..n]);
                return Ipv6Addr::from(ip_bytes);
            }
        }
        panic!("timed out waiting for kernel TUN DNS reply from [{dns_ip}]:53 for {name}");
    }
}
