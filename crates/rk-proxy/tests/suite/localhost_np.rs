//! NodePorts dialed on loopback, from Services to relayed bytes.

use std::net::{Ipv6Addr, SocketAddr};

use rk_proxy::collect_localhost_targets;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;

fn np_service(name: &str, ip: &str, node_port: u16, spec: ServiceSpec) -> Service {
    let mut svc = build_service(
        "prod",
        name,
        "1",
        ServiceSpec {
            type_: "NodePort".to_owned(),
            cluster_ip: ip.to_owned(),
            ..spec
        },
    );
    if svc.spec.ports.is_empty() {
        svc.spec.ports = vec![ServicePort {
            name: "web".to_owned(),
            protocol: "TCP".to_owned(),
            port: 80,
            target_port: IntOrString::from_int(8080),
            ..ServicePort::default()
        }];
    }
    for p in &mut svc.spec.ports {
        p.node_port = i32::from(node_port);
    }
    svc
}

fn slice(name: &str, family: &str, protocol: &str, port: u16, eps: Vec<Endpoint>) -> EndpointSlice {
    let port = EndpointPort {
        name: Some("web".to_owned()),
        protocol: Some(protocol.to_owned()),
        port: Some(i32::from(port)),
        app_protocol: None,
    };
    build_slice("prod", name, name, "1", family, vec![port], eps)
}

fn ready(ip: &str, node: &str) -> Endpoint {
    ep_on_node(ip, node, true, true, false)
}

fn config() -> ProxyConfig {
    ProxyControllerConfig::for_node("node-1").proxy
}

#[test]
fn targets_are_the_tcp_node_ports_with_endpoints() {
    let udp = ServiceSpec {
        ports: vec![ServicePort {
            name: "web".to_owned(),
            protocol: "UDP".to_owned(),
            port: 53,
            target_port: IntOrString::from_int(53),
            ..ServicePort::default()
        }],
        ..ServiceSpec::default()
    };
    let local = ServiceSpec {
        external_traffic_policy: "Local".to_owned(),
        ..ServiceSpec::default()
    };
    let sticky = ServiceSpec {
        session_affinity: "ClientIP".to_owned(),
        ..ServiceSpec::default()
    };
    let services = [
        np_service("remote-only", "10.96.9.1", 30_501, local),
        np_service("sticky", "10.96.9.2", 30_502, sticky),
        np_service("empty", "10.96.9.3", 30_503, ServiceSpec::default()),
        np_service("dns", "10.96.9.4", 30_504, udp),
        np_service("six", "fd00::5", 30_505, ServiceSpec::default()),
    ];
    let slices = [
        // Host traffic reaches remote pods whatever externalTrafficPolicy says.
        slice(
            "remote-only",
            "IPv4",
            "TCP",
            8080,
            vec![ready("10.244.2.1", "node-2")],
        ),
        slice(
            "sticky",
            "IPv4",
            "TCP",
            8080,
            vec![ready("10.244.1.2", "node-1"), ready("10.244.2.2", "node-2")],
        ),
        slice(
            "dns",
            "IPv4",
            "UDP",
            53,
            vec![ready("10.244.1.4", "node-1")],
        ),
        slice(
            "six",
            "IPv6",
            "TCP",
            8080,
            vec![ready("fd00:1::5", "node-1")],
        ),
    ];
    let v4 = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let v6 = |port| SocketAddr::from((Ipv6Addr::LOCALHOST, port));

    let state = ProxyState::from_snapshots(&config(), &services, &slices);
    let got = collect_localhost_targets(&state);
    assert_eq!(
        got.keys().copied().collect::<Vec<_>>(),
        vec![v4(30_501), v4(30_502), v6(30_505)]
    );
    let sticky = got.get(&v4(30_502)).expect("sticky");
    assert_eq!(sticky.affinity, Some(Duration::from_secs(10_800)));
    assert_eq!(sticky.endpoints.len(), 2);
    assert_eq!(got.get(&v4(30_501)).expect("remote").affinity, None);

    // Only the loopback addresses `node_port_addresses` names, if it is set.
    let mut cfg = config();
    cfg.node_port_addresses = vec!["192.0.2.10".parse().expect("ip")];
    let state = ProxyState::from_snapshots(&cfg, &services, &slices);
    assert!(collect_localhost_targets(&state).is_empty());
    cfg.node_port_addresses
        .push(IpAddr::V6(Ipv6Addr::LOCALHOST));
    let state = ProxyState::from_snapshots(&cfg, &services, &slices);
    let got = collect_localhost_targets(&state);
    assert_eq!(got.into_keys().collect::<Vec<_>>(), vec![v6(30_505)]);

    let off = ProxyState::from_snapshots(&ProxyConfig::for_node("node-1"), &services, &slices);
    assert!(collect_localhost_targets(&off).is_empty());
}

/// The running controller serves `127.0.0.1:<nodePort>` as soon as it reports
/// synced and frees the port when it stops.
#[tokio::test]
async fn controller_relays_loopback_node_port() {
    let backend = TcpListener::bind("127.0.0.1:0").await.expect("backend");
    let backend_port = backend.local_addr().expect("addr").port();
    let echo = tokio::spawn(async move {
        while let Ok((mut s, _)) = backend.accept().await {
            let mut req = String::new();
            let _ = s.read_to_string(&mut req).await.ok();
            let _ = s.write_all(format!("pod saw {req}").as_bytes()).await.ok();
        }
    });
    let probe = TcpListener::bind("127.0.0.1:0").await.expect("probe");
    let node_port = probe.local_addr().expect("addr").port();
    drop(probe);

    let mock = MockClient::with_format(ContentFormat::Protobuf);
    let svc = ServiceResource(np_service(
        "web",
        "10.96.9.9",
        node_port,
        ServiceSpec::default(),
    ));
    let eps = EndpointSliceResource(slice(
        "web",
        "IPv4",
        "TCP",
        backend_port,
        vec![ready("127.0.0.1", "node-1")],
    ));
    mock.seed_object(
        &svc.object_ref().expect("ref"),
        encode_raw(&svc, ContentFormat::Protobuf),
    )
    .expect("seed service");
    mock.seed_object(
        &eps.object_ref().expect("ref"),
        encode_raw(&eps, ContentFormat::Protobuf),
    )
    .expect("seed slice");
    let (svc_tx, svc_rx) = MockWatchStream::pair();
    let (eps_tx, eps_rx) = MockWatchStream::pair();
    let client = RoutingMockClient::new(mock);
    client.enqueue_watch_for("services", svc_rx);
    client.enqueue_watch_for("endpointslices", eps_rx);

    let mut cfg = ProxyControllerConfig::for_node("node-1").without_health_check_server();
    cfg.proxy.node_port_range = (1, u16::MAX);
    let controller =
        ProxyController::new(cfg, Arc::new(FakeNftBackend::new())).expect("controller");
    let handle = controller.handle();
    let shutdown = ShutdownController::new();
    let stop = shutdown.signal();
    let factory = Arc::new(SharedInformerFactory::new(client));
    let task = tokio::spawn(async move { controller.run(&factory, stop).await });
    let synced = tokio::time::timeout(Duration::from_secs(5), handle.wait_synced()).await;
    assert!(synced.expect("sync timeout"));
    assert_eq!(handle.stats().localhost_node_port_listeners, 1);
    assert_eq!(handle.stats().localhost_node_port_bind_failures, 0);

    let mut s = TcpStream::connect(("127.0.0.1", node_port))
        .await
        .expect("dial NodePort on loopback");
    s.write_all(b"hello").await.expect("write");
    s.shutdown().await.expect("half-close");
    let mut reply = String::new();
    s.read_to_string(&mut reply).await.expect("read");
    assert_eq!(reply, "pod saw hello");

    handle.shutdown();
    drop((svc_tx, eps_tx));
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("shutdown timeout")
        .expect("join")
        .expect("clean exit");
    drop(
        TcpListener::bind(("127.0.0.1", node_port))
            .await
            .expect("port is free again"),
    );
    echo.abort();
}
