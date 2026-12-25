//! End-to-end tests for `service-lb-controller`
//! ([`rk_controller_manager::servicelb`]) inside [`ControllerManager`]
//! against [`FakeServer`]: allocation, failover between nodes, release on
//! delete / type change, a restart that moves nothing, and `off` mode
//! draining what it served.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rk_api_coordination::Lease;
use rk_api_core::{Event, Node, NodeAddress, NodeCondition, Service, ServicePort};
use rk_api_meta::{MicroTime, ObjectMeta};
use rk_controller_manager::servicelb::{
    REASON_ALLOCATION_FAILED, REASON_IP_ALLOCATED, REASON_NODE_ASSIGNED, ServiceLbConfig,
};
use rk_controller_manager::{ControllerManagerConfig, ControllerName};
use rk_lb::svc::{
    ANNOTATION_ANNOUNCED_BY, ANNOTATION_IPS, CLASS, FINALIZER, FINALIZER_CLEANUP,
    parse_announced_by,
};
use rk_lb::{LbMode, PoolSet};

use crate::fake::FakeServer;
use crate::{base_config, eventually, make_ns, start, stop};

const NS: &str = "lb";
const LEASE_NS: &str = "kube-node-lease";

fn lb_config(mode: LbMode) -> ControllerManagerConfig {
    let pools = PoolSet::parse_flags(&["default=10.9.0.10-10.9.0.11".to_owned()], false).unwrap();
    ControllerManagerConfig {
        service_lb: ServiceLbConfig {
            mode,
            pools,
            failover_timeout: Duration::from_millis(800),
            reserved_ports: BTreeSet::new(),
            node_port_range: Some((30000, 32767)),
        },
        ..base_config(&[ControllerName::ServiceLb])
    }
}

fn node(name: &str, ip: &str) -> Node {
    let mut n = Node {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        ..Node::default()
    };
    n.status.conditions.push(NodeCondition {
        type_: "Ready".to_owned(),
        status: "True".to_owned(),
        ..NodeCondition::default()
    });
    n.status.addresses.push(NodeAddress {
        type_: "InternalIP".to_owned(),
        address: ip.to_owned(),
    });
    n
}

fn lease(name: &str) -> Lease {
    let mut l = Lease {
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: LEASE_NS.to_owned(),
            ..ObjectMeta::default()
        },
        ..Lease::default()
    };
    l.spec.holder_identity = Some(name.to_owned());
    l.spec.renew_time = Some(MicroTime::from_unix(1, 0));
    l
}

fn lb_svc(name: &str, port: i32) -> Service {
    let mut s = Service {
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: NS.to_owned(),
            ..ObjectMeta::default()
        },
        ..Service::default()
    };
    "LoadBalancer".clone_into(&mut s.spec.type_);
    s.spec.ip_families = vec!["IPv4".to_owned()];
    s.spec.ports.push(ServicePort {
        port,
        protocol: "TCP".to_owned(),
        ..ServicePort::default()
    });
    s
}

fn ips(server: &FakeServer, name: &str) -> Vec<String> {
    server
        .get::<Service>(NS, name)
        .map(|s| {
            s.status
                .load_balancer
                .ingress
                .iter()
                .map(|i| i.ip.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn announcer(server: &FakeServer, name: &str) -> Option<String> {
    let s = server.get::<Service>(NS, name)?;
    let v = s
        .metadata
        .annotations
        .as_ref()?
        .get(ANNOTATION_ANNOUNCED_BY)?;
    parse_announced_by(v).into_values().next()
}

fn has_event(server: &FakeServer, svc: &str, reason: &str) -> bool {
    server
        .list::<Event>(Some(NS))
        .iter()
        .any(|e| e.involved_object.name == svc && e.reason == reason)
}

/// Keeps renewing the leases of the nodes marked alive.
fn renew(
    server: &FakeServer,
    alive: BTreeMap<String, Arc<AtomicBool>>,
) -> tokio::task::JoinHandle<()> {
    let server = server.clone();
    tokio::spawn(async move {
        let mut tick = 2i64;
        loop {
            for (n, on) in &alive {
                if on.load(Ordering::Relaxed) {
                    server.mutate_lease(LEASE_NS, n, |l| {
                        l.spec.renew_time = Some(MicroTime::from_unix(tick, 0));
                        l.set_l2_speaker_ready(true);
                    });
                }
            }
            tick += 1;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
}

async fn two_nodes(server: &FakeServer) -> BTreeMap<String, Arc<AtomicBool>> {
    make_ns(server, NS).await;
    make_ns(server, LEASE_NS).await;
    let mut alive = BTreeMap::new();
    for (n, ip) in [("node-a", "203.0.113.1"), ("node-b", "203.0.113.2")] {
        server.create_obj(node(n, ip)).await;
        let mut heartbeat = lease(n);
        heartbeat.set_l2_speaker_ready(true);
        server.create_obj(heartbeat).await;
        alive.insert(n.to_owned(), Arc::new(AtomicBool::new(true)));
    }
    alive
}

/// A healthy node lease alone does not mean the L2 speaker started.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l2_requires_a_ready_speaker_even_while_the_node_renews() {
    let server = FakeServer::new();
    make_ns(&server, NS).await;
    make_ns(&server, LEASE_NS).await;
    server.create_obj(node("worker", "203.0.113.1")).await;
    server.create_obj(lease("worker")).await;
    let mut cfg = lb_config(LbMode::L2);
    cfg.service_lb.failover_timeout = Duration::from_secs(30);
    let h = start(&server, cfg).await;
    server.create_obj(lb_svc("web", 80)).await;
    eventually(&server, NS, "IP allocated", || {
        ips(&server, "web") == ["10.9.0.10"]
    })
    .await;
    assert_eq!(announcer(&server, "web"), None);
    server.mutate_lease(LEASE_NS, "worker", |l| {
        l.spec.renew_time = Some(MicroTime::from_unix(2, 0));
        l.set_l2_speaker_ready(true);
    });
    eventually(&server, NS, "speaker ready", || {
        announcer(&server, "web").as_deref() == Some("worker")
    })
    .await;
    // An older writer renews without refreshing the readiness annotation.
    server.mutate_lease(LEASE_NS, "worker", |l| {
        l.spec.renew_time = Some(MicroTime::from_unix(3, 0));
    });
    eventually(&server, NS, "stale readiness withdrawn", || {
        announcer(&server, "web").is_none()
    })
    .await;
    stop(h).await;
}

/// Allocation, announcer failover, release on delete and reuse, and a
/// request for an address outside the pools.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l2_allocates_fails_over_and_releases() {
    let server = FakeServer::new();
    let alive = two_nodes(&server).await;
    let renewer = renew(&server, alive.clone());
    let h = start(&server, lb_config(LbMode::L2)).await;

    server.create_obj(lb_svc("web", 80)).await;
    eventually(&server, NS, "web gets the first pool address", || {
        ips(&server, "web") == ["10.9.0.10"] && announcer(&server, "web").is_some()
    })
    .await;
    let s = server.get::<Service>(NS, "web").unwrap();
    assert_eq!(s.metadata.finalizers, [FINALIZER, FINALIZER_CLEANUP]);
    assert_eq!(
        s.status.load_balancer.ingress[0].ip_mode.as_deref(),
        Some("VIP")
    );
    eventually(&server, NS, "IPAllocated + nodeAssigned events", || {
        has_event(&server, "web", REASON_IP_ALLOCATED)
            && has_event(&server, "web", REASON_NODE_ASSIGNED)
    })
    .await;

    // The announcing node stops renewing: the address moves to the other.
    let first = announcer(&server, "web").unwrap();
    alive[&first].store(false, Ordering::Relaxed);
    eventually(&server, NS, "announcer fails over", || {
        announcer(&server, "web").is_some_and(|n| n != first)
    })
    .await;
    assert_eq!(
        ips(&server, "web"),
        ["10.9.0.10"],
        "the address never moves"
    );

    // Out-of-pool request: nothing assigned, a warning names the problem.
    let mut bad = lb_svc("bad", 81);
    bad.metadata.annotations = Some(BTreeMap::from([(
        ANNOTATION_IPS[1].to_owned(),
        "172.16.0.1".to_owned(),
    )]));
    server.create_obj(bad).await;
    eventually(&server, NS, "AllocationFailed for bad", || {
        has_event(&server, "bad", REASON_ALLOCATION_FAILED)
    })
    .await;
    assert!(ips(&server, "bad").is_empty());

    // Fill the pool, then free an address by deleting a Service: the
    // waiting Service gets it, and the deleted one is really gone.
    server.create_obj(lb_svc("second", 82)).await;
    eventually(&server, NS, "second gets .11", || {
        ips(&server, "second") == ["10.9.0.11"]
    })
    .await;
    server.create_obj(lb_svc("third", 83)).await;
    eventually(&server, NS, "third: pool exhausted", || {
        has_event(&server, "third", REASON_ALLOCATION_FAILED)
    })
    .await;
    server.delete_obj::<Service>(NS, "web", None).await.unwrap();
    eventually(&server, NS, "web deleted after release", || {
        server.get::<Service>(NS, "web").is_none()
    })
    .await;
    eventually(&server, NS, "third reuses the freed address", || {
        ips(&server, "third") == ["10.9.0.10"]
    })
    .await;

    // Type change away from LoadBalancer: status, annotation, finalizer go.
    let mut second = server.get::<Service>(NS, "second").unwrap();
    second.spec.type_ = "ClusterIP".to_owned();
    server.update_obj(second).await.unwrap();
    eventually(&server, NS, "second released", || {
        server.get::<Service>(NS, "second").is_some_and(|s| {
            s.status.load_balancer.ingress.is_empty()
                && s.metadata.finalizers.is_empty()
                && s.metadata
                    .annotations
                    .as_ref()
                    .is_none_or(|a| !a.contains_key(ANNOTATION_ANNOUNCED_BY))
        })
    })
    .await;
    stop(h).await;
    renewer.abort();
}

/// A Service served by a release that only set RustKube's own finalizer
/// gets upstream's too and keeps its address; upstream's alone, or with
/// another class, never makes a Service RustKube's, on or off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn older_services_gain_the_upstream_finalizer_and_foreign_ones_are_left_alone() {
    let server = FakeServer::new();
    let alive = two_nodes(&server).await;
    let renewer = renew(&server, alive.clone());
    let ingress = |ip: &str| {
        rk_controller_manager::servicelb::ingress_of(&[ip.parse::<std::net::IpAddr>().unwrap()])
    };

    let mut old = lb_svc("old", 80);
    old.spec.load_balancer_class = Some(CLASS.to_owned());
    old.metadata.finalizers = vec!["example.com/keep".to_owned(), FINALIZER.to_owned()];
    old.status.load_balancer.ingress = ingress("10.9.0.11");
    server.create_obj(old).await;
    // Another implementation's Service that uses upstream's finalizer.
    let mut cloud = lb_svc("cloud", 81);
    cloud.spec.load_balancer_class = Some("example.com/cloud".to_owned());
    cloud.metadata.finalizers = vec![FINALIZER_CLEANUP.to_owned()];
    cloud.status.load_balancer.ingress = ingress("198.51.100.7");
    server.create_obj(cloud).await;
    let cloud_untouched = || {
        let s = server.get::<Service>(NS, "cloud").unwrap();
        assert_eq!(s.metadata.finalizers, [FINALIZER_CLEANUP]);
        assert_eq!(ips(&server, "cloud"), ["198.51.100.7"]);
    };
    let finalizers = |name: &str| server.get::<Service>(NS, name).unwrap().metadata.finalizers;

    let h = start(&server, lb_config(LbMode::L2)).await;
    eventually(&server, NS, "old gains upstream's finalizer", || {
        finalizers("old") == ["example.com/keep", FINALIZER, FINALIZER_CLEANUP]
    })
    .await;
    assert_eq!(ips(&server, "old"), ["10.9.0.11"], "the address stays");
    cloud_untouched();
    stop(h).await;

    let h = start(&server, lb_config(LbMode::Off)).await;
    eventually(&server, NS, "off removes both, and only those", || {
        finalizers("old") == ["example.com/keep"] && ips(&server, "old").is_empty()
    })
    .await;
    cloud_untouched();
    stop(h).await;
    renewer.abort();
}

/// A restarted controller keeps every address where it was, and `off`
/// mode drains what was served (no stuck finalizers).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_keeps_addresses_and_off_drains() {
    let server = FakeServer::new();
    let alive = two_nodes(&server).await;
    let renewer = renew(&server, alive.clone());
    let h = start(&server, lb_config(LbMode::L2)).await;
    server.create_obj(lb_svc("old", 80)).await;
    eventually(&server, NS, "old allocated", || {
        ips(&server, "old") == ["10.9.0.10"] && announcer(&server, "old").is_some()
    })
    .await;
    let mut pinned = lb_svc("pinned", 81);
    pinned.metadata.annotations = Some(BTreeMap::from([(
        ANNOTATION_IPS[0].to_owned(),
        "10.9.0.11".to_owned(),
    )]));
    server.create_obj(pinned).await;
    eventually(&server, NS, "pinned allocated", || {
        ips(&server, "pinned") == ["10.9.0.11"]
    })
    .await;
    let who = announcer(&server, "old");
    stop(h).await;

    // A new Service created while the controller is down must not take an
    // address another Service already shows.
    server.create_obj(lb_svc("new", 82)).await;
    let h = start(&server, lb_config(LbMode::L2)).await;
    eventually(&server, NS, "new reports exhaustion", || {
        has_event(&server, "new", REASON_ALLOCATION_FAILED)
    })
    .await;
    assert_eq!(ips(&server, "old"), ["10.9.0.10"]);
    assert_eq!(ips(&server, "pinned"), ["10.9.0.11"]);
    assert_eq!(
        announcer(&server, "old"),
        who,
        "a restart moves no announcer"
    );
    assert!(ips(&server, "new").is_empty());
    stop(h).await;

    let h = start(&server, lb_config(LbMode::Off)).await;
    eventually(&server, NS, "off drains every served Service", || {
        ["old", "pinned", "new"].iter().all(|n| {
            server.get::<Service>(NS, n).is_some_and(|s| {
                s.status.load_balancer.ingress.is_empty() && s.metadata.finalizers.is_empty()
            })
        })
    })
    .await;
    stop(h).await;
    renewer.abort();
}

/// `node-ip`: the nodes' own addresses, one Service per port.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_ip_uses_node_addresses_and_one_service_per_port() {
    let server = FakeServer::new();
    let _alive = two_nodes(&server).await;
    let h = start(&server, lb_config(LbMode::NodeIp)).await;
    server.create_obj(lb_svc("a", 80)).await;
    eventually(&server, NS, "a gets both node addresses", || {
        ips(&server, "a") == ["203.0.113.1", "203.0.113.2"]
    })
    .await;
    server.create_obj(lb_svc("b", 80)).await;
    eventually(&server, NS, "b: port 80 taken", || {
        has_event(&server, "b", REASON_ALLOCATION_FAILED)
    })
    .await;
    assert!(ips(&server, "b").is_empty());
    server.create_obj(lb_svc("np", 30080)).await;
    eventually(&server, NS, "np: NodePort range refused", || {
        has_event(&server, "np", REASON_ALLOCATION_FAILED)
    })
    .await;
    // Freeing port 80 lets b in.
    server.delete_obj::<Service>(NS, "a", None).await.unwrap();
    eventually(&server, NS, "b takes port 80", || {
        ips(&server, "b") == ["203.0.113.1", "203.0.113.2"]
    })
    .await;
    stop(h).await;
}
