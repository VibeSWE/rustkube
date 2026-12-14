//! Consolidated integration tests for `rk-proxy`:
//! 1. Realistic 43-Service homelab-scale corpus verifying all Phase-1 Service
//!    types/policies program cleanly AND mutating 1 EndpointSlice generates an
//!    incremental diff touching ONLY that 1 service's elements (not the other 42).
//! 2. End-to-end `rk-informer` -> `ProxyController` -> `FakeNftBackend` test
//!    verifying live Service/EndpointSlice updates, bounded debounce coalescing,
//!    out-of-band kernel desync (`ENOENT`) automatic full-resync recovery,
//!    JSON + Protobuf `ResourceObject` codecs, and `rk-metrics::ProxyMetrics`.
//! 3. Reconcile-path allocation probes, counted per thread by a `CountingAlloc`
//!    global allocator (the only `unsafe` in this binary).

#![deny(unsafe_code)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]

use core::future::Future;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_core::{
    ClientIPConfig, LoadBalancerIngress, LoadBalancerStatus, Service, ServicePort, ServiceSpec,
    ServiceStatus, SessionAffinityConfig,
};
use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use rk_api_meta::{IntOrString, ObjectMeta};
use rk_client_api::mock::{MockClient, MockWatchHandle, MockWatchStream};
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, ListOptions, ListResult, MappedWatchStream, NamespaceScope, ObjectRef, PatchBody,
    PatchOptions, RawObject, RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions,
    WatchOptions, watch_typed_mapped,
};
use rk_informer::{SharedInformerFactory, ShutdownController};
use rk_metrics::ProxyMetrics;
use rk_proxy::{EndpointSliceResource, ProxyController, ProxyControllerConfig, ServiceResource};
use rk_proxy_model::{LABEL_SERVICE_NAME, Protocol, ProxyConfig, ProxyState, diff};
use rk_proxy_nft::{
    ApplyKind, FakeNftBackend, NFPROTO_INET, NftOp, ProxyNftApplier, RUSTKUBE_TABLE,
    SET_HAIRPIN_V4, SET_NODEPORT_VMAP_V4, SET_SVC_DNAT_SINGLE_V4, SET_SVC_REJECT_V4,
    SET_SVC_VMAP_V4, encode_endpoint_v4, encode_svc_key_v4,
};

fn build_service(ns: &str, name: &str, rv: &str, spec: ServiceSpec) -> Service {
    Service {
        metadata: ObjectMeta {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            resource_version: rv.to_owned(),
            uid: format!("uid-svc-{ns}-{name}"),
            ..ObjectMeta::default()
        },
        spec,
        ..Service::default()
    }
}

fn build_slice(
    ns: &str,
    name: &str,
    svc_name: &str,
    rv: &str,
    address_type: &str,
    ports: Vec<EndpointPort>,
    endpoints: Vec<Endpoint>,
) -> EndpointSlice {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SERVICE_NAME.to_owned(), svc_name.to_owned());
    EndpointSlice {
        metadata: ObjectMeta {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            resource_version: rv.to_owned(),
            uid: format!("uid-eps-{ns}-{name}"),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        address_type: address_type.to_owned(),
        ports: Some(ports),
        endpoints: Some(endpoints),
        ..EndpointSlice::default()
    }
}

fn ep_on_node(ip: &str, node: &str, ready: bool, serving: bool, terminating: bool) -> Endpoint {
    Endpoint {
        addresses: Some(vec![ip.to_owned()]),
        conditions: EndpointConditions {
            ready: Some(ready),
            serving: Some(serving),
            terminating: Some(terminating),
        },
        node_name: Some(node.to_owned()),
        ..Endpoint::default()
    }
}

/// Builds a realistic 43-Service homelab-scale Kubernetes cluster corpus covering
/// every Phase-1 Service type, traffic policy, affinity, protocol, and KEP-1669 state.
fn build_43_service_homelab_corpus() -> (Vec<Service>, Vec<EndpointSlice>) {
    let mut services = Vec::with_capacity(43);
    let mut slices = Vec::with_capacity(45);

    // 1..=20: Standard ClusterIP single-backend & multi-backend services (TCP + UDP).
    for i in 1u8..=20 {
        let name = format!("app-cluster-{i:02}");
        let mut ports = vec![ServicePort {
            name: "http".to_owned(),
            protocol: "TCP".to_owned(),
            port: 80,
            target_port: IntOrString::from_int(8080),
            ..ServicePort::default()
        }];
        let mut ep_ports = vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: Some("http".to_owned()),
        }];
        if i % 4 == 0 {
            ports.push(ServicePort {
                name: "metrics-udp".to_owned(),
                protocol: "UDP".to_owned(),
                port: 9125,
                target_port: IntOrString::from_int(9125),
                ..ServicePort::default()
            });
            ep_ports.push(EndpointPort {
                name: Some("metrics-udp".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(9125),
                app_protocol: None,
            });
        }
        services.push(build_service(
            "homelab",
            &name,
            "1",
            ServiceSpec {
                type_: "ClusterIP".to_owned(),
                cluster_ip: format!("10.96.1.{i}"),
                ports,
                ..ServiceSpec::default()
            },
        ));
        let mut eps = vec![ep_on_node(
            &format!("10.244.1.{i}"),
            "node-1",
            true,
            true,
            false,
        )];
        if i % 2 == 0 {
            eps.push(ep_on_node(
                &format!("10.244.2.{i}"),
                "node-2",
                true,
                true,
                false,
            ));
        }
        slices.push(build_slice(
            "homelab",
            &format!("{name}-v4"),
            &name,
            "1",
            "IPv4",
            ep_ports,
            eps,
        ));
    }

    // 21..=26: NodePort services (half externalTrafficPolicy=Local, half Cluster).
    for i in 1u8..=6 {
        let name = format!("np-svc-{i:02}");
        let local = i % 2 == 1;
        services.push(build_service(
            "homelab",
            &name,
            "1",
            ServiceSpec {
                type_: "NodePort".to_owned(),
                cluster_ip: format!("10.96.2.{i}"),
                external_traffic_policy: if local { "Local" } else { "Cluster" }.to_owned(),
                ports: vec![ServicePort {
                    name: "web".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 80,
                    target_port: IntOrString::from_str("web-port"),
                    node_port: 30_100 + i32::from(i),
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
        ));
        let eps = if i == 5 {
            // Remote-only endpoint on Local policy => 0 external endpoints (clean drop/reject)!
            vec![ep_on_node("10.244.2.55", "node-2", true, true, false)]
        } else {
            vec![
                ep_on_node(&format!("10.244.1.{}", 30 + i), "node-1", true, true, false),
                ep_on_node(&format!("10.244.2.{}", 30 + i), "node-2", true, true, false),
            ]
        };
        slices.push(build_slice(
            "homelab",
            &format!("{name}-v4"),
            &name,
            "1",
            "IPv4",
            vec![EndpointPort {
                name: Some("web".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8081),
                app_protocol: None,
            }],
            eps,
        ));
    }

    // 27..=31: LoadBalancer services with ingress VIPs, externalIPs, and Local/Cluster policies.
    for i in 1u8..=5 {
        let name = format!("lb-svc-{i:02}");
        let mut svc = build_service(
            "ingress",
            &name,
            "1",
            ServiceSpec {
                type_: "LoadBalancer".to_owned(),
                cluster_ip: format!("10.96.3.{i}"),
                external_ips: vec![format!("203.0.113.{}", 10 + i)],
                external_traffic_policy: if i <= 2 { "Local" } else { "Cluster" }.to_owned(),
                health_check_node_port: if i <= 2 { 31_900 + i32::from(i) } else { 0 },
                ports: vec![ServicePort {
                    name: "https".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 443,
                    target_port: IntOrString::from_int(8443),
                    node_port: 30_200 + i32::from(i),
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
        );
        svc.status = ServiceStatus {
            load_balancer: LoadBalancerStatus {
                ingress: vec![LoadBalancerIngress {
                    ip: format!("198.51.100.{i}"),
                    ..LoadBalancerIngress::default()
                }],
            },
            ..ServiceStatus::default()
        };
        services.push(svc);
        slices.push(build_slice(
            "ingress",
            &format!("{name}-v4"),
            &name,
            "1",
            "IPv4",
            vec![EndpointPort {
                name: Some("https".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8443),
                app_protocol: None,
            }],
            vec![ep_on_node(
                &format!("10.244.1.{}", 50 + i),
                "node-1",
                true,
                true,
                false,
            )],
        ));
    }

    // 32..=35: SessionAffinity=ClientIP services (default 10800s and custom 900s).
    for i in 1u8..=4 {
        let name = format!("sticky-svc-{i:02}");
        services.push(build_service(
            "homelab",
            &name,
            "1",
            ServiceSpec {
                type_: "ClusterIP".to_owned(),
                cluster_ip: format!("10.96.4.{i}"),
                session_affinity: "ClientIP".to_owned(),
                session_affinity_config: (i % 2 == 0).then(|| {
                    Box::new(SessionAffinityConfig {
                        client_ip: Some(Box::new(ClientIPConfig {
                            timeout_seconds: Some(900),
                        })),
                    })
                }),
                ports: vec![ServicePort {
                    name: "app".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 8000,
                    target_port: IntOrString::from_int(8000),
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
        ));
        slices.push(build_slice(
            "homelab",
            &format!("{name}-v4"),
            &name,
            "1",
            "IPv4",
            vec![EndpointPort {
                name: Some("app".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8000),
                app_protocol: None,
            }],
            vec![
                ep_on_node(&format!("10.244.1.{}", 70 + i), "node-1", true, true, false),
                ep_on_node(&format!("10.244.2.{}", 70 + i), "node-2", true, true, false),
            ],
        ));
    }

    // 36..=37: KEP-1669 terminating fallback (0 ready, 1 terminating+serving) + 0-endpoint REJECT.
    services.push(build_service(
        "homelab",
        "terminating-fallback",
        "1",
        ServiceSpec {
            cluster_ip: "10.96.5.1".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    ));
    slices.push(build_slice(
        "homelab",
        "terminating-fallback-v4",
        "terminating-fallback",
        "1",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![
            ep_on_node("10.244.1.91", "node-1", false, true, true),
            ep_on_node("10.244.1.92", "node-1", false, false, true),
        ],
    ));

    services.push(build_service(
        "homelab",
        "zero-endpoints",
        "1",
        ServiceSpec {
            cluster_ip: "10.96.5.2".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    ));

    // 38..=39: Dual-stack IPv4+IPv6 kube-dns & internalTrafficPolicy=Local service.
    services.push(build_service(
        "kube-system",
        "kube-dns",
        "1",
        ServiceSpec {
            cluster_ip: "10.96.0.10".to_owned(),
            cluster_ips: vec!["10.96.0.10".to_owned(), "fd00:10:96::a".to_owned()],
            ports: vec![
                ServicePort {
                    name: "dns".to_owned(),
                    protocol: "UDP".to_owned(),
                    port: 53,
                    target_port: IntOrString::from_int(53),
                    ..ServicePort::default()
                },
                ServicePort {
                    name: "dns-tcp".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 53,
                    target_port: IntOrString::from_int(53),
                    ..ServicePort::default()
                },
            ],
            ..ServiceSpec::default()
        },
    ));
    slices.push(build_slice(
        "kube-system",
        "kube-dns-v4",
        "kube-dns",
        "1",
        "IPv4",
        vec![
            EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(53),
                app_protocol: None,
            },
            EndpointPort {
                name: Some("dns-tcp".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(53),
                app_protocol: None,
            },
        ],
        vec![ep_on_node("10.244.1.53", "node-1", true, true, false)],
    ));
    slices.push(build_slice(
        "kube-system",
        "kube-dns-v6",
        "kube-dns",
        "1",
        "IPv6",
        vec![
            EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(53),
                app_protocol: None,
            },
            EndpointPort {
                name: Some("dns-tcp".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(53),
                app_protocol: None,
            },
        ],
        vec![ep_on_node("fd00:10:244::53", "node-1", true, true, false)],
    ));

    services.push(build_service(
        "homelab",
        "internal-local",
        "1",
        ServiceSpec {
            cluster_ip: "10.96.5.10".to_owned(),
            internal_traffic_policy: Some("Local".to_owned()),
            ports: vec![ServicePort {
                name: "grpc".to_owned(),
                protocol: "TCP".to_owned(),
                port: 9090,
                target_port: IntOrString::from_int(9090),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    ));
    slices.push(build_slice(
        "homelab",
        "internal-local-v4",
        "internal-local",
        "1",
        "IPv4",
        vec![EndpointPort {
            name: Some("grpc".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(9090),
            app_protocol: None,
        }],
        vec![
            ep_on_node("10.244.1.100", "node-1", true, true, false),
            ep_on_node("10.244.2.100", "node-2", true, true, false),
        ],
    ));

    // 40..=41: Headless services (skipped!).
    for i in 1u8..=2 {
        services.push(build_service(
            "homelab",
            &format!("headless-db-{i}"),
            "1",
            ServiceSpec {
                cluster_ip: "None".to_owned(),
                ports: vec![ServicePort {
                    name: "pg".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 5432,
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
        ));
    }

    // 42..=43: ExternalName services (skipped!).
    for i in 1u8..=2 {
        services.push(build_service(
            "homelab",
            &format!("ext-name-{i}"),
            "1",
            ServiceSpec {
                type_: "ExternalName".to_owned(),
                external_name: format!("upstream-{i}.example.net"),
                ..ServiceSpec::default()
            },
        ));
    }

    assert_eq!(services.len(), 43);
    (services, slices)
}

#[test]
fn homelab_43_service_corpus_incremental_mutation_touches_only_one_service() {
    let cfg = ProxyConfig::for_node("node-1");
    let (services, mut slices) = build_43_service_homelab_corpus();
    assert_eq!(services.len(), 43);

    let state1 = ProxyState::from_snapshots(&cfg, &services, &slices);
    // 39 proxyable services (43 - 2 headless - 2 ExternalName); multi-port + dual-stack expand to > 43 ServicePortRules.
    assert!(state1.service_count() >= 45);
    assert!(state1.dispatch_count() >= 55);

    let backend = Arc::new(FakeNftBackend::new());
    let mut applier = ProxyNftApplier::new(Arc::clone(&backend)).expect("applier");
    let full_rep = applier.sync_full(&state1).expect("sync_full 43 services");
    assert_eq!(full_rep.kind, ApplyKind::FullSync);

    let snap1 = backend.state_snapshot();
    let tbl1 = &snap1.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    assert!(tbl1.sets[SET_SVC_DNAT_SINGLE_V4].elements.len() >= 15);
    assert!(tbl1.sets[SET_SVC_VMAP_V4].elements.len() >= 15);
    assert!(tbl1.sets[SET_NODEPORT_VMAP_V4].elements.len() >= 10);
    assert_eq!(tbl1.sets[SET_SVC_REJECT_V4].elements.len(), 1);
    assert!(tbl1.sets[SET_HAIRPIN_V4].elements.len() >= 30);

    // Mutate ONLY 1 EndpointSlice: `app-cluster-01` (single-backend ClusterIP `10.96.1.1:80`).
    let target_slice = slices
        .iter_mut()
        .find(|s| s.metadata.name == "app-cluster-01-v4")
        .expect("app-cluster-01-v4 slice");
    target_slice.endpoints = Some(vec![ep_on_node(
        "10.244.1.250",
        "node-1",
        true,
        true,
        false,
    )]);

    let state2 = ProxyState::from_snapshots(&cfg, &services, &slices);
    let delta = diff(&state1, &state2);

    // Proves ONLY that 1 service is touched, NOT the other 42 services!
    assert_eq!(delta.touched_service_count(), 1);
    assert_eq!(delta.updated_services.len(), 1);
    assert_eq!(delta.updated_services[0].id.name, "app-cluster-01");
    assert_eq!(delta.added_services.len(), 0);
    assert_eq!(delta.deleted_services.len(), 0);
    assert_eq!(delta.hairpin_v4_added, vec![Ipv4Addr::new(10, 244, 1, 250)]);
    assert_eq!(delta.hairpin_v4_removed, vec![Ipv4Addr::new(10, 244, 1, 1)]);

    let inc_rep = applier
        .apply_diff(&delta, &state2)
        .expect("incremental apply");
    assert_eq!(inc_rep.kind, ApplyKind::Incremental);
    assert!(
        inc_rep.commit.ops <= 4,
        "mutating 1 single-backend EndpointSlice across 43 services must emit <= 4 netlink ops (got {})",
        inc_rep.commit.ops
    );
    assert_eq!(inc_rep.commit.elements_added, 2); // 1 svc DNAT elem + 1 hairpin elem
    assert_eq!(inc_rep.commit.elements_removed, 2); // 1 old svc DNAT elem + 1 old hairpin elem

    // Verify the single-backend map entry was updated in-place and NO unrelated elements moved.
    let snap2 = backend.state_snapshot();
    let tbl2 = &snap2.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())];
    let svc1_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 1, 1), Protocol::Tcp, 80).to_vec();
    assert_eq!(
        tbl2.sets[SET_SVC_DNAT_SINGLE_V4].elements.get(&svc1_key),
        Some(&rk_proxy_nft::SetElemData::Value(
            encode_endpoint_v4(Ipv4Addr::new(10, 244, 1, 250), 8080).to_vec()
        ))
    );
    let last_batch = backend.last_batch().expect("last batch");
    assert!(
        !last_batch
            .transaction
            .ops
            .iter()
            .any(|op| matches!(op, NftOp::DeleteTable { .. } | NftOp::AddTable { .. })),
        "incremental sync must never flush or recreate the table"
    );
}

/// Wrapper around [`MockClient`] routing `watch` calls deterministically by
/// resource name (`"services"` vs `"endpointslices"`) so concurrent informers
/// never race on a shared FIFO watch queue.
#[derive(Clone)]
struct RoutingMockClient {
    inner: MockClient,
    watches: Arc<Mutex<BTreeMap<String, VecDeque<MockWatchStream>>>>,
}

impl RoutingMockClient {
    fn new(inner: MockClient) -> Self {
        Self {
            inner,
            watches: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn enqueue_watch_for(&self, resource: &str, stream: MockWatchStream) {
        let mut guard = self.watches.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .entry(resource.to_owned())
            .or_default()
            .push_back(stream);
    }
}

impl RkClient for RoutingMockClient {
    type Watch = MockWatchStream;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<Self::Watch, T>;

    fn preferred_format(&self) -> ContentFormat {
        self.inner.preferred_format()
    }

    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get(ctx, target, opts)
    }

    fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        self.inner.list(ctx, collection, opts)
    }

    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.create(ctx, collection, body, opts)
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.update(ctx, target, body, opts)
    }

    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.patch(ctx, target, body, opts)
    }

    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        self.inner.delete(ctx, target, opts)
    }

    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        self.inner.delete_collection(ctx, collection, opts)
    }

    fn watch(
        &self,
        _ctx: &RequestContext,
        collection: &CollectionRef,
        _opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        let stream = {
            let mut guard = self.watches.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .get_mut(&collection.gvr.resource)
                .and_then(VecDeque::pop_front)
        };
        core::future::ready(Ok(stream.unwrap_or_else(|| {
            let (_h, s) = MockWatchStream::pair();
            s
        })))
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        watch_typed_mapped(self, ctx, namespace, opts)
    }

    fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get_subresource(ctx, target, subresource, opts)
    }

    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .update_subresource(ctx, target, subresource, body, opts)
    }

    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .patch_subresource(ctx, target, subresource, body, opts)
    }

    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
    }
}

fn encode_raw<T: ResourceObject>(obj: &T, format: ContentFormat) -> RawObject {
    let body = obj.encode(format).expect("encode resource");
    RawObject::from_body(body).with_resource_version(obj.metadata().resource_version.clone())
}

#[test]
fn resource_object_codecs_roundtrip_json_and_protobuf() {
    let svc = ServiceResource(build_service(
        "default",
        "web",
        "10",
        ServiceSpec {
            cluster_ip: "10.96.0.50".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    ));
    let eps = EndpointSliceResource(build_slice(
        "default",
        "web-abc",
        "web",
        "11",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_on_node("10.244.1.5", "node-1", true, true, false)],
    ));

    for fmt in [ContentFormat::Json, ContentFormat::Protobuf] {
        let s_enc = svc.encode(fmt).expect("encode svc");
        let s_dec = ServiceResource::decode(&s_enc).expect("decode svc");
        assert_eq!(s_dec.metadata.name, "web");
        assert_eq!(s_dec.spec.cluster_ip, "10.96.0.50");

        let e_enc = eps.encode(fmt).expect("encode eps");
        let e_dec = EndpointSliceResource::decode(&e_enc).expect("decode eps");
        assert_eq!(e_dec.metadata.name, "web-abc");
        assert_eq!(e_dec.address_type, "IPv4");
    }
}

#[tokio::test]
async fn end_to_end_informer_debounce_coalescing_and_desync_recovery() {
    let mock = MockClient::with_format(ContentFormat::Protobuf);
    let svc = ServiceResource(build_service(
        "default",
        "backend",
        "1",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.7.7".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    ));
    let eps = EndpointSliceResource(build_slice(
        "default",
        "backend-eps",
        "backend",
        "2",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_on_node("10.244.1.10", "node-1", true, true, false)],
    ));
    mock.seed_object(
        &svc.object_ref().expect("svc ref"),
        encode_raw(&svc, ContentFormat::Protobuf),
    )
    .expect("seed svc");
    mock.seed_object(
        &eps.object_ref().expect("eps ref"),
        encode_raw(&eps, ContentFormat::Protobuf),
    )
    .expect("seed eps");

    let (svc_watch_tx, svc_watch_rx): (MockWatchHandle, MockWatchStream) = MockWatchStream::pair();
    let (eps_watch_tx, eps_watch_rx): (MockWatchHandle, MockWatchStream) = MockWatchStream::pair();
    let client = RoutingMockClient::new(mock);
    client.enqueue_watch_for("services", svc_watch_rx);
    client.enqueue_watch_for("endpointslices", eps_watch_rx);

    let factory = Arc::new(SharedInformerFactory::new(client));
    let backend = Arc::new(FakeNftBackend::new());
    let metrics = Arc::new(ProxyMetrics::new());

    let cfg = ProxyControllerConfig::for_node("node-1")
        .with_debounce(Duration::from_millis(40), Duration::from_millis(200));
    let controller =
        ProxyController::with_metrics(cfg, Arc::clone(&backend), Some(Arc::clone(&metrics)))
            .expect("controller");
    let handle = controller.handle();
    assert!(!handle.is_synced());

    let shutdown = ShutdownController::new();
    let factory_bg = Arc::clone(&factory);
    let stop_sig = shutdown.signal();
    let task = tokio::spawn(async move { controller.run(&factory_bg, stop_sig).await });

    assert!(
        tokio::time::timeout(Duration::from_secs(5), handle.wait_synced())
            .await
            .expect("sync timeout"),
        "controller must become synced"
    );
    assert!(handle.is_synced());
    let s0 = handle.stats();
    assert_eq!(s0.full_syncs, 1);
    assert_eq!(s0.incremental_syncs, 0);
    assert_eq!(s0.tracked_services, 1);
    assert!(s0.elements_added >= 2);
    assert!(s0.last_sync_latency_ns > 0);

    // Push a burst of 6 rapid EndpointSlice modifications inside the 40ms debounce window!
    for rev in 3u8..=8 {
        let updated = EndpointSliceResource(build_slice(
            "default",
            "backend-eps",
            "backend",
            &rev.to_string(),
            "IPv4",
            vec![EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8080),
                app_protocol: None,
            }],
            vec![ep_on_node(
                &format!("10.244.1.{}", 10 + rev),
                "node-1",
                true,
                true,
                false,
            )],
        ));
        assert!(
            eps_watch_tx.push_event(ClientWatchEvent::Modified(encode_raw(
                &updated,
                ContentFormat::Protobuf
            )))
        );
    }

    // Wait for debounced incremental flush to converge on final backend `10.244.1.18:8080`.
    let svc_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 7, 7), Protocol::Tcp, 80).to_vec();
    let want_final = rk_proxy_nft::SetElemData::Value(
        encode_endpoint_v4(Ipv4Addr::new(10, 244, 1, 18), 8080).to_vec(),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let snap = backend.state_snapshot();
        if snap
            .tables
            .get(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
            .and_then(|t| t.sets.get(SET_SVC_DNAT_SINGLE_V4))
            .and_then(|s| s.elements.get(&svc_key))
            == Some(&want_final)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for debounced EndpointSlice convergence"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let s1 = handle.stats();
    assert!(
        s1.incremental_syncs >= 1 && s1.incremental_syncs < 6,
        "burst of 6 events must coalesce via debounce (got {} incremental syncs)",
        s1.incremental_syncs
    );
    assert_eq!(s1.full_syncs, 1);

    // Simulate external table deletion (desync) + push a new Service -> automatic full-resync recovery!
    backend.simulate_external_delete_table(NFPROTO_INET, RUSTKUBE_TABLE);
    let svc2 = ServiceResource(build_service(
        "default",
        "metrics",
        "9",
        ServiceSpec {
            cluster_ip: "10.96.7.8".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 9090,
                target_port: IntOrString::from_int(9090),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    ));
    assert!(svc_watch_tx.push_event(ClientWatchEvent::Added(encode_raw(
        &svc2,
        ContentFormat::Protobuf
    ))));

    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let st = handle.stats();
        if st.desync_recoveries >= 1 && st.tracked_services == 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline2,
            "timed out waiting for desync full-resync recovery (stats={st:?})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let s2 = handle.stats();
    assert_eq!(s2.desync_recoveries, 1);
    assert_eq!(s2.full_syncs, 2);
    assert_eq!(s2.tracked_services, 2);
    assert!(
        backend
            .state_snapshot()
            .tables
            .contains_key(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
    );
    assert!(
        !metrics.sync_proxy_rules_duration_seconds.is_empty(),
        "rk-metrics ProxyMetrics must record sync rule durations"
    );

    // Graceful shutdown.
    let _ = IpAddr::V4(Ipv4Addr::LOCALHOST);
    handle.shutdown();
    drop(svc_watch_tx);
    drop(eps_watch_tx);
    let applier = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("shutdown timeout")
        .expect("join controller")
        .expect("controller clean exit");
    assert_eq!(applier.installed_dispatch_count(), 2);
}

#[tokio::test]
async fn p1_startup_in_flight_event_not_dropped_and_p1_retry_backoff_and_p2_shutdown_flush() {
    use rk_proxy_nft::{CommitStats, NftBackend, NftError, NftErrorKind, NftTransaction};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Wrapper backend that pauses the first `apply_transaction` (initial `sync_full`)
    /// so the test can deterministically push an EndpointSlice removal WHILE initial
    /// commit is in flight (P1-2).
    struct GatedBackend {
        inner: Arc<FakeNftBackend>,
        entered_first: Arc<tokio::sync::Notify>,
        release_first: Arc<(Mutex<bool>, std::sync::Condvar)>,
        first_seen: AtomicBool,
    }

    impl NftBackend for GatedBackend {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            if !self.first_seen.swap(true, Ordering::AcqRel) {
                self.entered_first.notify_one();
                let (lock, cvar) = &*self.release_first;
                let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
                while !*guard {
                    guard = cvar.wait(guard).unwrap_or_else(PoisonError::into_inner);
                }
            }
            self.inner.apply_transaction(txn)
        }

        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }

        fn list_table_objects(
            &self,
            table: &str,
        ) -> Result<rk_proxy_nft::TableInventory, NftError> {
            self.inner.list_table_objects(table)
        }

        fn probe_table_owner(
            &self,

            table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }
    }

    let mock = MockClient::with_format(ContentFormat::Protobuf);
    let svc = ServiceResource(build_service(
        "default",
        "in-flight",
        "1",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.88.1".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    ));
    let eps = EndpointSliceResource(build_slice(
        "default",
        "in-flight-eps",
        "in-flight",
        "2",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_on_node("10.244.1.88", "node-1", true, true, false)],
    ));
    mock.seed_object(
        &svc.object_ref().expect("svc ref"),
        encode_raw(&svc, ContentFormat::Protobuf),
    )
    .expect("seed svc");
    mock.seed_object(
        &eps.object_ref().expect("eps ref"),
        encode_raw(&eps, ContentFormat::Protobuf),
    )
    .expect("seed eps");

    let (svc_watch_tx, svc_watch_rx) = MockWatchStream::pair();
    let (eps_watch_tx, eps_watch_rx) = MockWatchStream::pair();
    let client = RoutingMockClient::new(mock);
    client.enqueue_watch_for("services", svc_watch_rx);
    client.enqueue_watch_for("endpointslices", eps_watch_rx);

    let factory = Arc::new(SharedInformerFactory::new(client));
    let inner_backend = Arc::new(FakeNftBackend::new());
    let entered_first = Arc::new(tokio::sync::Notify::new());
    let release_first = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let gated = Arc::new(GatedBackend {
        inner: Arc::clone(&inner_backend),
        entered_first: Arc::clone(&entered_first),
        release_first: Arc::clone(&release_first),
        first_seen: AtomicBool::new(false),
    });

    let cfg = ProxyControllerConfig::for_node("node-1")
        .with_debounce(Duration::from_millis(20), Duration::from_millis(100))
        .with_retry_backoff(Duration::from_millis(25), Duration::from_millis(200));
    let controller = ProxyController::new(cfg, gated).expect("controller");
    let handle = controller.handle();

    let shutdown = ShutdownController::new();
    let factory_bg = Arc::clone(&factory);
    let stop_sig = shutdown.signal();
    let task = tokio::spawn(async move { controller.run(&factory_bg, stop_sig).await });

    // Wait until initial `sync_full` has snapshotted the lister and entered `apply_transaction`.
    tokio::time::timeout(Duration::from_secs(3), entered_first.notified())
        .await
        .expect("entered initial sync_full");

    // Push an EndpointSlice DELETE while initial `sync_full` is STILL IN FLIGHT!
    assert!(
        eps_watch_tx.push_event(ClientWatchEvent::Deleted(encode_raw(
            &eps,
            ContentFormat::Protobuf
        )))
    );
    // Give the informer task a moment to process the watch event into the lister & subscription.
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Release initial `sync_full`!
    {
        let (lock, cvar) = &*release_first;
        let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = true;
        cvar.notify_all();
    }

    // P1-2: The in-flight EndpointSlice deletion MUST NOT be discarded -> service transitions
    // from `svc_dnat_single_v4` to `svc_reject_v4` automatically without any additional event!
    let svc_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 88, 1), Protocol::Tcp, 80).to_vec();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let snap = inner_backend.state_snapshot();
        let in_reject = snap
            .tables
            .get(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
            .and_then(|t| t.sets.get(SET_SVC_REJECT_V4))
            .is_some_and(|s| s.elements.contains_key(&svc_key));
        if in_reject {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "P1-2: EndpointSlice deleted during initial commit was lost!"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // P1-3: Inject transient pre-send Io error followed by AmbiguousCommit -> controller must
    // keep `dirty = true`, retry automatically with backoff, and recover via FullResyncFallback!
    inner_backend.inject_error(NftError::new(NftErrorKind::Io, "send", "transient io"));
    inner_backend.inject_error(NftError::new(
        NftErrorKind::AmbiguousCommit,
        "recv",
        "SO_RCVTIMEO timeout",
    ));
    let eps_back = EndpointSliceResource(build_slice(
        "default",
        "in-flight-eps",
        "in-flight",
        "3",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_on_node("10.244.1.99", "node-1", true, true, false)],
    ));
    assert!(eps_watch_tx.push_event(ClientWatchEvent::Added(encode_raw(
        &eps_back,
        ContentFormat::Protobuf
    ))));

    let want_back = rk_proxy_nft::SetElemData::Value(
        encode_endpoint_v4(Ipv4Addr::new(10, 244, 1, 99), 8080).to_vec(),
    );
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let snap = inner_backend.state_snapshot();
        let recovered = snap
            .tables
            .get(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
            .and_then(|t| {
                t.sets
                    .iter()
                    .find(|(name, _)| name.starts_with(SET_SVC_DNAT_SINGLE_V4))
                    .map(|(_, s)| s)
            })
            .and_then(|s| s.elements.get(&svc_key))
            == Some(&want_back);
        if recovered && handle.stats().desync_recoveries >= 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline2,
            "P1-3: controller failed to retry transient + ambiguous errors (stats={:?})",
            handle.stats()
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(handle.stats().sync_errors >= 2);
    assert!(handle.stats().desync_recoveries >= 1);

    handle.shutdown();
    drop(svc_watch_tx);
    drop(eps_watch_tx);
    let _ = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("shutdown timeout")
        .expect("join")
        .expect("clean exit");
}

#[tokio::test]
async fn p2_graceful_shutdown_flushes_pending_dirty_diff() {
    let mock = MockClient::with_format(ContentFormat::Protobuf);
    let svc = ServiceResource(build_service(
        "default",
        "flush-me",
        "1",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.77.1".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    ));
    let eps = EndpointSliceResource(build_slice(
        "default",
        "flush-me-eps",
        "flush-me",
        "2",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_on_node("10.244.1.1", "node-1", true, true, false)],
    ));
    mock.seed_object(
        &svc.object_ref().expect("svc ref"),
        encode_raw(&svc, ContentFormat::Protobuf),
    )
    .expect("seed svc");
    mock.seed_object(
        &eps.object_ref().expect("eps ref"),
        encode_raw(&eps, ContentFormat::Protobuf),
    )
    .expect("seed eps");

    let (svc_watch_tx, svc_watch_rx) = MockWatchStream::pair();
    let (eps_watch_tx, eps_watch_rx) = MockWatchStream::pair();
    let client = RoutingMockClient::new(mock);
    client.enqueue_watch_for("services", svc_watch_rx);
    client.enqueue_watch_for("endpointslices", eps_watch_rx);

    let factory = Arc::new(SharedInformerFactory::new(client));
    let backend = Arc::new(FakeNftBackend::new());
    // Very long debounce window (10s) so the event is guaranteed to be pending/dirty at shutdown!
    let cfg = ProxyControllerConfig::for_node("node-1")
        .with_debounce(Duration::from_secs(10), Duration::from_secs(20));
    let controller = ProxyController::new(cfg, Arc::clone(&backend)).expect("controller");
    let handle = controller.handle();

    let shutdown = ShutdownController::new();
    let factory_bg = Arc::clone(&factory);
    let stop_sig = shutdown.signal();
    let task = tokio::spawn(async move { controller.run(&factory_bg, stop_sig).await });

    assert!(
        tokio::time::timeout(Duration::from_secs(5), handle.wait_synced())
            .await
            .expect("sync timeout")
    );

    let updated = EndpointSliceResource(build_slice(
        "default",
        "flush-me-eps",
        "flush-me",
        "3",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_on_node("10.244.1.77", "node-1", true, true, false)],
    ));
    assert!(
        eps_watch_tx.push_event(ClientWatchEvent::Modified(encode_raw(
            &updated,
            ContentFormat::Protobuf
        )))
    );
    // Wait briefly for the event to mark `dirty = true`, then immediately shut down!
    tokio::time::sleep(Duration::from_millis(50)).await;
    handle.shutdown();
    drop(svc_watch_tx);
    drop(eps_watch_tx);

    let _ = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("shutdown timeout")
        .expect("join")
        .expect("clean exit");

    let svc_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 77, 1), Protocol::Tcp, 80).to_vec();
    let want = rk_proxy_nft::SetElemData::Value(
        encode_endpoint_v4(Ipv4Addr::new(10, 244, 1, 77), 8080).to_vec(),
    );
    let snap = backend.state_snapshot();
    assert_eq!(
        snap.tables[&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned())].sets[SET_SVC_DNAT_SINGLE_V4]
            .elements
            .get(&svc_key),
        Some(&want),
        "graceful shutdown must flush pending dirty diff before exiting"
    );
}

#[tokio::test]
async fn p1_health_check_node_port_loopback_tcp_200_and_503() {
    use rk_proxy::HealthCheckServerManager;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // Reserve an unused loopback port cleanly.
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind port 0");
    let hc_port = probe_listener.local_addr().expect("addr").port();
    drop(probe_listener);

    let cfg = ProxyConfig::for_node("node-1");
    let lb_svc = build_service(
        "prod",
        "edge-lb",
        "1",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.44.1".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            health_check_node_port: i32::from(hc_port),
            ports: vec![ServicePort {
                name: "https".to_owned(),
                protocol: "TCP".to_owned(),
                port: 443,
                target_port: IntOrString::from_int(8443),
                node_port: 30_443,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );

    let ready_slice = build_slice(
        "prod",
        "edge-lb-eps",
        "edge-lb",
        "1",
        "IPv4",
        vec![EndpointPort {
            name: Some("https".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8443),
            app_protocol: None,
        }],
        vec![
            ep_on_node("10.244.1.10", "node-1", true, true, false),
            // Terminating local pod MUST NOT be counted in localEndpoints!
            ep_on_node("10.244.1.11", "node-1", false, true, true),
        ],
    );

    let mut mgr = HealthCheckServerManager::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let st_ready = ProxyState::from_snapshots(&cfg, std::slice::from_ref(&lb_svc), &[ready_slice]);
    mgr.sync_from_state(&st_ready)
        .await
        .expect("start healthcheck listener");
    assert_eq!(mgr.active_ports(), vec![hc_port]);

    let http_get = |port: u16| async move {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect healthcheck");
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .expect("write req");
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.expect("read resp");
        resp
    };

    // 1 ready local pod -> 200 OK with localEndpoints: 1 (terminating pod excluded!).
    let resp_200 = http_get(hc_port).await;
    assert!(
        resp_200.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected 200 OK, got {resp_200:?}"
    );
    assert!(resp_200.contains("\"namespace\":\"prod\""));
    assert!(resp_200.contains("\"name\":\"edge-lb\""));
    assert!(resp_200.contains("\"localEndpoints\":1"));

    // Only terminating local pod left -> 503 Service Unavailable with localEndpoints: 0!
    let term_only_slice = build_slice(
        "prod",
        "edge-lb-eps",
        "edge-lb",
        "2",
        "IPv4",
        vec![EndpointPort {
            name: Some("https".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8443),
            app_protocol: None,
        }],
        vec![ep_on_node("10.244.1.11", "node-1", false, true, true)],
    );
    let st_term = ProxyState::from_snapshots(&cfg, &[lb_svc], &[term_only_slice]);
    mgr.sync_from_state(&st_term)
        .await
        .expect("update healthcheck state");

    let resp_503 = http_get(hc_port).await;
    assert!(
        resp_503.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "expected 503 when only terminating local pod exists, got {resp_503:?}"
    );
    assert!(resp_503.contains("\"localEndpoints\":0"));

    // Service removed -> listener closed cleanly!
    let st_empty = ProxyState::empty(cfg);
    mgr.sync_from_state(&st_empty)
        .await
        .expect("close healthcheck listener");
    assert!(mgr.active_ports().is_empty());
    mgr.shutdown().await;
}

#[tokio::test]
async fn r3_p1_3_controller_retries_transient_initial_sync_full_with_backoff() {
    use rk_proxy_nft::{NftError, NftErrorKind};

    let mock = MockClient::with_format(ContentFormat::Protobuf);
    let svc = ServiceResource(build_service(
        "default",
        "init-retry",
        "1",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.91.1".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    ));
    let eps = EndpointSliceResource(build_slice(
        "default",
        "init-retry-eps",
        "init-retry",
        "2",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_on_node("10.244.1.91", "node-1", true, true, false)],
    ));
    mock.seed_object(
        &svc.object_ref().expect("svc ref"),
        encode_raw(&svc, ContentFormat::Protobuf),
    )
    .expect("seed svc");
    mock.seed_object(
        &eps.object_ref().expect("eps ref"),
        encode_raw(&eps, ContentFormat::Protobuf),
    )
    .expect("seed eps");

    let (svc_watch_tx, svc_watch_rx) = MockWatchStream::pair();
    let (eps_watch_tx, eps_watch_rx) = MockWatchStream::pair();
    let client = RoutingMockClient::new(mock);
    client.enqueue_watch_for("services", svc_watch_rx);
    client.enqueue_watch_for("endpointslices", eps_watch_rx);

    let factory = Arc::new(SharedInformerFactory::new(client));
    let backend = Arc::new(FakeNftBackend::new());
    // Inject 2 transient initial sync_full failures!
    backend.inject_error(NftError::new(NftErrorKind::Io, "init-1", "transient io 1"));
    backend.inject_error(NftError::new(NftErrorKind::Io, "init-2", "transient io 2"));

    let cfg = ProxyControllerConfig::for_node("node-1")
        .with_debounce(Duration::from_millis(15), Duration::from_millis(50))
        .with_retry_backoff(Duration::from_millis(20), Duration::from_millis(80));
    let controller = ProxyController::new(cfg, Arc::clone(&backend)).expect("controller");
    let handle = controller.handle();

    let shutdown = ShutdownController::new();
    let factory_bg = Arc::clone(&factory);
    let stop_sig = shutdown.signal();
    let task = tokio::spawn(async move { controller.run(&factory_bg, stop_sig).await });

    assert!(
        tokio::time::timeout(Duration::from_secs(5), handle.wait_synced())
            .await
            .expect("initial retry sync timeout"),
        "controller must recover from transient initial sync_full failures instead of aborting"
    );
    let st = handle.stats();
    assert_eq!(st.full_syncs, 1);
    assert!(st.sync_errors >= 2);
    assert_eq!(st.tracked_services, 1);

    handle.shutdown();
    drop(svc_watch_tx);
    drop(eps_watch_tx);
    let _ = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("shutdown timeout")
        .expect("join")
        .expect("clean exit");
}

#[tokio::test]
async fn r3_p1_10_default_healthcheck_transient_bind_retry_and_multiport_distinct_endpoints() {
    use rk_proxy::collect_health_targets;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // 1. Default config enables dual-stack healthcheck server on [::]; opt-out works cleanly.
    let default_cfg = ProxyControllerConfig::default();
    assert_eq!(
        default_cfg.health_check_bind_addr,
        Some(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED))
    );
    assert_eq!(
        default_cfg
            .without_health_check_server()
            .health_check_bind_addr,
        None
    );

    // 2. Multi-port Service with 2 distinct ready local endpoints serving different ports
    //    MUST report `localEndpoints: 2` (NOT `max(1, 1) == 1`!).
    let blocker = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind blocker");
    let hc_port = blocker.local_addr().expect("addr").port();

    let lb_multi = build_service(
        "prod",
        "multi-port-lb",
        "1",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.45.1".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            health_check_node_port: i32::from(hc_port),
            ports: vec![
                ServicePort {
                    name: "http".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 80,
                    target_port: IntOrString::from_int(8080),
                    node_port: 30_451,
                    ..ServicePort::default()
                },
                ServicePort {
                    name: "metrics".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 9090,
                    target_port: IntOrString::from_int(9090),
                    node_port: 30_452,
                    ..ServicePort::default()
                },
            ],
            ..ServiceSpec::default()
        },
    );
    // Slice 1: local ready pod A serves `http` + terminating local pod C (must not be counted).
    let slice_http = build_slice(
        "prod",
        "multi-port-lb-http",
        "multi-port-lb",
        "1",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![
            ep_on_node("10.244.1.10", "node-1", true, true, false),
            ep_on_node("10.244.1.12", "node-1", false, true, true),
        ],
    );
    // Slice 2: distinct local ready pod B serves `metrics` + remote pod D (must not be counted).
    let slice_metrics = build_slice(
        "prod",
        "multi-port-lb-metrics",
        "multi-port-lb",
        "1",
        "IPv4",
        vec![EndpointPort {
            name: Some("metrics".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(9090),
            app_protocol: None,
        }],
        vec![
            ep_on_node("10.244.1.11", "node-1", true, true, false),
            ep_on_node("10.244.2.99", "node-2", true, true, false),
        ],
    );

    let model_cfg = ProxyConfig::for_node("node-1");
    let st_multi = ProxyState::from_snapshots(
        &model_cfg,
        std::slice::from_ref(&lb_multi),
        &[slice_http.clone(), slice_metrics.clone()],
    );
    let targets = collect_health_targets(&st_multi);
    assert_eq!(
        targets.get(&hc_port).map(|t| t.local_endpoints),
        Some(2),
        "2 distinct ready local endpoints across 2 ports must report localEndpoints: 2"
    );

    // 3. Transient bind failure retry inside ProxyController even on empty Service/EndpointSlice diff!
    let mock = MockClient::with_format(ContentFormat::Protobuf);
    let svc_res = ServiceResource(lb_multi);
    let eps1_res = EndpointSliceResource(slice_http);
    let eps2_res = EndpointSliceResource(slice_metrics);
    mock.seed_object(
        &svc_res.object_ref().expect("svc ref"),
        encode_raw(&svc_res, ContentFormat::Protobuf),
    )
    .expect("seed svc");
    mock.seed_object(
        &eps1_res.object_ref().expect("eps1 ref"),
        encode_raw(&eps1_res, ContentFormat::Protobuf),
    )
    .expect("seed eps1");
    mock.seed_object(
        &eps2_res.object_ref().expect("eps2 ref"),
        encode_raw(&eps2_res, ContentFormat::Protobuf),
    )
    .expect("seed eps2");

    let (svc_watch_tx, svc_watch_rx) = MockWatchStream::pair();
    let (eps_watch_tx, eps_watch_rx) = MockWatchStream::pair();
    let client = RoutingMockClient::new(mock);
    client.enqueue_watch_for("services", svc_watch_rx);
    client.enqueue_watch_for("endpointslices", eps_watch_rx);

    let factory = Arc::new(SharedInformerFactory::new(client));
    let backend = Arc::new(FakeNftBackend::new());
    let cfg = ProxyControllerConfig::for_node("node-1")
        .with_health_check_bind_addr(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .with_debounce(Duration::from_millis(15), Duration::from_millis(50))
        .with_retry_backoff(Duration::from_millis(25), Duration::from_millis(100));
    let controller = ProxyController::new(cfg, Arc::clone(&backend)).expect("controller");
    let handle = controller.handle();

    let shutdown = ShutdownController::new();
    let factory_bg = Arc::clone(&factory);
    let stop_sig = shutdown.signal();
    let task = tokio::spawn(async move { controller.run(&factory_bg, stop_sig).await });

    assert!(
        tokio::time::timeout(Duration::from_secs(5), handle.wait_synced())
            .await
            .expect("sync timeout")
    );
    // Initial bind hit EADDRINUSE because `blocker` holds `127.0.0.1:<hc_port>`.
    assert!(
        handle.stats().sync_errors >= 1,
        "occupied healthCheckNodePort must record bind failure"
    );

    // Release the occupied port WITHOUT emitting any new informer events!
    drop(blocker);

    // Controller must retry with backoff on empty diff and serve `200 OK` with `localEndpoints: 2`!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let resp = loop {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", hc_port)).await {
            if stream
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .await
                .is_ok()
            {
                let mut body = String::new();
                if stream.read_to_string(&mut body).await.is_ok() && !body.is_empty() {
                    break body;
                }
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "controller failed to retry transient healthcheck bind failure on empty diff"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "got {resp:?}");
    assert!(
        resp.contains("\"localEndpoints\":2"),
        "expected localEndpoints: 2, got {resp:?}"
    );

    handle.shutdown();
    drop(svc_watch_tx);
    drop(eps_watch_tx);
    let _ = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("shutdown timeout")
        .expect("join")
        .expect("clean exit");
}

#[tokio::test]
async fn r3_p2_6_graceful_shutdown_propagates_final_flush_error() {
    use rk_proxy::ProxyErrorKind;
    use rk_proxy_nft::{NftError, NftErrorKind};

    let mock = MockClient::with_format(ContentFormat::Protobuf);
    let svc = ServiceResource(build_service(
        "default",
        "flush-fail",
        "1",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.78.1".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    ));
    let eps = EndpointSliceResource(build_slice(
        "default",
        "flush-fail-eps",
        "flush-fail",
        "2",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_on_node("10.244.1.1", "node-1", true, true, false)],
    ));
    mock.seed_object(
        &svc.object_ref().expect("svc ref"),
        encode_raw(&svc, ContentFormat::Protobuf),
    )
    .expect("seed svc");
    mock.seed_object(
        &eps.object_ref().expect("eps ref"),
        encode_raw(&eps, ContentFormat::Protobuf),
    )
    .expect("seed eps");

    let (svc_watch_tx, svc_watch_rx) = MockWatchStream::pair();
    let (eps_watch_tx, eps_watch_rx) = MockWatchStream::pair();
    let client = RoutingMockClient::new(mock);
    client.enqueue_watch_for("services", svc_watch_rx);
    client.enqueue_watch_for("endpointslices", eps_watch_rx);

    let factory = Arc::new(SharedInformerFactory::new(client));
    let backend = Arc::new(FakeNftBackend::new());
    let cfg = ProxyControllerConfig::for_node("node-1")
        .with_debounce(Duration::from_secs(10), Duration::from_secs(20));
    let controller = ProxyController::new(cfg, Arc::clone(&backend)).expect("controller");
    let handle = controller.handle();

    let shutdown = ShutdownController::new();
    let factory_bg = Arc::clone(&factory);
    let stop_sig = shutdown.signal();
    // R3 P1-6: `run_retaining` hands the applier back even though the
    // final flush fails.
    let task =
        tokio::spawn(
            async move { Box::pin(controller.run_retaining(&factory_bg, stop_sig)).await },
        );

    assert!(
        tokio::time::timeout(Duration::from_secs(5), handle.wait_synced())
            .await
            .expect("sync timeout")
    );

    let updated = EndpointSliceResource(build_slice(
        "default",
        "flush-fail-eps",
        "flush-fail",
        "3",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_on_node("10.244.1.88", "node-1", true, true, false)],
    ));
    assert!(
        eps_watch_tx.push_event(ClientWatchEvent::Modified(encode_raw(
            &updated,
            ContentFormat::Protobuf
        )))
    );
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Inject an error for the final shutdown flush!
    backend.inject_error(NftError::new(
        NftErrorKind::Io,
        "shutdown flush",
        "final commit failed",
    ));
    handle.shutdown();
    drop(svc_watch_tx);
    drop(eps_watch_tx);

    let outcome = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("shutdown timeout")
        .expect("join");
    let err = outcome
        .result
        .expect_err("final shutdown flush error MUST propagate as Err");
    assert_eq!(err.kind(), ProxyErrorKind::Dataplane);
    let mut applier = outcome
        .applier
        .expect("R3 P1-6: failed final flush must still return the applier");
    assert!(applier.owns_programmed_table());
    let own = rk_proxy_nft::TableOwnership::acquire(applier.table_name()).expect("ownership");
    applier
        .teardown_owned(&own)
        .expect("teardown")
        .expect("owned table deleted");
    assert!(backend.state_snapshot().tables.is_empty());
}

#[tokio::test]
async fn r4_p1_3_p1_5_p1_8_udp_conntrack_failure_advances_nft_baseline_when_endpoint_returns() {
    use rk_proxy_nft::{
        CtEntry, CtTuple, FakeConntrackCleaner, NFPROTO_IPV4, NftError, NftErrorKind, SetElemData,
    };

    let mock = MockClient::with_format(ContentFormat::Protobuf);
    let udp_svc = ServiceResource(build_service(
        "default",
        "udp-race",
        "1",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.55.1".to_owned(),
            ports: vec![ServicePort {
                name: "dns".to_owned(),
                protocol: "UDP".to_owned(),
                port: 53,
                target_port: IntOrString::from_int(5353),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    ));
    let make_udp_eps = |rev: &str, ips: &[&str]| {
        EndpointSliceResource(build_slice(
            "default",
            "udp-race-eps",
            "udp-race",
            rev,
            "IPv4",
            vec![EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(5353),
                app_protocol: None,
            }],
            ips.iter()
                .map(|ip| ep_on_node(ip, "node-1", true, true, false))
                .collect(),
        ))
    };
    let eps_abc = make_udp_eps("2", &["10.244.1.10", "10.244.1.11", "10.244.1.12"]);
    mock.seed_object(
        &udp_svc.object_ref().expect("svc ref"),
        encode_raw(&udp_svc, ContentFormat::Protobuf),
    )
    .expect("seed svc");
    mock.seed_object(
        &eps_abc.object_ref().expect("eps ref"),
        encode_raw(&eps_abc, ContentFormat::Protobuf),
    )
    .expect("seed eps");

    let (svc_watch_tx, svc_watch_rx) = MockWatchStream::pair();
    let (eps_watch_tx, eps_watch_rx) = MockWatchStream::pair();
    let client = RoutingMockClient::new(mock);
    client.enqueue_watch_for("services", svc_watch_rx);
    client.enqueue_watch_for("endpointslices", eps_watch_rx);

    let factory = Arc::new(SharedInformerFactory::new(client));
    let backend = Arc::new(FakeNftBackend::new());
    let cleaner = FakeConntrackCleaner::new();

    // Long enough retry backoff (250ms) so `{A,B}` returns BEFORE the conntrack retry fires!
    let cfg = ProxyControllerConfig::for_node("node-1")
        .without_health_check_server()
        .with_debounce(Duration::from_millis(15), Duration::from_millis(40))
        .with_retry_backoff(Duration::from_millis(250), Duration::from_millis(500));
    let controller = ProxyController::new(cfg, Arc::clone(&backend))
        .expect("controller")
        .with_conntrack_cleaner(cleaner.clone());
    let handle = controller.handle();

    let shutdown = ShutdownController::new();
    let factory_bg = Arc::clone(&factory);
    let stop_sig = shutdown.signal();
    let task = tokio::spawn(async move { controller.run(&factory_bg, stop_sig).await });

    assert!(
        tokio::time::timeout(Duration::from_secs(5), handle.wait_synced())
            .await
            .expect("sync timeout")
    );

    // Live sessions through the VIP to A, B and C.
    let flow = |client: u8, backend: u8| {
        let ip = |o: [u8; 4]| IpAddr::V4(Ipv4Addr::from(o));
        let (cl, vip, be) = (
            ip([10, 244, 2, client]),
            ip([10, 96, 55, 1]),
            ip([10, 244, 1, backend]),
        );
        CtEntry {
            family: NFPROTO_IPV4,
            orig: CtTuple {
                src_ip: cl,
                dst_ip: vip,
                proto: 17,
                src_port: 4000,
                dst_port: 53,
            },
            reply: CtTuple {
                src_ip: be,
                dst_ip: cl,
                proto: 17,
                src_port: 5353,
                dst_port: 4000,
            },
            id: None,
        }
    };
    let (flow_a, flow_b, flow_c) = (flow(1, 10), flow(2, 11), flow(3, 12));
    for f in [flow_a, flow_b, flow_c] {
        cleaner.insert_entry(f);
    }

    // Step 1: `{A, B, C} -> {A}` succeeds in nftables while conntrack cleanup FAILS!
    let fail = || {
        NftError::new(
            NftErrorKind::Io,
            "ctnetlink",
            "transient ct cleanup failure",
        )
    };
    cleaner.inject_error(fail());
    cleaner.inject_reconcile_error(fail());
    cleaner.inject_revalidate_error(fail());
    let eps_a = make_udp_eps("3", &["10.244.1.10"]);
    assert!(
        eps_watch_tx.push_event(ClientWatchEvent::Modified(encode_raw(
            &eps_a,
            ContentFormat::Protobuf
        )))
    );

    let svc_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 55, 1), Protocol::Udp, 53).to_vec();
    let want_a =
        SetElemData::Value(encode_endpoint_v4(Ipv4Addr::new(10, 244, 1, 10), 5353).to_vec());
    let deadline1 = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let snap = backend.state_snapshot();
        let committed_a = snap
            .tables
            .get(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
            .and_then(|t| t.sets.get(SET_SVC_DNAT_SINGLE_V4))
            .and_then(|s| s.elements.get(&svc_key))
            == Some(&want_a);
        if committed_a && handle.stats().sync_errors >= 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline1,
            "timed out waiting for nftables commit of {{A}} + conntrack error"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Step 2: BEFORE the 250ms retry fires, `{A, B}` returns (restoring `B` while `C` stays removed)!
    // Because controller advanced its committed baseline to `{A}`, diff(`{A}`, `{A, B}`) MUST
    // re-add `B` in nftables (moving back to `svc_vmap_v4` with 2 backends) AND retry the
    // owed UDP conntrack cleanup against that latest state (deleting still-removed `C`'s
    // flow while keeping restored `B`'s).
    let eps_ab_back = make_udp_eps("4", &["10.244.1.10", "10.244.1.11"]);
    assert!(
        eps_watch_tx.push_event(ClientWatchEvent::Modified(encode_raw(
            &eps_ab_back,
            ContentFormat::Protobuf
        )))
    );

    let want_b =
        SetElemData::Value(encode_endpoint_v4(Ipv4Addr::new(10, 244, 1, 11), 5353).to_vec());
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let snap = backend.state_snapshot();
        let has_both_in_nft = snap
            .tables
            .get(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
            .is_some_and(|t| {
                t.sets
                    .get(SET_SVC_VMAP_V4)
                    .is_some_and(|v| v.elements.contains_key(&svc_key))
                    && t.sets.iter().any(|(name, s)| {
                        name.starts_with("ep_")
                            && s.elements.values().any(|v| v == &want_a)
                            && s.elements.values().any(|v| v == &want_b)
                    })
            });
        let evicted_c = !cleaner.entries().contains(&flow_c);
        if has_both_in_nft && evicted_c {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline2,
            "controller failed to re-add B against committed baseline {{A}} or drain evictions"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        cleaner.entries(),
        vec![flow_a, flow_b],
        "restored backend B's flow must NOT be deleted by the delayed cleanup"
    );

    handle.shutdown();
    drop(svc_watch_tx);
    drop(eps_watch_tx);
    let applier = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("shutdown timeout")
        .expect("join")
        .expect("clean exit");
    assert!(!applier.has_pending_udp_evictions());
}

#[tokio::test]
async fn r4_p1_3_permanent_startup_error_eperm_aborts_immediately_while_transient_ebusy_retries() {
    use rk_proxy::ProxyErrorKind;
    use rk_proxy_nft::{DEFAULT_MAX_GENID_RETRIES, ERRNO_EBUSY, ERRNO_EPERM, NftError};

    // Part A: Permanent EPERM on initial sync MUST abort `run()` immediately (no spinning,
    // and `wait_synced()` returns `false` without hanging)!
    {
        let mock = MockClient::with_format(ContentFormat::Protobuf);
        let (svc_watch_tx, svc_watch_rx) = MockWatchStream::pair();
        let (eps_watch_tx, eps_watch_rx) = MockWatchStream::pair();
        let client = RoutingMockClient::new(mock);
        client.enqueue_watch_for("services", svc_watch_rx);
        client.enqueue_watch_for("endpointslices", eps_watch_rx);

        let factory = Arc::new(SharedInformerFactory::new(client));
        let backend = Arc::new(FakeNftBackend::new());
        backend.inject_error(NftError::kernel(
            ERRNO_EPERM,
            "NETLINK_NETFILTER",
            "operation not permitted",
        ));

        // Intentionally huge 10s retry backoff: if EPERM were retried, this test would time out!
        let cfg = ProxyControllerConfig::for_node("node-1")
            .without_health_check_server()
            .with_retry_backoff(Duration::from_secs(10), Duration::from_secs(30));
        let controller = ProxyController::new(cfg, Arc::clone(&backend)).expect("controller");
        let handle = controller.handle();

        let shutdown = ShutdownController::new();
        let factory_bg = Arc::clone(&factory);
        let stop_sig = shutdown.signal();
        let task =
            tokio::spawn(
                async move { Box::pin(controller.run_retaining(&factory_bg, stop_sig)).await },
            );

        let synced = tokio::time::timeout(Duration::from_secs(2), handle.wait_synced())
            .await
            .expect("wait_synced must NOT hang on permanent startup error");
        assert!(!synced, "wait_synced must return false when startup aborts");

        let outcome = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("run() must abort immediately on EPERM")
            .expect("join");
        // R3 P1-6: the permanent-error exit hands the applier back too.
        let applier = outcome.applier.expect("applier retained on EPERM");
        assert!(!applier.owns_programmed_table(), "nothing committed");
        let err = outcome.result.expect_err("EPERM must return Err");
        assert_eq!(err.kind(), ProxyErrorKind::Dataplane);
        assert_eq!(handle.stats().sync_errors, 1);

        drop(svc_watch_tx);
        drop(eps_watch_tx);
    }

    // Part B: Transient EBUSY (exceeding backend's internal genid retries so controller sees
    // `Err(EBUSY)`) MUST still retry with backoff and succeed!
    {
        let mock = MockClient::with_format(ContentFormat::Protobuf);
        let (svc_watch_tx, svc_watch_rx) = MockWatchStream::pair();
        let (eps_watch_tx, eps_watch_rx) = MockWatchStream::pair();
        let client = RoutingMockClient::new(mock);
        client.enqueue_watch_for("services", svc_watch_rx);
        client.enqueue_watch_for("endpointslices", eps_watch_rx);

        let factory = Arc::new(SharedInformerFactory::new(client));
        let backend = Arc::new(FakeNftBackend::new());
        for _ in 0..=DEFAULT_MAX_GENID_RETRIES {
            backend.inject_error(NftError::kernel(ERRNO_EBUSY, "genid", "ruleset busy"));
        }

        let cfg = ProxyControllerConfig::for_node("node-1")
            .without_health_check_server()
            .with_retry_backoff(Duration::from_millis(20), Duration::from_millis(80));
        let controller = ProxyController::new(cfg, Arc::clone(&backend)).expect("controller");
        let handle = controller.handle();

        let shutdown = ShutdownController::new();
        let factory_bg = Arc::clone(&factory);
        let stop_sig = shutdown.signal();
        let task = tokio::spawn(async move { controller.run(&factory_bg, stop_sig).await });

        assert!(
            tokio::time::timeout(Duration::from_secs(5), handle.wait_synced())
                .await
                .expect("EBUSY retry sync timeout"),
            "transient EBUSY must retry and succeed"
        );
        assert!(handle.stats().sync_errors >= 1);

        handle.shutdown();
        drop(svc_watch_tx);
        drop(eps_watch_tx);
        let _ = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("shutdown timeout")
            .expect("join")
            .expect("clean exit");
    }
}

#[tokio::test]
async fn r4_p1_10_default_dual_stack_healthcheck_reachable_over_ipv6_and_ipv4() {
    use rk_proxy::HealthCheckServerManager;
    use std::net::Ipv6Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // Default config binds dual-stack `[::]` (reachable over both IPv6 and IPv4).
    let default_cfg = ProxyControllerConfig::default();
    assert_eq!(
        default_cfg.health_check_bind_addr,
        Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
    );

    // Reserve an unused ephemeral port on IPv6 loopback (skipping only if host kernel disables IPv6).
    let Ok(probe_v6) = TcpListener::bind("[::1]:0").await else {
        return;
    };
    let hc_port = probe_v6.local_addr().expect("v6 addr").port();
    drop(probe_v6);

    // IPv6-only LoadBalancer Service with externalTrafficPolicy: Local + healthCheckNodePort.
    let cfg = ProxyConfig::for_node("node-1");
    let lb_v6 = build_service(
        "prod",
        "ipv6-edge-lb",
        "1",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "fd00:10:96::44".to_owned(),
            external_traffic_policy: "Local".to_owned(),
            health_check_node_port: i32::from(hc_port),
            ports: vec![ServicePort {
                name: "https".to_owned(),
                protocol: "TCP".to_owned(),
                port: 443,
                target_port: IntOrString::from_int(8443),
                node_port: 30_643,
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let slice_v6 = build_slice(
        "prod",
        "ipv6-edge-lb-eps",
        "ipv6-edge-lb",
        "1",
        "IPv6",
        vec![EndpointPort {
            name: Some("https".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8443),
            app_protocol: None,
        }],
        vec![ep_on_node("fd00:10:244::10", "node-1", true, true, false)],
    );

    let mut mgr = HealthCheckServerManager::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    let state = ProxyState::from_snapshots(&cfg, &[lb_v6], &[slice_v6]);
    mgr.sync_from_state(&state)
        .await
        .expect("bind dual-stack [::] healthcheck listener");

    // 1. Connect over IPv6 `[::1]` -> 200 OK + localEndpoints: 1!
    let mut stream_v6 = TcpStream::connect((Ipv6Addr::LOCALHOST, hc_port))
        .await
        .expect("connect healthcheck over IPv6 [::1]");
    stream_v6
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n")
        .await
        .expect("write v6 req");
    let mut resp_v6 = String::new();
    stream_v6
        .read_to_string(&mut resp_v6)
        .await
        .expect("read v6 resp");
    assert!(
        resp_v6.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected 200 OK over IPv6, got {resp_v6:?}"
    );
    assert!(resp_v6.contains("\"localEndpoints\":1"));

    // 2. Connect over IPv4 `127.0.0.1` on the SAME dual-stack `[::]` listener -> 200 OK!
    let mut stream_v4 = TcpStream::connect((Ipv4Addr::LOCALHOST, hc_port))
        .await
        .expect("connect healthcheck over IPv4 127.0.0.1");
    stream_v4
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("write v4 req");
    let mut resp_v4 = String::new();
    stream_v4
        .read_to_string(&mut resp_v4)
        .await
        .expect("read v4 resp");
    assert!(
        resp_v4.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected 200 OK over IPv4 on dual-stack socket, got {resp_v4:?}"
    );
    assert!(resp_v4.contains("\"localEndpoints\":1"));

    mgr.shutdown().await;
}

#[tokio::test]
async fn r5_p1_3_getgen_einval_aborts_controller_startup_immediately() {
    use rk_proxy::ProxyErrorKind;
    use rk_proxy_nft::{
        CommitStats, ERRNO_EINVAL, NLMSG_ERROR, NftBackend, NftError, NftErrorKind, NftTransaction,
        TableInventory, parse_genid_reply,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct GetgenEinvalBackend {
        apply_calls: Arc<AtomicUsize>,
    }

    impl NftBackend for GetgenEinvalBackend {
        fn apply_transaction(&self, _txn: &NftTransaction) -> Result<CommitStats, NftError> {
            self.apply_calls.fetch_add(1, Ordering::SeqCst);
            Err(NftError::new(
                NftErrorKind::Unsupported,
                "unexpected apply_transaction",
                "GETGEN probe must abort before apply_transaction",
            ))
        }

        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            // Feed a real kernel `NLMSG_ERROR(-EINVAL)` reply through `parse_genid_reply`.
            let seq = 42u32;
            let mut reply = Vec::with_capacity(36);
            reply.extend_from_slice(&36u32.to_ne_bytes());
            reply.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
            reply.extend_from_slice(&0u16.to_ne_bytes());
            reply.extend_from_slice(&seq.to_ne_bytes());
            reply.extend_from_slice(&0u32.to_ne_bytes());
            reply.extend_from_slice(&(-ERRNO_EINVAL).to_ne_bytes());
            reply.extend_from_slice(&[0u8; 16]);
            parse_genid_reply(&reply, seq).map(|v| v.unwrap_or(0))
        }

        fn list_table_objects(&self, _table: &str) -> Result<TableInventory, NftError> {
            Ok(TableInventory::default())
        }

        fn probe_table_owner(
            &self,

            _table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            Ok(rk_proxy_nft::TableOwnerProbe::Absent)
        }
    }

    let apply_calls = Arc::new(AtomicUsize::new(0));
    let backend = GetgenEinvalBackend {
        apply_calls: Arc::clone(&apply_calls),
    };

    // Double-check the wire classifier directly produces Unsupported / permanent.
    let probe_err = backend.get_genid().expect_err("GETGEN -EINVAL must fail");
    assert_eq!(probe_err.kind(), NftErrorKind::Unsupported);
    assert!(probe_err.is_permanent());

    let mock = MockClient::with_format(ContentFormat::Protobuf);
    let (svc_watch_tx, svc_watch_rx) = MockWatchStream::pair();
    let (eps_watch_tx, eps_watch_rx) = MockWatchStream::pair();
    let client = RoutingMockClient::new(mock);
    client.enqueue_watch_for("services", svc_watch_rx);
    client.enqueue_watch_for("endpointslices", eps_watch_rx);

    let factory = Arc::new(SharedInformerFactory::new(client));
    // Huge 10s retry backoff: if EINVAL were treated as transient, this test would time out!
    let cfg = ProxyControllerConfig::for_node("node-1")
        .without_health_check_server()
        .with_retry_backoff(Duration::from_secs(10), Duration::from_secs(30));
    let controller = ProxyController::new(cfg, backend).expect("controller");
    let handle = controller.handle();

    let shutdown = ShutdownController::new();
    let factory_bg = Arc::clone(&factory);
    let stop_sig = shutdown.signal();
    let task = tokio::spawn(async move { controller.run(&factory_bg, stop_sig).await });

    let synced = tokio::time::timeout(Duration::from_secs(2), handle.wait_synced())
        .await
        .expect("wait_synced must NOT hang on GETGEN EINVAL");
    assert!(!synced, "wait_synced must return false when startup aborts");

    let run_res = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("ProxyController::run() must abort immediately on GETGEN EINVAL")
        .expect("join");
    let err = run_res.err().expect("GETGEN EINVAL must return Err");
    assert_eq!(err.kind(), ProxyErrorKind::Dataplane);
    assert_eq!(handle.stats().sync_errors, 1);
    assert_eq!(
        apply_calls.load(Ordering::SeqCst),
        0,
        "apply_transaction must never run once GETGEN probe returns EINVAL"
    );

    drop(svc_watch_tx);
    drop(eps_watch_tx);
}

#[tokio::test]
async fn r6_p1_1_controller_rebuilds_all_rules_on_empty_diff_after_cleanup_enoent_table_wipe() {
    use rk_proxy_nft::{
        CommitStats, NftBackend, NftError, NftErrorKind, NftTransaction, TableInventory,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    // Backend wrapper that fails the first post-cutover cleanup batch transiently AND
    // immediately deletes the entire `inet rustkube_proxy` table out-of-band before the
    // controller's cleanup retry fires!
    struct FailCleanupThenWipeBackend {
        inner: Arc<FakeNftBackend>,
        armed: AtomicBool,
        wiped: AtomicBool,
    }

    impl NftBackend for FailCleanupThenWipeBackend {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            let is_cleanup = txn
                .ops
                .iter()
                .any(|op| matches!(op, NftOp::DeleteChain { .. } | NftOp::DeleteSet { .. }));
            if is_cleanup && self.armed.swap(false, Ordering::SeqCst) {
                self.inner
                    .simulate_external_delete_table(NFPROTO_INET, RUSTKUBE_TABLE);
                self.wiped.store(true, Ordering::SeqCst);
                return Err(NftError::new(
                    NftErrorKind::Io,
                    "cleanup batch",
                    "simulated transient cleanup error followed by external table wipe",
                ));
            }
            self.inner.apply_transaction(txn)
        }

        /// R6 P1-1: pinned batches go through this backend's hooked
        /// `apply_transaction` (pinning itself is exercised on `FakeNftBackend`).
        fn apply_transaction_at_genid(
            &self,
            txn: &rk_proxy_nft::NftTransaction,
            _genid: u32,
        ) -> Result<rk_proxy_nft::CommitStats, NftError> {
            self.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.inner.get_genid()
        }

        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            self.inner.list_table_objects(table)
        }

        fn max_datagram_bytes(&self) -> usize {
            self.inner.max_datagram_bytes()
        }

        fn probe_table_owner(
            &self,

            table: &str,
        ) -> Result<rk_proxy_nft::TableOwnerProbe, NftError> {
            self.inner.probe_table_owner(table)
        }
    }

    let svc = build_service(
        "default",
        "wipe-ctrl",
        "1",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.88.1".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    );
    let eps = build_slice(
        "default",
        "wipe-ctrl-eps",
        "wipe-ctrl",
        "1",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        vec![ep_on_node("10.244.88.10", "node-1", true, true, false)],
    );

    let inner = Arc::new(FakeNftBackend::new());
    let wrapped = Arc::new(FailCleanupThenWipeBackend {
        inner: Arc::clone(&inner),
        armed: AtomicBool::new(true),
        wiped: AtomicBool::new(false),
    });

    let mock = MockClient::with_format(ContentFormat::Protobuf);
    let svc_res = ServiceResource(svc);
    let eps_res = EndpointSliceResource(eps);
    mock.seed_object(
        &svc_res.object_ref().expect("svc ref"),
        encode_raw(&svc_res, ContentFormat::Protobuf),
    )
    .expect("seed svc");
    mock.seed_object(
        &eps_res.object_ref().expect("eps ref"),
        encode_raw(&eps_res, ContentFormat::Protobuf),
    )
    .expect("seed eps");
    let (svc_watch_tx, svc_watch_rx): (MockWatchHandle, MockWatchStream) = MockWatchStream::pair();
    let (eps_watch_tx, eps_watch_rx): (MockWatchHandle, MockWatchStream) = MockWatchStream::pair();
    let client = RoutingMockClient::new(mock);
    client.enqueue_watch_for("services", svc_watch_rx);
    client.enqueue_watch_for("endpointslices", eps_watch_rx);

    let factory = Arc::new(SharedInformerFactory::new(client));
    let cfg = ProxyControllerConfig::for_node("node-1")
        .without_health_check_server()
        .with_debounce(Duration::from_millis(20), Duration::from_millis(50))
        .with_retry_backoff(Duration::from_millis(30), Duration::from_millis(100));
    let controller = ProxyController::new(cfg, Arc::clone(&wrapped)).expect("controller");
    let handle = controller.handle();

    // Seed an existing Gen 0 table so the controller's initial sync_full allocates Gen 1
    // and runs a dedicated post-cutover cleanup batch! R5 P1-2: the prior instance
    // carries the controller's owner marker (a same-owner predecessor) — a table
    // with any other marker would be refused.
    {
        let mut prior = ProxyNftApplier::new(Arc::clone(&inner))
            .expect("prior applier")
            .with_owner_marker(controller.applier().owner_marker().to_vec())
            .expect("adopt marker");
        prior
            .sync_full(&ProxyState::empty(ProxyConfig::for_node("node-1")))
            .expect("seed Gen 0 table");
    }

    let shutdown = ShutdownController::new();
    let factory_bg = Arc::clone(&factory);
    let stop_sig = shutdown.signal();
    let task = tokio::spawn(async move { controller.run(&factory_bg, stop_sig).await });

    assert!(
        tokio::time::timeout(Duration::from_secs(5), handle.wait_synced())
            .await
            .expect("sync timeout"),
        "controller must become synced after cutover even when initial cleanup failed"
    );
    assert!(
        wrapped.wiped.load(Ordering::SeqCst),
        "table must have been wiped right after cutover"
    );

    // Send ZERO watch events (model diff is completely empty!).
    // Wait for cleanup retry to hit ENOENT, detect missing active table via list_table_objects,
    // trigger full resync fallback, and rebuild ALL Service rules!
    let vip_key = encode_svc_key_v4(Ipv4Addr::new(10, 96, 88, 1), Protocol::Tcp, 80).to_vec();
    let want_ep = rk_proxy_nft::SetElemData::Value(
        encode_endpoint_v4(Ipv4Addr::new(10, 244, 88, 10), 8080).to_vec(),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let stats = handle.stats();
        let snap = inner.state_snapshot();
        let rule_restored = snap
            .tables
            .get(&(NFPROTO_INET, RUSTKUBE_TABLE.to_owned()))
            .is_some_and(|tbl| {
                tbl.sets.iter().any(|(name, set)| {
                    name.starts_with(SET_SVC_DNAT_SINGLE_V4)
                        && set.elements.get(&vip_key) == Some(&want_ep)
                })
            });
        if rule_restored && stats.full_syncs >= 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "ProxyController failed to rebuild wiped table on empty-diff cleanup retry (stats={stats:?})"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let final_stats = handle.stats();
    assert!(final_stats.full_syncs >= 2);
    assert!(final_stats.sync_errors >= 1);

    handle.shutdown();
    drop(svc_watch_tx);
    drop(eps_watch_tx);
    let _ = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("shutdown timeout")
        .expect("join")
        .expect("clean controller exit");
}

/// R7 P1-2: a restarted controller that adopted the persisted owner marker
/// of a crash-surviving table and is stopped while still waiting for
/// informer cache sync (no `sync_full` ever ran) hands back an applier whose
/// `teardown_owned_outcome` probes the kernel under the ownership lock and
/// deletes that survivor — never reports it "not owned" and leaks it.
#[tokio::test]
async fn r7_p1_2_adopted_marker_cancelled_before_cache_sync_still_tears_down_survivor() {
    use rk_proxy_nft::{OwnedTeardown, TableOwnerProbe, TableOwnership, TableOwnershipState};

    let table = format!("rk_r7p12_{}", std::process::id());
    let backend = Arc::new(FakeNftBackend::new());
    let mut cfg = ProxyControllerConfig::for_node("node-1").without_health_check_server();
    cfg.table_name.clone_from(&table);

    // Crashed predecessor: programmed the table, never tore it down.
    let marker = {
        let mut crashed = ProxyNftApplier::with_proxy_config(
            Arc::clone(&backend),
            table.as_str(),
            &ProxyConfig::for_node("node-1"),
        )
        .expect("crashed applier");
        crashed
            .sync_full(&ProxyState::empty(ProxyConfig::for_node("node-1")))
            .expect("program table");
        crashed.owner_marker().to_vec()
    };

    // Restart: adopt the persisted marker, then stop before cache sync
    // (the watch streams never deliver, the shutdown is already requested).
    let controller = ProxyController::new(cfg, Arc::clone(&backend))
        .expect("controller")
        .with_owner_marker(marker.clone())
        .expect("adopt persisted marker");
    let client = RoutingMockClient::new(MockClient::with_format(ContentFormat::Protobuf));
    let factory = SharedInformerFactory::new(client);
    let shutdown = ShutdownController::new();
    shutdown.shutdown();
    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        Box::pin(controller.run_retaining(&factory, shutdown.signal())),
    )
    .await
    .expect("cancelled run returns promptly");
    let mut applier = outcome.applier.expect("applier handed back");
    assert!(!applier.is_bootstrapped(), "stopped before the first sync");
    assert_eq!(
        applier.table_ownership(),
        TableOwnershipState::PendingVerification
    );

    let own = TableOwnership::acquire(&table).expect("ownership lock");
    assert!(matches!(
        applier.teardown_owned_outcome(&own).expect("teardown"),
        OwnedTeardown::Deleted(_)
    ));
    assert_eq!(
        rk_proxy_nft::NftBackend::probe_table_owner(&*backend, &table).expect("probe"),
        TableOwnerProbe::Absent,
        "crash survivor deleted"
    );
}

/// Shares an [`rk_proxy_ebpf::InMemoryBpfMaps`] between the controller's fast
/// path and the test.
#[derive(Clone)]
struct SharedBpfMaps(Arc<Mutex<rk_proxy_ebpf::InMemoryBpfMaps>>);

impl rk_proxy_ebpf::BpfMapBackend for SharedBpfMaps {
    fn update(
        &mut self,
        map: rk_proxy_ebpf::MapKind,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), rk_proxy_ebpf::EbpfError> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .update(map, key, value)
    }
    fn delete(
        &mut self,
        map: rk_proxy_ebpf::MapKind,
        key: &[u8],
    ) -> Result<bool, rk_proxy_ebpf::EbpfError> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .delete(map, key)
    }
    fn lookup(
        &self,
        map: rk_proxy_ebpf::MapKind,
        key: &[u8],
        value: &mut [u8],
    ) -> Result<bool, rk_proxy_ebpf::EbpfError> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lookup(map, key, value)
    }
    fn keys(&self, map: rk_proxy_ebpf::MapKind) -> Result<Vec<Vec<u8>>, rk_proxy_ebpf::EbpfError> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys(map)
    }
}

/// `hybrid` mode end to end: nftables is programmed as in nftables-only
/// mode, and the socket-LB maps follow every apply; a loader `EPERM` /
/// `ENOSYS` degrades to nftables-only with the proxy fully synced.
#[tokio::test]
async fn hybrid_mode_programs_socket_lb_after_nftables_and_falls_back_on_eperm() {
    use rk_proxy::ProxyMode;
    use rk_proxy_ebpf::{EbpfConfig, EbpfError, EbpfErrorKind, HybridDataplane, InMemoryBpfMaps};

    for load_errno in [None, Some(1), Some(38)] {
        let mock = MockClient::with_format(ContentFormat::Protobuf);
        let svc = ServiceResource(build_service(
            "default",
            "hybrid",
            "1",
            ServiceSpec {
                type_: "ClusterIP".to_owned(),
                cluster_ip: "10.96.92.1".to_owned(),
                ports: vec![ServicePort {
                    name: "http".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 80,
                    target_port: IntOrString::from_int(8080),
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
        ));
        let eps = EndpointSliceResource(build_slice(
            "default",
            "hybrid-eps",
            "hybrid",
            "2",
            "IPv4",
            vec![EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8080),
                app_protocol: None,
            }],
            vec![
                ep_on_node("10.244.1.92", "node-1", true, true, false),
                ep_on_node("10.244.2.92", "node-2", true, true, false),
            ],
        ));
        mock.seed_object(
            &svc.object_ref().expect("svc ref"),
            encode_raw(&svc, ContentFormat::Protobuf),
        )
        .expect("seed svc");
        mock.seed_object(
            &eps.object_ref().expect("eps ref"),
            encode_raw(&eps, ContentFormat::Protobuf),
        )
        .expect("seed eps");
        let (svc_watch_tx, svc_watch_rx) = MockWatchStream::pair();
        let (eps_watch_tx, eps_watch_rx) = MockWatchStream::pair();
        let client = RoutingMockClient::new(mock);
        client.enqueue_watch_for("services", svc_watch_rx);
        client.enqueue_watch_for("endpointslices", eps_watch_rx);
        let factory = Arc::new(SharedInformerFactory::new(client));
        let backend = Arc::new(FakeNftBackend::new());

        let maps = SharedBpfMaps(Arc::new(Mutex::new(InMemoryBpfMaps::new().with_audit())));
        let loaded = match load_errno {
            None => Ok(maps.clone()),
            Some(errno) => Err(EbpfError::new(
                EbpfErrorKind::Unsupported,
                errno,
                "BPF_MAP_CREATE rk_svc_v4",
            )),
        };
        let ebpf_cfg = EbpfConfig {
            netns_scope: rk_proxy_ebpf::NetnsScope::AllInCgroup,
            ..EbpfConfig::default()
        };
        let cfg = ProxyControllerConfig::for_node("node-1")
            .with_mode(ProxyMode::Hybrid)
            .with_debounce(Duration::from_millis(15), Duration::from_millis(50));
        let controller = ProxyController::new(cfg, Arc::clone(&backend))
            .expect("controller")
            .with_fast_path(HybridDataplane::from_load(loaded, ebpf_cfg));
        assert_eq!(
            controller
                .fast_path_status()
                .map(rk_proxy_ebpf::FastPathStatus::is_active),
            Some(load_errno.is_none())
        );
        let handle = controller.handle();
        let shutdown = ShutdownController::new();
        let factory_bg = Arc::clone(&factory);
        let stop_sig = shutdown.signal();
        let task = tokio::spawn(async move { controller.run(&factory_bg, stop_sig).await });

        assert!(
            tokio::time::timeout(Duration::from_secs(5), handle.wait_synced())
                .await
                .expect("sync timeout"),
            "hybrid mode must sync (errno {load_errno:?})"
        );
        let st = handle.stats();
        assert_eq!(
            st.full_syncs, 1,
            "nftables programmed exactly as nft-only mode"
        );
        assert_eq!(st.tracked_services, 1);
        assert!(backend.batch_count() >= 1, "nftables batch committed");
        match load_errno {
            None => {
                assert!(st.fast_path_active);
                assert!(st.fast_path_syncs >= 1);
                assert_eq!(st.fast_path_frontends, 1);
                assert_eq!(st.fast_path_fallbacks, 0);
                let maps = maps.0.lock().unwrap_or_else(PoisonError::into_inner);
                // 1 master + 2 slots, 2 backends, 1 wildcard netns entry.
                assert_eq!(maps.len(rk_proxy_ebpf::MapKind::SvcV4), 3);
                assert_eq!(maps.len(rk_proxy_ebpf::MapKind::Backend), 2);
                assert_eq!(maps.len(rk_proxy_ebpf::MapKind::Netns), 1);
                assert!(maps.violations().is_empty());
            }
            Some(_) => {
                assert!(!st.fast_path_active);
                assert_eq!(st.fast_path_syncs, 0);
                assert_eq!(st.fast_path_fallbacks, 1);
            }
        }

        handle.shutdown();
        drop(svc_watch_tx);
        drop(eps_watch_tx);
        let _ = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("shutdown timeout")
            .expect("join")
            .expect("clean exit");
    }
}

/// P1-1 regression test: when nftables commits endpoint replacement A -> B
/// and only post-commit cleanup (UDP conntrack eviction) fails carrying
/// `committed_report()`, `ModeApplier` MUST sync BPF against the committed
/// state BEFORE propagating the cleanup error so BPF never keeps serving
/// retired endpoint A while cleanup retries.
#[tokio::test]
async fn p1_1_post_commit_cleanup_error_still_syncs_bpf_before_propagating() {
    use rk_proxy::ProxyMode;
    use rk_proxy_ebpf::{
        BackendVal, BpfPod, EbpfConfig, HybridDataplane, InMemoryBpfMaps, MapKind, NetnsScope,
    };
    use rk_proxy_nft::{
        ConntrackCleaner, NftError, NftErrorKind, UdpConntrackEviction, UdpRevalidation,
        UdpSourceClassifier, UdpStaleFilter,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Fails every scoped cleanup after the initial sync's revalidation.
    struct AlwaysFailCleaner(Arc<AtomicUsize>, usize);
    impl ConntrackCleaner for AlwaysFailCleaner {
        fn evict_udp_endpoints(
            &mut self,
            _removed: &[UdpConntrackEviction],
            _classifier: &UdpSourceClassifier,
        ) -> Result<usize, NftError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(NftError::new(
                NftErrorKind::Io,
                "conntrack",
                "injected persistent post-commit cleanup failure",
            ))
        }

        fn reconcile_udp(&mut self, _filter: &UdpStaleFilter) -> Result<usize, NftError> {
            // The UDP reconcile succeeds; only the scoped evictions fail.
            Ok(0)
        }

        fn revalidate_udp(&mut self, _scope: &UdpRevalidation) -> Result<usize, NftError> {
            self.1 += 1;
            if self.1 == 1 {
                return Ok(0);
            }
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(NftError::new(
                NftErrorKind::Io,
                "conntrack",
                "injected persistent post-commit cleanup failure",
            ))
        }
    }

    let mock = MockClient::with_format(ContentFormat::Protobuf);
    let svc = ServiceResource(build_service(
        "default",
        "cleanup-race",
        "1",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.93.1".to_owned(),
            ports: vec![
                ServicePort {
                    name: "http".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 80,
                    target_port: IntOrString::from_int(8080),
                    ..ServicePort::default()
                },
                ServicePort {
                    name: "dns".to_owned(),
                    protocol: "UDP".to_owned(),
                    port: 53,
                    target_port: IntOrString::from_int(5353),
                    ..ServicePort::default()
                },
            ],
            ..ServiceSpec::default()
        },
    ));
    let ports = || {
        vec![
            EndpointPort {
                name: Some("http".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8080),
                app_protocol: None,
            },
            EndpointPort {
                name: Some("dns".to_owned()),
                protocol: Some("UDP".to_owned()),
                port: Some(5353),
                app_protocol: None,
            },
        ]
    };
    let eps_a = EndpointSliceResource(build_slice(
        "default",
        "cleanup-race-eps",
        "cleanup-race",
        "2",
        "IPv4",
        ports(),
        vec![ep_on_node("10.244.1.10", "node-1", true, true, false)],
    ));
    mock.seed_object(
        &svc.object_ref().expect("svc ref"),
        encode_raw(&svc, ContentFormat::Protobuf),
    )
    .expect("seed svc");
    mock.seed_object(
        &eps_a.object_ref().expect("eps ref"),
        encode_raw(&eps_a, ContentFormat::Protobuf),
    )
    .expect("seed eps A");

    let (svc_watch_tx, svc_watch_rx) = MockWatchStream::pair();
    let (eps_watch_tx, eps_watch_rx) = MockWatchStream::pair();
    let client = RoutingMockClient::new(mock);
    client.enqueue_watch_for("services", svc_watch_rx);
    client.enqueue_watch_for("endpointslices", eps_watch_rx);
    let factory = Arc::new(SharedInformerFactory::new(client));
    let backend = Arc::new(FakeNftBackend::new());

    let maps = SharedBpfMaps(Arc::new(Mutex::new(InMemoryBpfMaps::new().with_audit())));
    let cleaner_calls = Arc::new(AtomicUsize::new(0));
    let ebpf_cfg = EbpfConfig {
        netns_scope: NetnsScope::AllInCgroup,
        ..EbpfConfig::default()
    };
    let cfg = ProxyControllerConfig::for_node("node-1")
        .with_mode(ProxyMode::Hybrid)
        .with_debounce(Duration::from_millis(15), Duration::from_millis(40))
        .with_retry_backoff(Duration::from_millis(25), Duration::from_millis(100));
    let controller = ProxyController::new(cfg, Arc::clone(&backend))
        .expect("controller")
        .with_conntrack_cleaner(AlwaysFailCleaner(Arc::clone(&cleaner_calls), 0))
        .with_fast_path(HybridDataplane::from_load(Ok(maps.clone()), ebpf_cfg));
    let handle = controller.handle();

    let shutdown = ShutdownController::new();
    let factory_bg = Arc::clone(&factory);
    let stop_sig = shutdown.signal();
    let task = tokio::spawn(async move { controller.run(&factory_bg, stop_sig).await });

    assert!(
        tokio::time::timeout(Duration::from_secs(5), handle.wait_synced())
            .await
            .expect("initial sync timeout")
    );
    let backend_ips = || -> Vec<IpAddr> {
        let g = maps.0.lock().unwrap_or_else(PoisonError::into_inner);
        g.entries(MapKind::Backend)
            .into_iter()
            .filter_map(|(_, v)| BackendVal::decode(&v).map(|b| b.ip()))
            .collect()
    };
    assert_eq!(
        backend_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 244, 1, 10))]
    );

    // Replace endpoint A (10.244.1.10) with endpoint B (10.244.1.20).
    // nftables commits B, then `AlwaysFailCleaner` fails post-commit UDP cleanup
    // with an error carrying `committed_report()`.
    let eps_b = EndpointSliceResource(build_slice(
        "default",
        "cleanup-race-eps",
        "cleanup-race",
        "3",
        "IPv4",
        ports(),
        vec![ep_on_node("10.244.1.20", "node-1", true, true, false)],
    ));
    assert!(
        eps_watch_tx.push_event(ClientWatchEvent::Modified(encode_raw(
            &eps_b,
            ContentFormat::Protobuf
        )))
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if cleaner_calls.load(Ordering::SeqCst) >= 1 && handle.stats().sync_errors >= 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for post-commit cleanup error"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Even while post-commit cleanup is STILL failing for retry, BPF MUST already
    // serve ONLY endpoint B and never retired endpoint A!
    assert_eq!(
        backend_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 244, 1, 20))],
        "BPF must sync to committed endpoint B before propagating post-commit cleanup error"
    );
    assert!(
        maps.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .violations()
            .is_empty()
    );

    handle.shutdown();
    drop(svc_watch_tx);
    drop(eps_watch_tx);
    drop(
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("shutdown timeout")
            .expect("join"),
    );
}

#[test]
fn proxy_mode_parses_flag_values() {
    use rk_proxy::ProxyMode;
    assert_eq!(ProxyMode::parse("nftables"), Some(ProxyMode::Nftables));
    assert_eq!(ProxyMode::parse("hybrid"), Some(ProxyMode::Hybrid));
    assert_eq!(ProxyMode::parse("iptables"), None);
    assert_eq!(ProxyMode::default(), ProxyMode::Nftables);
    assert_eq!(ProxyMode::Hybrid.to_string(), "hybrid");
    assert_eq!(
        ProxyControllerConfig::for_node("n").mode,
        ProxyMode::Nftables,
        "nftables-only stays the default"
    );
}

// ---------------------------------------------------------------------------
// Reconcile-path allocation probes.
// ---------------------------------------------------------------------------

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

/// Counts allocations (including `realloc` growth) made by the measuring
/// thread only, so libtest's other threads and the Tokio workers of
/// concurrently running async tests never pollute a probe.
struct CountingAlloc;

#[inline]
fn record_alloc() {
    if COUNTING.try_with(Cell::get).unwrap_or(false) {
        if let Ok(()) = ALLOCS.try_with(|c| c.set(c.get().saturating_add(1))) {}
    }
}

// SAFETY: every method forwards unchanged to `System`, which upholds the
// `GlobalAlloc` contract; the only extra work is a per-thread counter update.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record_alloc();
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: same `ptr`/`layout` contract as the caller's.
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        record_alloc();
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        record_alloc();
        // SAFETY: same `ptr`/`layout`/`new_size` contract as the caller's.
        unsafe { System.realloc(p, l, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

/// Runs `f` with this thread's allocation counter armed and returns the
/// number of allocations it made plus its output (dropped by the caller,
/// outside the measured window).
fn count_allocs<R>(f: impl FnOnce() -> R) -> (usize, R) {
    ALLOCS.with(|c| c.set(0));
    COUNTING.with(|on| on.set(true));
    let out = f();
    COUNTING.with(|on| on.set(false));
    (ALLOCS.with(Cell::get), out)
}

/// The 43-Service corpus as the informer cache holds it: one `Arc` per object
/// (what `Lister::list_all` hands back).
fn informer_cache_corpus() -> (
    ProxyConfig,
    Vec<Arc<ServiceResource>>,
    Vec<Arc<EndpointSliceResource>>,
) {
    let (services, slices) = build_43_service_homelab_corpus();
    let svc_cache = services
        .into_iter()
        .map(|svc| Arc::new(ServiceResource::from(svc)))
        .collect();
    let eps_cache = slices
        .into_iter()
        .map(|eps| Arc::new(EndpointSliceResource::from(eps)))
        .collect();
    (ProxyConfig::for_node("node-1"), svc_cache, eps_cache)
}

/// Per-reconcile target compilation exactly as `compile_from_listers` did it
/// at 87613e85: `list_all()` (one `Vec<Arc<_>>` each) followed by a deep clone
/// of every cached Service and EndpointSlice before compiling.
#[test]
fn probe_reconcile_lister_compile_allocations() {
    let (cfg, svc_cache, eps_cache) = informer_cache_corpus();
    let (n, state) = count_allocs(|| {
        let listed_svcs = svc_cache.clone();
        let listed_eps = eps_cache.clone();
        let svcs: Vec<Service> = listed_svcs.into_iter().map(|arc| arc.0.clone()).collect();
        let slices: Vec<EndpointSlice> = listed_eps.into_iter().map(|arc| arc.0.clone()).collect();
        ProxyState::from_snapshots(&cfg, &svcs, &slices)
    });
    assert!(state.service_count() >= 45);
    // RC16FC-07-R3-2: +2 per UDP rule (7 here) for its serving set.
    const LISTER_COMPILE_ALLOCS_BUDGET: usize = 2_143;
    assert!(
        n <= LISTER_COMPILE_ALLOCS_BUDGET,
        "LISTER_COMPILE_ALLOCS measured {n}"
    );
}

/// Per-reconcile target compilation as `compile_from_listers` does it now:
/// `list_all()` then `from_snapshot_refs` over the cached `Arc`s, with no deep
/// clone; the result must equal `from_snapshots` over owned copies.
#[test]
fn probe_reconcile_lister_refs_compile_allocations() {
    let (cfg, svc_cache, eps_cache) = informer_cache_corpus();
    let (n, state) = count_allocs(|| {
        let listed_svcs = svc_cache.clone();
        let listed_eps = eps_cache.clone();
        ProxyState::from_snapshot_refs(
            &cfg,
            listed_svcs.iter().map(|svc| &svc.0),
            listed_eps.iter().map(|eps| &eps.0),
        )
    });
    let (services, slices) = build_43_service_homelab_corpus();
    assert_eq!(state, ProxyState::from_snapshots(&cfg, &services, &slices));
    // RC16FC-07-R3-2: +2 per UDP rule (7 here) for its serving set.
    const LISTER_REFS_COMPILE_ALLOCS_BUDGET: usize = 1_023;
    assert!(
        n <= LISTER_REFS_COMPILE_ALLOCS_BUDGET,
        "LISTER_REFS_COMPILE_ALLOCS measured {n}"
    );
}

/// `ProxyState::from_snapshots` alone over owned snapshots (model compile cost).
#[test]
fn probe_model_compile_allocations() {
    let cfg = ProxyConfig::for_node("node-1");
    let (services, slices) = build_43_service_homelab_corpus();
    let (n, state) = count_allocs(|| ProxyState::from_snapshots(&cfg, &services, &slices));
    assert!(state.service_count() >= 45);
    // RC16FC-07-R3-2: +2 per UDP rule (7 here) for its serving set.
    const MODEL_COMPILE_ALLOCS_BUDGET: usize = 1_021;
    assert!(
        n <= MODEL_COMPILE_ALLOCS_BUDGET,
        "MODEL_COMPILE_ALLOCS measured {n}"
    );
}

/// The full `ProxyState` deep clone `reconcile_once` made at 87613e85 to hand
/// the target to the blocking apply task (`initial_sync` did the same for
/// `sync_full`).
#[test]
fn probe_reconcile_target_clone_allocations() {
    let cfg = ProxyConfig::for_node("node-1");
    let (services, slices) = build_43_service_homelab_corpus();
    let state = ProxyState::from_snapshots(&cfg, &services, &slices);
    let (n, cloned) = count_allocs(|| state.clone());
    assert_eq!(cloned, state);
    // RC16FC-07-R3-2: +1 per UDP rule (7 here) for its serving set.
    const TARGET_CLONE_ALLOCS_BUDGET: usize = 735;
    assert!(
        n <= TARGET_CLONE_ALLOCS_BUDGET,
        "TARGET_CLONE_ALLOCS measured {n}"
    );
}

/// `diff` for a one-endpoint EndpointSlice change in the 43-Service corpus.
#[test]
fn probe_model_diff_allocations() {
    let cfg = ProxyConfig::for_node("node-1");
    let (services, mut slices) = build_43_service_homelab_corpus();
    let old = ProxyState::from_snapshots(&cfg, &services, &slices);
    let target_slice = slices
        .iter_mut()
        .find(|s| s.metadata.name == "app-cluster-01-v4")
        .expect("app-cluster-01-v4 slice");
    target_slice.endpoints = Some(vec![ep_on_node(
        "10.244.1.250",
        "node-1",
        true,
        true,
        false,
    )]);
    let new = ProxyState::from_snapshots(&cfg, &services, &slices);
    let (n, delta) = count_allocs(|| diff(&old, &new));
    assert_eq!(delta.touched_service_count(), 1);
    const DIFF_ALLOCS_BUDGET: usize = 26;
    assert!(n <= DIFF_ALLOCS_BUDGET, "DIFF_ALLOCS measured {n}");
}

// ---------------------------------------------------------------------------
// Golden digest over compiled rules, diffs and the nftables ops they produce.
// ---------------------------------------------------------------------------

/// Number of fixture steps in [`golden_rules_and_nft_ops_digest`].
const GOLDEN_STEPS: usize = 6;

/// FNV-1a 64 over `bytes`, continuing from `h`.
fn fnv1a64(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// `ep` with KEP-2433 `hints.forZones` (and `zone`) set to `zones`.
fn zoned(mut ep: Endpoint, zones: &[&str]) -> Endpoint {
    use rk_api_discovery::{EndpointHints, ForZone};
    ep.zone = zones.first().copied().map(str::to_owned);
    ep.hints = Some(Box::new(EndpointHints {
        for_zones: zones
            .iter()
            .map(|&zone| ForZone {
                name: zone.to_owned(),
            })
            .collect(),
        ..EndpointHints::default()
    }));
    ep
}

fn fixture_slice<'a>(slices: &'a mut [EndpointSlice], name: &str) -> &'a mut EndpointSlice {
    slices
        .iter_mut()
        .find(|s| s.metadata.name == name)
        .expect("fixture EndpointSlice")
}

fn fixture_service<'a>(services: &'a mut [Service], name: &str) -> &'a mut Service {
    services
        .iter_mut()
        .find(|s| s.metadata.name == name)
        .expect("fixture Service")
}

/// `topo-web` endpoints: all zone-hinted (2 for `zone-a`) until step 1 moves
/// one to `zone-b`; step 3 adds an unhinted endpoint (KEP-2433 safeguard:
/// topology routing switches off).
fn topo_web_endpoints(step: usize) -> Vec<Endpoint> {
    let third_zone = if step >= 1 { "zone-b" } else { "zone-a" };
    let mut eps = vec![
        zoned(
            ep_on_node("10.244.6.1", "node-1", true, true, false),
            &["zone-a"],
        ),
        zoned(
            ep_on_node("10.244.6.2", "node-2", true, true, false),
            &["zone-b"],
        ),
        zoned(
            ep_on_node("10.244.6.3", "node-3", true, true, false),
            &[third_zone],
        ),
    ];
    if step >= 3 {
        eps.push(ep_on_node("10.244.6.4", "node-4", true, true, false));
    }
    eps
}

/// `dual-lb` IPv4 endpoints: local ready + local terminating + remote ready +
/// remote non-serving; step 1 drops the remote ready one (UDP conntrack
/// eviction), step 4 turns the local ready one terminating (KEP-1669 fallback).
fn dual_lb_v4_endpoints(step: usize) -> Vec<Endpoint> {
    let mut eps = vec![
        ep_on_node("10.244.7.1", "node-1", step < 4, true, step >= 4),
        ep_on_node("10.244.7.2", "node-1", false, true, true),
    ];
    if step < 1 {
        eps.push(ep_on_node("10.244.7.3", "node-2", true, true, false));
    }
    eps.push(ep_on_node("10.244.7.4", "node-2", false, false, true));
    eps
}

fn dual_lb_ports(https_app_protocol: &str) -> Vec<EndpointPort> {
    vec![
        EndpointPort {
            name: Some("https".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8443),
            app_protocol: Some(https_app_protocol.to_owned()),
        },
        EndpointPort {
            name: Some("quic".to_owned()),
            protocol: Some("UDP".to_owned()),
            port: Some(8444),
            app_protocol: None,
        },
    ]
}

fn client_ip_affinity(timeout_seconds: i32) -> Option<Box<SessionAffinityConfig>> {
    Some(Box::new(SessionAffinityConfig {
        client_ip: Some(Box::new(ClientIPConfig {
            timeout_seconds: Some(timeout_seconds),
        })),
    }))
}

/// Golden-only fixtures on top of the homelab corpus: KEP-2433 topology hints,
/// a dual-stack `LoadBalancer` (`externalTrafficPolicy: Local`, health check,
/// ClientIP affinity, source ranges, externalIPs, an `ipMode: Proxy` ingress,
/// two IPv4 slices with differing `appProtocol`, local terminating endpoints)
/// and an SCTP service with a non-serving endpoint.
fn golden_extra_fixtures(services: &mut Vec<Service>, slices: &mut Vec<EndpointSlice>) {
    services.push(build_service(
        "golden",
        "topo-web",
        "1",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.6.1".to_owned(),
            ports: vec![ServicePort {
                name: "http".to_owned(),
                protocol: "TCP".to_owned(),
                port: 80,
                target_port: IntOrString::from_int(8080),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    ));
    slices.push(build_slice(
        "golden",
        "topo-web-v4",
        "topo-web",
        "1",
        "IPv4",
        vec![EndpointPort {
            name: Some("http".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(8080),
            app_protocol: None,
        }],
        topo_web_endpoints(0),
    ));

    let mut dual_lb = build_service(
        "golden",
        "dual-lb",
        "1",
        ServiceSpec {
            type_: "LoadBalancer".to_owned(),
            cluster_ip: "10.96.6.2".to_owned(),
            cluster_ips: vec!["10.96.6.2".to_owned(), "fd00:10:96::62".to_owned()],
            external_ips: vec!["203.0.113.60".to_owned(), "2001:db8::60".to_owned()],
            external_traffic_policy: "Local".to_owned(),
            health_check_node_port: 32_100,
            session_affinity: "ClientIP".to_owned(),
            session_affinity_config: client_ip_affinity(1200),
            load_balancer_source_ranges: vec![
                "192.0.2.0/24".to_owned(),
                "2001:db8::/32".to_owned(),
                "10.0.0.0/8".to_owned(),
            ],
            ports: vec![
                ServicePort {
                    name: "https".to_owned(),
                    protocol: "TCP".to_owned(),
                    port: 443,
                    target_port: IntOrString::from_int(8443),
                    node_port: 30_443,
                    ..ServicePort::default()
                },
                ServicePort {
                    name: "quic".to_owned(),
                    protocol: "UDP".to_owned(),
                    port: 443,
                    target_port: IntOrString::from_int(8444),
                    node_port: 30_444,
                    ..ServicePort::default()
                },
            ],
            ..ServiceSpec::default()
        },
    );
    dual_lb.status = ServiceStatus {
        load_balancer: LoadBalancerStatus {
            ingress: vec![
                LoadBalancerIngress {
                    ip: "198.51.100.60".to_owned(),
                    ..LoadBalancerIngress::default()
                },
                LoadBalancerIngress {
                    ip: "2001:db8:1::60".to_owned(),
                    ..LoadBalancerIngress::default()
                },
                LoadBalancerIngress {
                    ip: "198.51.100.61".to_owned(),
                    ip_mode: Some("Proxy".to_owned()),
                    ..LoadBalancerIngress::default()
                },
            ],
        },
        ..ServiceStatus::default()
    };
    services.push(dual_lb);
    slices.push(build_slice(
        "golden",
        "dual-lb-v4",
        "dual-lb",
        "1",
        "IPv4",
        dual_lb_ports("h2"),
        dual_lb_v4_endpoints(0),
    ));
    slices.push(build_slice(
        "golden",
        "dual-lb-v4-b",
        "dual-lb",
        "1",
        "IPv4",
        dual_lb_ports("grpc"),
        vec![ep_on_node("10.244.7.5", "node-3", true, true, false)],
    ));
    slices.push(build_slice(
        "golden",
        "dual-lb-v6",
        "dual-lb",
        "1",
        "IPv6",
        dual_lb_ports("h2"),
        vec![
            ep_on_node("fd00:10:244::71", "node-1", true, true, false),
            ep_on_node("fd00:10:244::73", "node-2", true, true, false),
        ],
    ));

    services.push(build_service(
        "golden",
        "sctp-sig",
        "1",
        ServiceSpec {
            type_: "ClusterIP".to_owned(),
            cluster_ip: "10.96.6.3".to_owned(),
            ports: vec![ServicePort {
                name: "diameter".to_owned(),
                protocol: "SCTP".to_owned(),
                port: 3868,
                target_port: IntOrString::from_str("diameter"),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
    ));
    slices.push(build_slice(
        "golden",
        "sctp-sig-v4",
        "sctp-sig",
        "1",
        "IPv4",
        vec![EndpointPort {
            name: Some("diameter".to_owned()),
            protocol: Some("SCTP".to_owned()),
            port: Some(3868),
            app_protocol: None,
        }],
        vec![
            ep_on_node("10.244.8.1", "node-1", true, true, false),
            ep_on_node("10.244.8.2", "node-2", false, false, false),
        ],
    ));
}

/// Applies the fixture mutation for `step` (step 0 is the initial snapshot).
fn golden_mutate(step: usize, services: &mut Vec<Service>, slices: &mut Vec<EndpointSlice>) {
    match step {
        1 => {
            fixture_slice(slices, "topo-web-v4").endpoints = Some(topo_web_endpoints(step));
            fixture_slice(slices, "dual-lb-v4").endpoints = Some(dual_lb_v4_endpoints(step));
        }
        2 => {
            let svc = fixture_service(services, "dual-lb");
            svc.spec.session_affinity_config = client_ip_affinity(60);
            svc.spec.ports[0].node_port = 30_445;
            svc.status.load_balancer.ingress.push(LoadBalancerIngress {
                ip: "198.51.100.62".to_owned(),
                ..LoadBalancerIngress::default()
            });
            fixture_slice(slices, "app-cluster-04-v4").endpoints = Some(vec![ep_on_node(
                "10.244.1.204",
                "node-1",
                true,
                true,
                false,
            )]);
        }
        3 => {
            services.retain(|s| s.metadata.name != "terminating-fallback");
            slices.retain(|s| {
                s.metadata
                    .labels
                    .as_ref()
                    .and_then(|l| l.get(LABEL_SERVICE_NAME))
                    .map(String::as_str)
                    != Some("terminating-fallback")
            });
            services.push(build_service(
                "golden",
                "late-np",
                "1",
                ServiceSpec {
                    type_: "NodePort".to_owned(),
                    cluster_ip: "10.96.6.4".to_owned(),
                    ports: vec![ServicePort {
                        name: "web".to_owned(),
                        protocol: "TCP".to_owned(),
                        port: 8080,
                        target_port: IntOrString::from_int(8080),
                        node_port: 30_999,
                        ..ServicePort::default()
                    }],
                    ..ServiceSpec::default()
                },
            ));
            slices.push(build_slice(
                "golden",
                "late-np-v4",
                "late-np",
                "1",
                "IPv4",
                vec![EndpointPort {
                    name: Some("web".to_owned()),
                    protocol: Some("TCP".to_owned()),
                    port: Some(8080),
                    app_protocol: None,
                }],
                vec![ep_on_node("10.244.9.1", "node-2", true, true, false)],
            ));
            fixture_slice(slices, "topo-web-v4").endpoints = Some(topo_web_endpoints(step));
        }
        4 => {
            fixture_slice(slices, "dual-lb-v4").endpoints = Some(dual_lb_v4_endpoints(step));
            fixture_service(services, "np-svc-01")
                .spec
                .external_traffic_policy = "Cluster".to_owned();
            fixture_slice(slices, "kube-dns-v6")
                .endpoints
                .get_or_insert_with(Vec::new)
                .push(ep_on_node("fd00:10:244::54", "node-2", true, true, false));
        }
        5 => {
            services.clear();
            slices.clear();
        }
        _ => {}
    }
}

/// Byte-identity guard for the compiled model and the nftables ops handed to
/// `rk-proxy-nft`: FNV-1a 64 over, per fixture step, the compiled
/// `ProxyState`, the `ProxyDiff` against the previous step, the apply outcome
/// and applier flags, the ops of every newly committed batch, and the UDP
/// conntrack evictions. Covers ClusterIP, NodePort, LoadBalancer (dual-stack,
/// source ranges, `ipMode: Proxy`, health check), externalIPs, session
/// affinity, KEP-2433 topology hints, KEP-1669 terminating endpoints, SCTP,
/// service deletion/addition and a final full teardown. Route and NodePort
/// address discovery are stubbed and conntrack is faked: no real netlink.
#[test]
#[ignore = "golden pending pin"]
fn golden_rules_and_nft_ops_digest() {
    use rk_proxy_nft::{FakeConntrackCleaner, NftError, OWNER_MARKER_PREFIX};

    let mut cfg = ProxyConfig::for_node("node-1");
    cfg.node_zone = Some("zone-a".to_owned());
    let (mut services, mut slices) = build_43_service_homelab_corpus();
    golden_extra_fixtures(&mut services, &mut slices);

    let backend = Arc::new(FakeNftBackend::new());
    let cleaner = FakeConntrackCleaner::new();
    let mut applier =
        ProxyNftApplier::with_proxy_config(Arc::clone(&backend), RUSTKUBE_TABLE, &cfg)
            .expect("applier")
            .with_owner_marker(format!("{OWNER_MARKER_PREFIX}golden").into_bytes())
            .expect("owner marker")
            .with_conntrack_cleaner(cleaner.clone())
            .with_node_port_addr_discoverer(|_| Ok(Vec::new()))
            .with_local_route_discoverer(|| Ok(Vec::new()));

    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut prev = ProxyState::empty(cfg.clone());
    let mut seen_batches = 0usize;
    for step in 0..GOLDEN_STEPS {
        golden_mutate(step, &mut services, &mut slices);
        let next = ProxyState::from_snapshots(&cfg, &services, &slices);
        let delta = diff(&prev, &next);
        let res = if step == 0 {
            applier.sync_full(&next)
        } else {
            applier.apply_diff(&delta, &next)
        };
        h = fnv1a64(h, format!("step {step}\n{next:?}\n{delta:?}\n").as_bytes());
        h = fnv1a64(
            h,
            format!(
                "{:?} {} {} {}\n",
                res.as_ref().map_err(NftError::kind),
                applier.needs_full_resync(),
                applier.has_pending_cleanup(),
                applier.has_pending_udp_evictions()
            )
            .as_bytes(),
        );
        let history = backend.history();
        for batch in history.iter().skip(seen_batches) {
            h = fnv1a64(h, format!("{:?}\n", batch.transaction.ops).as_bytes());
        }
        seen_batches = history.len();
        h = fnv1a64(h, format!("{:?}\n", cleaner.evicted()).as_bytes());
        prev = next;
    }
    assert!(
        seen_batches >= 2,
        "the fixture sequence must commit incremental batches (got {seen_batches})"
    );
    const GOLDEN: u64 = 0; // owner pins from 87613e85
    assert_eq!(h, GOLDEN, "proxy rules + nft ops golden digest = {h:#018x}");
}

mod netpol_controller {
    //! The NetworkPolicy controller end to end over mock informers and the
    //! in-memory `nf_tables` fake.

    use super::*;
    use rk_api_core::{Namespace, Node, Pod, PodIP};
    use rk_api_networking::NetworkPolicy;
    use rk_proxy::rk_netpol_nft::{MAP_INGRESS, NETPOL_OWNER_PREFIX, NETPOL_TABLE, SET_KNOWN};
    use rk_proxy::{
        NamespaceResource, NetpolController, NetpolControllerConfig, NetworkPolicyResource,
        NodeResource, PodResource,
    };
    use rk_proxy_nft::{NftBackend, NftTransaction};

    fn meta(ns: &str, name: &str, labels: &[(&str, &str)]) -> ObjectMeta {
        ObjectMeta {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            resource_version: "1".to_owned(),
            uid: format!("uid-{ns}-{name}"),
            labels: Some(
                labels
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            ),
            ..ObjectMeta::default()
        }
    }

    fn pod(name: &str, node: &str, ip: &str) -> PodResource {
        let mut p = Pod {
            metadata: meta("x", name, &[("pod", name)]),
            ..Pod::default()
        };
        p.spec.node_name = node.to_owned();
        p.status.phase = "Running".to_owned();
        p.status.pod_ip = ip.to_owned();
        p.status.pod_ips = vec![PodIP { ip: ip.to_owned() }];
        PodResource(p)
    }

    fn deny_a() -> NetworkPolicyResource {
        let mut np = NetworkPolicy {
            metadata: meta("x", "deny-a", &[]),
            ..NetworkPolicy::default()
        };
        np.spec.pod_selector.match_labels =
            Some([("pod".to_owned(), "a".to_owned())].into_iter().collect());
        np.spec.policy_types = vec!["Ingress".to_owned()];
        NetworkPolicyResource(np)
    }

    fn table_view(b: &FakeNftBackend) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let st = b.state_snapshot();
        let Some(t) = st.tables.get(&(NFPROTO_INET, NETPOL_TABLE.to_owned())) else {
            return (Vec::new(), Vec::new());
        };
        let keys = |set: &str| t.sets[set].elements.keys().cloned().collect::<Vec<_>>();
        (keys(SET_KNOWN[0]), keys(MAP_INGRESS[0]))
    }

    struct Running {
        backend: Arc<FakeNftBackend>,
        handle: rk_proxy::NetpolHandle,
        metrics: &'static ProxyMetrics,
        shutdown: ShutdownController,
        task: tokio::task::JoinHandle<Result<(), rk_proxy::ProxyError>>,
        np_tx: MockWatchHandle,
        keep: Vec<MockWatchHandle>,
    }

    /// A synced controller on `node-1` enforcing `deny-a` over pods a, b
    /// (local) and c (remote).
    async fn start(resync: Duration) -> Running {
        start_with(resync, Duration::from_secs(10)).await
    }

    /// [`start`] with the retry ceiling (also the stale-object reclaim
    /// period, F-247) set to `retry_max`.
    async fn start_with(resync: Duration, retry_max: Duration) -> Running {
        let mock = MockClient::with_format(ContentFormat::Protobuf);
        let mut node = Node {
            metadata: meta("", "node-1", &[]),
            ..Node::default()
        };
        node.spec.pod_cidrs = vec!["10.244.0.0/16".to_owned()];
        let ns = NamespaceResource(Namespace {
            metadata: meta("", "x", &[("kubernetes.io/metadata.name", "x")]),
            ..Namespace::default()
        });
        let np = deny_a();
        let objs: Vec<(ObjectRef, RawObject)> = vec![
            (
                np.object_ref().expect("object ref"),
                encode_raw(&np, ContentFormat::Protobuf),
            ),
            (
                ns.object_ref().expect("object ref"),
                encode_raw(&ns, ContentFormat::Protobuf),
            ),
            {
                let n = NodeResource(node);
                (
                    n.object_ref().expect("object ref"),
                    encode_raw(&n, ContentFormat::Protobuf),
                )
            },
        ];
        for (r, o) in objs {
            mock.seed_object(&r, o).expect("seed");
        }
        for p in [
            pod("a", "node-1", "10.244.0.10"),
            pod("b", "node-1", "10.244.0.11"),
            pod("c", "node-2", "10.244.1.10"),
        ] {
            mock.seed_object(
                &p.object_ref().expect("object ref"),
                encode_raw(&p, ContentFormat::Protobuf),
            )
            .expect("seed pod");
        }
        let client = RoutingMockClient::new(mock);
        let (np_tx, np_rx) = MockWatchStream::pair();
        client.enqueue_watch_for("networkpolicies", np_rx);
        let mut keep = Vec::new();
        for r in ["pods", "namespaces", "nodes"] {
            let (tx, rx) = MockWatchStream::pair();
            client.enqueue_watch_for(r, rx);
            keep.push(tx);
        }
        let factory = Arc::new(SharedInformerFactory::new(client));
        let backend = Arc::new(FakeNftBackend::new());
        let mut cfg = NetpolControllerConfig::for_node("node-1");
        cfg.debounce = Duration::from_millis(10);
        cfg.resync_interval = resync;
        cfg.retry_max = retry_max;
        cfg.extra_gate_cidrs =
            vec![rk_proxy::rk_netpol::Cidr::parse("10.244.0.0/16").expect("cidr")];
        let marker = format!("{NETPOL_OWNER_PREFIX}node-1").into_bytes();
        let metrics: &'static ProxyMetrics = Box::leak(Box::new(ProxyMetrics::new()));
        let ctl = NetpolController::new(cfg, Arc::clone(&backend), marker)
            .expect("controller")
            .with_metrics(metrics);
        let handle = ctl.handle();
        let shutdown = ShutdownController::new();
        let (f, sig) = (Arc::clone(&factory), shutdown.signal());
        let task = tokio::spawn(async move { ctl.run(&f, sig).await });
        assert!(
            tokio::time::timeout(Duration::from_secs(5), handle.wait_synced())
                .await
                .expect("sync timeout")
        );
        Running {
            backend,
            handle,
            metrics,
            shutdown,
            task,
            np_tx,
            keep,
        }
    }

    #[tokio::test]
    async fn programs_local_pods_and_follows_policy_deletion() {
        let Running {
            backend,
            handle,
            metrics,
            shutdown,
            task,
            np_tx,
            keep,
        } = start(Duration::ZERO).await;
        // x/a is isolated; every pod IP (the remote one too) is known.
        let (known, ing) = table_view(&backend);
        assert_eq!(known.len(), 3);
        assert_eq!(ing, vec![vec![10, 244, 0, 10]]);
        assert_eq!(handle.stats().isolated_pods, 1);
        assert!(!metrics.network_policy_sync_duration_seconds.is_empty());
        assert_eq!(metrics.network_policy_degraded.get(), 0);

        let mut gone = deny_a();
        gone.0.metadata.resource_version = "2".to_owned();
        assert!(np_tx.push_event(ClientWatchEvent::Deleted(encode_raw(
            &gone,
            ContentFormat::Protobuf
        ))));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        // The last policy is gone: rules and the fail-closed gate both clear.
        while table_view(&backend) != (Vec::new(), Vec::new()) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "policy deletion not applied"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        shutdown.shutdown();
        task.await.expect("join").expect("clean exit");
        // Fail-closed: shutdown leaves the table in place.
        assert!(
            backend
                .state_snapshot()
                .tables
                .contains_key(&(NFPROTO_INET, NETPOL_TABLE.to_owned()))
        );
        drop(keep);
    }

    /// F-191: a failed sync (here a transient I/O error on the periodic
    /// resync) is published with its reason on the degraded watch the node's
    /// `NetworkPolicyDegraded` condition follows, and cleared by the retry.
    #[tokio::test]
    async fn degraded_watch_reports_a_failed_sync_until_the_retry_succeeds() {
        let Running {
            backend,
            handle,
            shutdown,
            task,
            np_tx,
            keep,
            ..
        } = start(Duration::from_millis(300)).await;
        let mut rx = handle.degraded_watch();
        assert_eq!(
            *rx.borrow_and_update(),
            None,
            "healthy after the first sync"
        );
        // Transient and not a genid conflict (EBUSY would be retried inside
        // the applier and never surface).
        backend.inject_error(rk_proxy_nft::NftError::new(
            rk_proxy_nft::NftErrorKind::Io,
            "netpol cutover",
            "injected io failure",
        ));
        let failed = tokio::time::timeout(Duration::from_secs(5), rx.wait_for(Option::is_some))
            .await
            .expect("degraded not reported")
            .expect("controller alive")
            .clone()
            .expect("some");
        assert!(
            failed.contains("NetworkPolicy sync failed") && failed.contains("injected io failure"),
            "{failed}"
        );
        tokio::time::timeout(Duration::from_secs(5), rx.wait_for(Option::is_none))
            .await
            .expect("degraded not cleared by the retry")
            .expect("controller alive");
        assert!(!handle.stats().degraded);
        shutdown.shutdown();
        task.await.expect("join").expect("clean exit");
        drop((np_tx, keep));
    }

    /// F-247: a cleanup that fails after a successful cutover leaves stale
    /// per-generation objects. They are published on the stale-objects
    /// watch (not as degraded: enforcement is unaffected) and reclaimed by
    /// the controller's retry while nothing else changes.
    #[tokio::test]
    async fn stale_objects_are_surfaced_and_reclaimed_while_nothing_changes() {
        let Running {
            backend,
            handle,
            shutdown,
            task,
            np_tx,
            keep,
            ..
        } = start_with(Duration::ZERO, Duration::from_millis(200)).await;
        let mut rx = handle.stale_objects_watch();
        assert_eq!(
            *rx.borrow_and_update(),
            0,
            "nothing stale after the first sync"
        );
        // Deleting the last policy: the allow-all generation's only batch is
        // its cutover; the cleanup of the deny generation after it fails.
        backend.inject_error_after(
            1,
            rk_proxy_nft::NftError::new(
                rk_proxy_nft::NftErrorKind::Io,
                "netpol cleanup",
                "injected io failure",
            ),
        );
        let mut gone = deny_a();
        gone.0.metadata.resource_version = "2".to_owned();
        assert!(np_tx.push_event(ClientWatchEvent::Deleted(encode_raw(
            &gone,
            ContentFormat::Protobuf
        ))));
        let stale = *tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|n| *n > 0))
            .await
            .expect("stale objects a failed cleanup left must be surfaced on the watch")
            .expect("controller alive");
        assert!(stale > 0);
        assert_eq!(
            *handle.degraded_watch().borrow(),
            None,
            "stale objects are not a sync failure"
        );
        tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|n| *n == 0))
            .await
            .expect("the controller's retry must reclaim the stale objects")
            .expect("controller alive");
        assert_eq!(handle.stats().stale_objects, 0);
        let st = backend.state_snapshot();
        let t = &st.tables[&(NFPROTO_INET, NETPOL_TABLE.to_owned())];
        assert!(
            t.chains
                .keys()
                .chain(t.sets.keys())
                .all(|n| rk_proxy::rk_netpol_nft::render::generation_of(n).is_none()),
            "every per-generation object reclaimed: {:?}",
            t.chains.keys().collect::<Vec<_>>()
        );
        shutdown.shutdown();
        task.await.expect("join").expect("clean exit");
        drop(keep);
    }

    /// An unmet node precondition is reported with its reason from the start.
    #[tokio::test]
    async fn degraded_watch_carries_the_precondition_reason() {
        let backend = Arc::new(FakeNftBackend::new());
        let marker = format!("{NETPOL_OWNER_PREFIX}node-1").into_bytes();
        let ctl =
            NetpolController::new(NetpolControllerConfig::for_node("node-1"), backend, marker)
                .expect("controller")
                .with_precondition_reason(Some("br_netfilter is not loaded".to_owned()));
        let rx = ctl.handle().degraded_watch();
        assert_eq!(rx.borrow().as_deref(), Some("br_netfilter is not loaded"));
        let off = ctl.with_precondition_failure(false);
        assert_eq!(*off.handle().degraded_watch().borrow(), None);
    }

    /// Kernel drift (a known set flushed by hand, which while a policy exists
    /// drops every pod) is repaired by the periodic resync even though no
    /// object changed.
    #[tokio::test]
    async fn periodic_resync_repairs_a_flushed_known_set() {
        let resync = Duration::from_millis(300);
        let Running {
            backend,
            handle,
            shutdown,
            task,
            metrics,
            np_tx,
            keep,
        } = start(resync).await;
        let before = table_view(&backend);
        assert_eq!(before.0.len(), 3);
        let generation = handle.stats().generation;
        let programs = metrics
            .network_policy_program_duration_seconds
            .snapshot()
            .count;
        let latencies = metrics
            .network_policy_sync_duration_seconds
            .snapshot()
            .count;
        let mut flush = NftTransaction::new();
        for set in [SET_KNOWN[0], MAP_INGRESS[0]] {
            flush.push(NftOp::FlushSet {
                family: NFPROTO_INET,
                table: NETPOL_TABLE.to_owned(),
                set: set.to_owned(),
            });
        }
        backend.apply_transaction(&flush).expect("flush");
        assert_eq!(table_view(&backend), (Vec::new(), Vec::new()));
        let started = tokio::time::Instant::now();
        while table_view(&backend) != before {
            assert!(
                started.elapsed() < resync * 3,
                "flushed sets not repaired within the resync interval"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let stats = handle.stats();
        assert!(stats.generation > generation, "{stats:?}");
        assert!(stats.repairs >= 1, "{stats:?}");
        assert_eq!(stats.syncs, 1, "a repair is not a policy change: {stats:?}");
        // The repair's cost is visible; it is not a change-latency sample.
        assert!(
            metrics
                .network_policy_program_duration_seconds
                .snapshot()
                .count
                > programs
        );
        assert_eq!(
            metrics
                .network_policy_sync_duration_seconds
                .snapshot()
                .count,
            latencies
        );
        shutdown.shutdown();
        task.await.expect("join").expect("clean exit");
        drop((np_tx, keep));
    }

    /// Steady pod churn (a write every third of the interval) must not starve
    /// drift repair: every write is a full program, so a set flushed mid-churn
    /// is back within one interval (fleet scale: writes every 20 s, 60 s).
    #[tokio::test]
    async fn drift_is_repaired_under_steady_pod_churn() {
        let resync = Duration::from_millis(600);
        let Running {
            backend,
            handle,
            shutdown,
            task,
            np_tx,
            keep,
            ..
        } = start(resync).await;
        let pods = keep.first().expect("pod watch");
        let mut flushed_at = None;
        let mut repaired = None;
        for i in 0..9u8 {
            let p = pod(
                &format!("churn-{i}"),
                "node-2",
                &format!("10.244.1.{}", 100 + i),
            );
            assert!(pods.push_event(ClientWatchEvent::Added(encode_raw(
                &p,
                ContentFormat::Protobuf
            ))));
            if i == 3 {
                let mut flush = NftTransaction::new();
                flush.push(NftOp::FlushSet {
                    family: NFPROTO_INET,
                    table: NETPOL_TABLE.to_owned(),
                    set: SET_KNOWN[0].to_owned(),
                });
                backend.apply_transaction(&flush).expect("flush");
                flushed_at = Some(tokio::time::Instant::now());
            }
            let tick = tokio::time::Instant::now() + resync / 3;
            while tokio::time::Instant::now() < tick {
                if let (Some(at), None) = (flushed_at, repaired) {
                    if table_view(&backend).0.contains(&vec![10, 244, 0, 10]) {
                        repaired = Some(at.elapsed());
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        let took = repaired.expect("known set never repaired under churn");
        assert!(took <= resync * 2, "repair took {took:?} under churn");
        // Every pod, the churned ones too, is known at the end.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while table_view(&backend).0.len() != 12 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{:?}",
                handle.stats()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        shutdown.shutdown();
        task.await.expect("join").expect("clean exit");
        drop((np_tx, keep));
    }
}
