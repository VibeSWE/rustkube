//! `rk-wire` integration suite (one test binary): URL / query parsing,
//! media negotiation, JSON + protobuf round trips of the Phase-1 kinds
//! (byte-compared against the independent descriptor codec of
//! `rk-api-core/tests/support/wire.rs`), corrupt-input fuzzing, watch framing
//! under arbitrary chunk splits, field-validation diagnostics, and
//! Table / PartialObjectMetadata projections.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::needless_pass_by_value,
    clippy::let_underscore_must_use,
    clippy::format_push_string,
    missing_docs
)]

#[path = "../../rk-api-core/tests/support/wire.rs"]
mod refwire;

use std::collections::BTreeMap;
use std::fmt::Debug;

use proptest::prelude::*;
use proptest::test_runner::TestCaseError;
use rk_api_apps::apps_v1::{Deployment, DeploymentSpec, DeploymentStatus};
use rk_api_coordination::coordination_v1::{Lease, LeaseSpec};
use rk_api_core::core_v1::{
    ConfigMap, Container, ContainerState, ContainerStateRunning, ContainerStateTerminated,
    ContainerStateWaiting, ContainerStatus, Event, EventSource, Namespace, NamespaceStatus, Node,
    NodeAddress, NodeCondition, NodeStatus, NodeSystemInfo, ObjectReference, Pod, PodCondition,
    PodIP, PodList, PodSpec, PodStatus, PodTemplateSpec, Secret, Service, ServicePort, ServiceSpec,
};
use rk_api_discovery::discovery_v1::{Endpoint, EndpointPort, EndpointSlice};
use rk_api_meta::schema::Message;
use rk_api_meta::{
    Any, IntOrString, LabelSelector, ListMeta, MicroTime, ObjectMeta, PartialObjectMetadata,
    PartialObjectMetadataList, RawExtension, Status, StatusCause, StatusDetails, Table,
    TableColumnDefinition, TableRow, Time, TypeMeta,
};
use rk_api_rbac::rbac_v1::{ClusterRole, PolicyRule};
use rk_wire::json::{indent_json, value_end};
use rk_wire::media::{EndpointKind, MetaVersion, NegotiationContext, ServedFormats, Target};
use rk_wire::protobuf::encode_protobuf_body;
use rk_wire::table::{Printer, TableOptions};
use rk_wire::url::{FieldValidation, IncludeObject, Method, RequestKind, UrlScratch, Verb};
use rk_wire::watch::{EventType, JsonWatchDecoder, ProtoWatchDecoder};
use rk_wire::{
    DecodeOptions, ScratchBuf, WireError, WireErrorKind, WireFormat, decode, decode_json, encode,
    encode_json, negotiate_output, parse_query, parse_request,
};

fn fail(e: WireError) -> TestCaseError {
    TestCaseError::fail(format!("{:?}: {}", e.kind(), e.detail()))
}

/// 48 cases per property unless `PROPTEST_CASES` overrides it.
fn config() -> ProptestConfig {
    let base = ProptestConfig::default();
    ProptestConfig {
        cases: if std::env::var_os("PROPTEST_CASES").is_some() {
            base.cases
        } else {
            48
        },
        failure_persistence: None,
        ..base
    }
}

// ===========================================================================
// Generators.
// ===========================================================================

fn dns() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9-]{0,10}"
}

fn text() -> impl Strategy<Value = String> {
    prop_oneof!["[ -~]{0,12}", "\\PC{0,8}", Just("<a&b>\"\\\n\t".to_owned()),]
}

fn opt_map() -> impl Strategy<Value = Option<BTreeMap<String, String>>> {
    prop::option::of(prop::collection::btree_map("[a-z./]{1,8}", text(), 1..4))
}

fn nonzero_time() -> impl Strategy<Value = Time> {
    (0_i64..4_000_000_000).prop_map(Time::from_unix_seconds)
}

fn time() -> impl Strategy<Value = Time> {
    prop_oneof![Just(Time::ZERO), nonzero_time()]
}

fn micro_time() -> impl Strategy<Value = MicroTime> {
    (0_i64..4_000_000_000, 0_i64..1_000_000).prop_map(|(s, us)| MicroTime::from_unix(s, us * 1000))
}

fn object_meta() -> impl Strategy<Value = ObjectMeta> {
    (
        (dns(), dns(), "[a-f0-9-]{0,12}", "[0-9]{0,6}"),
        (any::<i64>(), time(), prop::option::of(nonzero_time())),
        (opt_map(), opt_map(), prop::collection::vec(dns(), 0..3)),
    )
        .prop_map(
            |(
                (name, ns, uid, rv),
                (generation, created, deleted),
                (labels, annotations, finalizers),
            )| {
                ObjectMeta {
                    name,
                    namespace: ns,
                    uid,
                    resource_version: rv,
                    generation,
                    creation_timestamp: created,
                    deletion_timestamp: deleted,
                    labels,
                    annotations,
                    finalizers,
                    ..ObjectMeta::default()
                }
            },
        )
}

fn container() -> impl Strategy<Value = Container> {
    (
        dns(),
        "[a-z0-9./:-]{1,20}",
        prop::option::of(Just("Always".to_owned())),
        prop::collection::vec(text(), 0..3),
    )
        .prop_map(|(name, image, restart_policy, args)| Container {
            name,
            image,
            restart_policy,
            args,
            ..Container::default()
        })
}

fn container_state() -> impl Strategy<Value = ContainerState> {
    prop_oneof![
        Just(ContainerState::default()),
        "[A-Za-z]{0,12}".prop_map(|reason| ContainerState {
            waiting: Some(Box::new(ContainerStateWaiting {
                reason,
                ..ContainerStateWaiting::default()
            })),
            ..ContainerState::default()
        }),
        nonzero_time().prop_map(|t| ContainerState {
            running: Some(Box::new(ContainerStateRunning { started_at: t })),
            ..ContainerState::default()
        }),
        (any::<i32>(), 0_i32..16, "[A-Za-z]{0,10}", nonzero_time()).prop_map(
            |(exit_code, signal, reason, t)| {
                ContainerState {
                    terminated: Some(Box::new(ContainerStateTerminated {
                        exit_code,
                        signal,
                        reason,
                        finished_at: t,
                        ..ContainerStateTerminated::default()
                    })),
                    ..ContainerState::default()
                }
            }
        ),
    ]
}

fn container_status() -> impl Strategy<Value = ContainerStatus> {
    (
        dns(),
        container_state(),
        container_state(),
        any::<bool>(),
        0_i32..50,
        prop::option::of(any::<bool>()),
    )
        .prop_map(
            |(name, state, last_state, ready, restart_count, started)| ContainerStatus {
                name,
                state,
                last_state,
                ready,
                restart_count,
                started,
                ..ContainerStatus::default()
            },
        )
}

fn pod() -> impl Strategy<Value = Pod> {
    let spec = (
        prop::collection::vec(container(), 0..2),
        prop::option::of(prop::collection::vec(container(), 1..3)),
        dns(),
        opt_map(),
    )
        .prop_map(
            |(init_containers, containers, node_name, node_selector)| PodSpec {
                init_containers,
                containers,
                node_name,
                node_selector,
                ..PodSpec::default()
            },
        );
    let status = (
        prop::sample::select(vec![
            "Pending",
            "Running",
            "Succeeded",
            "Failed",
            "Unknown",
            "",
        ]),
        "[A-Za-z]{0,8}",
        prop::collection::vec("[0-9.]{1,15}".prop_map(|ip| PodIP { ip }), 0..2),
        prop::collection::vec(container_status(), 0..2),
        prop::collection::vec(container_status(), 0..3),
        prop::collection::vec(
            (
                prop::sample::select(vec!["Ready", "Initialized", "PodScheduled"]),
                prop::sample::select(vec!["True", "False"]),
            )
                .prop_map(|(t, s)| PodCondition {
                    type_: t.to_owned(),
                    status: s.to_owned(),
                    ..PodCondition::default()
                }),
            0..3,
        ),
    )
        .prop_map(
            |(phase, reason, pod_ips, init_container_statuses, container_statuses, conditions)| {
                PodStatus {
                    phase: phase.to_owned(),
                    reason,
                    pod_ips,
                    init_container_statuses,
                    container_statuses,
                    conditions,
                    ..PodStatus::default()
                }
            },
        );
    (object_meta(), spec, status).prop_map(|(metadata, spec, status)| Pod {
        type_meta: Pod::type_meta(),
        metadata,
        spec,
        status,
    })
}

fn service() -> impl Strategy<Value = Service> {
    let port = (
        dns(),
        prop::sample::select(vec!["TCP", "UDP"]),
        1_i32..65535,
        0_i32..32767,
        0_i32..65535,
    )
        .prop_map(|(name, protocol, port, node_port, tp)| ServicePort {
            name,
            protocol: protocol.to_owned(),
            port,
            node_port,
            target_port: IntOrString::from(tp),
            ..ServicePort::default()
        });
    (
        object_meta(),
        prop::collection::vec(port, 0..3),
        prop::sample::select(vec![
            "ClusterIP",
            "NodePort",
            "LoadBalancer",
            "ExternalName",
        ]),
        prop::collection::vec("[0-9.]{1,15}", 0..2),
        opt_map(),
    )
        .prop_map(|(metadata, ports, ty, cluster_ips, selector)| Service {
            type_meta: Service::type_meta(),
            metadata,
            spec: ServiceSpec {
                ports,
                type_: ty.to_owned(),
                cluster_ips,
                selector,
                ..ServiceSpec::default()
            },
            ..Service::default()
        })
}

fn deployment() -> impl Strategy<Value = Deployment> {
    (
        object_meta(),
        prop::option::of(0_i32..100),
        opt_map(),
        prop::collection::vec(container(), 1..3),
        0_i32..10,
        0_i32..10,
    )
        .prop_map(
            |(metadata, replicas, match_labels, containers, ready, updated)| Deployment {
                type_meta: Deployment::type_meta(),
                metadata,
                spec: DeploymentSpec {
                    replicas,
                    selector: Some(Box::new(LabelSelector {
                        match_labels,
                        ..LabelSelector::default()
                    })),
                    template: PodTemplateSpec {
                        spec: PodSpec {
                            containers: Some(containers),
                            ..PodSpec::default()
                        },
                        ..PodTemplateSpec::default()
                    },
                    ..DeploymentSpec::default()
                },
                status: DeploymentStatus {
                    ready_replicas: ready,
                    updated_replicas: updated,
                    ..DeploymentStatus::default()
                },
            },
        )
}

fn node() -> impl Strategy<Value = Node> {
    (
        object_meta(),
        any::<bool>(),
        prop::sample::select(vec!["True", "False", "Unknown"]),
        "[0-9.]{1,15}",
        "v1\\.[0-9]{1,2}\\.[0-9]",
    )
        .prop_map(|(metadata, unschedulable, ready, ip, kubelet)| {
            let mut n = Node {
                type_meta: Node::type_meta(),
                metadata,
                status: NodeStatus {
                    conditions: vec![NodeCondition {
                        type_: "Ready".into(),
                        status: ready.into(),
                        ..NodeCondition::default()
                    }],
                    addresses: vec![NodeAddress {
                        type_: "InternalIP".into(),
                        address: ip,
                    }],
                    node_info: NodeSystemInfo {
                        kubelet_version: kubelet,
                        ..NodeSystemInfo::default()
                    },
                    ..NodeStatus::default()
                },
                ..Node::default()
            };
            n.spec.unschedulable = unschedulable;
            n
        })
}

fn config_map() -> impl Strategy<Value = ConfigMap> {
    (
        object_meta(),
        opt_map(),
        prop::option::of(prop::collection::btree_map(
            "[a-z]{1,6}",
            prop::collection::vec(any::<u8>(), 0..12).prop_map(Some),
            1..3,
        )),
    )
        .prop_map(|(metadata, data, binary_data)| ConfigMap {
            type_meta: ConfigMap::type_meta(),
            metadata,
            data,
            binary_data,
            ..ConfigMap::default()
        })
}

fn secret() -> impl Strategy<Value = Secret> {
    (
        object_meta(),
        prop::option::of(prop::collection::btree_map(
            "[a-z.]{1,6}",
            prop::collection::vec(any::<u8>(), 0..24).prop_map(Some),
            1..3,
        )),
        prop::sample::select(vec!["Opaque", "kubernetes.io/tls"]),
    )
        .prop_map(|(metadata, data, ty)| Secret {
            type_meta: Secret::type_meta(),
            metadata,
            data,
            type_: ty.to_owned(),
            ..Secret::default()
        })
}

fn lease() -> impl Strategy<Value = Lease> {
    (
        object_meta(),
        prop::option::of(dns()),
        prop::option::of(1_i32..600),
        prop::option::of(micro_time()),
    )
        .prop_map(
            |(metadata, holder_identity, lease_duration_seconds, renew_time)| Lease {
                type_meta: Lease::type_meta(),
                metadata,
                spec: LeaseSpec {
                    holder_identity,
                    lease_duration_seconds,
                    renew_time,
                    ..LeaseSpec::default()
                },
            },
        )
}

fn cluster_role() -> impl Strategy<Value = ClusterRole> {
    (
        object_meta(),
        prop::collection::vec(prop::collection::vec(dns(), 1..3), 1..3),
    )
        .prop_map(|(metadata, rules)| ClusterRole {
            type_meta: ClusterRole::type_meta(),
            metadata,
            rules: Some(
                rules
                    .into_iter()
                    .map(|verbs| PolicyRule {
                        verbs: Some(verbs.clone()),
                        resources: verbs,
                        ..PolicyRule::default()
                    })
                    .collect(),
            ),
            ..ClusterRole::default()
        })
}

fn endpoint_slice() -> impl Strategy<Value = EndpointSlice> {
    let ep = prop::collection::vec("[0-9.]{1,15}", 1..4).prop_map(|a| Endpoint {
        addresses: Some(a),
        ..Endpoint::default()
    });
    let port =
        (prop::option::of(1_i32..65535), prop::option::of(dns())).prop_map(|(port, name)| {
            EndpointPort {
                port,
                name,
                ..EndpointPort::default()
            }
        });
    (
        object_meta(),
        prop::option::of(prop::collection::vec(ep, 1..3)),
        prop::option::of(prop::collection::vec(port, 1..5)),
    )
        .prop_map(|(metadata, endpoints, ports)| EndpointSlice {
            type_meta: EndpointSlice::type_meta(),
            metadata,
            address_type: "IPv4".into(),
            endpoints,
            ports,
        })
}

fn event() -> impl Strategy<Value = Event> {
    (
        object_meta(),
        dns(),
        text(),
        time(),
        time(),
        0_i32..9,
        micro_time(),
    )
        .prop_map(
            |(metadata, reason, message, first, last, count, event_time)| Event {
                type_meta: Event::type_meta(),
                metadata,
                involved_object: ObjectReference {
                    kind: "Pod".into(),
                    name: reason.clone(),
                    ..ObjectReference::default()
                },
                reason,
                message,
                source: EventSource {
                    component: "kubelet".into(),
                    ..EventSource::default()
                },
                first_timestamp: first,
                last_timestamp: last,
                count,
                type_: "Normal".into(),
                event_time,
                ..Event::default()
            },
        )
}

fn status() -> impl Strategy<Value = Status> {
    (
        text(),
        dns(),
        100_i32..600,
        prop::option::of((dns(), prop::collection::vec((dns(), text()), 0..3))),
    )
        .prop_map(|(message, reason, code, details)| Status {
            type_meta: TypeMeta::new("v1", "Status"),
            status: "Failure".into(),
            message,
            reason,
            code,
            details: details.map(|(name, causes)| {
                Box::new(StatusDetails {
                    name,
                    causes: causes
                        .into_iter()
                        .map(|(field, message)| StatusCause {
                            field,
                            message,
                            ..StatusCause::default()
                        })
                        .collect(),
                    ..StatusDetails::default()
                })
            }),
            ..Status::default()
        })
}

// ===========================================================================
// Round trips.
// ===========================================================================

/// JSON (compact, pretty) and protobuf round trips; JSON / protobuf body
/// bytes must equal the independent reference codec's.
fn round_trip<M: Message + Clone + PartialEq + Debug>(
    m: &M,
    proto: bool,
) -> Result<(), TestCaseError> {
    let strict = DecodeOptions::with_validation(FieldValidation::Strict);
    let mut tmp = ScratchBuf::new();
    let mut warnings = Vec::new();
    let mut formats = vec![(WireFormat::Json, false), (WireFormat::Json, true)];
    if proto {
        formats.push((WireFormat::Protobuf, false));
    }
    for (format, pretty) in formats {
        let mut out = Vec::new();
        encode(m, format, pretty, &mut out, &mut tmp).map_err(fail)?;
        let back: M = decode(&out, format, &strict, &mut warnings).map_err(fail)?;
        if pretty {
            // Embedded raw objects keep the input's whitespace (as in Go), so
            // compare the canonical compact re-encodings.
            let (mut a, mut b) = (Vec::new(), Vec::new());
            encode_json(&back, &mut a).map_err(fail)?;
            encode_json(m, &mut b).map_err(fail)?;
            prop_assert_eq!(a, b);
        } else {
            prop_assert_eq!(&back, m, "{:?}", format);
        }
    }
    prop_assert!(warnings.is_empty());
    let mut ours = Vec::new();
    encode_json(m, &mut ours).map_err(fail)?;
    let reference = refwire::to_json(m).map_err(TestCaseError::fail)?;
    prop_assert_eq!(
        String::from_utf8_lossy(&ours),
        String::from_utf8_lossy(&reference)
    );
    if proto {
        let mut body = Vec::new();
        encode_protobuf_body(m, &mut body).map_err(fail)?;
        prop_assert_eq!(body, refwire::to_proto(m).map_err(TestCaseError::fail)?);
    }
    Ok(())
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn pods_round_trip(p in pod()) {
        round_trip(&p, true)?;
    }

    #[test]
    fn pod_lists_round_trip(mut items in prop::collection::vec(pod(), 1..3), rv in "[0-9]{1,6}") {
        // List items carry no TypeMeta on the wire (protobuf has no field for it).
        for p in &mut items {
            p.type_meta = TypeMeta::default();
        }
        let list = PodList {
            type_meta: PodList::type_meta(),
            metadata: ListMeta { resource_version: rv, ..ListMeta::default() },
            items: Some(items),
        };
        round_trip(&list, true)?;
    }

    #[test]
    fn workloads_and_network_round_trip(s in service(), d in deployment(), e in endpoint_slice()) {
        round_trip(&s, true)?;
        round_trip(&d, true)?;
        round_trip(&e, true)?;
    }

    #[test]
    fn cluster_objects_round_trip(n in node(), r in cluster_role(), l in lease()) {
        round_trip(&n, true)?;
        round_trip(&r, true)?;
        round_trip(&l, true)?;
        let ns = Namespace {
            type_meta: Namespace::type_meta(),
            metadata: n.metadata.clone(),
            status: NamespaceStatus { phase: "Active".into(), ..NamespaceStatus::default() },
            ..Namespace::default()
        };
        round_trip(&ns, true)?;
    }

    #[test]
    fn config_and_events_round_trip(c in config_map(), s in secret(), e in event(), st in status()) {
        round_trip(&c, true)?;
        round_trip(&s, true)?;
        round_trip(&e, true)?;
        round_trip(&st, true)?;
    }

    #[test]
    fn meta_projections_round_trip(m in object_meta(), cells in prop::collection::vec(text(), 0..4)) {
        let p = PartialObjectMetadata {
            type_meta: TypeMeta::new("meta.k8s.io/v1", "PartialObjectMetadata"),
            metadata: m,
        };
        round_trip(&p, true)?;
        let mut cell_json = Vec::new();
        let row_cells = cells
            .iter()
            .map(|c| {
                cell_json.clear();
                rk_api_meta::write_json_string(c, &mut cell_json);
                Any::from_json(&cell_json).unwrap()
            })
            .collect();
        let t = Table {
            type_meta: TypeMeta::new("meta.k8s.io/v1", "Table"),
            column_definitions: Some(vec![TableColumnDefinition {
                name: "Name".into(),
                type_: "string".into(),
                format: "name".into(),
                ..TableColumnDefinition::default()
            }]),
            rows: Some(vec![TableRow {
                cells: Some(row_cells),
                object: RawExtension::new(br#"{"kind":"X","a":[1,2.5,null]}"#.to_vec()),
                ..TableRow::default()
            }]),
            ..Table::default()
        };
        round_trip(&t, false)?;
    }
}

#[test]
fn table_has_no_protobuf_encoding() {
    let mut out = Vec::new();
    let e = rk_wire::encode_protobuf(&Table::default(), &mut out).unwrap_err();
    assert_eq!(e.kind(), WireErrorKind::Encode);
}

// ===========================================================================
// Corrupt input.
// ===========================================================================

proptest! {
    #![proptest_config(ProptestConfig { cases: config().cases.max(256), ..config() })]

    #[test]
    fn arbitrary_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..256)) {
        let opts = DecodeOptions::default();
        let mut w = Vec::new();
        let _ = decode::<Pod>(&data, WireFormat::Protobuf, &opts, &mut w);
        let _ = rk_wire::decode_protobuf_body::<Pod>(&data, &opts);
        let _ = decode::<Pod>(&data, WireFormat::Json, &opts, &mut w);
        let _ = rk_wire::parse_unknown(&data);
        let mut j = JsonWatchDecoder::new(64);
        j.push(&data);
        while let Ok(Some(_)) = j.next_frame() {}
        let mut p = ProtoWatchDecoder::new(64);
        p.push(&data);
        while let Ok(Some(_)) = p.next_frame() {}
        let mut out = Vec::new();
        indent_json(&data, &mut out);
        let _ = value_end(&data);
    }

    #[test]
    fn mutated_encodings_never_panic(p in pod(), flips in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..6), cut in any::<prop::sample::Index>()) {
        let opts = DecodeOptions::default();
        let mut tmp = ScratchBuf::new();
        for format in [WireFormat::Json, WireFormat::Protobuf] {
            let mut out = Vec::new();
            encode(&p, format, false, &mut out, &mut tmp).unwrap();
            for (at, b) in &flips {
                let i = at.index(out.len());
                out[i] ^= b;
            }
            let mut w = Vec::new();
            let _ = decode::<Pod>(&out, format, &opts, &mut w);
            let _ = decode::<Pod>(&out[..cut.index(out.len())], format, &opts, &mut w);
        }
    }

    #[test]
    fn json_text_never_panics(s in "[\\[\\]{}\":,0-9a-z. \\\\-]{0,64}") {
        let mut w = Vec::new();
        let _ = decode_json::<Pod>(s.as_bytes(), &DecodeOptions::with_validation(FieldValidation::Strict), &mut w);
    }
}

#[test]
fn limits_are_enforced() {
    let mut w = Vec::new();
    let deep = format!("{{\"metadata\":{{\"labels\":{}}}}}", "[".repeat(100_000));
    let e = decode_json::<Pod>(deep.as_bytes(), &DecodeOptions::default(), &mut w).unwrap_err();
    assert_eq!(e.http_status(), 400);
    let small = DecodeOptions {
        max_len: 8,
        ..DecodeOptions::default()
    };
    let e = decode_json::<Pod>(b"{\"kind\":\"Pod\"}", &small, &mut w).unwrap_err();
    assert_eq!(e.kind(), WireErrorKind::TooLarge);
    let shallow = DecodeOptions {
        max_depth: 2,
        ..DecodeOptions::default()
    };
    let e = decode_json::<Pod>(
        br#"{"metadata":{"ownerReferences":[{}]}}"#,
        &shallow,
        &mut w,
    )
    .unwrap_err();
    assert_eq!(e.kind(), WireErrorKind::TooDeep);
}

/// The JSON reader enforces the same `max_elements` / `max_decoded_bytes`
/// amplification budgets as the protobuf reader: 10,000 empty `{}` items
/// (~30 KB, far below the 3 MiB body cap) would otherwise materialise
/// 10,000 `Pod::default()`s.
#[test]
fn json_decode_enforces_element_and_memory_budgets() {
    let mut w = Vec::new();
    let mut body = String::from(r#"{"kind":"PodList","apiVersion":"v1","items":["#);
    for i in 0..10_000 {
        if i > 0 {
            body.push(',');
        }
        body.push_str("{}");
    }
    body.push_str("]}");
    assert!(body.len() < 32 * 1024);
    assert!(body.len() < DecodeOptions::default().max_len);

    // Default budgets: decodes.
    let ok: PodList = decode_json(body.as_bytes(), &DecodeOptions::default(), &mut w).unwrap();
    assert_eq!(ok.items.as_ref().map(Vec::len), Some(10_000));

    // Element budget: each item is one array element plus one nested object.
    let few = DecodeOptions {
        max_elements: 5_000,
        ..DecodeOptions::default()
    };
    let e = decode_json::<PodList>(body.as_bytes(), &few, &mut w).unwrap_err();
    assert_eq!(e.kind(), WireErrorKind::TooLarge, "{e}");
    assert_eq!(e.http_status(), 413);
    assert!(e.detail().contains("JSON decoded-element budget"), "{e}");
    let exact = DecodeOptions {
        max_elements: 20_000,
        ..DecodeOptions::default()
    };
    decode_json::<PodList>(body.as_bytes(), &exact, &mut w).unwrap();
    let one_short = DecodeOptions {
        max_elements: 19_999,
        ..DecodeOptions::default()
    };
    assert_eq!(
        decode_json::<PodList>(body.as_bytes(), &one_short, &mut w)
            .unwrap_err()
            .kind(),
        WireErrorKind::TooLarge
    );

    // Memory budget: `size_of::<Pod>()` per item.
    let pod = u32::try_from(core::mem::size_of::<Pod>()).unwrap();
    let tight = DecodeOptions {
        max_decoded_bytes: pod * 100,
        ..DecodeOptions::default()
    };
    let e = decode_json::<PodList>(body.as_bytes(), &tight, &mut w).unwrap_err();
    assert_eq!(e.kind(), WireErrorKind::TooLarge, "{e}");
    assert!(e.detail().contains("JSON decoded-memory budget"), "{e}");
    let roomy = DecodeOptions {
        max_decoded_bytes: pod * 10_000,
        ..DecodeOptions::default()
    };
    decode_json::<PodList>(body.as_bytes(), &roomy, &mut w).unwrap();

    // Map entries are charged too (key length included).
    let mut cm = String::from(r#"{"data":{"#);
    for i in 0..1_000 {
        if i > 0 {
            cm.push(',');
        }
        cm.push_str(&format!(r#""k{i}":"""#));
    }
    cm.push_str("}}");
    let e = decode_json::<ConfigMap>(
        cm.as_bytes(),
        &DecodeOptions {
            max_elements: 500,
            ..DecodeOptions::default()
        },
        &mut w,
    )
    .unwrap_err();
    assert!(e.detail().contains("JSON decoded-element budget"), "{e}");
    let c: ConfigMap = decode_json(cm.as_bytes(), &DecodeOptions::default(), &mut w).unwrap();
    assert_eq!(c.data.as_ref().map(BTreeMap::len), Some(1_000));

    // Nested objects (not only container items) are charged.
    let nested = br#"{"metadata":{"name":"a"},"spec":{"securityContext":{}},"status":{}}"#;
    let e = decode_json::<Pod>(
        nested,
        &DecodeOptions {
            max_elements: 2,
            ..DecodeOptions::default()
        },
        &mut w,
    )
    .unwrap_err();
    assert_eq!(e.kind(), WireErrorKind::TooLarge, "{e}");
    decode_json::<Pod>(
        nested,
        &DecodeOptions {
            max_elements: 4,
            ..DecodeOptions::default()
        },
        &mut w,
    )
    .unwrap();
}

/// `encoding/json`'s numeric `[]byte` form (`[1, 2, ...]`) is charged one
/// decoded element and one byte per item, like any other JSON array.
#[test]
fn json_numeric_byte_array_is_budgeted() {
    let mut w = Vec::new();
    let items = vec!["7"; 1_000].join(",");
    let body = format!(r#"{{"data":{{"k":[{items}]}}}}"#);
    // Default budgets: decodes.
    let ok: Secret = decode_json(body.as_bytes(), &DecodeOptions::default(), &mut w).unwrap();
    let data = ok.data.unwrap();
    assert_eq!(data.get("k").cloned().flatten(), Some(vec![7_u8; 1_000]));

    // Element budget: 1 map entry + 1,000 bytes.
    let at = |max_elements| DecodeOptions {
        max_elements,
        ..DecodeOptions::default()
    };
    let e = decode_json::<Secret>(body.as_bytes(), &at(500), &mut w).unwrap_err();
    assert_eq!(e.kind(), WireErrorKind::TooLarge, "{e}");
    assert_eq!(e.http_status(), 413);
    assert!(e.detail().contains("JSON decoded-element budget"), "{e}");
    decode_json::<Secret>(body.as_bytes(), &at(1_001), &mut w).unwrap();
    let e = decode_json::<Secret>(body.as_bytes(), &at(1_000), &mut w).unwrap_err();
    assert_eq!(e.http_status(), 413);

    // Memory budget: one byte per item (plus the map entry).
    let e = decode_json::<Secret>(
        body.as_bytes(),
        &DecodeOptions {
            max_decoded_bytes: 512,
            ..DecodeOptions::default()
        },
        &mut w,
    )
    .unwrap_err();
    assert_eq!(e.http_status(), 413);
    assert!(e.detail().contains("JSON decoded-memory budget"), "{e}");
}

/// The *default* limits reject an over-budget payload with 413 (not only
/// tightened ones): `DEFAULT_MAX_ELEMENTS` numeric `[]byte` items fit in
/// ~2 MiB, under the 3 MiB body cap, so only the element budget stops them.
#[test]
fn default_limits_reject_over_budget_json_byte_array() {
    use rk_wire::json::DEFAULT_MAX_ELEMENTS;
    let mut w = Vec::new();
    let body = |n: usize| {
        let mut b = String::with_capacity(2 * n + 32);
        b.push_str(r#"{"data":{"k":["#);
        for i in 0..n {
            if i > 0 {
                b.push(',');
            }
            b.push('0');
        }
        b.push_str("]}}");
        b
    };
    let max = usize::try_from(DEFAULT_MAX_ELEMENTS).unwrap();
    let opts = DecodeOptions::default();
    // 1 map entry + (max - 1) bytes: exactly the default budget.
    let fits = body(max - 1);
    assert!(fits.len() < opts.max_len);
    let ok: Secret = decode_json(fits.as_bytes(), &opts, &mut w).unwrap();
    assert_eq!(
        ok.data
            .unwrap()
            .get("k")
            .cloned()
            .flatten()
            .map(|v| v.len()),
        Some(max - 1)
    );
    let over = body(max);
    assert!(over.len() < opts.max_len);
    let e = decode_json::<Secret>(over.as_bytes(), &opts, &mut w).unwrap_err();
    assert_eq!(e.kind(), WireErrorKind::TooLarge, "{e}");
    assert_eq!(e.http_status(), 413);
    assert!(e.detail().contains("JSON decoded-element budget"), "{e}");
}

/// A singular nested protobuf message is one decoded element, exactly like
/// JSON's nested object: a `Pod` with an empty `metadata` costs 1 in both,
/// and a fuller `Pod` needs the same minimal `max_elements` in both codecs.
#[test]
fn nested_messages_cost_the_same_elements_in_json_and_protobuf() {
    let mut w = Vec::new();
    let at = |max_elements| DecodeOptions {
        max_elements,
        ..DecodeOptions::default()
    };
    // `{"metadata":{}}` and a zero-length `metadata` (field 1) field.
    let json = br#"{"metadata":{}}"#;
    let pb = [0x0a_u8, 0x00];
    assert_eq!(
        decode_json::<Pod>(json, &at(0), &mut w)
            .unwrap_err()
            .http_status(),
        413
    );
    let e = rk_wire::protobuf::decode_protobuf_body::<Pod>(&pb, &at(0)).unwrap_err();
    assert_eq!(e.http_status(), 413);
    assert!(
        e.detail().contains("protobuf decoded-element budget"),
        "{e}"
    );
    decode_json::<Pod>(json, &at(1), &mut w).unwrap();
    rk_wire::protobuf::decode_protobuf_body::<Pod>(&pb, &at(1)).unwrap();

    // A fuller Pod: the minimal passing budget agrees across codecs.
    let pod = Pod {
        type_meta: Pod::type_meta(),
        metadata: ObjectMeta {
            name: "p".into(),
            labels: Some([("a".to_owned(), "1".to_owned())].into()),
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            containers: Some(vec![
                Container {
                    name: "c".into(),
                    image: "i".into(),
                    ..Container::default()
                },
                Container::default(),
            ]),
            ..PodSpec::default()
        },
        status: PodStatus::default(),
    };
    let mut json = Vec::new();
    encode_json(&pod, &mut json).unwrap();
    let mut pb = Vec::new();
    encode_protobuf_body(&pod, &mut pb).unwrap();
    let min = |ok: &dyn Fn(u32) -> bool| (0..64).find(|&n| ok(n)).unwrap();
    let json_min = min(&|n| decode_json::<Pod>(&json, &at(n), &mut Vec::new()).is_ok());
    let pb_min = min(&|n| rk_wire::protobuf::decode_protobuf_body::<Pod>(&pb, &at(n)).is_ok());
    assert_eq!(
        json_min,
        pb_min,
        "json {} / protobuf {pb:?}",
        String::from_utf8_lossy(&json)
    );
    assert!(json_min >= 5, "{json_min}");
}

// ===========================================================================
// Field validation.
// ===========================================================================

const BAD_POD: &[u8] = br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"a","name":"b","bogus":1},"spec":{"containers":[{"name":"c","image":"i","extra":{"x":[1]}}],"nope":null}}"#;

#[test]
fn field_validation_directives() {
    let mut w = Vec::new();
    let p: Pod = decode_json(BAD_POD, &DecodeOptions::default(), &mut w).unwrap();
    assert_eq!(p.metadata.name, "b");
    assert_eq!(
        w,
        [
            r#"duplicate field "metadata.name""#,
            r#"unknown field "metadata.bogus""#,
            r#"unknown field "spec.containers[0].extra""#,
            r#"unknown field "spec.nope""#,
        ]
    );
    let mut w2 = Vec::new();
    decode_json::<Pod>(
        BAD_POD,
        &DecodeOptions::with_validation(FieldValidation::Ignore),
        &mut w2,
    )
    .unwrap();
    assert!(w2.is_empty());
    let e = decode_json::<Pod>(
        BAD_POD,
        &DecodeOptions::with_validation(FieldValidation::Strict),
        &mut w2,
    )
    .unwrap_err();
    assert_eq!(e.kind(), WireErrorKind::StrictDecoding);
    assert_eq!(
        e.detail(),
        r#"strict decoding error: duplicate field "metadata.name", unknown field "metadata.bogus", unknown field "spec.containers[0].extra", unknown field "spec.nope""#
    );
    assert_eq!(e.to_status().code, 400);
    // Type errors and non-integer numbers are hard failures in every mode.
    let bads: [&[u8]; 3] = [
        br#"{"spec":{"containers":"x"}}"#,
        br#"{"metadata":{"generation":1e2}}"#,
        br#"{"metadata":{"generation":9223372036854775808}}"#,
    ];
    for bad in bads {
        assert!(
            decode_json::<Pod>(
                bad,
                &DecodeOptions::with_validation(FieldValidation::Ignore),
                &mut w2
            )
            .is_err()
        );
    }
}

#[test]
fn null_handling_matches_go() {
    let mut w = Vec::new();
    let p: Pod = decode_json(
        br#"{"metadata":{"name":null,"labels":null,"deletionTimestamp":null},"spec":{"containers":null}}"#,
        &DecodeOptions::default(),
        &mut w,
    )
    .unwrap();
    assert_eq!(p.metadata.name, "");
    assert!(p.metadata.labels.is_none() && p.spec.containers.is_none());
}

// ===========================================================================
// URL / query / negotiation.
// ===========================================================================

proptest! {
    #![proptest_config(ProptestConfig { cases: config().cases.max(256), ..config() })]

    #[test]
    fn resource_paths_parse(
        group in prop_oneof![Just(String::new()), "[a-z]{1,8}\\.k8s\\.io"],
        ns in prop::option::of(dns()),
        resource in "[a-z]{1,10}".prop_filter("routed specially", |r| !matches!(r.as_str(), "namespaces" | "watch" | "proxy")),
        name in prop::option::of(dns()),
        sub in prop::option::of(prop::sample::select(vec!["status", "scale", "log"])),
        get in any::<bool>(),
    ) {
        let mut path = if group.is_empty() { "/api/v1".to_owned() } else { format!("/apis/{group}/v1") };
        if let Some(ns) = &ns {
            path.push_str(&format!("/namespaces/{ns}"));
        }
        path.push('/');
        path.push_str(&resource);
        if let Some(name) = &name {
            path.push('/');
            path.push_str(name);
            if let Some(sub) = sub {
                path.push('/');
                path.push_str(sub);
            }
        }
        let method = if get { Method::Get } else { Method::Delete };
        let mut scratch = UrlScratch::new();
        let ri = parse_request(method, &path, &mut scratch).unwrap();
        prop_assert_eq!(ri.kind, RequestKind::Resource);
        prop_assert_eq!(ri.api_group, group.as_str());
        prop_assert_eq!(ri.namespace, ns.as_deref().unwrap_or(""));
        prop_assert_eq!(ri.resource, resource.as_str());
        prop_assert_eq!(ri.name, name.as_deref().unwrap_or(""));
        let want = match (get, name.is_some()) {
            (true, true) => Verb::Get,
            (true, false) => Verb::List,
            (false, true) => Verb::Delete,
            (false, false) => Verb::DeleteCollection,
        };
        prop_assert_eq!(ri.verb, want);
    }

    #[test]
    fn arbitrary_targets_never_panic(t in "[/a-z0-9%.?=&_-]{0,48}", accept in "[a-z/*;=,.0-9 +-]{0,48}") {
        let mut scratch = UrlScratch::new();
        let _ = parse_request(Method::Get, &t, &mut scratch);
        let ctx = NegotiationContext {
            served: ServedFormats::DEFAULT,
            endpoint: EndpointKind::List,
            tables: true,
        };
        let _ = negotiate_output(&accept, &ctx);
    }

    #[test]
    fn query_values_round_trip(
        label in "[ -~]{0,24}",
        limit in 0_i64..1_000_000,
        rv in "[0-9]{0,8}",
        watch in any::<bool>(),
    ) {
        let enc: String = label
            .bytes()
            .map(|b| if b.is_ascii_alphanumeric() { char::from(b).to_string() } else { format!("%{b:02X}") })
            .collect();
        let raw = format!("labelSelector={enc}&limit={limit}&resourceVersion={rv}&watch={watch}");
        let mut buf = Vec::new();
        let q = parse_query(&raw, &mut buf).unwrap();
        prop_assert_eq!(q.label_selector, label.as_str());
        prop_assert_eq!(q.limit, limit);
        prop_assert_eq!(q.resource_version, rv.as_str());
        prop_assert_eq!(q.watch(), watch);
    }

    #[test]
    fn higher_q_wins_and_zero_excludes(q1 in 0_u8..=9, q2 in 0_u8..=9) {
        let accept = format!("application/json;q=0.{q1},application/vnd.kubernetes.protobuf;q=0.{q2}");
        let ctx = NegotiationContext {
            served: ServedFormats::DEFAULT,
            endpoint: EndpointKind::Get,
            tables: false,
        };
        match negotiate_output(&accept, &ctx) {
            Ok(n) => {
                let want = if q2 > q1 { WireFormat::Protobuf } else { WireFormat::Json };
                prop_assert_eq!(n.format, want);
            }
            Err(e) => {
                prop_assert_eq!(e.http_status(), 406);
                prop_assert!(q1 == 0 && q2 == 0);
            }
        }
    }
}

#[test]
fn unsafe_paths_are_rejected() {
    for p in [
        "/api/v1/../secrets",
        "/api/v1/pods/%2e%2e",
        "/api//v1",
        "/api/v1/pods/a%2fb",
        "/api/v1/pods/a%00",
        "/api/v1/./pods",
    ] {
        let mut scratch = UrlScratch::new();
        let e = parse_request(Method::Get, p, &mut scratch).unwrap_err();
        assert_eq!(e.http_status(), 400, "{p}");
    }
}

#[test]
fn tables_negotiate_for_lists() {
    let ctx = NegotiationContext {
        served: ServedFormats::DEFAULT,
        endpoint: EndpointKind::List,
        tables: true,
    };
    let n = negotiate_output(
        "application/json;as=Table;v=v1;g=meta.k8s.io, application/json",
        &ctx,
    )
    .unwrap();
    assert_eq!(n.target, Target::Table);
    let n = negotiate_output(
        "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1",
        &ctx,
    )
    .unwrap();
    assert_eq!(
        (n.format, n.target),
        (WireFormat::Protobuf, Target::PartialObjectMetadataList)
    );
    let e = negotiate_output("application/yaml", &ctx).unwrap_err();
    assert_eq!(e.to_status().code, 406);
}

// ===========================================================================
// Watch framing.
// ===========================================================================

fn chunked(data: &[u8], sizes: &[usize]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut k = 0;
    while i < data.len() {
        let n = sizes
            .get(k % sizes.len().max(1))
            .copied()
            .unwrap_or(7)
            .max(1);
        let end = (i + n).min(data.len());
        out.push(data[i..end].to_vec());
        i = end;
        k += 1;
    }
    out
}

const EVENTS: [EventType; 5] = [
    EventType::Added,
    EventType::Modified,
    EventType::Deleted,
    EventType::Bookmark,
    EventType::Error,
];

proptest! {
    #![proptest_config(config())]

    #[test]
    fn watch_streams_survive_any_split(
        pods in prop::collection::vec((0_usize..5, pod()), 1..4),
        sizes in prop::collection::vec(1_usize..40, 1..6),
    ) {
        let opts = DecodeOptions::default();
        let mut json = Vec::new();
        let mut proto = Vec::new();
        for (ev, p) in &pods {
            rk_wire::write_json_event(EVENTS[*ev], p, &mut json).unwrap();
            rk_wire::write_proto_event(EVENTS[*ev], p, &mut proto).unwrap();
        }
        let mut jd = JsonWatchDecoder::default();
        let mut pd = ProtoWatchDecoder::default();
        let (mut jn, mut pn) = (0, 0);
        let mut w = Vec::new();
        for chunk in chunked(&json, &sizes) {
            jd.push(&chunk);
            while let Some(f) = jd.next_frame().map_err(fail)? {
                let (ev, p) = &pods[jn];
                prop_assert_eq!(f.event, EVENTS[*ev]);
                let back: Pod = decode(f.object, WireFormat::Json, &opts, &mut w).map_err(fail)?;
                prop_assert_eq!(&back, p);
                jn += 1;
            }
        }
        for chunk in chunked(&proto, &sizes) {
            pd.push(&chunk);
            while let Some(f) = pd.next_frame().map_err(fail)? {
                let (ev, p) = &pods[pn];
                prop_assert_eq!(f.event, EVENTS[*ev]);
                let back: Pod = decode(f.object, WireFormat::Protobuf, &opts, &mut w).map_err(fail)?;
                prop_assert_eq!(&back, p);
                pn += 1;
            }
        }
        prop_assert_eq!((jn, pn), (pods.len(), pods.len()));
        jd.finish().map_err(fail)?;
        pd.finish().map_err(fail)?;
    }
}

#[test]
fn pretty_json_watch_frames_are_reassembled() {
    let mut out = Vec::new();
    indent_json(
        br#"{"type":"ADDED","object":{"kind":"Pod","a":[1,2]}}"#,
        &mut out,
    );
    out.extend_from_slice(b"\n\n");
    let mut d = JsonWatchDecoder::default();
    for b in &out {
        d.push(std::slice::from_ref(b));
    }
    let f = d.next_frame().unwrap().unwrap();
    assert_eq!(f.event, EventType::Added);
    assert!(d.next_frame().unwrap().is_none());
    d.finish().unwrap();
    let mut bad = JsonWatchDecoder::default();
    bad.push(br#"{"type":"NOPE","object":{}}"#);
    bad.push(b"\n");
    assert_eq!(bad.next_frame().unwrap_err().kind(), WireErrorKind::Frame);
}

// ===========================================================================
// Table / PartialObjectMetadata.
// ===========================================================================

const NOW: i64 = 1_700_000_000;

fn cells_json(t: &Table, row: usize) -> String {
    let cells = t.rows.as_ref().unwrap()[row].cells.as_ref().unwrap();
    // Cells are HTML-escaped JSON (`\u003cnone\u003e`); show strings decoded.
    let parts: Vec<String> = cells
        .iter()
        .map(|c| {
            let raw = c.as_json();
            if raw.first() == Some(&b'"') {
                let mut s = String::new();
                rk_api_meta::decode_json_string(raw, 0, &mut s).unwrap();
                format!("\"{s}\"")
            } else {
                String::from_utf8_lossy(raw).into_owned()
            }
        })
        .collect();
    parts.join(",")
}

fn running_pod() -> Pod {
    Pod {
        type_meta: Pod::type_meta(),
        metadata: ObjectMeta {
            name: "web-0".into(),
            namespace: "default".into(),
            resource_version: "42".into(),
            creation_timestamp: Time::from_unix_seconds(NOW - 3 * 3600 - 120),
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            containers: Some(vec![
                Container {
                    name: "a".into(),
                    ..Container::default()
                },
                Container {
                    name: "b".into(),
                    ..Container::default()
                },
            ]),
            node_name: "node-1".into(),
            ..PodSpec::default()
        },
        status: PodStatus {
            phase: "Running".into(),
            pod_ips: vec![PodIP {
                ip: "10.0.0.7".into(),
            }],
            container_statuses: vec![
                ContainerStatus {
                    name: "a".into(),
                    ready: true,
                    restart_count: 2,
                    state: ContainerState {
                        running: Some(Box::new(ContainerStateRunning {
                            started_at: Time::from_unix_seconds(NOW - 60),
                        })),
                        ..ContainerState::default()
                    },
                    last_state: ContainerState {
                        terminated: Some(Box::new(ContainerStateTerminated {
                            exit_code: 1,
                            finished_at: Time::from_unix_seconds(NOW - 65),
                            ..ContainerStateTerminated::default()
                        })),
                        ..ContainerState::default()
                    },
                    ..ContainerStatus::default()
                },
                ContainerStatus {
                    name: "b".into(),
                    state: ContainerState {
                        waiting: Some(Box::new(ContainerStateWaiting {
                            reason: "CrashLoopBackOff".into(),
                            ..ContainerStateWaiting::default()
                        })),
                        ..ContainerState::default()
                    },
                    ..ContainerStatus::default()
                },
            ],
            ..PodStatus::default()
        },
    }
}

#[test]
fn pod_table_matches_kubectl() {
    let t = rk_wire::table_for_object(&running_pod(), &TableOptions::at(NOW)).unwrap();
    assert_eq!(t.type_meta, TypeMeta::new("meta.k8s.io/v1", "Table"));
    assert_eq!(t.metadata.resource_version, "42");
    let names: Vec<&str> = t
        .column_definitions
        .as_ref()
        .unwrap()
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "Name",
            "Ready",
            "Status",
            "Restarts",
            "Age",
            "IP",
            "Node",
            "Nominated Node",
            "Readiness Gates"
        ]
    );
    assert_eq!(
        cells_json(&t, 0),
        r#""web-0","1/2","CrashLoopBackOff","2 (65s ago)","3h2m","10.0.0.7","node-1","<none>","<none>""#
    );
    let mut out = Vec::new();
    encode_json(&t, &mut out).unwrap();
    let s = String::from_utf8(out).unwrap();
    assert!(s.starts_with(r#"{"kind":"Table","apiVersion":"meta.k8s.io/v1","metadata":{"resourceVersion":"42"},"columnDefinitions":[{"name":"Name","type":"string","format":"name","description":"Name must be unique"#), "{s}");
    assert!(s.contains(r#""object":{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{"name":"web-0","namespace":"default","resourceVersion":"42","creationTimestamp":"2023-11-14T19:11:20Z"}}"#), "{s}");
}

#[test]
fn pod_status_state_machine() {
    let mut p = running_pod();
    p.spec.init_containers = vec![Container {
        name: "init".into(),
        ..Container::default()
    }];
    p.status.init_container_statuses = vec![ContainerStatus {
        name: "init".into(),
        ..ContainerStatus::default()
    }];
    let t = rk_wire::table_for_object(&p, &TableOptions::at(NOW)).unwrap();
    assert!(cells_json(&t, 0).contains(r#""Init:0/1""#));
    p.status.init_container_statuses[0].state.terminated =
        Some(Box::new(ContainerStateTerminated {
            exit_code: 3,
            ..ContainerStateTerminated::default()
        }));
    let t = rk_wire::table_for_object(&p, &TableOptions::at(NOW)).unwrap();
    assert!(cells_json(&t, 0).contains(r#""Init:ExitCode:3""#));
    let mut p = running_pod();
    p.status.phase = "Succeeded".into();
    p.metadata.deletion_timestamp = Some(Time::from_unix_seconds(NOW));
    p.status.container_statuses.truncate(1);
    p.status.container_statuses[0].state = ContainerState {
        terminated: Some(Box::new(ContainerStateTerminated {
            reason: "Completed".into(),
            ..ContainerStateTerminated::default()
        })),
        ..ContainerState::default()
    };
    let t = rk_wire::table_for_object(&p, &TableOptions::at(NOW)).unwrap();
    let row = &t.rows.as_ref().unwrap()[0];
    assert_eq!(row.conditions[0].reason, "Succeeded");
    assert!(cells_json(&t, 0).contains(r#""Completed""#));
    p.status.phase = "Running".into();
    let t = rk_wire::table_for_object(&p, &TableOptions::at(NOW)).unwrap();
    assert!(cells_json(&t, 0).contains(r#""Terminating""#));
}

#[test]
fn other_printers_match_kubectl() {
    let meta = |name: &str| ObjectMeta {
        name: name.into(),
        creation_timestamp: Time::from_unix_seconds(NOW - 50 * 3600),
        labels: Some(
            [(
                "node-role.kubernetes.io/control-plane".to_owned(),
                String::new(),
            )]
            .into(),
        ),
        ..ObjectMeta::default()
    };
    let opts = TableOptions::at(NOW);
    let svc = Service {
        metadata: meta("kubernetes"),
        spec: ServiceSpec {
            type_: "ClusterIP".into(),
            cluster_ips: vec!["10.96.0.1".into()],
            ports: vec![ServicePort {
                port: 443,
                protocol: "TCP".into(),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    };
    let t = rk_wire::table_for_object(&svc, &opts).unwrap();
    assert_eq!(
        cells_json(&t, 0),
        r#""kubernetes","ClusterIP","10.96.0.1","<none>","443/TCP","2d2h","<none>""#
    );
    let mut node = Node {
        metadata: meta("cp"),
        ..Node::default()
    };
    node.spec.unschedulable = true;
    let t = rk_wire::table_for_object(&node, &opts).unwrap();
    assert_eq!(
        cells_json(&t, 0),
        r#""cp","Unknown,SchedulingDisabled","control-plane","2d2h","","<none>","<none>","<unknown>","<unknown>","<unknown>""#
    );
    let d = Deployment {
        metadata: meta("web"),
        spec: DeploymentSpec {
            replicas: Some(3),
            selector: Some(Box::new(LabelSelector {
                match_labels: Some([("app".to_owned(), "web".to_owned())].into()),
                ..LabelSelector::default()
            })),
            ..DeploymentSpec::default()
        },
        status: DeploymentStatus {
            ready_replicas: 2,
            updated_replicas: 3,
            available_replicas: 2,
            ..DeploymentStatus::default()
        },
        ..Deployment::default()
    };
    let t = rk_wire::table_for_object(&d, &opts).unwrap();
    assert_eq!(
        cells_json(&t, 0),
        r#""web","2/3",3,2,"2d2h","","","app=web""#
    );
    let l = Lease {
        metadata: meta("l"),
        spec: LeaseSpec {
            holder_identity: Some("me".into()),
            ..LeaseSpec::default()
        },
        ..Lease::default()
    };
    assert_eq!(
        cells_json(&rk_wire::table_for_object(&l, &opts).unwrap(), 0),
        r#""l","me","2d2h""#
    );
    let es = EndpointSlice {
        metadata: meta("es"),
        address_type: "IPv4".into(),
        endpoints: Some(vec![Endpoint {
            addresses: Some(vec![
                "1.1.1.1".into(),
                "2.2.2.2".into(),
                "3.3.3.3".into(),
                "4.4.4.4".into(),
            ]),
            ..Endpoint::default()
        }]),
        ports: Some(vec![
            EndpointPort {
                port: Some(80),
                ..EndpointPort::default()
            },
            EndpointPort {
                name: Some("dns".into()),
                ..EndpointPort::default()
            },
        ]),
        ..EndpointSlice::default()
    };
    assert_eq!(
        cells_json(&rk_wire::table_for_object(&es, &opts).unwrap(), 0),
        r#""es","IPv4","80,dns","1.1.1.1,2.2.2.2,3.3.3.3 + 1 more...","2d2h""#
    );
    let cr = ClusterRole {
        metadata: meta("admin"),
        ..ClusterRole::default()
    };
    assert_eq!(
        cells_json(&rk_wire::table_for_object(&cr, &opts).unwrap(), 0),
        r#""admin","2023-11-12T20:13:20Z""#
    );
    let ev = Event {
        metadata: meta("ev"),
        involved_object: ObjectReference {
            kind: "Pod".into(),
            name: "web-0".into(),
            ..ObjectReference::default()
        },
        reason: "Started".into(),
        message: " hi ".into(),
        source: EventSource {
            component: "kubelet".into(),
            host: "n1".into(),
        },
        last_timestamp: Time::from_unix_seconds(NOW - 30),
        type_: "Normal".into(),
        ..Event::default()
    };
    assert_eq!(
        cells_json(&rk_wire::table_for_object(&ev, &opts).unwrap(), 0),
        r#""30s","Normal","Started","pod/web-0","","kubelet, n1","hi","<unknown>",1,"ev""#
    );
    let cm = ConfigMap {
        metadata: meta("cm"),
        data: Some([("a".to_owned(), "b".to_owned())].into()),
        ..ConfigMap::default()
    };
    assert_eq!(
        cells_json(&rk_wire::table_for_object(&cm, &opts).unwrap(), 0),
        r#""cm",1,"2d2h""#
    );
    assert_eq!(<Secret as Printer>::COLUMNS.len(), 4);
}

/// `response.go#L384-L406`: an `initial-events-end` bookmark keeps its
/// `PartialObjectMetadata` under `includeObject=None`.
#[test]
fn initial_events_end_bookmark_keeps_partial_metadata() {
    let mut opts = TableOptions::at(NOW);
    opts.include_object = IncludeObject::None;
    let mut bookmark = Pod {
        metadata: ObjectMeta {
            resource_version: "77".into(),
            annotations: Some(
                [(
                    rk_wire::table::INITIAL_EVENTS_END_ANNOTATION.to_owned(),
                    "true".to_owned(),
                )]
                .into(),
            ),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    let t = rk_wire::table_for_object(&bookmark, &opts).unwrap();
    let raw = t.rows.as_ref().unwrap()[0].object.raw().unwrap().to_vec();
    let mut w = Vec::new();
    let p: PartialObjectMetadata = decode_json(&raw, &DecodeOptions::default(), &mut w).unwrap();
    assert_eq!(
        p.type_meta,
        TypeMeta::new("meta.k8s.io/v1", "PartialObjectMetadata")
    );
    assert_eq!(p.metadata, bookmark.metadata);
    // Only the `"true"` value marks the bookmark; ordinary rows stay null.
    bookmark.metadata.annotations.as_mut().unwrap().insert(
        rk_wire::table::INITIAL_EVENTS_END_ANNOTATION.to_owned(),
        "false".into(),
    );
    let t = rk_wire::table_for_object(&bookmark, &opts).unwrap();
    assert!(t.rows.as_ref().unwrap()[0].object.raw().is_none());
    let t = rk_wire::table_for_object(&running_pod(), &opts).unwrap();
    assert!(t.rows.as_ref().unwrap()[0].object.raw().is_none());
}

/// `includeObject=Object` rows carry the item's `kind` / `apiVersion` even
/// when the list item struct leaves `TypeMeta` empty.
#[test]
fn include_object_rows_carry_type_meta() {
    let mut opts = TableOptions::at(NOW);
    opts.include_object = IncludeObject::Object;
    let mut pod = running_pod();
    pod.type_meta = TypeMeta::default();
    let t =
        rk_wire::table_for_list(std::slice::from_ref(&pod), &ListMeta::default(), &opts).unwrap();
    let raw = t.rows.as_ref().unwrap()[0].object.raw().unwrap().to_vec();
    assert!(
        raw.starts_with(br#"{"kind":"Pod","apiVersion":"v1","metadata":{"#),
        "{}",
        String::from_utf8_lossy(&raw)
    );
    let mut w = Vec::new();
    let back: Pod = decode_json(&raw, &DecodeOptions::default(), &mut w).unwrap();
    assert_eq!(back, running_pod());
    // Only `kind` set: `apiVersion` is filled in, `kind` kept.
    pod.type_meta.kind = "Pod".into();
    let t = rk_wire::table_for_object(&pod, &opts).unwrap();
    let raw = t.rows.as_ref().unwrap()[0].object.raw().unwrap().to_vec();
    assert!(raw.starts_with(br#"{"kind":"Pod","apiVersion":"v1","metadata":{"#));
    let d = Deployment {
        metadata: ObjectMeta {
            name: "d".into(),
            ..ObjectMeta::default()
        },
        ..Deployment::default()
    };
    let t = rk_wire::table_for_object(&d, &opts).unwrap();
    let raw = t.rows.as_ref().unwrap()[0].object.raw().unwrap().to_vec();
    assert!(raw.starts_with(br#"{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"#));
    // A complete TypeMeta is left untouched.
    let t = rk_wire::table_for_object(&running_pod(), &opts).unwrap();
    let raw = t.rows.as_ref().unwrap()[0].object.raw().unwrap().to_vec();
    let mut direct = Vec::new();
    encode_json(&running_pod(), &mut direct).unwrap();
    assert_eq!(raw, direct);
}

/// `printers.go` `printPod`: a lower-index `Completed` container does not
/// hide a higher-index container's non-zero exit (`errorReason`).
#[test]
fn pod_status_keeps_failed_container_reason() {
    let terminated = |reason: &str, exit_code: i32| ContainerStatus {
        state: ContainerState {
            terminated: Some(Box::new(ContainerStateTerminated {
                reason: reason.into(),
                exit_code,
                ..ContainerStateTerminated::default()
            })),
            ..ContainerState::default()
        },
        ..ContainerStatus::default()
    };
    let running = ContainerStatus {
        ready: true,
        state: ContainerState {
            running: Some(Box::new(ContainerStateRunning::default())),
            ..ContainerState::default()
        },
        ..ContainerStatus::default()
    };
    let status_of = |statuses: Vec<ContainerStatus>, ready: bool| {
        let mut pod = running_pod();
        pod.status.container_statuses = statuses;
        if ready {
            pod.status.conditions = vec![PodCondition {
                type_: "Ready".into(),
                status: "True".into(),
                ..PodCondition::default()
            }];
        }
        let t = rk_wire::table_for_object(&pod, &TableOptions::at(NOW)).unwrap();
        String::from_utf8_lossy(t.rows.unwrap()[0].cells.as_ref().unwrap()[2].as_json())
            .into_owned()
    };
    assert_eq!(
        status_of(
            vec![terminated("Completed", 0), terminated("Error", 1)],
            false
        ),
        r#""Error""#
    );
    assert_eq!(
        status_of(vec![terminated("Completed", 0), terminated("", 137)], false),
        r#""ExitCode:137""#
    );
    assert_eq!(
        status_of(
            vec![terminated("Error", 2), terminated("Completed", 0)],
            false
        ),
        r#""Error""#
    );
    // A running container in a Ready pod still reports Running.
    assert_eq!(
        status_of(
            vec![
                terminated("Completed", 0),
                terminated("Error", 1),
                running.clone()
            ],
            true
        ),
        r#""Running""#
    );
    // Not Ready: the failure wins over NotReady.
    assert_eq!(
        status_of(
            vec![
                terminated("Completed", 0),
                terminated("Error", 1),
                running.clone()
            ],
            false
        ),
        r#""Error""#
    );
    assert_eq!(
        status_of(vec![terminated("Completed", 0), running], false),
        r#""NotReady""#
    );
}

/// Column descriptions are upstream's swagger docs verbatim.
#[test]
fn service_columns_use_upstream_swagger_docs() {
    let cols = <Service as Printer>::COLUMNS;
    assert!(cols[1].description.starts_with(
        "type determines how the Service is exposed. Defaults to ClusterIP. Valid options are ExternalName, ClusterIP, NodePort, and LoadBalancer."
    ));
    assert!(
        cols[1]
            .description
            .ends_with("#publishing-services-service-types")
    );
    assert!(
        cols[2]
            .description
            .ends_with("#virtual-ips-and-service-proxies")
    );
    assert_eq!(
        cols[4].description,
        "The list of ports that are exposed by this service. More info: https://kubernetes.io/docs/concepts/services-networking/service/#virtual-ips-and-service-proxies"
    );
    assert_eq!((cols[6].name, cols[6].priority), ("Selector", 1));
    assert!(
        cols[6]
            .description
            .contains("Ignored if type is ExternalName.")
    );
    let d = <Deployment as Printer>::COLUMNS;
    assert_eq!((d[2].name, d[2].type_), ("Up-to-date", "string"));
}

#[test]
fn include_object_and_default_convertor() {
    let mut opts = TableOptions::at(NOW);
    let pods = vec![running_pod(), running_pod()];
    let list = ListMeta {
        resource_version: "9".into(),
        continue_: "c".into(),
        ..ListMeta::default()
    };
    opts.include_object = IncludeObject::None;
    opts.no_headers = true;
    let t = rk_wire::table_for_list(&pods, &list, &opts).unwrap();
    assert!(t.column_definitions.is_none());
    assert_eq!(
        (
            t.metadata.resource_version.as_str(),
            t.metadata.continue_.as_str()
        ),
        ("9", "c")
    );
    let row = &t.rows.as_ref().unwrap()[1];
    assert!(row.object.raw().is_none());
    opts.include_object = IncludeObject::Object;
    let t = rk_wire::table_for_list(&pods, &list, &opts).unwrap();
    let raw = t.rows.as_ref().unwrap()[0].object.raw().unwrap().to_vec();
    let mut w = Vec::new();
    let back: Pod = decode_json(&raw, &DecodeOptions::default(), &mut w).unwrap();
    assert_eq!(back, running_pod());
    let empty: Vec<Pod> = Vec::new();
    let t = rk_wire::table_for_list(&empty, &list, &opts).unwrap();
    assert_eq!(t.rows.as_deref().map(<[TableRow]>::len), Some(0));
    let t = rk_wire::default_table_for_list(&empty, &list, &TableOptions::at(NOW)).unwrap();
    assert!(t.rows.is_none());
    let t = rk_wire::default_table_for_object(&running_pod(), &TableOptions::at(NOW)).unwrap();
    assert_eq!(cells_json(&t, 0), r#""web-0","2023-11-14T19:11:20Z""#);
    let names: Vec<&str> = t
        .column_definitions
        .as_ref()
        .unwrap()
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(names, ["Name", "Created At"]);
    assert!(rk_wire::default_table_for_object(&Status::default(), &opts).is_err());
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn partial_projections_match_typed(items in prop::collection::vec(pod(), 0..3), rv in "[0-9]{0,4}", beta in any::<bool>()) {
        let version = if beta { MetaVersion::V1Beta1 } else { MetaVersion::V1 };
        let list = PodList {
            type_meta: PodList::type_meta(),
            metadata: ListMeta { resource_version: rv, ..ListMeta::default() },
            items: (!items.is_empty()).then_some(items),
        };
        let typed = rk_wire::to_partial_list(&list, version).map_err(fail)?;
        let mut a = Vec::new();
        encode_json(&typed, &mut a).map_err(fail)?;
        let mut b = Vec::new();
        rk_wire::encode_partial_list_json(&list, version, &mut b).map_err(fail)?;
        prop_assert_eq!(String::from_utf8_lossy(&a), String::from_utf8_lossy(&b));
        let mut p = Vec::new();
        rk_wire::encode_partial_list_protobuf(&list, version, &mut p).map_err(fail)?;
        let mut q = Vec::new();
        rk_wire::encode_protobuf(&typed, &mut q).map_err(fail)?;
        // The typed projection is numbered by its own `apiVersion` (meta/v1beta1
        // swaps `items = 1, metadata = 2`), so both encoders agree byte for byte.
        prop_assert_eq!(&p, &q);
        let back: PartialObjectMetadataList =
            rk_wire::decode_protobuf(&p, &DecodeOptions::default()).map_err(fail)?;
        prop_assert_eq!(back, partial_list_wire_form(&typed));
        for (pod, partial) in list.items.iter().flatten().zip(typed.items.iter().flatten()) {
            prop_assert_eq!(&partial.metadata, &pod.metadata);
            let one = rk_wire::to_partial(pod, version).map_err(fail)?;
            prop_assert_eq!(&one, partial);
            let mut x = Vec::new();
            rk_wire::encode_partial_protobuf(pod, version, &mut x).map_err(fail)?;
            let mut y = Vec::new();
            rk_wire::encode_protobuf(&one, &mut y).map_err(fail)?;
            prop_assert_eq!(x, y);
        }
    }
}

/// `typed` as a protobuf round trip yields it: item `TypeMeta` is JSON-only
/// (no protobuf tag), so decoded items carry an empty one.
fn partial_list_wire_form(typed: &PartialObjectMetadataList) -> PartialObjectMetadataList {
    let mut want = typed.clone();
    for item in want.items.iter_mut().flatten() {
        item.type_meta = TypeMeta::default();
    }
    want
}

/// `encode_protobuf` / `decode_protobuf` number a `PartialObjectMetadataList`
/// body by its `apiVersion`: `meta.k8s.io/v1` `metadata = 1, items = 2`,
/// `meta.k8s.io/v1beta1` `items = 1, metadata = 2`. Empty and populated lists
/// of both versions round-trip field for field and match the streaming
/// projection byte for byte (an empty v1beta1 list must not decode its
/// `ListMeta` as a spurious item).
#[test]
fn partial_object_metadata_list_protobuf_tags_follow_api_version() {
    use rk_wire::protobuf::{WireVal, next_field};
    let pod = |name: &str| Pod {
        type_meta: Pod::type_meta(),
        metadata: ObjectMeta {
            name: name.into(),
            namespace: "ns".into(),
            uid: format!("uid-{name}"),
            resource_version: "42".into(),
            labels: Some(BTreeMap::from([("app".to_owned(), name.to_owned())])),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    for version in [MetaVersion::V1, MetaVersion::V1Beta1] {
        for items in [vec![], vec![pod("a"), pod("b")]] {
            let n = items.len();
            let list = PodList {
                type_meta: PodList::type_meta(),
                metadata: ListMeta {
                    resource_version: "77".into(),
                    continue_: "next".into(),
                    ..ListMeta::default()
                },
                items: (!items.is_empty()).then_some(items),
            };
            let typed = rk_wire::to_partial_list(&list, version).unwrap();
            assert_eq!(typed.type_meta.api_version, version.api_version());
            let mut typed_pb = Vec::new();
            rk_wire::encode_protobuf(&typed, &mut typed_pb).unwrap();
            let mut streamed = Vec::new();
            rk_wire::encode_partial_list_protobuf(&list, version, &mut streamed).unwrap();
            assert_eq!(typed_pb, streamed, "{version:?} n={n}");
            let mut as_pb = Vec::new();
            rk_wire::encode_protobuf_as(
                &typed,
                version.api_version(),
                "PartialObjectMetadataList",
                &mut as_pb,
            )
            .unwrap();
            assert_eq!(as_pb, streamed, "{version:?} n={n}");

            // Exact field numbering of the body.
            let u = rk_wire::parse_unknown(&typed_pb).unwrap();
            assert_eq!(u.api_version, version.api_version());
            let (meta_tag, items_tag) = rk_wire::partial::partial_list_tags(version);
            let mut i = 0;
            let mut seen = Vec::new();
            while i < u.raw.len() {
                let (tag, v) = next_field(u.raw, &mut i).unwrap();
                assert!(matches!(v, WireVal::Bytes(_)));
                seen.push(tag);
            }
            let mut want = vec![items_tag; n];
            if meta_tag < items_tag {
                want.insert(0, meta_tag);
            } else {
                want.push(meta_tag);
            }
            assert_eq!(seen, want, "{version:?} n={n}");

            // Field-for-field round trip.
            let back: PartialObjectMetadataList =
                rk_wire::decode_protobuf(&typed_pb, &DecodeOptions::default()).unwrap();
            assert_eq!(back, partial_list_wire_form(&typed), "{version:?} n={n}");
            assert_eq!(back.items.as_ref().map_or(0, Vec::len), n);
            assert_eq!(back.metadata.resource_version, "77");
            assert_eq!(back.metadata.continue_, "next");
            for (got, src) in back.items.iter().flatten().zip(list.items.iter().flatten()) {
                assert_eq!(got.metadata, src.metadata);
            }
        }
    }
}

/// Every generated served kind carries its own GVK (`Message::GVK`), not just
/// the groups `rk-wire` links: `events.k8s.io/v1` `Event` is distinct from
/// core `v1` `Event` for envelope verification, envelope defaulting and Table
/// row `TypeMeta` stamping.
#[test]
fn events_v1_event_gvk_is_verified_defaulted_and_stamped() {
    use rk_api_events::{Event as EventsEvent, EventList as EventsEventList};
    use rk_api_meta::schema::Gvk;
    use rk_wire::protobuf::registered_gvk;

    assert_eq!(
        registered_gvk::<EventsEvent>(),
        Some(Gvk::new("events.k8s.io", "v1", "Event"))
    );
    assert_eq!(
        registered_gvk::<EventsEventList>(),
        Some(Gvk::new("events.k8s.io", "v1", "EventList"))
    );
    assert_eq!(registered_gvk::<Event>(), Some(Gvk::new("", "v1", "Event")));
    assert_eq!(
        registered_gvk::<rk_api_core::core_v1::EventList>(),
        Some(Gvk::new("", "v1", "EventList"))
    );

    let opts = DecodeOptions::default();
    let ev = EventsEvent {
        metadata: ObjectMeta {
            name: "e1".into(),
            namespace: "ns".into(),
            ..ObjectMeta::default()
        },
        reason: "Started".into(),
        note: "started container".into(),
        type_: "Normal".into(),
        ..EventsEvent::default()
    };
    let mut out = Vec::new();

    // A core `v1/Event` envelope is a foreign kind for `events.k8s.io/v1`.
    rk_wire::encode_protobuf_as(&ev, "v1", "Event", &mut out).unwrap();
    let e = rk_wire::decode_protobuf::<EventsEvent>(&out, &opts).unwrap_err();
    assert_eq!(e.kind(), WireErrorKind::Protobuf, "{e}");
    assert!(e.detail().contains("events.k8s.io/v1, Kind=Event"), "{e}");
    // ...and vice versa.
    out.clear();
    rk_wire::encode_protobuf_as(&ev, "events.k8s.io/v1", "Event", &mut out).unwrap();
    assert!(rk_wire::decode_protobuf::<Event>(&out, &opts).is_err());
    let back: EventsEvent = rk_wire::decode_protobuf(&out, &opts).unwrap();
    assert_eq!(back.type_meta, EventsEvent::type_meta());

    // An empty envelope `apiVersion` (and kind) defaults to `events.k8s.io/v1`.
    for kind in ["Event", ""] {
        out.clear();
        rk_wire::encode_protobuf_as(&ev, "", kind, &mut out).unwrap();
        let back: EventsEvent = rk_wire::decode_protobuf(&out, &opts).unwrap();
        assert_eq!(
            back.type_meta,
            TypeMeta::new("events.k8s.io/v1", "Event"),
            "{kind:?}"
        );
        let mut want = ev.clone();
        want.type_meta = EventsEvent::type_meta();
        assert_eq!(back, want);
    }
    // Lists too.
    out.clear();
    let list = EventsEventList {
        items: Some(vec![ev.clone()]),
        ..EventsEventList::default()
    };
    rk_wire::encode_protobuf_as(&list, "", "", &mut out).unwrap();
    let back: EventsEventList = rk_wire::decode_protobuf(&out, &opts).unwrap();
    assert_eq!(back.type_meta, EventsEventList::type_meta());
    out.clear();
    rk_wire::encode_protobuf_as(&list, "v1", "EventList", &mut out).unwrap();
    assert!(rk_wire::decode_protobuf::<EventsEventList>(&out, &opts).is_err());

    // Table rows of items with an empty TypeMeta get `kind` / `apiVersion`.
    let mut topts = TableOptions::at(NOW);
    topts.include_object = IncludeObject::Object;
    let t =
        rk_wire::default_table_for_list(std::slice::from_ref(&ev), &ListMeta::default(), &topts)
            .unwrap();
    let raw = t.rows.as_ref().unwrap()[0].object.raw().unwrap().to_vec();
    assert!(
        raw.starts_with(br#"{"kind":"Event","apiVersion":"events.k8s.io/v1","metadata":{"#),
        "{}",
        String::from_utf8_lossy(&raw)
    );
    let t = rk_wire::default_table_for_object(&ev, &topts).unwrap();
    let raw = t.rows.as_ref().unwrap()[0].object.raw().unwrap().to_vec();
    assert!(raw.starts_with(br#"{"kind":"Event","apiVersion":"events.k8s.io/v1","#));
    let mut w = Vec::new();
    let back: EventsEvent = decode_json(&raw, &DecodeOptions::default(), &mut w).unwrap();
    assert_eq!(back.type_meta, EventsEvent::type_meta());
}

/// Round-trips one generated object (and verifies its `Message::GVK`,
/// strict JSON round-trip, `k8s\0` protobuf round-trip, empty-envelope GVK
/// defaulting, and foreign-GVK rejection).
fn assert_object_roundtrip<M>(
    obj: &M,
    group: &'static str,
    version: &'static str,
    kind: &'static str,
) where
    M: rk_api_meta::schema::Message + Clone + PartialEq + std::fmt::Debug,
{
    use rk_api_meta::schema::Gvk;
    use rk_wire::protobuf::registered_gvk;

    let want_gvk = Gvk::new(group, version, kind);
    assert_eq!(
        registered_gvk::<M>(),
        Some(want_gvk),
        "{group}/{version} {kind} Message::GVK"
    );

    let strict = DecodeOptions {
        validation: FieldValidation::Strict,
        ..DecodeOptions::default()
    };

    // JSON round-trip (Strict mode, zero warnings).
    let mut json_buf = Vec::new();
    rk_wire::encode_json(obj, &mut json_buf).unwrap();
    let mut warnings = Vec::new();
    let from_json: M = decode_json(&json_buf, &strict, &mut warnings).unwrap();
    assert!(
        warnings.is_empty(),
        "{group}/{version} {kind}: unexpected JSON warnings: {warnings:?}"
    );
    assert_eq!(
        &from_json, obj,
        "{group}/{version} {kind}: JSON round-trip mismatch"
    );

    // Protobuf round-trip with k8s\0 magic envelope.
    let mut pb_buf = Vec::new();
    rk_wire::encode_protobuf(obj, &mut pb_buf).unwrap();
    assert!(
        pb_buf.starts_with(b"k8s\0"),
        "{group}/{version} {kind}: missing k8s\\0 magic"
    );
    let from_pb: M = rk_wire::decode_protobuf(&pb_buf, &strict).unwrap();
    assert_eq!(
        &from_pb, obj,
        "{group}/{version} {kind}: Protobuf round-trip mismatch"
    );

    // Empty envelope defaults to the type's own `Message::GVK`.
    pb_buf.clear();
    rk_wire::encode_protobuf_as(obj, "", "", &mut pb_buf).unwrap();
    let defaulted: M = rk_wire::decode_protobuf(&pb_buf, &strict).unwrap();
    assert_eq!(
        &defaulted, obj,
        "{group}/{version} {kind}: empty-envelope defaulting mismatch"
    );

    // Foreign GVK envelope must be rejected.
    pb_buf.clear();
    rk_wire::encode_protobuf_as(obj, "foreign.example.com/v99", "WrongKind", &mut pb_buf).unwrap();
    let err = rk_wire::decode_protobuf::<M>(&pb_buf, &strict).unwrap_err();
    assert_eq!(
        err.kind(),
        WireErrorKind::Protobuf,
        "{group}/{version} {kind}: expected Protobuf GVK error, got {err}"
    );
}

/// Helper for building a minimal `ObjectMeta` with name and optional namespace.
fn corpus_meta(name: &str, namespace: Option<&str>) -> ObjectMeta {
    ObjectMeta {
        name: name.into(),
        namespace: namespace.unwrap_or_default().into(),
        labels: Some(BTreeMap::from([("app".into(), "corpus".into())])),
        ..ObjectMeta::default()
    }
}

/// Extended corpus round-trip across EVERY built-in Kubernetes v1.37.3 API
/// group-version (Phase-1 + Phase-2 `rk-api-groups-rest`): JSON (Strict) +
/// `k8s\0` Protobuf round-trip + `Message::GVK` verification for representative
/// objects from all 28 served group-versions.
#[test]
fn all_builtin_v137_groups_json_and_protobuf_roundtrip() {
    use rk_api_meta::Quantity;
    use rk_api_meta::schema::Gvk;
    use rk_wire::protobuf::registered_gvk;

    // 1. core/v1
    let cm = rk_api_core::ConfigMap {
        type_meta: rk_api_core::ConfigMap::type_meta(),
        metadata: corpus_meta("cm-1", Some("default")),
        data: Some(BTreeMap::from([("k".into(), "v".into())])),
        ..rk_api_core::ConfigMap::default()
    };
    assert_object_roundtrip(&cm, "", "v1", "ConfigMap");

    // 2. apps/v1
    let dep = rk_api_apps::Deployment {
        type_meta: rk_api_apps::Deployment::type_meta(),
        metadata: corpus_meta("web", Some("default")),
        spec: rk_api_apps::DeploymentSpec {
            replicas: Some(3),
            ..rk_api_apps::DeploymentSpec::default()
        },
        ..rk_api_apps::Deployment::default()
    };
    assert_object_roundtrip(&dep, "apps", "v1", "Deployment");

    // 3. authentication.k8s.io/v1
    let tr = rk_api_authentication::TokenReview {
        type_meta: rk_api_authentication::TokenReview::type_meta(),
        metadata: corpus_meta("tr-1", None),
        spec: rk_api_authentication::TokenReviewSpec {
            token: "eyJhbGciOi".into(),
            audiences: vec!["https://kubernetes.default.svc".into()],
        },
        ..rk_api_authentication::TokenReview::default()
    };
    assert_object_roundtrip(&tr, "authentication.k8s.io", "v1", "TokenReview");

    // 4. authorization.k8s.io/v1
    let sar = rk_api_authorization::SubjectAccessReview {
        type_meta: rk_api_authorization::SubjectAccessReview::type_meta(),
        metadata: corpus_meta("sar-1", None),
        spec: rk_api_authorization::SubjectAccessReviewSpec {
            user: "system:admin".into(),
            groups: vec!["system:masters".into()],
            ..rk_api_authorization::SubjectAccessReviewSpec::default()
        },
        ..rk_api_authorization::SubjectAccessReview::default()
    };
    assert_object_roundtrip(&sar, "authorization.k8s.io", "v1", "SubjectAccessReview");

    // 5. autoscaling/v1 & autoscaling/v2
    let hpa_v1 = rk_api_autoscaling::HorizontalPodAutoscaler {
        type_meta: rk_api_autoscaling::HorizontalPodAutoscaler::type_meta(),
        metadata: corpus_meta("web-hpa", Some("default")),
        spec: rk_api_autoscaling::HorizontalPodAutoscalerSpec {
            scale_target_ref: rk_api_autoscaling::CrossVersionObjectReference {
                kind: "Deployment".into(),
                name: "web".into(),
                api_version: "apps/v1".into(),
            },
            min_replicas: Some(2),
            max_replicas: 10,
            target_cpu_utilization_percentage: Some(80),
        },
        ..rk_api_autoscaling::HorizontalPodAutoscaler::default()
    };
    assert_object_roundtrip(&hpa_v1, "autoscaling", "v1", "HorizontalPodAutoscaler");

    let hpa_v2 = rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscaler {
        type_meta: rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscaler::type_meta(),
        metadata: corpus_meta("web-hpa-v2", Some("default")),
        spec: rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscalerSpec {
            scale_target_ref: rk_api_autoscaling::autoscaling_v2::CrossVersionObjectReference {
                kind: "Deployment".into(),
                name: "web".into(),
                api_version: "apps/v1".into(),
            },
            min_replicas: Some(1),
            max_replicas: 8,
            metrics: vec![rk_api_autoscaling::autoscaling_v2::MetricSpec {
                type_: "Resource".into(),
                resource: Some(Box::new(
                    rk_api_autoscaling::autoscaling_v2::ResourceMetricSource {
                        name: "cpu".into(),
                        target: rk_api_autoscaling::autoscaling_v2::MetricTarget {
                            type_: "Utilization".into(),
                            average_utilization: Some(75),
                            ..rk_api_autoscaling::autoscaling_v2::MetricTarget::default()
                        },
                    },
                )),
                ..rk_api_autoscaling::autoscaling_v2::MetricSpec::default()
            }],
            behavior: None,
        },
        ..rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscaler::default()
    };
    assert_object_roundtrip(&hpa_v2, "autoscaling", "v2", "HorizontalPodAutoscaler");

    // 6. coordination.k8s.io/v1
    let lease = rk_api_coordination::Lease {
        type_meta: rk_api_coordination::Lease::type_meta(),
        metadata: corpus_meta("kube-scheduler", Some("kube-system")),
        spec: rk_api_coordination::LeaseSpec {
            holder_identity: Some("node-a".into()),
            lease_duration_seconds: Some(15),
            ..rk_api_coordination::LeaseSpec::default()
        },
    };
    assert_object_roundtrip(&lease, "coordination.k8s.io", "v1", "Lease");

    // 7. discovery.k8s.io/v1
    let es = rk_api_discovery::EndpointSlice {
        type_meta: rk_api_discovery::EndpointSlice::type_meta(),
        metadata: corpus_meta("svc-abc", Some("default")),
        address_type: "IPv4".into(),
        endpoints: Some(vec![rk_api_discovery::Endpoint {
            addresses: Some(vec!["10.42.0.9".into()]),
            ..rk_api_discovery::Endpoint::default()
        }]),
        ports: Some(vec![rk_api_discovery::EndpointPort {
            name: Some("http".into()),
            protocol: Some("TCP".into()),
            port: Some(80),
            app_protocol: None,
        }]),
    };
    assert_object_roundtrip(&es, "discovery.k8s.io", "v1", "EndpointSlice");

    // 8. events.k8s.io/v1
    let ev = rk_api_events::Event {
        type_meta: rk_api_events::Event::type_meta(),
        metadata: corpus_meta("ev-1", Some("default")),
        reason: "Scheduled".into(),
        note: "Assigned pod".into(),
        type_: "Normal".into(),
        ..rk_api_events::Event::default()
    };
    assert_object_roundtrip(&ev, "events.k8s.io", "v1", "Event");

    // 9. networking.k8s.io/v1
    let np = rk_api_networking::NetworkPolicy {
        type_meta: rk_api_networking::NetworkPolicy::type_meta(),
        metadata: corpus_meta("deny-all", Some("default")),
        spec: rk_api_networking::NetworkPolicySpec {
            policy_types: vec!["Ingress".into()],
            ..rk_api_networking::NetworkPolicySpec::default()
        },
    };
    assert_object_roundtrip(&np, "networking.k8s.io", "v1", "NetworkPolicy");

    // 10. policy/v1
    let pdb = rk_api_policy::PodDisruptionBudget {
        type_meta: rk_api_policy::PodDisruptionBudget::type_meta(),
        metadata: corpus_meta("web-pdb", Some("default")),
        spec: rk_api_policy::PodDisruptionBudgetSpec {
            min_available: Some(rk_api_meta::IntOrString::from(1)),
            ..rk_api_policy::PodDisruptionBudgetSpec::default()
        },
        ..rk_api_policy::PodDisruptionBudget::default()
    };
    assert_object_roundtrip(&pdb, "policy", "v1", "PodDisruptionBudget");

    // 11. rbac.authorization.k8s.io/v1
    let cr = rk_api_rbac::ClusterRole {
        type_meta: rk_api_rbac::ClusterRole::type_meta(),
        metadata: corpus_meta("reader", None),
        rules: Some(vec![rk_api_rbac::PolicyRule {
            verbs: Some(vec!["get".into(), "list".into()]),
            api_groups: vec![String::new()],
            resources: vec!["pods".into()],
            ..rk_api_rbac::PolicyRule::default()
        }]),
        aggregation_rule: None,
    };
    assert_object_roundtrip(&cr, "rbac.authorization.k8s.io", "v1", "ClusterRole");

    // 12. scheduling.k8s.io/v1 & v1alpha3
    let pc = rk_api_scheduling::PriorityClass {
        type_meta: rk_api_scheduling::PriorityClass::type_meta(),
        metadata: corpus_meta("high-priority", None),
        value: 1_000_000,
        global_default: false,
        description: "High priority workloads".into(),
        preemption_policy: Some("PreemptLowerPriority".into()),
    };
    assert_object_roundtrip(&pc, "scheduling.k8s.io", "v1", "PriorityClass");

    let wl = rk_api_scheduling::scheduling_v1alpha3::Workload {
        type_meta: rk_api_scheduling::scheduling_v1alpha3::Workload::type_meta(),
        metadata: corpus_meta("train-job", Some("ml")),
        spec: rk_api_scheduling::scheduling_v1alpha3::WorkloadSpec::default(),
    };
    assert_object_roundtrip(&wl, "scheduling.k8s.io", "v1alpha3", "Workload");

    // 13. batch/v1 (including cross-group reference into scheduling/v1alpha3)
    let job = rk_api_batch::Job {
        type_meta: rk_api_batch::Job::type_meta(),
        metadata: corpus_meta("pi", Some("default")),
        spec: rk_api_batch::JobSpec {
            parallelism: Some(2),
            completions: Some(4),
            backoff_limit: Some(6),
            scheduling: Some(Box::new(rk_api_batch::JobSchedulingConfiguration {
                scheduling_policy: Some(Box::new(
                    rk_api_scheduling::scheduling_v1alpha3::WorkloadPodGroupSchedulingPolicy {
                        gang: Some(Box::new(
                            rk_api_scheduling::scheduling_v1alpha3::WorkloadPodGroupGangSchedulingPolicy {
                                min_count: Some(2),
                            },
                        )),
                        basic: None,
                    },
                )),
                ..rk_api_batch::JobSchedulingConfiguration::default()
            })),
            ..rk_api_batch::JobSpec::default()
        },
        ..rk_api_batch::Job::default()
    };
    assert_object_roundtrip(&job, "batch", "v1", "Job");

    let cj = rk_api_batch::CronJob {
        type_meta: rk_api_batch::CronJob::type_meta(),
        metadata: corpus_meta("nightly", Some("default")),
        spec: rk_api_batch::CronJobSpec {
            schedule: "0 2 * * *".into(),
            concurrency_policy: "Forbid".into(),
            successful_jobs_history_limit: Some(3),
            failed_jobs_history_limit: Some(1),
            ..rk_api_batch::CronJobSpec::default()
        },
        ..rk_api_batch::CronJob::default()
    };
    assert_object_roundtrip(&cj, "batch", "v1", "CronJob");

    // 14. storage.k8s.io/v1 (including cross-group core/v1 TopologySelectorTerm)
    let sc = rk_api_storage::StorageClass {
        type_meta: rk_api_storage::StorageClass::type_meta(),
        metadata: corpus_meta("local-nvme", None),
        provisioner: "local.csi.rustkube.io".into(),
        parameters: Some(BTreeMap::from([("fsType".into(), "ext4".into())])),
        reclaim_policy: Some("Delete".into()),
        mount_options: vec!["noatime".into()],
        allow_volume_expansion: Some(true),
        volume_binding_mode: Some("WaitForFirstConsumer".into()),
        allowed_topologies: vec![rk_api_core::TopologySelectorTerm {
            match_label_expressions: vec![rk_api_core::TopologySelectorLabelRequirement {
                key: "topology.kubernetes.io/zone".into(),
                values: Some(vec!["zone-a".into()]),
            }],
        }],
    };
    assert_object_roundtrip(&sc, "storage.k8s.io", "v1", "StorageClass");

    let csi = rk_api_storage::CSIDriver {
        type_meta: rk_api_storage::CSIDriver::type_meta(),
        metadata: corpus_meta("local.csi.rustkube.io", None),
        spec: rk_api_storage::CSIDriverSpec {
            attach_required: Some(false),
            pod_info_on_mount: Some(true),
            volume_lifecycle_modes: vec!["Persistent".into()],
            ..rk_api_storage::CSIDriverSpec::default()
        },
    };
    assert_object_roundtrip(&csi, "storage.k8s.io", "v1", "CSIDriver");

    // 15. node.k8s.io/v1
    let rc = rk_api_node::RuntimeClass {
        type_meta: rk_api_node::RuntimeClass::type_meta(),
        metadata: corpus_meta("gvisor", None),
        handler: "runsc".into(),
        overhead: Some(Box::new(rk_api_node::Overhead {
            pod_fixed: Some(BTreeMap::from([(
                "memory".into(),
                Quantity::parse("64Mi").unwrap(),
            )])),
        })),
        scheduling: Some(Box::new(rk_api_node::Scheduling {
            node_selector: Some(BTreeMap::from([("sandbox".into(), "true".into())])),
            tolerations: Vec::new(),
        })),
    };
    assert_object_roundtrip(&rc, "node.k8s.io", "v1", "RuntimeClass");

    // 16. certificates.k8s.io/v1
    let csr = rk_api_certificates::CertificateSigningRequest {
        type_meta: rk_api_certificates::CertificateSigningRequest::type_meta(),
        metadata: corpus_meta("node-csr-1", None),
        spec: rk_api_certificates::CertificateSigningRequestSpec {
            request: Some(b"-----BEGIN CERTIFICATE REQUEST-----\n".to_vec()),
            signer_name: "kubernetes.io/kubelet-serving".into(),
            expiration_seconds: Some(86_400),
            usages: vec!["digital signature".into(), "server auth".into()],
            ..rk_api_certificates::CertificateSigningRequestSpec::default()
        },
        ..rk_api_certificates::CertificateSigningRequest::default()
    };
    assert_object_roundtrip(
        &csr,
        "certificates.k8s.io",
        "v1",
        "CertificateSigningRequest",
    );

    // 17. admissionregistration.k8s.io/v1, v1beta1, v1alpha1
    let vwc = rk_api_admissionregistration::ValidatingWebhookConfiguration {
        type_meta: rk_api_admissionregistration::ValidatingWebhookConfiguration::type_meta(),
        metadata: corpus_meta("policy-check", None),
        webhooks: vec![rk_api_admissionregistration::ValidatingWebhook {
            name: "check.example.com".into(),
            admission_review_versions: Some(vec!["v1".into()]),
            timeout_seconds: Some(10),
            ..rk_api_admissionregistration::ValidatingWebhook::default()
        }],
    };
    assert_object_roundtrip(
        &vwc,
        "admissionregistration.k8s.io",
        "v1",
        "ValidatingWebhookConfiguration",
    );

    let map_v1beta1 =
        rk_api_admissionregistration::admissionregistration_v1beta1::MutatingAdmissionPolicy {
            type_meta: rk_api_admissionregistration::admissionregistration_v1beta1::MutatingAdmissionPolicy::type_meta(),
            metadata: corpus_meta("inject-label", None),
            spec: rk_api_admissionregistration::admissionregistration_v1beta1::MutatingAdmissionPolicySpec::default(),
        };
    assert_object_roundtrip(
        &map_v1beta1,
        "admissionregistration.k8s.io",
        "v1beta1",
        "MutatingAdmissionPolicy",
    );

    let mapb_v1alpha1 =
        rk_api_admissionregistration::admissionregistration_v1alpha1::MutatingAdmissionPolicyBinding {
            type_meta: rk_api_admissionregistration::admissionregistration_v1alpha1::MutatingAdmissionPolicyBinding::type_meta(),
            metadata: corpus_meta("inject-label-binding", None),
            spec: rk_api_admissionregistration::admissionregistration_v1alpha1::MutatingAdmissionPolicyBindingSpec {
                policy_name: "inject-label".into(),
                ..rk_api_admissionregistration::admissionregistration_v1alpha1::MutatingAdmissionPolicyBindingSpec::default()
            },
        };
    assert_object_roundtrip(
        &mapb_v1alpha1,
        "admissionregistration.k8s.io",
        "v1alpha1",
        "MutatingAdmissionPolicyBinding",
    );

    // 18. flowcontrol.apiserver.k8s.io/v1
    let fs = rk_api_flowcontrol::FlowSchema {
        type_meta: rk_api_flowcontrol::FlowSchema::type_meta(),
        metadata: corpus_meta("system-leader-election", None),
        spec: rk_api_flowcontrol::FlowSchemaSpec {
            priority_level_configuration: rk_api_flowcontrol::PriorityLevelConfigurationReference {
                name: "leader-election".into(),
            },
            matching_precedence: 100,
            ..rk_api_flowcontrol::FlowSchemaSpec::default()
        },
        ..rk_api_flowcontrol::FlowSchema::default()
    };
    assert_object_roundtrip(&fs, "flowcontrol.apiserver.k8s.io", "v1", "FlowSchema");

    let plc = rk_api_flowcontrol::PriorityLevelConfiguration {
        type_meta: rk_api_flowcontrol::PriorityLevelConfiguration::type_meta(),
        metadata: corpus_meta("leader-election", None),
        spec: rk_api_flowcontrol::PriorityLevelConfigurationSpec {
            type_: "Limited".into(),
            limited: Some(Box::new(
                rk_api_flowcontrol::LimitedPriorityLevelConfiguration {
                    nominal_concurrency_shares: Some(10),
                    lendable_percent: Some(0),
                    ..rk_api_flowcontrol::LimitedPriorityLevelConfiguration::default()
                },
            )),
            exempt: None,
        },
        ..rk_api_flowcontrol::PriorityLevelConfiguration::default()
    };
    assert_object_roundtrip(
        &plc,
        "flowcontrol.apiserver.k8s.io",
        "v1",
        "PriorityLevelConfiguration",
    );

    // 19. resource.k8s.io/v1, v1beta2, v1beta1
    let dc = rk_api_resource::DeviceClass {
        type_meta: rk_api_resource::DeviceClass::type_meta(),
        metadata: corpus_meta("gpu.example.com", None),
        spec: rk_api_resource::DeviceClassSpec::default(),
    };
    assert_object_roundtrip(&dc, "resource.k8s.io", "v1", "DeviceClass");

    let claim_v1 = rk_api_resource::ResourceClaim {
        type_meta: rk_api_resource::ResourceClaim::type_meta(),
        metadata: corpus_meta("gpu-claim", Some("default")),
        spec: rk_api_resource::ResourceClaimSpec {
            devices: rk_api_resource::DeviceClaim {
                requests: Some(vec![rk_api_resource::DeviceRequest {
                    name: "gpu".into(),
                    exactly: Some(Box::new(rk_api_resource::ExactDeviceRequest {
                        device_class_name: "gpu.example.com".into(),
                        allocation_mode: "ExactCount".into(),
                        count: 1,
                        ..rk_api_resource::ExactDeviceRequest::default()
                    })),
                    first_available: Vec::new(),
                }]),
                ..rk_api_resource::DeviceClaim::default()
            },
        },
        ..rk_api_resource::ResourceClaim::default()
    };
    assert_object_roundtrip(&claim_v1, "resource.k8s.io", "v1", "ResourceClaim");

    let claim_v1beta2 = rk_api_resource::resource_v1beta2::ResourceClaim {
        type_meta: rk_api_resource::resource_v1beta2::ResourceClaim::type_meta(),
        metadata: corpus_meta("gpu-claim-b2", Some("default")),
        spec: rk_api_resource::resource_v1beta2::ResourceClaimSpec::default(),
        status: rk_api_resource::resource_v1beta2::ResourceClaimStatus::default(),
    };
    assert_object_roundtrip(
        &claim_v1beta2,
        "resource.k8s.io",
        "v1beta2",
        "ResourceClaim",
    );

    let claim_v1beta1 = rk_api_resource::resource_v1beta1::ResourceClaim {
        type_meta: rk_api_resource::resource_v1beta1::ResourceClaim::type_meta(),
        metadata: corpus_meta("gpu-claim-b1", Some("default")),
        spec: rk_api_resource::resource_v1beta1::ResourceClaimSpec::default(),
        status: rk_api_resource::resource_v1beta1::ResourceClaimStatus::default(),
    };
    assert_object_roundtrip(
        &claim_v1beta1,
        "resource.k8s.io",
        "v1beta1",
        "ResourceClaim",
    );

    // 20. storagemigration.k8s.io/v1
    let svm = rk_api_storagemigration::StorageVersionMigration {
        type_meta: rk_api_storagemigration::StorageVersionMigration::type_meta(),
        metadata: corpus_meta("migrate-secrets", None),
        spec: rk_api_storagemigration::StorageVersionMigrationSpec {
            resource: rk_api_meta::meta_v1::GroupResource {
                group: String::new(),
                resource: "secrets".into(),
            },
        },
        ..rk_api_storagemigration::StorageVersionMigration::default()
    };
    assert_object_roundtrip(
        &svm,
        "storagemigration.k8s.io",
        "v1",
        "StorageVersionMigration",
    );

    // 21. apiextensions.k8s.io/v1 (exercises JSONSchemaProps, $schema/$ref,
    //     x-kubernetes-*, wk::Json, and all 3 polymorphic JSON unions!)
    let crd = rk_api_apiextensions::CustomResourceDefinition {
        type_meta: rk_api_apiextensions::CustomResourceDefinition::type_meta(),
        metadata: corpus_meta("widgets.example.com", None),
        spec: rk_api_apiextensions::CustomResourceDefinitionSpec {
            group: "example.com".into(),
            names: rk_api_apiextensions::CustomResourceDefinitionNames {
                plural: "widgets".into(),
                singular: "widget".into(),
                short_names: vec!["wdg".into()],
                kind: "Widget".into(),
                list_kind: "WidgetList".into(),
                categories: vec!["all".into()],
            },
            scope: "Namespaced".into(),
            versions: Some(vec![rk_api_apiextensions::CustomResourceDefinitionVersion {
                name: "v1".into(),
                served: true,
                storage: true,
                schema: Some(Box::new(rk_api_apiextensions::CustomResourceValidation {
                    open_api_v3_schema: Some(Box::new(rk_api_apiextensions::JSONSchemaProps {
                        schema: "https://json-schema.org/draft/2020-12/schema".into(),
                        ref_: Some("#/definitions/WidgetRoot".into()),
                        type_: "object".into(),
                        x_preserve_unknown_fields: Some(false),
                        x_validations: vec![rk_api_apiextensions::ValidationRule {
                            rule: "self.spec.replicas >= 0".into(),
                            message: "replicas must be non-negative".into(),
                            ..rk_api_apiextensions::ValidationRule::default()
                        }],
                        properties: Some(BTreeMap::from([
                            (
                                "spec".into(),
                                rk_api_apiextensions::JSONSchemaProps {
                                    type_: "object".into(),
                                    default: Some(rk_api_meta::Json::new(
                                        br#"{"replicas":1}"#.to_vec(),
                                    )),
                                    additional_properties: Some(Box::new(
                                        rk_api_apiextensions::JSONSchemaPropsOrBool {
                                            allows: false,
                                            schema: None,
                                        },
                                    )),
                                    properties: Some(BTreeMap::from([
                                        (
                                            "tags".into(),
                                            rk_api_apiextensions::JSONSchemaProps {
                                                type_: "array".into(),
                                                items: Some(Box::new(
                                                    rk_api_apiextensions::JSONSchemaPropsOrArray {
                                                        schema: Some(Box::new(
                                                            rk_api_apiextensions::JSONSchemaProps {
                                                                type_: "string".into(),
                                                                enum_: vec![
                                                                    rk_api_meta::Json::new(
                                                                        br#""alpha""#.to_vec(),
                                                                    ),
                                                                    rk_api_meta::Json::new(
                                                                        br#""beta""#.to_vec(),
                                                                    ),
                                                                ],
                                                                ..rk_api_apiextensions::JSONSchemaProps::default()
                                                            },
                                                        )),
                                                        json_schemas: Vec::new(),
                                                    },
                                                )),
                                                ..rk_api_apiextensions::JSONSchemaProps::default()
                                            },
                                        ),
                                        (
                                            "tuple".into(),
                                            rk_api_apiextensions::JSONSchemaProps {
                                                type_: "array".into(),
                                                items: Some(Box::new(
                                                    rk_api_apiextensions::JSONSchemaPropsOrArray {
                                                        schema: None,
                                                        json_schemas: vec![
                                                            rk_api_apiextensions::JSONSchemaProps {
                                                                type_: "string".into(),
                                                                ..rk_api_apiextensions::JSONSchemaProps::default()
                                                            },
                                                            rk_api_apiextensions::JSONSchemaProps {
                                                                type_: "integer".into(),
                                                                ..rk_api_apiextensions::JSONSchemaProps::default()
                                                            },
                                                        ],
                                                    },
                                                )),
                                                ..rk_api_apiextensions::JSONSchemaProps::default()
                                            },
                                        ),
                                        (
                                            "labels".into(),
                                            rk_api_apiextensions::JSONSchemaProps {
                                                type_: "object".into(),
                                                additional_properties: Some(Box::new(
                                                    rk_api_apiextensions::JSONSchemaPropsOrBool {
                                                        allows: true,
                                                        schema: Some(Box::new(
                                                            rk_api_apiextensions::JSONSchemaProps {
                                                                type_: "string".into(),
                                                                ..rk_api_apiextensions::JSONSchemaProps::default()
                                                            },
                                                        )),
                                                    },
                                                )),
                                                dependencies: Some(BTreeMap::from([
                                                    (
                                                        "a".into(),
                                                        rk_api_apiextensions::JSONSchemaPropsOrStringArray {
                                                            schema: None,
                                                            property: vec!["b".into()],
                                                        },
                                                    ),
                                                    (
                                                        "c".into(),
                                                        rk_api_apiextensions::JSONSchemaPropsOrStringArray {
                                                            schema: Some(Box::new(
                                                                rk_api_apiextensions::JSONSchemaProps {
                                                                    required: vec!["d".into()],
                                                                    ..rk_api_apiextensions::JSONSchemaProps::default()
                                                                },
                                                            )),
                                                            property: Vec::new(),
                                                        },
                                                    ),
                                                ])),
                                                ..rk_api_apiextensions::JSONSchemaProps::default()
                                            },
                                        ),
                                    ])),
                                    ..rk_api_apiextensions::JSONSchemaProps::default()
                                },
                            ),
                        ])),
                        ..rk_api_apiextensions::JSONSchemaProps::default()
                    })),
                })),
                ..rk_api_apiextensions::CustomResourceDefinitionVersion::default()
            }]),
            ..rk_api_apiextensions::CustomResourceDefinitionSpec::default()
        },
        ..rk_api_apiextensions::CustomResourceDefinition::default()
    };
    assert_object_roundtrip(
        &crd,
        "apiextensions.k8s.io",
        "v1",
        "CustomResourceDefinition",
    );
    // Verify the wire JSON uses exact upstream OpenAPI keys & union syntax.
    let mut crd_json = Vec::new();
    rk_wire::encode_json(&crd, &mut crd_json).unwrap();
    let crd_str = std::str::from_utf8(&crd_json).unwrap();
    assert!(crd_str.contains(r#""$schema":"https://json-schema.org/draft/2020-12/schema""#));
    assert!(crd_str.contains(r##""$ref":"#/definitions/WidgetRoot""##));
    assert!(crd_str.contains(r#""x-kubernetes-preserve-unknown-fields":false"#));
    assert!(
        crd_str.contains(r#""x-kubernetes-validations":[{"rule":"self.spec.replicas \u003e= 0""#)
    );
    assert!(crd_str.contains(r#""additionalProperties":false"#));
    assert!(crd_str.contains(r#""additionalProperties":{"type":"string"}"#));
    assert!(crd_str.contains(r#""items":[{"type":"string"},{"type":"integer"}]"#));
    assert!(crd_str.contains(r#""dependencies":{"a":["b"],"c":{"required":["d"]}}"#));
    assert!(crd_str.contains(r#""default":{"replicas":1}"#));
    assert!(crd_str.contains(r#""enum":["alpha","beta"]"#));

    // Exercise the remaining JSON union branches in BOTH JSON and Protobuf:
    // JSONSchemaPropsOrArray as two-schema array, JSONSchemaPropsOrStringArray
    // as schema object, literal `$ref`, and invalid input rejection on
    // JSONSchemaPropsOrBool.
    let multi_items = rk_api_apiextensions::JSONSchemaProps {
        ref_: Some("#/definitions/Tuple".into()),
        type_: "array".into(),
        items: Some(Box::new(rk_api_apiextensions::JSONSchemaPropsOrArray {
            schema: None,
            json_schemas: vec![
                rk_api_apiextensions::JSONSchemaProps {
                    type_: "string".into(),
                    ..rk_api_apiextensions::JSONSchemaProps::default()
                },
                rk_api_apiextensions::JSONSchemaProps {
                    type_: "integer".into(),
                    ..rk_api_apiextensions::JSONSchemaProps::default()
                },
            ],
        })),
        dependencies: Some(BTreeMap::from([(
            "x".into(),
            rk_api_apiextensions::JSONSchemaPropsOrStringArray {
                schema: Some(Box::new(rk_api_apiextensions::JSONSchemaProps {
                    required: vec!["y".into()],
                    ..rk_api_apiextensions::JSONSchemaProps::default()
                })),
                property: Vec::new(),
            },
        )])),
        ..rk_api_apiextensions::JSONSchemaProps::default()
    };
    let mut ubuf = Vec::new();
    rk_wire::encode_json(&multi_items, &mut ubuf).unwrap();
    let ustr = std::str::from_utf8(&ubuf).unwrap();
    assert!(ustr.contains(r##""$ref":"#/definitions/Tuple""##));
    assert!(ustr.contains(r#""items":[{"type":"string"},{"type":"integer"}]"#));
    assert!(ustr.contains(r#""dependencies":{"x":{"required":["y"]}}"#));
    let mut uw = Vec::new();
    let uback: rk_api_apiextensions::JSONSchemaProps =
        decode_json(&ubuf, &DecodeOptions::default(), &mut uw).unwrap();
    assert_eq!(uback, multi_items);
    // Protobuf round-trip of two-schema `items` array + schema-valued `dependencies` + `$ref`.
    let mut upb = Vec::new();
    encode_protobuf_body(&multi_items, &mut upb).unwrap();
    let upb_back: rk_api_apiextensions::JSONSchemaProps =
        rk_wire::protobuf::decode_protobuf_body(&upb, &DecodeOptions::default()).unwrap();
    assert_eq!(upb_back, multi_items);
    let mut bad_w = Vec::new();
    let bad = decode_json::<rk_api_apiextensions::JSONSchemaPropsOrBool>(
        b"123",
        &DecodeOptions::default(),
        &mut bad_w,
    )
    .unwrap_err();
    assert_eq!(bad.kind(), WireErrorKind::Json);

    // 22. apiregistration.k8s.io/v1
    let apisvc = rk_api_apiregistration::APIService {
        type_meta: rk_api_apiregistration::APIService::type_meta(),
        metadata: corpus_meta("v1beta1.metrics.k8s.io", None),
        spec: rk_api_apiregistration::APIServiceSpec {
            service: Some(Box::new(rk_api_apiregistration::ServiceReference {
                namespace: "kube-system".into(),
                name: "metrics-server".into(),
                port: Some(443),
            })),
            group: "metrics.k8s.io".into(),
            version: "v1beta1".into(),
            insecure_skip_tls_verify: false,
            ca_bundle: Some(b"-----BEGIN CERTIFICATE-----\n".to_vec()),
            group_priority_minimum: 100,
            version_priority: 100,
        },
        ..rk_api_apiregistration::APIService::default()
    };
    assert_object_roundtrip(&apisvc, "apiregistration.k8s.io", "v1", "APIService");

    // 23-30. Remaining 8 group-versions from Kubernetes v1.37.3 discovery
    // (complete 36/36 coverage).
    let ctb_beta = rk_api_certificates::certificates_v1beta1::ClusterTrustBundle {
        type_meta: rk_api_certificates::certificates_v1beta1::ClusterTrustBundle::type_meta(),
        metadata: corpus_meta("example.com:beta-root", None),
        spec: rk_api_certificates::certificates_v1beta1::ClusterTrustBundleSpec {
            signer_name: "example.com/signer".into(),
            trust_bundle: "-----BEGIN CERTIFICATE-----\n".into(),
        },
    };
    assert_object_roundtrip(
        &ctb_beta,
        "certificates.k8s.io",
        "v1beta1",
        "ClusterTrustBundle",
    );

    let lc_beta = rk_api_coordination::coordination_v1beta1::LeaseCandidate {
        type_meta: rk_api_coordination::coordination_v1beta1::LeaseCandidate::type_meta(),
        metadata: corpus_meta("node-1", Some("kube-system")),
        spec: rk_api_coordination::coordination_v1beta1::LeaseCandidateSpec {
            lease_name: "kube-controller-manager".into(),
            binary_version: "1.37.3".into(),
            strategy: "OldestEmulationVersion".into(),
            ..rk_api_coordination::coordination_v1beta1::LeaseCandidateSpec::default()
        },
    };
    assert_object_roundtrip(&lc_beta, "coordination.k8s.io", "v1beta1", "LeaseCandidate");

    let lc_alpha = rk_api_coordination::coordination_v1alpha2::LeaseCandidate {
        type_meta: rk_api_coordination::coordination_v1alpha2::LeaseCandidate::type_meta(),
        metadata: corpus_meta("node-2", Some("kube-system")),
        spec: rk_api_coordination::coordination_v1alpha2::LeaseCandidateSpec {
            lease_name: "kube-scheduler".into(),
            binary_version: "1.37.3".into(),
            strategy: "OldestEmulationVersion".into(),
            ..rk_api_coordination::coordination_v1alpha2::LeaseCandidateSpec::default()
        },
    };
    assert_object_roundtrip(
        &lc_alpha,
        "coordination.k8s.io",
        "v1alpha2",
        "LeaseCandidate",
    );

    let sv = rk_api_internal::StorageVersion {
        type_meta: rk_api_internal::StorageVersion::type_meta(),
        metadata: corpus_meta("core.pods", None),
        ..rk_api_internal::StorageVersion::default()
    };
    assert_object_roundtrip(
        &sv,
        "internal.apiserver.k8s.io",
        "v1alpha1",
        "StorageVersion",
    );

    let ev_req = rk_api_lifecycle::EvictionRequest {
        type_meta: rk_api_lifecycle::EvictionRequest::type_meta(),
        metadata: corpus_meta("drain-web-0", Some("default")),
        spec: rk_api_lifecycle::EvictionRequestSpec {
            requester: "drain-controller".into(),
            intent: "node-upgrade".into(),
            ..rk_api_lifecycle::EvictionRequestSpec::default()
        },
        ..rk_api_lifecycle::EvictionRequest::default()
    };
    assert_object_roundtrip(&ev_req, "lifecycle.k8s.io", "v1alpha1", "EvictionRequest");

    let rpsr = rk_api_resource::resource_v1alpha3::ResourcePoolStatusRequest {
        type_meta: rk_api_resource::resource_v1alpha3::ResourcePoolStatusRequest::type_meta(),
        metadata: corpus_meta("gpu-pool-status", None),
        spec: rk_api_resource::resource_v1alpha3::ResourcePoolStatusRequestSpec {
            driver: "gpu.example.com".into(),
            limit: Some(50),
            ..rk_api_resource::resource_v1alpha3::ResourcePoolStatusRequestSpec::default()
        },
        ..rk_api_resource::resource_v1alpha3::ResourcePoolStatusRequest::default()
    };
    assert_object_roundtrip(
        &rpsr,
        "resource.k8s.io",
        "v1alpha3",
        "ResourcePoolStatusRequest",
    );

    let wl_beta = rk_api_scheduling::scheduling_v1beta1::Workload {
        type_meta: rk_api_scheduling::scheduling_v1beta1::Workload::type_meta(),
        metadata: corpus_meta("train-beta", Some("ml")),
        ..rk_api_scheduling::scheduling_v1beta1::Workload::default()
    };
    assert_object_roundtrip(&wl_beta, "scheduling.k8s.io", "v1beta1", "Workload");

    let svm_beta = rk_api_storagemigration::storagemigration_v1beta1::StorageVersionMigration {
        type_meta:
            rk_api_storagemigration::storagemigration_v1beta1::StorageVersionMigration::type_meta(),
        metadata: corpus_meta("migrate-beta", None),
        spec: rk_api_storagemigration::storagemigration_v1beta1::StorageVersionMigrationSpec {
            resource: rk_api_meta::meta_v1::GroupResource {
                group: String::new(),
                resource: "configmaps".into(),
            },
        },
        ..rk_api_storagemigration::storagemigration_v1beta1::StorageVersionMigration::default()
    };
    assert_object_roundtrip(
        &svm_beta,
        "storagemigration.k8s.io",
        "v1beta1",
        "StorageVersionMigration",
    );

    // Verify List types across new groups also carry `Message::GVK`.
    assert_eq!(
        registered_gvk::<rk_api_batch::JobList>(),
        Some(Gvk::new("batch", "v1", "JobList"))
    );
    assert_eq!(
        registered_gvk::<rk_api_storage::StorageClassList>(),
        Some(Gvk::new("storage.k8s.io", "v1", "StorageClassList"))
    );
    assert_eq!(
        registered_gvk::<rk_api_apiextensions::CustomResourceDefinitionList>(),
        Some(Gvk::new(
            "apiextensions.k8s.io",
            "v1",
            "CustomResourceDefinitionList"
        ))
    );
    assert_eq!(
        registered_gvk::<rk_api_apiregistration::APIServiceList>(),
        Some(Gvk::new("apiregistration.k8s.io", "v1", "APIServiceList"))
    );
    assert_eq!(
        registered_gvk::<rk_api_resource::ResourceClaimList>(),
        Some(Gvk::new("resource.k8s.io", "v1", "ResourceClaimList"))
    );
}

/// Parses a Kubernetes API version string (`v2`, `v1`, `v1beta2`, `v1alpha3`)
/// into a sortable priority key matching `apimachinery/pkg/version`
/// `CompareKubeAwareVersionStrings` (higher GA > lower GA > beta > alpha).
fn kube_version_rank(v: &str) -> (u8, u32, u8, u32) {
    let rest = v.strip_prefix('v').unwrap_or(v);
    if let Some((maj, min)) = rest.split_once("alpha") {
        (
            0,
            maj.parse::<u32>().unwrap_or(0),
            0,
            min.parse::<u32>().unwrap_or(0),
        )
    } else if let Some((maj, min)) = rest.split_once("beta") {
        (
            1,
            maj.parse::<u32>().unwrap_or(0),
            1,
            min.parse::<u32>().unwrap_or(0),
        )
    } else {
        (2, rest.parse::<u32>().unwrap_or(0), 2, 0)
    }
}

/// Extracts the `"stdout"` JSON object from a step in the kubectl-skew-harness
/// golden file without pulling `serde_json` into `rk-wire`.
fn extract_golden_step_stdout_object<'a>(doc: &'a str, step_id: &str) -> &'a str {
    let needle = format!(r#""id": "{step_id}""#);
    let at = doc
        .find(&needle)
        .unwrap_or_else(|| panic!("missing golden step {step_id}"));
    let after = &doc[at..];
    let stdout_key = after
        .find(r#""stdout": {"#)
        .unwrap_or_else(|| panic!("missing stdout object for step {step_id}"));
    let obj_start = at + stdout_key + r#""stdout": "#.len();
    let bytes = doc.as_bytes();
    let mut depth = 0_usize;
    let mut in_str = false;
    let mut esc = false;
    for (off, &c) in bytes[obj_start..].iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &doc[obj_start..=obj_start + off];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated stdout object for step {step_id}");
}

/// Discovery group/version catalog built from every generated `rk-api-*` crate
/// matches:
/// 1. ALL 36/36 group-versions (35 named + core `v1`) and 100 served kinds in
///    pinned Kubernetes v1.37.3 `api/discovery/apis.json`, with exact upstream
///    version priority order and `preferredVersion` per group; AND
/// 2. The exact K3s v1.37.3 default-served `/apis` `APIGroupList` golden
///    (`tools/kubectl-skew-harness/golden/k3s-v1.37.3/full-cluster/discovery/kubectl-1.37.json`),
///    group list, group order, version order (including `autoscaling/v2` before
///    `autoscaling/v1`), and `preferredVersion` per group.
#[test]
fn discovery_group_versions_match_k8s_v137_and_k3s() {
    use rk_api_meta::schema::KindEntry;
    use std::collections::BTreeSet;

    let tables: &[(&str, &str, &[KindEntry], &[u8])] = &[
        (
            rk_api_core::GROUP,
            rk_api_core::VERSION,
            &rk_api_core::core_v1::KINDS,
            &rk_api_core::core_v1::NAMES,
        ),
        (
            rk_api_apps::GROUP,
            rk_api_apps::VERSION,
            &rk_api_apps::apps_v1::KINDS,
            &rk_api_apps::apps_v1::NAMES,
        ),
        (
            rk_api_authentication::GROUP,
            rk_api_authentication::VERSION,
            &rk_api_authentication::authentication_v1::KINDS,
            &rk_api_authentication::authentication_v1::NAMES,
        ),
        (
            rk_api_authorization::GROUP,
            rk_api_authorization::VERSION,
            &rk_api_authorization::authorization_v1::KINDS,
            &rk_api_authorization::authorization_v1::NAMES,
        ),
        (
            rk_api_autoscaling::autoscaling_v2::GROUP,
            rk_api_autoscaling::autoscaling_v2::VERSION,
            &rk_api_autoscaling::autoscaling_v2::KINDS,
            &rk_api_autoscaling::autoscaling_v2::NAMES,
        ),
        (
            rk_api_autoscaling::autoscaling_v1::GROUP,
            rk_api_autoscaling::autoscaling_v1::VERSION,
            &rk_api_autoscaling::autoscaling_v1::KINDS,
            &rk_api_autoscaling::autoscaling_v1::NAMES,
        ),
        (
            rk_api_coordination::coordination_v1::GROUP,
            rk_api_coordination::coordination_v1::VERSION,
            &rk_api_coordination::coordination_v1::KINDS,
            &rk_api_coordination::coordination_v1::NAMES,
        ),
        (
            rk_api_coordination::coordination_v1beta1::GROUP,
            rk_api_coordination::coordination_v1beta1::VERSION,
            &rk_api_coordination::coordination_v1beta1::KINDS,
            &rk_api_coordination::coordination_v1beta1::NAMES,
        ),
        (
            rk_api_coordination::coordination_v1alpha2::GROUP,
            rk_api_coordination::coordination_v1alpha2::VERSION,
            &rk_api_coordination::coordination_v1alpha2::KINDS,
            &rk_api_coordination::coordination_v1alpha2::NAMES,
        ),
        (
            rk_api_discovery::GROUP,
            rk_api_discovery::VERSION,
            &rk_api_discovery::discovery_v1::KINDS,
            &rk_api_discovery::discovery_v1::NAMES,
        ),
        (
            rk_api_events::GROUP,
            rk_api_events::VERSION,
            &rk_api_events::events_v1::KINDS,
            &rk_api_events::events_v1::NAMES,
        ),
        (
            rk_api_networking::GROUP,
            rk_api_networking::VERSION,
            &rk_api_networking::networking_v1::KINDS,
            &rk_api_networking::networking_v1::NAMES,
        ),
        (
            rk_api_policy::GROUP,
            rk_api_policy::VERSION,
            &rk_api_policy::policy_v1::KINDS,
            &rk_api_policy::policy_v1::NAMES,
        ),
        (
            rk_api_rbac::GROUP,
            rk_api_rbac::VERSION,
            &rk_api_rbac::rbac_v1::KINDS,
            &rk_api_rbac::rbac_v1::NAMES,
        ),
        (
            rk_api_scheduling::scheduling_v1::GROUP,
            rk_api_scheduling::scheduling_v1::VERSION,
            &rk_api_scheduling::scheduling_v1::KINDS,
            &rk_api_scheduling::scheduling_v1::NAMES,
        ),
        (
            rk_api_scheduling::scheduling_v1beta1::GROUP,
            rk_api_scheduling::scheduling_v1beta1::VERSION,
            &rk_api_scheduling::scheduling_v1beta1::KINDS,
            &rk_api_scheduling::scheduling_v1beta1::NAMES,
        ),
        (
            rk_api_scheduling::scheduling_v1alpha3::GROUP,
            rk_api_scheduling::scheduling_v1alpha3::VERSION,
            &rk_api_scheduling::scheduling_v1alpha3::KINDS,
            &rk_api_scheduling::scheduling_v1alpha3::NAMES,
        ),
        (
            rk_api_batch::GROUP,
            rk_api_batch::VERSION,
            &rk_api_batch::batch_v1::KINDS,
            &rk_api_batch::batch_v1::NAMES,
        ),
        (
            rk_api_storage::GROUP,
            rk_api_storage::VERSION,
            &rk_api_storage::storage_v1::KINDS,
            &rk_api_storage::storage_v1::NAMES,
        ),
        (
            rk_api_node::GROUP,
            rk_api_node::VERSION,
            &rk_api_node::node_v1::KINDS,
            &rk_api_node::node_v1::NAMES,
        ),
        (
            rk_api_certificates::certificates_v1::GROUP,
            rk_api_certificates::certificates_v1::VERSION,
            &rk_api_certificates::certificates_v1::KINDS,
            &rk_api_certificates::certificates_v1::NAMES,
        ),
        (
            rk_api_certificates::certificates_v1beta1::GROUP,
            rk_api_certificates::certificates_v1beta1::VERSION,
            &rk_api_certificates::certificates_v1beta1::KINDS,
            &rk_api_certificates::certificates_v1beta1::NAMES,
        ),
        (
            rk_api_admissionregistration::admissionregistration_v1::GROUP,
            rk_api_admissionregistration::admissionregistration_v1::VERSION,
            &rk_api_admissionregistration::admissionregistration_v1::KINDS,
            &rk_api_admissionregistration::admissionregistration_v1::NAMES,
        ),
        (
            rk_api_admissionregistration::admissionregistration_v1beta1::GROUP,
            rk_api_admissionregistration::admissionregistration_v1beta1::VERSION,
            &rk_api_admissionregistration::admissionregistration_v1beta1::KINDS,
            &rk_api_admissionregistration::admissionregistration_v1beta1::NAMES,
        ),
        (
            rk_api_admissionregistration::admissionregistration_v1alpha1::GROUP,
            rk_api_admissionregistration::admissionregistration_v1alpha1::VERSION,
            &rk_api_admissionregistration::admissionregistration_v1alpha1::KINDS,
            &rk_api_admissionregistration::admissionregistration_v1alpha1::NAMES,
        ),
        (
            rk_api_flowcontrol::GROUP,
            rk_api_flowcontrol::VERSION,
            &rk_api_flowcontrol::flowcontrol_v1::KINDS,
            &rk_api_flowcontrol::flowcontrol_v1::NAMES,
        ),
        (
            rk_api_internal::GROUP,
            rk_api_internal::VERSION,
            &rk_api_internal::internal_v1alpha1::KINDS,
            &rk_api_internal::internal_v1alpha1::NAMES,
        ),
        (
            rk_api_lifecycle::GROUP,
            rk_api_lifecycle::VERSION,
            &rk_api_lifecycle::lifecycle_v1alpha1::KINDS,
            &rk_api_lifecycle::lifecycle_v1alpha1::NAMES,
        ),
        (
            rk_api_resource::resource_v1::GROUP,
            rk_api_resource::resource_v1::VERSION,
            &rk_api_resource::resource_v1::KINDS,
            &rk_api_resource::resource_v1::NAMES,
        ),
        (
            rk_api_resource::resource_v1beta2::GROUP,
            rk_api_resource::resource_v1beta2::VERSION,
            &rk_api_resource::resource_v1beta2::KINDS,
            &rk_api_resource::resource_v1beta2::NAMES,
        ),
        (
            rk_api_resource::resource_v1beta1::GROUP,
            rk_api_resource::resource_v1beta1::VERSION,
            &rk_api_resource::resource_v1beta1::KINDS,
            &rk_api_resource::resource_v1beta1::NAMES,
        ),
        (
            rk_api_resource::resource_v1alpha3::GROUP,
            rk_api_resource::resource_v1alpha3::VERSION,
            &rk_api_resource::resource_v1alpha3::KINDS,
            &rk_api_resource::resource_v1alpha3::NAMES,
        ),
        (
            rk_api_storagemigration::storagemigration_v1::GROUP,
            rk_api_storagemigration::storagemigration_v1::VERSION,
            &rk_api_storagemigration::storagemigration_v1::KINDS,
            &rk_api_storagemigration::storagemigration_v1::NAMES,
        ),
        (
            rk_api_storagemigration::storagemigration_v1beta1::GROUP,
            rk_api_storagemigration::storagemigration_v1beta1::VERSION,
            &rk_api_storagemigration::storagemigration_v1beta1::KINDS,
            &rk_api_storagemigration::storagemigration_v1beta1::NAMES,
        ),
        (
            rk_api_apiextensions::GROUP,
            rk_api_apiextensions::VERSION,
            &rk_api_apiextensions::apiextensions_v1::KINDS,
            &rk_api_apiextensions::apiextensions_v1::NAMES,
        ),
        (
            rk_api_apiregistration::GROUP,
            rk_api_apiregistration::VERSION,
            &rk_api_apiregistration::apiregistration_v1::KINDS,
            &rk_api_apiregistration::apiregistration_v1::NAMES,
        ),
    ];

    let mut gvs = BTreeSet::new();
    let mut plurals = BTreeSet::new();
    let mut total_kinds = 0_usize;
    for &(group, version, kinds, names) in tables {
        let gv = if group.is_empty() {
            version.to_owned()
        } else {
            format!("{group}/{version}")
        };
        assert!(gvs.insert(gv.clone()), "duplicate group/version {gv}");
        assert!(!kinds.is_empty(), "{gv} must serve at least one kind");
        for k in kinds {
            let plural = k.plural.resolve(names).unwrap();
            let kind = k.kind.resolve(names).unwrap();
            assert!(!plural.is_empty() && !kind.is_empty());
            assert!(
                plurals.insert((gv.clone(), plural.to_owned())),
                "duplicate resource {gv}/{plural}"
            );
            total_kinds += 1;
        }
    }

    // Exact 36/36 group-versions from pinned Kubernetes v1.37.3
    // `api/discovery/apis.json` (+ core `v1`).
    let k8s_v137_all_gvs: BTreeSet<String> = [
        "admissionregistration.k8s.io/v1",
        "admissionregistration.k8s.io/v1alpha1",
        "admissionregistration.k8s.io/v1beta1",
        "apiextensions.k8s.io/v1",
        "apiregistration.k8s.io/v1",
        "apps/v1",
        "authentication.k8s.io/v1",
        "authorization.k8s.io/v1",
        "autoscaling/v1",
        "autoscaling/v2",
        "batch/v1",
        "certificates.k8s.io/v1",
        "certificates.k8s.io/v1beta1",
        "coordination.k8s.io/v1",
        "coordination.k8s.io/v1alpha2",
        "coordination.k8s.io/v1beta1",
        "discovery.k8s.io/v1",
        "events.k8s.io/v1",
        "flowcontrol.apiserver.k8s.io/v1",
        "internal.apiserver.k8s.io/v1alpha1",
        "lifecycle.k8s.io/v1alpha1",
        "networking.k8s.io/v1",
        "node.k8s.io/v1",
        "policy/v1",
        "rbac.authorization.k8s.io/v1",
        "resource.k8s.io/v1",
        "resource.k8s.io/v1alpha3",
        "resource.k8s.io/v1beta1",
        "resource.k8s.io/v1beta2",
        "scheduling.k8s.io/v1",
        "scheduling.k8s.io/v1alpha3",
        "scheduling.k8s.io/v1beta1",
        "storage.k8s.io/v1",
        "storagemigration.k8s.io/v1",
        "storagemigration.k8s.io/v1beta1",
        "v1",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect();
    assert_eq!(
        gvs, k8s_v137_all_gvs,
        "generated group-versions must match all 36/36 pinned Kubernetes v1.37.3 discovery GVs"
    );
    assert_eq!(total_kinds, 100, "expected all 100 served built-in kinds");

    // Build the full 36-GV discovery catalog with upstream version priority
    // ordering (highest GA > beta > alpha) and verify every multi-version group.
    let mut by_group: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for &(group, version, _, _) in tables {
        if !group.is_empty() {
            by_group.entry(group).or_default().push(version);
        }
    }
    for versions in by_group.values_mut() {
        versions.sort_by_key(|a| std::cmp::Reverse(kube_version_rank(a)));
    }
    assert_eq!(by_group["autoscaling"], vec!["v2", "v1"]);
    assert_eq!(
        by_group["admissionregistration.k8s.io"],
        vec!["v1", "v1beta1", "v1alpha1"]
    );
    assert_eq!(by_group["certificates.k8s.io"], vec!["v1", "v1beta1"]);
    assert_eq!(
        by_group["coordination.k8s.io"],
        vec!["v1", "v1beta1", "v1alpha2"]
    );
    assert_eq!(
        by_group["resource.k8s.io"],
        vec!["v1", "v1beta2", "v1beta1", "v1alpha3"]
    );
    assert_eq!(
        by_group["scheduling.k8s.io"],
        vec!["v1", "v1beta1", "v1alpha3"]
    );
    assert_eq!(by_group["storagemigration.k8s.io"], vec!["v1", "v1beta1"]);

    // Verify the generated default-served `/apis` discovery document matches
    // K3s v1.37.3 `kubectl get --raw /apis` golden verbatim (group list,
    // group order, version order, AND preferredVersion per group!).
    let k3s_golden_file = include_str!(
        "../../../tools/kubectl-skew-harness/golden/k3s-v1.37.3/full-cluster/discovery/kubectl-1.37.json"
    );
    let raw_apis_json = extract_golden_step_stdout_object(k3s_golden_file, "raw-apis");
    let mut gw = Vec::new();
    let k3s_golden_doc: rk_api_meta::APIGroupList = decode_json(
        raw_apis_json.as_bytes(),
        &DecodeOptions::with_validation(FieldValidation::Strict),
        &mut gw,
    )
    .unwrap();
    assert!(gw.is_empty());

    // Upstream Kubernetes default-served group order (k8s.io/kubernetes
    // `pkg/controlplane/apiserver` + kube-aggregator + apiextensions).
    let k3s_default_group_order = [
        "apiregistration.k8s.io",
        "apps",
        "events.k8s.io",
        "authentication.k8s.io",
        "authorization.k8s.io",
        "autoscaling",
        "batch",
        "certificates.k8s.io",
        "networking.k8s.io",
        "policy",
        "rbac.authorization.k8s.io",
        "storage.k8s.io",
        "admissionregistration.k8s.io",
        "apiextensions.k8s.io",
        "scheduling.k8s.io",
        "coordination.k8s.io",
        "node.k8s.io",
        "discovery.k8s.io",
        "flowcontrol.apiserver.k8s.io",
    ];
    let default_groups: Vec<rk_api_meta::APIGroup> = k3s_default_group_order
        .iter()
        .map(|&name| {
            // Default-served versions are the GA versions (`!alpha && !beta`).
            let versions: Vec<&str> = by_group[name]
                .iter()
                .copied()
                .filter(|v| !v.contains("alpha") && !v.contains("beta"))
                .collect();
            let preferred = *versions.first().unwrap();
            let gv_entries = versions
                .iter()
                .map(|v| rk_api_meta::GroupVersionForDiscovery {
                    group_version: format!("{name}/{v}"),
                    version: (*v).to_owned(),
                })
                .collect();
            rk_api_meta::APIGroup {
                name: name.to_owned(),
                versions: Some(gv_entries),
                preferred_version: rk_api_meta::GroupVersionForDiscovery {
                    group_version: format!("{name}/{preferred}"),
                    version: preferred.to_owned(),
                },
                ..rk_api_meta::APIGroup::default()
            }
        })
        .collect();
    let default_doc = rk_api_meta::APIGroupList {
        type_meta: TypeMeta::new("v1", "APIGroupList"),
        groups: Some(default_groups),
    };
    assert_eq!(
        default_doc, k3s_golden_doc,
        "generated default discovery APIGroupList must match K3s v1.37.3 golden verbatim"
    );

    // Round-trip the full 36-GV `APIGroupList` (all 23 named groups).
    let full_groups: Vec<rk_api_meta::APIGroup> = by_group
        .into_iter()
        .map(|(name, versions)| {
            let preferred = *versions.first().unwrap();
            let gv_entries = versions
                .iter()
                .map(|v| rk_api_meta::GroupVersionForDiscovery {
                    group_version: format!("{name}/{v}"),
                    version: (*v).to_owned(),
                })
                .collect();
            rk_api_meta::APIGroup {
                name: name.to_owned(),
                versions: Some(gv_entries),
                preferred_version: rk_api_meta::GroupVersionForDiscovery {
                    group_version: format!("{name}/{preferred}"),
                    version: preferred.to_owned(),
                },
                ..rk_api_meta::APIGroup::default()
            }
        })
        .collect();
    let doc = rk_api_meta::APIGroupList {
        type_meta: TypeMeta::new("v1", "APIGroupList"),
        groups: Some(full_groups),
    };
    let mut out = Vec::new();
    rk_wire::encode_json(&doc, &mut out).unwrap();
    let mut w = Vec::new();
    let back: rk_api_meta::APIGroupList =
        decode_json(&out, &DecodeOptions::default(), &mut w).unwrap();
    assert_eq!(back, doc);
}

/// Regression (P1.2): `max_decoded_bytes` is enforced BEFORE allocating boxed
/// nested messages (`Option<Box<T>>` / JSON unions) AND before copying raw
/// `wk::Json` payloads in BOTH JSON and Protobuf.
#[test]
fn decoded_memory_budget_enforced_for_boxed_messages_and_wk_json() {
    use rk_api_apiextensions::{JSONSchemaProps, JSONSchemaPropsOrArray, JSONSchemaPropsOrBool};

    let at_bytes = |max_decoded_bytes| DecodeOptions {
        max_decoded_bytes,
        ..DecodeOptions::default()
    };

    // 1. Boxed nested message inside union: `{"items":{"type":"string"}}`.
    let items_json = br#"{"items":{"type":"string"}}"#;
    let items_val = JSONSchemaProps {
        items: Some(Box::new(JSONSchemaPropsOrArray {
            schema: Some(Box::new(JSONSchemaProps {
                type_: "string".into(),
                ..JSONSchemaProps::default()
            })),
            json_schemas: Vec::new(),
        })),
        ..JSONSchemaProps::default()
    };
    let mut items_pb = Vec::new();
    encode_protobuf_body(&items_val, &mut items_pb).unwrap();
    let items_needed = u32::try_from(
        core::mem::size_of::<JSONSchemaPropsOrArray>() + core::mem::size_of::<JSONSchemaProps>(),
    )
    .unwrap();

    for limit in [0, items_needed - 1] {
        let mut w = Vec::new();
        let e = decode_json::<JSONSchemaProps>(items_json, &at_bytes(limit), &mut w).unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::TooLarge, "{e}");
        assert_eq!(e.http_status(), 413);
        assert!(e.detail().contains("JSON decoded-memory budget"), "{e}");

        let pe =
            rk_wire::protobuf::decode_protobuf_body::<JSONSchemaProps>(&items_pb, &at_bytes(limit))
                .unwrap_err();
        assert_eq!(pe.kind(), WireErrorKind::TooLarge, "{pe}");
        assert_eq!(pe.http_status(), 413);
        assert!(
            pe.detail().contains("protobuf decoded-memory budget"),
            "{pe}"
        );
    }
    let mut w = Vec::new();
    assert_eq!(
        decode_json::<JSONSchemaProps>(items_json, &at_bytes(items_needed), &mut w).unwrap(),
        items_val
    );
    assert_eq!(
        rk_wire::protobuf::decode_protobuf_body::<JSONSchemaProps>(
            &items_pb,
            &at_bytes(items_needed),
        )
        .unwrap(),
        items_val
    );

    // 2. Boxed nested message in `additionalProperties`:
    //    `{"additionalProperties":{"type":"string"}}`.
    let ap_json = br#"{"additionalProperties":{"type":"string"}}"#;
    let ap_val = JSONSchemaProps {
        additional_properties: Some(Box::new(JSONSchemaPropsOrBool {
            allows: true,
            schema: Some(Box::new(JSONSchemaProps {
                type_: "string".into(),
                ..JSONSchemaProps::default()
            })),
        })),
        ..JSONSchemaProps::default()
    };
    let mut ap_pb = Vec::new();
    encode_protobuf_body(&ap_val, &mut ap_pb).unwrap();
    let ap_needed = u32::try_from(
        core::mem::size_of::<JSONSchemaPropsOrBool>() + core::mem::size_of::<JSONSchemaProps>(),
    )
    .unwrap();
    for limit in [0, ap_needed - 1] {
        let e =
            decode_json::<JSONSchemaProps>(ap_json, &at_bytes(limit), &mut Vec::new()).unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::TooLarge, "{e}");
        let pe =
            rk_wire::protobuf::decode_protobuf_body::<JSONSchemaProps>(&ap_pb, &at_bytes(limit))
                .unwrap_err();
        assert_eq!(pe.kind(), WireErrorKind::TooLarge, "{pe}");
    }
    assert_eq!(
        decode_json::<JSONSchemaProps>(ap_json, &at_bytes(ap_needed), &mut Vec::new()).unwrap(),
        ap_val
    );
    assert_eq!(
        rk_wire::protobuf::decode_protobuf_body::<JSONSchemaProps>(&ap_pb, &at_bytes(ap_needed))
            .unwrap(),
        ap_val
    );

    // 3. `wk::Json` raw payload copy: `{"default":{"k":"v"}}`.
    let def_json = br#"{"default":{"k":"v"}}"#;
    let def_raw = br#"{"k":"v"}"#;
    let def_val = JSONSchemaProps {
        default: Some(rk_api_meta::Json::new(def_raw.to_vec())),
        ..JSONSchemaProps::default()
    };
    let mut def_pb = Vec::new();
    encode_protobuf_body(&def_val, &mut def_pb).unwrap();
    let def_needed = u32::try_from(def_raw.len()).unwrap();

    for limit in [0, def_needed - 1] {
        let e = decode_json::<JSONSchemaProps>(def_json, &at_bytes(limit), &mut Vec::new())
            .unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::TooLarge, "{e}");
        assert_eq!(e.http_status(), 413);
        assert!(e.detail().contains("JSON decoded-memory budget"), "{e}");

        let pe =
            rk_wire::protobuf::decode_protobuf_body::<JSONSchemaProps>(&def_pb, &at_bytes(limit))
                .unwrap_err();
        assert_eq!(pe.kind(), WireErrorKind::TooLarge, "{pe}");
        assert_eq!(pe.http_status(), 413);
        assert!(
            pe.detail().contains("protobuf decoded-memory budget"),
            "{pe}"
        );
    }
    assert_eq!(
        decode_json::<JSONSchemaProps>(def_json, &at_bytes(def_needed), &mut Vec::new()).unwrap(),
        def_val
    );
    assert_eq!(
        rk_wire::protobuf::decode_protobuf_body::<JSONSchemaProps>(&def_pb, &at_bytes(def_needed))
            .unwrap(),
        def_val
    );
}

/// Regression (P1.3): exact Go protobuf field presence parity for `wk::Json`
/// (`0a 00` round-trips back to `0a 00`; `None` omits field 1) and `[]byte`
/// fields (default `admissionregistration/v1.WebhookClientConfig` omits
/// `caBundle` `12 00`, while `Some(vec![])` emits `12 00` and round-trips).
#[test]
fn protobuf_presence_parity_for_wk_json_and_bytes_fields() {
    // (a) `wk::Json`: `0a 00` round-trips back to exact bytes `0a 00`.
    let mut j = rk_api_meta::Json::default();
    let mut empty_nil = Vec::new();
    j.write_proto(&mut empty_nil);
    assert!(empty_nil.is_empty(), "nil Json must emit empty proto body");

    j.read_proto(&[0x0a, 0x00]).unwrap();
    assert_eq!(j.raw(), Some(&b""[..]));
    let mut round = Vec::new();
    j.write_proto(&mut round);
    assert_eq!(round, [0x0a, 0x00], "present-empty Json must emit 0a 00");

    // Also inside a parent `JSONSchemaProps.default` (proto tag 8 => key 0x42):
    // decoding `[0x42, 0x02, 0x0a, 0x00]` preserves `Some(Json::new(vec![]))`
    // and re-encodes the exact `[0x42, 0x02, 0x0a, 0x00]` field (unlike
    // `default: Some(Json::default())` which emits `[0x42, 0x00]`).
    let sback: rk_api_apiextensions::JSONSchemaProps = rk_wire::protobuf::decode_protobuf_body(
        &[0x42, 0x02, 0x0a, 0x00],
        &DecodeOptions::default(),
    )
    .unwrap();
    assert_eq!(sback.default, Some(rk_api_meta::Json::new(Vec::new())));
    let mut sre = Vec::new();
    encode_protobuf_body(&sback, &mut sre).unwrap();
    assert!(
        sre.windows(4).any(|w| w == [0x42, 0x02, 0x0a, 0x00]),
        "re-encoded JSONSchemaProps must preserve default 0a 00 bytes, got {sre:02x?}"
    );
    let schema_nil = rk_api_apiextensions::JSONSchemaProps {
        default: Some(rk_api_meta::Json::default()),
        ..rk_api_apiextensions::JSONSchemaProps::default()
    };
    let mut snil = Vec::new();
    encode_protobuf_body(&schema_nil, &mut snil).unwrap();
    assert!(
        snil.windows(2).any(|w| w == [0x42, 0x00])
            && !snil.windows(4).any(|w| w == [0x42, 0x02, 0x0a, 0x00]),
        "nil Json default must emit empty message body [0x42, 0x00], got {snil:02x?}"
    );

    // (b) `admissionregistration/v1.WebhookClientConfig`: default omits `12 00`.
    let default_cfg = rk_api_admissionregistration::WebhookClientConfig::default();
    let mut cfg_pb = Vec::new();
    encode_protobuf_body(&default_cfg, &mut cfg_pb).unwrap();
    assert!(
        cfg_pb.is_empty(),
        "default WebhookClientConfig must omit caBundle 12 00, got {cfg_pb:02x?}"
    );
    let mut cfg_json = Vec::new();
    rk_wire::encode_json(&default_cfg, &mut cfg_json).unwrap();
    assert_eq!(cfg_json, b"{}");

    // Non-nil empty `ca_bundle: Some(vec![])` emits `12 00` on protobuf, still
    // omitted on JSON (`omitempty`).
    let empty_ca = rk_api_admissionregistration::WebhookClientConfig {
        ca_bundle: Some(Vec::new()),
        ..rk_api_admissionregistration::WebhookClientConfig::default()
    };
    let mut empty_ca_pb = Vec::new();
    encode_protobuf_body(&empty_ca, &mut empty_ca_pb).unwrap();
    assert_eq!(empty_ca_pb, [0x12, 0x00]);
    let back_ca: rk_api_admissionregistration::WebhookClientConfig =
        rk_wire::protobuf::decode_protobuf_body(&empty_ca_pb, &DecodeOptions::default()).unwrap();
    assert_eq!(back_ca, empty_ca);
    let mut empty_ca_json = Vec::new();
    rk_wire::encode_json(&empty_ca, &mut empty_ca_json).unwrap();
    assert_eq!(empty_ca_json, b"{}");
}

/// Regression (P1.4 + P2.3): custom JSON unions match upstream
/// `apiextensions/v1/marshal.go`:
/// * inner schema branches accept unknown/duplicate keys without triggering
///   enclosing `Strict` errors or `Warn` warnings, while still enforcing
///   enclosing depth & memory/element budgets;
/// * decoding errors leave the destination union untouched (atomic assignment).
#[test]
fn json_union_scoping_and_atomic_error_preservation() {
    use rk_api_apiextensions::{JSONSchemaProps, JSONSchemaPropsOrBool};

    // P1.4: unknown & duplicate keys inside union inner schema succeed under
    // Strict and emit 0 warnings under Warn.
    let input = br#"{"additionalProperties":{"unknown":1,"type":"string","type":"integer"}}"#;
    let mut sw = Vec::new();
    let strict_ok: JSONSchemaProps = decode_json(
        input,
        &DecodeOptions::with_validation(FieldValidation::Strict),
        &mut sw,
    )
    .unwrap();
    assert!(sw.is_empty());
    let inner = strict_ok
        .additional_properties
        .as_ref()
        .unwrap()
        .schema
        .as_ref()
        .unwrap();
    assert_eq!(inner.type_, "integer");

    let mut ww = Vec::new();
    let warn_ok: JSONSchemaProps = decode_json(
        input,
        &DecodeOptions::with_validation(FieldValidation::Warn),
        &mut ww,
    )
    .unwrap();
    assert!(ww.is_empty(), "expected 0 warnings, got {ww:?}");
    assert_eq!(warn_ok, strict_ok);

    // Enclosing unknown fields outside the union are still validated.
    let outer_unknown = br#"{"bogusOuter":1,"additionalProperties":{"innerUnknown":1}}"#;
    let mut ow = Vec::new();
    let se = decode_json::<JSONSchemaProps>(
        outer_unknown,
        &DecodeOptions::with_validation(FieldValidation::Strict),
        &mut ow,
    )
    .unwrap_err();
    assert_eq!(se.kind(), WireErrorKind::StrictDecoding);
    assert!(se.detail().contains("bogusOuter"), "{se}");
    assert!(!se.detail().contains("innerUnknown"), "{se}");

    let mut ow2 = Vec::new();
    decode_json::<JSONSchemaProps>(
        outer_unknown,
        &DecodeOptions::with_validation(FieldValidation::Warn),
        &mut ow2,
    )
    .unwrap();
    assert_eq!(ow2, vec![r#"unknown field "bogusOuter""#.to_owned()]);

    // Depth bomb inside union is still rejected.
    let deep =
        br#"{"additionalProperties":{"properties":{"a":{"properties":{"b":{"type":"string"}}}}}}"#;
    let de = decode_json::<JSONSchemaProps>(
        deep,
        &DecodeOptions {
            max_depth: 3,
            ..DecodeOptions::with_validation(FieldValidation::Strict)
        },
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(de.kind(), WireErrorKind::TooDeep, "{de}");

    // Budget bomb inside union is still rejected.
    let be = decode_json::<JSONSchemaProps>(
        br#"{"additionalProperties":{"items":{"type":"string"}}}"#,
        &DecodeOptions {
            max_decoded_bytes: 16,
            ..DecodeOptions::with_validation(FieldValidation::Strict)
        },
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(be.kind(), WireErrorKind::TooLarge, "{be}");

    // P2.3: atomic `read_json_union` preserves destination on error.
    let original = JSONSchemaPropsOrBool {
        allows: true,
        schema: Some(Box::new(JSONSchemaProps {
            type_: "string".into(),
            ..JSONSchemaProps::default()
        })),
    };
    let mut dest = original.clone();
    let e1 = rk_wire::json::decode_json_into(
        b"123",
        &DecodeOptions::default(),
        &mut dest,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e1.kind(), WireErrorKind::Json);
    assert_eq!(
        dest, original,
        "invalid scalar 123 must not destroy populated JSONSchemaPropsOrBool"
    );

    let e2 = rk_wire::json::decode_json_into(
        br#"{"type":123}"#,
        &DecodeOptions::default(),
        &mut dest,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e2.kind(), WireErrorKind::Json);
    assert_eq!(
        dest, original,
        "invalid inner schema error must not destroy populated JSONSchemaPropsOrBool"
    );

    // P2.3 (R3): trailing tokens after a valid union value (`false true`) must
    // fail in `Reader::finish()` WITHOUT clobbering the populated destination.
    let e3 = rk_wire::json::decode_json_into(
        b"false true",
        &DecodeOptions::default(),
        &mut dest,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e3.kind(), WireErrorKind::Json);
    assert!(
        e3.detail()
            .contains("invalid character after top-level value"),
        "{e3}"
    );
    assert_eq!(
        dest, original,
        "trailing token `false true` must not clobber populated JSONSchemaPropsOrBool"
    );

    let e4 = rk_wire::json::decode_json_into(
        br#"{"type":"integer"} true"#,
        &DecodeOptions::default(),
        &mut dest,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e4.kind(), WireErrorKind::Json);
    assert_eq!(
        dest, original,
        "trailing token after object union must not clobber populated JSONSchemaPropsOrBool"
    );

    let orig_arr = rk_api_apiextensions::JSONSchemaPropsOrArray {
        schema: Some(Box::new(JSONSchemaProps {
            type_: "string".into(),
            ..JSONSchemaProps::default()
        })),
        json_schemas: Vec::new(),
    };
    let mut dest_arr = orig_arr.clone();
    let e5 = rk_wire::json::decode_json_into(
        b"[] []",
        &DecodeOptions::default(),
        &mut dest_arr,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e5.kind(), WireErrorKind::Json);
    assert_eq!(
        dest_arr, orig_arr,
        "trailing token `[] []` must not clobber populated JSONSchemaPropsOrArray"
    );
}

/// Regression (P1.2a R3): single-parser borrowed protobuf raw extraction via
/// `scan_raw_field` (using `pb.rs`'s unknown-group wire-skipper) charges the
/// exact winning field-1 slice length BEFORE copying — even when an unknown
/// protobuf group precedes field 1 — and propagates malformed wire errors.
#[test]
fn protobuf_raw_wellknown_unknown_group_enforces_budget_and_propagates_errors() {
    use rk_api_apiextensions::JSONSchemaProps;

    let at_bytes = |max_decoded_bytes| DecodeOptions {
        max_decoded_bytes,
        ..DecodeOptions::default()
    };

    // Build an inner raw-field protobuf body:
    //   1) unknown protobuf group field 5: start-group (5<<3|3 = 0x2b),
    //      inner varint field 1 = 1 (0x08, 0x01), end-group (5<<3|4 = 0x2c)
    //   2) field 1 (`bytes raw = 1`, key 0x0a) carrying a 16-byte JSON payload
    let payload = br#"{"k":"01234567"}"#;
    assert_eq!(payload.len(), 16);
    let mut inner = vec![0x2b, 0x08, 0x01, 0x2c, 0x0a, 16];
    inner.extend_from_slice(payload);

    // (a) `wk::Json` inside `JSONSchemaProps.default` (proto tag 8 => key 0x42).
    let mut schema_pb = vec![0x42, u8::try_from(inner.len()).unwrap()];
    schema_pb.extend_from_slice(&inner);
    for limit in [0, 15] {
        let e = rk_wire::protobuf::decode_protobuf_body::<JSONSchemaProps>(
            &schema_pb,
            &at_bytes(limit),
        )
        .unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::TooLarge, "{e}");
        assert_eq!(e.http_status(), 413);
        assert!(e.detail().contains("protobuf decoded-memory budget"), "{e}");
    }
    let ok_schema: JSONSchemaProps =
        rk_wire::protobuf::decode_protobuf_body(&schema_pb, &at_bytes(16)).unwrap();
    assert_eq!(
        ok_schema.default,
        Some(rk_api_meta::Json::new(payload.to_vec()))
    );

    // (b) `RawExtension` inside `WatchEvent.object` (proto tag 2 => key 0x12).
    let mut watch_pb = vec![0x12, u8::try_from(inner.len()).unwrap()];
    watch_pb.extend_from_slice(&inner);
    for limit in [0, 15] {
        let e = rk_wire::protobuf::decode_protobuf_body::<rk_api_meta::WatchEvent>(
            &watch_pb,
            &at_bytes(limit),
        )
        .unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::TooLarge, "{e}");
        assert_eq!(e.http_status(), 413);
        assert!(e.detail().contains("protobuf decoded-memory budget"), "{e}");
    }
    let ok_ev: rk_api_meta::WatchEvent =
        rk_wire::protobuf::decode_protobuf_body(&watch_pb, &at_bytes(16)).unwrap();
    assert_eq!(ok_ev.object, RawExtension::new(payload.to_vec()));

    // (c) Malformed unclosed group propagates a clean Protobuf error without
    //     allocating or succeeding.
    let bad_inner = [0x2b, 0x08, 0x01];
    let mut bad_pb = vec![0x42, u8::try_from(bad_inner.len()).unwrap()];
    bad_pb.extend_from_slice(&bad_inner);
    let pe = rk_wire::protobuf::decode_protobuf_body::<JSONSchemaProps>(
        &bad_pb,
        &DecodeOptions::default(),
    )
    .unwrap_err();
    assert_eq!(pe.kind(), WireErrorKind::Protobuf, "{pe}");
}

/// Regression (P1.2b R3): `Any` charges the exact canonical JSON byte length
/// (e.g. `"<"` expands from 3 input bytes to 8 canonical bytes `"\u003c"`)
/// BEFORE allocating, and `Any` decoding `null` charges 0 bytes with
/// `capacity == 0`.
#[test]
fn any_canonical_budget_expansion_and_zero_alloc_null() {
    use rk_api_meta::schema::{
        FieldDesc, FieldVisitor, FieldVisitorMut, Kind, Message, NO_FIELD, NO_MSG, Schema, Shape,
        Value, ValueVisitor, ValueVisitorMut,
    };

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct AnyCellMsg {
        cell: rk_api_meta::Any,
    }

    static FIELDS: [FieldDesc; 1] = [FieldDesc::new(1, 0, 4, Kind::Any, Shape::Value, NO_MSG, 0)];
    static PROTO_ORDER: [u8; 1] = [0];
    static TAG_LUT: [u8; 2] = [NO_FIELD, 0];

    impl Value for AnyCellMsg {
        fn accept<V: ValueVisitor>(&self, v: &mut V) {
            v.message(self);
        }
        fn accept_mut<V: ValueVisitorMut>(&mut self, v: &mut V) {
            v.message(self);
        }
    }

    impl Message for AnyCellMsg {
        const MSG: u16 = 0xfff0;
        const FIELD_COUNT: u8 = 1;

        fn schema() -> Option<Schema> {
            Some(Schema {
                id: Self::MSG,
                name: "AnyCellMsg",
                fields: &FIELDS,
                proto_order: &PROTO_ORDER,
                tag_lut: &TAG_LUT,
                names: b"cell",
                flags: 0,
            })
        }

        fn visit_field<V: FieldVisitor>(&self, idx: u8, v: &mut V) -> bool {
            if idx == 0 {
                v.field(0, &self.cell);
                true
            } else {
                false
            }
        }

        fn visit_field_mut<V: FieldVisitorMut>(&mut self, idx: u8, v: &mut V) -> bool {
            if idx == 0 {
                v.field(0, &mut self.cell);
                true
            } else {
                false
            }
        }
    }

    let at_bytes = |max_decoded_bytes| DecodeOptions {
        max_decoded_bytes,
        ..DecodeOptions::default()
    };

    // (a) Direct `Any` cell containing `"<"` (3 input bytes -> 8 canonical
    //     bytes `"\u003c"`): fails at `max_decoded_bytes = 7`, succeeds at `8`
    //     on BOTH JSON and Protobuf!
    let json_lt = br#"{"cell":"<"}"#;
    let err7 = decode_json::<AnyCellMsg>(json_lt, &at_bytes(7), &mut Vec::new()).unwrap_err();
    assert_eq!(err7.kind(), WireErrorKind::TooLarge, "{err7}");
    assert_eq!(err7.http_status(), 413);
    assert!(
        err7.detail().contains("JSON decoded-memory budget"),
        "{err7}"
    );

    let ok8: AnyCellMsg = decode_json(json_lt, &at_bytes(8), &mut Vec::new()).unwrap();
    assert_eq!(ok8.cell.as_json(), br#""\u003c""#);
    assert_eq!(ok8.cell.as_json().len(), 8);

    // Protobuf field 1 (key 0x0a) carrying inner field 1 (key 0x0a) = `"<"` (3 bytes).
    let pb_lt = [0x0a, 0x05, 0x0a, 0x03, b'"', b'<', b'"'];
    let perr7 =
        rk_wire::protobuf::decode_protobuf_body::<AnyCellMsg>(&pb_lt, &at_bytes(7)).unwrap_err();
    assert_eq!(perr7.kind(), WireErrorKind::TooLarge, "{perr7}");
    assert_eq!(perr7.http_status(), 413);
    assert!(
        perr7.detail().contains("protobuf decoded-memory budget"),
        "{perr7}"
    );
    let pok8: AnyCellMsg = rk_wire::protobuf::decode_protobuf_body(&pb_lt, &at_bytes(8)).unwrap();
    assert_eq!(pok8.cell.as_json(), br#""\u003c""#);

    // (b) `Any` decoding `null` succeeds at `max_decoded_bytes = 0` with
    //     `capacity == 0` on BOTH JSON and Protobuf!
    let ok_null: AnyCellMsg =
        decode_json(br#"{"cell":null}"#, &at_bytes(0), &mut Vec::new()).unwrap();
    assert!(ok_null.cell.is_zero());
    assert_eq!(ok_null.cell.capacity(), 0);

    let pb_null = [0x0a, 0x06, 0x0a, 0x04, b'n', b'u', b'l', b'l'];
    let pok_null: AnyCellMsg =
        rk_wire::protobuf::decode_protobuf_body(&pb_null, &at_bytes(0)).unwrap();
    assert!(pok_null.cell.is_zero());
    assert_eq!(pok_null.cell.capacity(), 0);

    // (c) Real `metav1.TableRow` cell containing `"<"` and `null`.
    let slot = u32::try_from(core::mem::size_of::<rk_api_meta::Any>()).unwrap();
    let row_err = decode_json::<rk_api_meta::TableRow>(
        br#"{"cells":["<"]}"#,
        &at_bytes(slot + 7),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(row_err.kind(), WireErrorKind::TooLarge, "{row_err}");

    let row_ok: rk_api_meta::TableRow =
        decode_json(br#"{"cells":["<"]}"#, &at_bytes(slot + 8), &mut Vec::new()).unwrap();
    assert_eq!(row_ok.cells.as_ref().unwrap()[0].as_json(), br#""\u003c""#);

    let row_null: rk_api_meta::TableRow =
        decode_json(br#"{"cells":[null]}"#, &at_bytes(slot), &mut Vec::new()).unwrap();
    let null_cell = &row_null.cells.as_ref().unwrap()[0];
    assert!(null_cell.is_zero());
    assert_eq!(null_cell.capacity(), 0);
}

fn pb_any_cell_wire(raw: &[u8]) -> Vec<u8> {
    fn push_varint(out: &mut Vec<u8>, mut n: usize) {
        loop {
            let mut b = u8::try_from(n & 0x7f).unwrap();
            n >>= 7;
            if n != 0 {
                b |= 0x80;
            }
            out.push(b);
            if n == 0 {
                break;
            }
        }
    }
    let mut inner = vec![0x0a];
    push_varint(&mut inner, raw.len());
    inner.extend_from_slice(raw);
    let mut outer = vec![0x0a];
    push_varint(&mut outer, inner.len());
    outer.extend_from_slice(&inner);
    outer
}

/// Regression (R4 P1 + P2 #1): duplicate object keys inside `Any` charge exact
/// deduplicated length (`{"a":1,"a":2}` -> `{"a":2}` = 7 bytes), and massive
/// interior whitespace (`[<10000 spaces>0]`) fits tight canonical budget (3 B)
/// across JSON, Protobuf, and `metav1.TableRow.cells`.
#[test]
fn any_duplicate_keys_and_whitespace_budget_enforcement() {
    use rk_api_meta::schema::{
        FieldDesc, FieldVisitor, FieldVisitorMut, Kind, Message, NO_FIELD, NO_MSG, Schema, Shape,
        Value, ValueVisitor, ValueVisitorMut,
    };

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct AnyCellMsg {
        cell: rk_api_meta::Any,
    }

    static FIELDS: [FieldDesc; 1] = [FieldDesc::new(1, 0, 4, Kind::Any, Shape::Value, NO_MSG, 0)];
    static PROTO_ORDER: [u8; 1] = [0];
    static TAG_LUT: [u8; 2] = [NO_FIELD, 0];

    impl Value for AnyCellMsg {
        fn accept<V: ValueVisitor>(&self, v: &mut V) {
            v.message(self);
        }
        fn accept_mut<V: ValueVisitorMut>(&mut self, v: &mut V) {
            v.message(self);
        }
    }

    impl Message for AnyCellMsg {
        const MSG: u16 = 0xfff1;
        const FIELD_COUNT: u8 = 1;

        fn schema() -> Option<Schema> {
            Some(Schema {
                id: Self::MSG,
                name: "AnyCellMsg",
                fields: &FIELDS,
                proto_order: &PROTO_ORDER,
                tag_lut: &TAG_LUT,
                names: b"cell",
                flags: 0,
            })
        }

        fn visit_field<V: FieldVisitor>(&self, idx: u8, v: &mut V) -> bool {
            if idx == 0 {
                v.field(0, &self.cell);
                true
            } else {
                false
            }
        }

        fn visit_field_mut<V: FieldVisitorMut>(&mut self, idx: u8, v: &mut V) -> bool {
            if idx == 0 {
                v.field(0, &mut self.cell);
                true
            } else {
                false
            }
        }
    }

    let at_bytes = |max_decoded_bytes| DecodeOptions {
        max_decoded_bytes,
        ..DecodeOptions::default()
    };
    let slot = u32::try_from(core::mem::size_of::<rk_api_meta::Any>()).unwrap();

    // (a) Duplicate object keys (`{"a":1,"a":2}` -> `{"a":2}` = 7 bytes).
    let dup_json = br#"{"cell":{"a":1,"a":2}}"#;
    let dup_err6 = decode_json::<AnyCellMsg>(dup_json, &at_bytes(6), &mut Vec::new()).unwrap_err();
    assert_eq!(dup_err6.kind(), WireErrorKind::TooLarge, "{dup_err6}");
    assert_eq!(dup_err6.http_status(), 413);
    let dup_ok7: AnyCellMsg = decode_json(dup_json, &at_bytes(7), &mut Vec::new()).unwrap();
    assert_eq!(dup_ok7.cell.as_json(), br#"{"a":2}"#);

    let mut existing = AnyCellMsg {
        cell: rk_api_meta::Any::from_json(b"true").unwrap(),
    };
    let into_err =
        rk_wire::json::decode_json_into(dup_json, &at_bytes(6), &mut existing, &mut Vec::new())
            .unwrap_err();
    assert_eq!(into_err.kind(), WireErrorKind::TooLarge, "{into_err}");
    assert_eq!(existing.cell.as_json(), b"true");

    let pb_dup = pb_any_cell_wire(br#"{"a":1,"a":2}"#);
    let pdup_err6 =
        rk_wire::protobuf::decode_protobuf_body::<AnyCellMsg>(&pb_dup, &at_bytes(6)).unwrap_err();
    assert_eq!(pdup_err6.kind(), WireErrorKind::TooLarge, "{pdup_err6}");
    let pdup_ok7: AnyCellMsg =
        rk_wire::protobuf::decode_protobuf_body(&pb_dup, &at_bytes(7)).unwrap();
    assert_eq!(pdup_ok7.cell.as_json(), br#"{"a":2}"#);

    let row_dup_err = decode_json::<rk_api_meta::TableRow>(
        br#"{"cells":[{"a":1,"a":2}]}"#,
        &at_bytes(slot + 6),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(row_dup_err.kind(), WireErrorKind::TooLarge, "{row_dup_err}");
    let row_dup_ok: rk_api_meta::TableRow = decode_json(
        br#"{"cells":[{"a":1,"a":2}]}"#,
        &at_bytes(slot + 7),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(
        row_dup_ok.cells.as_ref().unwrap()[0].as_json(),
        br#"{"a":2}"#
    );

    // (b) Nonempty `Any` container with massive interior whitespace
    //     (`[<10000 spaces>0]`) succeeds at exact canonical budget 3 and fails
    //     at budget 2 on both JSON and Protobuf (and `TableRow`).
    let ws_raw = format!("[{}0]", " ".repeat(10_000));
    let ws_json = format!(r#"{{"cell":{ws_raw}}}"#);
    let ws_err2 =
        decode_json::<AnyCellMsg>(ws_json.as_bytes(), &at_bytes(2), &mut Vec::new()).unwrap_err();
    assert_eq!(ws_err2.kind(), WireErrorKind::TooLarge, "{ws_err2}");
    let ws_ok3: AnyCellMsg =
        decode_json(ws_json.as_bytes(), &at_bytes(3), &mut Vec::new()).unwrap();
    assert_eq!(ws_ok3.cell.as_json(), b"[0]");
    assert!(ws_ok3.cell.capacity() <= 3);

    let ws_row_json = format!(r#"{{"cells":[{ws_raw}]}}"#);
    let ws_row_ok: rk_api_meta::TableRow =
        decode_json(ws_row_json.as_bytes(), &at_bytes(slot + 3), &mut Vec::new()).unwrap();
    assert_eq!(ws_row_ok.cells.as_ref().unwrap()[0].as_json(), b"[0]");

    let pb_ws = pb_any_cell_wire(ws_raw.as_bytes());
    let pws_err2 =
        rk_wire::protobuf::decode_protobuf_body::<AnyCellMsg>(&pb_ws, &at_bytes(2)).unwrap_err();
    assert_eq!(pws_err2.kind(), WireErrorKind::TooLarge, "{pws_err2}");
    let pws_ok3: AnyCellMsg =
        rk_wire::protobuf::decode_protobuf_body(&pb_ws, &at_bytes(3)).unwrap();
    assert_eq!(pws_ok3.cell.as_json(), b"[0]");
    assert!(pws_ok3.cell.capacity() <= 3);
}

/// Regression (R4 P2 #2): nested JSON unions must validate their enclosing
/// delimiter (`,` / `}` / `]`) BEFORE committing to the field, and decoding
/// into an absent `Option<T>` field must leave it `None` on decode error.
#[test]
fn nested_union_delimiter_and_absent_optional_preserve_state_on_error() {
    use rk_api_apiextensions::{
        JSONSchemaProps, JSONSchemaPropsOrBool, JSONSchemaPropsOrStringArray,
    };

    // (a) Populated `Some(Bool(true))`: trailing token before object delimiter
    //     (`{"additionalProperties":false true}`) must fail AND leave
    //     `additionalProperties == Some(Bool(true))`.
    let orig_bool = Some(Box::new(JSONSchemaPropsOrBool {
        allows: true,
        schema: None,
    }));
    let mut schema = JSONSchemaProps {
        additional_properties: orig_bool.clone(),
        ..JSONSchemaProps::default()
    };
    let e1 = rk_wire::json::decode_json_into(
        br#"{"additionalProperties":false true}"#,
        &DecodeOptions::default(),
        &mut schema,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e1.kind(), WireErrorKind::Json, "{e1}");
    assert_eq!(
        schema.additional_properties, orig_bool,
        "nested union trailing token must not overwrite existing Some(Bool(true))"
    );

    // Same for object-branch union and `null` followed by trailing token.
    let e2 = rk_wire::json::decode_json_into(
        br#"{"additionalProperties":{"type":"string"} true}"#,
        &DecodeOptions::default(),
        &mut schema,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e2.kind(), WireErrorKind::Json, "{e2}");
    assert_eq!(schema.additional_properties, orig_bool);

    let e3 = rk_wire::json::decode_json_into(
        br#"{"additionalProperties":null true}"#,
        &DecodeOptions::default(),
        &mut schema,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e3.kind(), WireErrorKind::Json, "{e3}");
    assert_eq!(schema.additional_properties, orig_bool);

    // (b) Absent `None`: invalid type (`123`) or bad delimiter (`false true`)
    //     must fail AND leave `additionalProperties == None` (never `Some(default)`).
    let mut absent = JSONSchemaProps::default();
    assert_eq!(absent.additional_properties, None);
    let e4 = rk_wire::json::decode_json_into(
        br#"{"additionalProperties":123}"#,
        &DecodeOptions::default(),
        &mut absent,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e4.kind(), WireErrorKind::Json, "{e4}");
    assert_eq!(
        absent.additional_properties, None,
        "decode error on absent Option union must not insert Some(default)"
    );

    let e5 = rk_wire::json::decode_json_into(
        br#"{"additionalProperties":false true}"#,
        &DecodeOptions::default(),
        &mut absent,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e5.kind(), WireErrorKind::Json, "{e5}");
    assert_eq!(absent.additional_properties, None);

    // (c) Union inside a map entry (`dependencies`) with bad delimiter preserves
    //     the existing map entry.
    let orig_dep = JSONSchemaPropsOrStringArray {
        schema: None,
        property: vec!["keep".into()],
    };
    let mut with_dep = JSONSchemaProps {
        dependencies: Some(BTreeMap::from([("a".into(), orig_dep.clone())])),
        ..JSONSchemaProps::default()
    };
    let e6 = rk_wire::json::decode_json_into(
        br#"{"dependencies":{"a":["drop"] true}}"#,
        &DecodeOptions::default(),
        &mut with_dep,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e6.kind(), WireErrorKind::Json, "{e6}");
    assert_eq!(
        with_dep.dependencies.as_ref().unwrap().get("a"),
        Some(&orig_dep)
    );
}

/// Minimal protobuf-capable `TableRow.cells`-shaped message (`repeated Any`)
/// for exercising `rk-wire`'s protobuf `WellKnownMut::Any` budget path
/// (`metav1.TableRow` itself is JSON-only upstream).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PbAnyCells {
    cells: Vec<rk_api_meta::Any>,
}

impl rk_api_meta::schema::Value for PbAnyCells {
    fn accept<V: rk_api_meta::schema::ValueVisitor>(&self, v: &mut V) {
        v.message(self);
    }
    fn accept_mut<V: rk_api_meta::schema::ValueVisitorMut>(&mut self, v: &mut V) {
        v.message(self);
    }
}

impl rk_api_meta::schema::Message for PbAnyCells {
    const MSG: u16 = 0xfff2;
    const FIELD_COUNT: u8 = 1;

    fn schema() -> Option<rk_api_meta::schema::Schema> {
        use rk_api_meta::schema::{FieldDesc, Kind, NO_FIELD, NO_MSG, Schema, Shape};
        static FIELDS: [FieldDesc; 1] =
            [FieldDesc::new(1, 0, 5, Kind::Any, Shape::List, NO_MSG, 0)];
        static PROTO_ORDER: [u8; 1] = [0];
        static TAG_LUT: [u8; 2] = [NO_FIELD, 0];
        Some(Schema {
            id: Self::MSG,
            name: "PbAnyCells",
            fields: &FIELDS,
            proto_order: &PROTO_ORDER,
            tag_lut: &TAG_LUT,
            names: b"cells",
            flags: 0,
        })
    }

    fn visit_field<V: rk_api_meta::schema::FieldVisitor>(&self, idx: u8, v: &mut V) -> bool {
        if idx == 0 {
            v.field(0, &self.cells);
            true
        } else {
            false
        }
    }

    fn visit_field_mut<V: rk_api_meta::schema::FieldVisitorMut>(
        &mut self,
        idx: u8,
        v: &mut V,
    ) -> bool {
        if idx == 0 {
            v.field(0, &mut self.cells);
            true
        } else {
            false
        }
    }
}

/// Regression (R5 P2 #2): retained `Any` array capacity is exact across
/// multiple `TableRow.cells` (`{"cells":[[0],[0]]}` with
/// `2 * size_of::<Any>() + 6` retains exactly `3 + 3 == 6` bytes of payload
/// capacity, zero slack).
#[test]
fn any_retained_capacity_exact_across_table_row_cells() {
    let at_bytes = |max_decoded_bytes| DecodeOptions {
        max_decoded_bytes,
        ..DecodeOptions::default()
    };
    let slot = u32::try_from(core::mem::size_of::<rk_api_meta::Any>()).unwrap();

    let two_cells = br#"{"cells":[[0],[0]]}"#;
    let err_tight =
        decode_json::<rk_api_meta::TableRow>(two_cells, &at_bytes(2 * slot + 5), &mut Vec::new())
            .unwrap_err();
    assert_eq!(err_tight.kind(), WireErrorKind::TooLarge, "{err_tight}");
    assert_eq!(err_tight.http_status(), 413);

    let row_ok: rk_api_meta::TableRow =
        decode_json(two_cells, &at_bytes(2 * slot + 6), &mut Vec::new()).unwrap();
    let cells = row_ok.cells.as_ref().unwrap();
    assert_eq!(cells.len(), 2);
    for (idx, cell) in cells.iter().enumerate() {
        assert_eq!(cell.as_json(), b"[0]", "cell {idx}");
        assert_eq!(
            cell.capacity(),
            3,
            "cell {idx} retained slack capacity {}",
            cell.capacity()
        );
    }
    let total_cap: usize = cells.iter().map(rk_api_meta::Any::capacity).sum();
    assert_eq!(total_cap, 6);

    // Same exact-capacity guarantee on Protobuf repeated `Any` cells.
    let mut row_pb = pb_any_cell_wire(b"[0]");
    row_pb.extend_from_slice(&pb_any_cell_wire(b"[0]"));
    let pb_err_tight =
        rk_wire::protobuf::decode_protobuf_body::<PbAnyCells>(&row_pb, &at_bytes(2 * slot + 5))
            .unwrap_err();
    assert_eq!(
        pb_err_tight.kind(),
        WireErrorKind::TooLarge,
        "{pb_err_tight}"
    );
    let pb_row_ok: PbAnyCells =
        rk_wire::protobuf::decode_protobuf_body(&row_pb, &at_bytes(2 * slot + 6)).unwrap();
    assert_eq!(pb_row_ok.cells.len(), 2);
    assert_eq!(pb_row_ok.cells[0].as_json(), b"[0]");
    assert_eq!(pb_row_ok.cells[0].capacity(), 3);
    assert_eq!(pb_row_ok.cells[1].as_json(), b"[0]");
    assert_eq!(pb_row_ok.cells[1].capacity(), 3);
}

/// Regression (R5 P2 #3): larger overwritten duplicate object values
/// (`{"\u0061":10,"a":2}` and `{"\u0061":[1,2,3,4,5],"a":2}`) succeed at exact
/// canonical budget `7` and fail 413 at `6` across direct `Any`, JSON
/// `TableRow.cells`, and Protobuf repeated `Any` cells.
#[test]
fn any_overwritten_duplicate_exact_budget() {
    let at_bytes = |max_decoded_bytes| DecodeOptions {
        max_decoded_bytes,
        ..DecodeOptions::default()
    };
    let slot = u32::try_from(core::mem::size_of::<rk_api_meta::Any>()).unwrap();

    for raw in [
        &br#"{"\u0061":10,"a":2}"#[..],
        br#"{"\u0061":[1,2,3,4,5],"a":2}"#,
    ] {
        // Direct `Any`.
        let mut direct = rk_api_meta::Any::from_json(b"true").unwrap();
        let derr = direct.read_json_bounded(raw, 6).unwrap_err();
        assert_eq!(derr.kind(), rk_api_meta::ErrorKind::BudgetExceeded);
        assert_eq!(direct.as_json(), b"true");
        assert_eq!(direct.read_json_bounded(raw, 7).unwrap(), 7);
        assert_eq!(direct.as_json(), br#"{"a":2}"#);
        assert_eq!(direct.capacity(), 7);

        // JSON `TableRow.cells`.
        let row_json = format!(r#"{{"cells":[{}]}}"#, std::str::from_utf8(raw).unwrap());
        let jerr = decode_json::<rk_api_meta::TableRow>(
            row_json.as_bytes(),
            &at_bytes(slot + 6),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(jerr.kind(), WireErrorKind::TooLarge, "{jerr}");
        assert_eq!(jerr.http_status(), 413);
        let jok: rk_api_meta::TableRow =
            decode_json(row_json.as_bytes(), &at_bytes(slot + 7), &mut Vec::new()).unwrap();
        let jcell = &jok.cells.as_ref().unwrap()[0];
        assert_eq!(jcell.as_json(), br#"{"a":2}"#);
        assert_eq!(jcell.capacity(), 7);

        // Protobuf repeated `Any` cells (field 1 = repeated Any, carrying raw uncanonical JSON).
        let pb_row = pb_any_cell_wire(raw);
        let perr =
            rk_wire::protobuf::decode_protobuf_body::<PbAnyCells>(&pb_row, &at_bytes(slot + 6))
                .unwrap_err();
        assert_eq!(perr.kind(), WireErrorKind::TooLarge, "{perr}");
        assert_eq!(perr.http_status(), 413);
        let pok: PbAnyCells =
            rk_wire::protobuf::decode_protobuf_body(&pb_row, &at_bytes(slot + 7)).unwrap();
        let pcell = &pok.cells[0];
        assert_eq!(pcell.as_json(), br#"{"a":2}"#);
        assert_eq!(pcell.capacity(), 7);
    }
}

/// Regression (R5 P2 #4): absent and populated `Option<T>` scalar fields
/// (`{"maxLength":1 true}`) validate their enclosing delimiter before
/// committing, leaving `max_length` untouched (`None` / `Some(9)`).
#[test]
fn option_scalar_delimiter_preserves_state_on_error() {
    use rk_api_apiextensions::JSONSchemaProps;

    let mut absent_schema = JSONSchemaProps::default();
    let e_absent = rk_wire::json::decode_json_into(
        br#"{"maxLength":1 true}"#,
        &DecodeOptions::default(),
        &mut absent_schema,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e_absent.kind(), WireErrorKind::Json, "{e_absent}");
    assert_eq!(
        absent_schema.max_length, None,
        "syntax error after scalar Option must not commit Some(1)"
    );

    let mut populated_schema = JSONSchemaProps {
        max_length: Some(9),
        ..JSONSchemaProps::default()
    };
    let e_pop = rk_wire::json::decode_json_into(
        br#"{"maxLength":1 true}"#,
        &DecodeOptions::default(),
        &mut populated_schema,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e_pop.kind(), WireErrorKind::Json, "{e_pop}");
    assert_eq!(
        populated_schema.max_length,
        Some(9),
        "syntax error after populated scalar Option must preserve Some(9)"
    );

    // Same for absent `Option<wk::Json>` (`default`) and `bool` (`nullable`).
    let mut absent_wk = JSONSchemaProps::default();
    let e_wk = rk_wire::json::decode_json_into(
        br#"{"default":{"k":1} true}"#,
        &DecodeOptions::default(),
        &mut absent_wk,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e_wk.kind(), WireErrorKind::Json, "{e_wk}");
    assert_eq!(absent_wk.default, None);

    let mut pop_bool = JSONSchemaProps {
        nullable: true,
        ..JSONSchemaProps::default()
    };
    let e_bool = rk_wire::json::decode_json_into(
        br#"{"nullable":false true}"#,
        &DecodeOptions::default(),
        &mut pop_bool,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e_bool.kind(), WireErrorKind::Json, "{e_bool}");
    assert!(pop_bool.nullable);
}

/// Regression (R6 P2 #2): invalid immediately-following delimiter must NEVER
/// mutate populated optional or leaf fields (`String`, `Bytes`, `Json`, `Any`,
/// `Vec`).
#[test]
fn populated_string_bytes_and_wellknown_delimiter_error_preserves_state() {
    use rk_api_apiextensions::JSONSchemaProps;

    // Populated `Option<String>` (`$ref`): `{"$ref":"new" true}` preserves `Some("old")`.
    let mut schema_str = JSONSchemaProps {
        ref_: Some("old".into()),
        ..JSONSchemaProps::default()
    };
    let e_str = rk_wire::json::decode_json_into(
        br#"{"$ref":"new" true}"#,
        &DecodeOptions::default(),
        &mut schema_str,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e_str.kind(), WireErrorKind::Json, "{e_str}");
    assert_eq!(
        schema_str.ref_.as_deref(),
        Some("old"),
        "delimiter error after populated Option<String> must preserve Some(\"old\")"
    );

    // Populated `Option<rk_api_meta::Json>` (`default`): `{"default":2 true}` preserves `Some(Json("1"))`.
    let orig_json = Some(rk_api_meta::Json::new(b"1".to_vec()));
    let mut schema_json = JSONSchemaProps {
        default: orig_json.clone(),
        ..JSONSchemaProps::default()
    };
    let e_json = rk_wire::json::decode_json_into(
        br#"{"default":2 true}"#,
        &DecodeOptions::default(),
        &mut schema_json,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e_json.kind(), WireErrorKind::Json, "{e_json}");
    assert_eq!(
        schema_json.default, orig_json,
        "delimiter error after populated Option<Json> must preserve Some(Json(\"1\"))"
    );

    // Populated `Option<rk_api_meta::Any>`: `{"default":2 true}` preserves `Some(Any("1"))`.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct OptAnyMsg {
        default: Option<rk_api_meta::Any>,
    }
    impl rk_api_meta::schema::Value for OptAnyMsg {
        fn accept<V: rk_api_meta::schema::ValueVisitor>(&self, v: &mut V) {
            v.message(self);
        }
        fn accept_mut<V: rk_api_meta::schema::ValueVisitorMut>(&mut self, v: &mut V) {
            v.message(self);
        }
    }
    impl rk_api_meta::schema::Message for OptAnyMsg {
        const MSG: u16 = 0xfff3;
        const FIELD_COUNT: u8 = 1;
        fn schema() -> Option<rk_api_meta::schema::Schema> {
            use rk_api_meta::schema::{FieldDesc, Kind, NO_FIELD, NO_MSG, Schema, Shape};
            static FIELDS: [FieldDesc; 1] =
                [FieldDesc::new(1, 0, 7, Kind::Any, Shape::Opt, NO_MSG, 0)];
            static PROTO_ORDER: [u8; 1] = [0];
            static TAG_LUT: [u8; 2] = [NO_FIELD, 0];
            Some(Schema {
                id: Self::MSG,
                name: "OptAnyMsg",
                fields: &FIELDS,
                proto_order: &PROTO_ORDER,
                tag_lut: &TAG_LUT,
                names: b"default",
                flags: 0,
            })
        }
        fn visit_field<V: rk_api_meta::schema::FieldVisitor>(&self, idx: u8, v: &mut V) -> bool {
            if idx == 0 {
                v.field(0, &self.default);
                true
            } else {
                false
            }
        }
        fn visit_field_mut<V: rk_api_meta::schema::FieldVisitorMut>(
            &mut self,
            idx: u8,
            v: &mut V,
        ) -> bool {
            if idx == 0 {
                v.field(0, &mut self.default);
                true
            } else {
                false
            }
        }
    }
    let orig_any = Some(rk_api_meta::Any::from_json(b"1").unwrap());
    let mut any_msg = OptAnyMsg {
        default: orig_any.clone(),
    };
    let e_any = rk_wire::json::decode_json_into(
        br#"{"default":2 true}"#,
        &DecodeOptions::default(),
        &mut any_msg,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e_any.kind(), WireErrorKind::Json, "{e_any}");
    assert_eq!(
        any_msg.default, orig_any,
        "delimiter error after populated Option<Any> must preserve Some(Any(\"1\"))"
    );

    // Populated `Vec<String>` (`required`): `{"required":["new"] true}` and
    // `{"required":null true}` preserve `vec!["old"]`.
    let mut schema_list = JSONSchemaProps {
        required: vec!["old".into()],
        ..JSONSchemaProps::default()
    };
    for bad in [
        &br#"{"required":["new"] true}"#[..],
        br#"{"required":null true}"#,
    ] {
        let e = rk_wire::json::decode_json_into(
            bad,
            &DecodeOptions::default(),
            &mut schema_list,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::Json, "{e}");
        assert_eq!(schema_list.required, vec!["old".to_owned()]);
    }

    // Populated `Option<Vec<u8>>` (`WebhookClientConfig.caBundle`):
    // base64, byte-array, and `null` followed by invalid delimiter all preserve existing bytes.
    use rk_api_admissionregistration::WebhookClientConfig;
    let mut cfg = WebhookClientConfig {
        ca_bundle: Some(b"keep".to_vec()),
        ..WebhookClientConfig::default()
    };
    for bad in [
        &br#"{"caBundle":"bmV3" true}"#[..],
        br#"{"caBundle":[1,2,3] true}"#,
        br#"{"caBundle":null true}"#,
    ] {
        let e = rk_wire::json::decode_json_into(
            bad,
            &DecodeOptions::default(),
            &mut cfg,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::Json, "{e}");
        assert_eq!(cfg.ca_bundle.as_deref(), Some(&b"keep"[..]));
    }
}

/// Regression (R7 P2 #2): malformed delimiters after populated maps
/// (`Reader::map`), populated optional nested messages (`Reader::option`), and
/// non-optional nested messages (`Reader::message`) must NEVER mutate existing
/// state before returning the JSON syntax error.
#[test]
fn populated_map_and_nested_message_delimiter_error_preserves_state() {
    use rk_api_apiextensions::{ExternalDocumentation, JSONSchemaProps};

    // 1. Populated `Option<BTreeMap>` (`properties = Some(empty_map)`):
    //    `{"properties":{"x":{}} true}` must NOT insert `"x"`.
    let mut schema_empty_map = JSONSchemaProps {
        properties: Some(BTreeMap::new()),
        ..JSONSchemaProps::default()
    };
    let e_map = rk_wire::json::decode_json_into(
        br#"{"properties":{"x":{}} true}"#,
        &DecodeOptions::default(),
        &mut schema_empty_map,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e_map.kind(), WireErrorKind::Json, "{e_map}");
    assert_eq!(
        schema_empty_map.properties.as_ref().map(BTreeMap::len),
        Some(0),
        "delimiter error after populated empty map must not insert \"x\""
    );

    // Populated non-empty map also preserves existing entries on bad delimiter
    // (both object and `null` branches).
    let keep_prop = JSONSchemaProps {
        type_: "string".into(),
        ..JSONSchemaProps::default()
    };
    let mut schema_pop_map = JSONSchemaProps {
        properties: Some(BTreeMap::from([("keep".into(), keep_prop.clone())])),
        ..JSONSchemaProps::default()
    };
    for bad in [
        &br#"{"properties":{"x":{}} true}"#[..],
        br#"{"properties":null true}"#,
    ] {
        let e = rk_wire::json::decode_json_into(
            bad,
            &DecodeOptions::default(),
            &mut schema_pop_map,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::Json, "{e}");
        assert_eq!(
            schema_pop_map.properties.as_ref(),
            Some(&BTreeMap::from([("keep".to_owned(), keep_prop.clone())])),
            "delimiter error must preserve existing map entries"
        );
    }

    // 2. Populated `Option<ExternalDocumentation>` (`external_docs`):
    //    `{"externalDocs":{"description":"new"} true}` must preserve `"old"`.
    let orig_docs = ExternalDocumentation {
        description: "old".into(),
        url: "https://keep.example".into(),
    };
    let mut schema_docs = JSONSchemaProps {
        title: "keep-title".into(),
        external_docs: Some(Box::new(orig_docs.clone())),
        ..JSONSchemaProps::default()
    };
    for bad in [
        &br#"{"externalDocs":{"description":"new"} true}"#[..],
        br#"{"externalDocs":null true}"#,
        br#"{"title":"mutated","externalDocs":{"description":"new"} true}"#,
    ] {
        let e = rk_wire::json::decode_json_into(
            bad,
            &DecodeOptions::default(),
            &mut schema_docs,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(e.kind(), WireErrorKind::Json, "{e}");
        assert_eq!(schema_docs.title, "keep-title");
        assert_eq!(
            schema_docs.external_docs.as_deref(),
            Some(&orig_docs),
            "delimiter error after populated Option<ExternalDocumentation> must preserve \"old\""
        );
    }

    // 3. Non-optional nested message (`Pod.metadata`):
    //    `{"metadata":{"name":"mutated"} true}` must preserve `"keep"`.
    let mut pod = Pod {
        metadata: ObjectMeta {
            name: "keep".into(),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    let e_pod = rk_wire::json::decode_json_into(
        br#"{"metadata":{"name":"mutated"} true}"#,
        &DecodeOptions::default(),
        &mut pod,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(e_pod.kind(), WireErrorKind::Json, "{e_pod}");
    assert_eq!(
        pod.metadata.name, "keep",
        "delimiter error after non-optional nested message must preserve \"keep\""
    );
}
