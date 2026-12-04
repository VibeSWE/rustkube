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
