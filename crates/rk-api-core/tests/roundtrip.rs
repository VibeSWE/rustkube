//! JSON + protobuf round trips of core kinds through the descriptor tables
//! (`support/wire.rs`), plus exact Go-JSON shape checks.

#![allow(clippy::expect_used)]
#[path = "support/fixtures.rs"]
mod fixtures;
#[path = "support/wire.rs"]
mod wire;

use std::fmt::Debug;

use proptest::prelude::*;
use rk_api_core::core_v1::{ConfigMap, PodIP, PodStatus, Secret, ServiceStatus};
use rk_api_meta::schema::Message;
use rk_api_meta::{ObjectMeta, Time, TypeMeta};

/// Both round trips reproduce `m` (protobuf drops the JSON-only `TypeMeta`).
fn assert_round_trip<M: Message + Clone + PartialEq + Debug>(
    m: &M,
    strip_type_meta: impl Fn(&mut M),
) {
    let (from_json, from_proto) = wire::round_trip(m).expect("round trip");
    assert_eq!(&from_json, m);
    let mut want = m.clone();
    strip_type_meta(&mut want);
    assert_eq!(from_proto, want);
}

#[test]
fn pod_round_trips() {
    let mut pod = fixtures::pod();
    pod.status = PodStatus {
        phase: "Running".to_owned(),
        pod_ip: "10.244.1.7".to_owned(),
        pod_ips: vec![PodIP {
            ip: "10.244.1.7".to_owned(),
        }],
        start_time: Some(Time::from_unix(1_700_000_100, 0)),
        qos_class: "Burstable".to_owned(),
        ..PodStatus::default()
    };
    assert_round_trip(&pod, |p| p.type_meta = TypeMeta::default());
}

#[test]
fn service_round_trips() {
    let mut svc = fixtures::service();
    svc.status = ServiceStatus::default();
    assert_round_trip(&svc, |s| s.type_meta = TypeMeta::default());
}

#[test]
fn secret_bytes_round_trip() {
    let secret = Secret {
        type_meta: Secret::type_meta(),
        metadata: fixtures::meta("tls", "default", &[]),
        data: Some(
            [("tls.crt".to_owned(), Some(b"\x00\x01cert\xff".to_vec()))]
                .into_iter()
                .collect(),
        ),
        type_: "kubernetes.io/tls".to_owned(),
        ..Secret::default()
    };
    assert_round_trip(&secret, |s| s.type_meta = TypeMeta::default());
    let json = String::from_utf8(wire::to_json(&secret).expect("json")).expect("utf8");
    assert!(
        json.contains(r#""data":{"tls.crt":"AAFjZXJ0/w=="}"#),
        "{json}"
    );
}

/// The descriptor flags reproduce `encoding/json` byte for byte: `TypeMeta`
/// inlined kind-first, the zero `creationTimestamp` dropped (v1.37 tags it
/// `omitempty,omitzero`), HTML-safe string escapes, empty optional fields
/// dropped.
#[test]
fn config_map_json_is_go_exact() {
    let cm = ConfigMap {
        type_meta: ConfigMap::type_meta(),
        metadata: ObjectMeta {
            name: "c".to_owned(),
            namespace: "default".to_owned(),
            ..ObjectMeta::default()
        },
        data: Some(fixtures::map(&[("a", "b<&>")])),
        ..ConfigMap::default()
    };
    let json = wire::to_json(&cm).expect("json");
    assert_eq!(
        String::from_utf8(json).expect("utf8"),
        r#"{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"c","namespace":"default"},"data":{"a":"b\u003c\u0026\u003e"}}"#
    );
}

#[test]
fn service_json_keeps_go_struct_fields() {
    let json = String::from_utf8(wire::to_json(&fixtures::service()).expect("json")).expect("utf8");
    assert!(
        json.starts_with(r#"{"kind":"Service","apiVersion":"v1","metadata":{"name":"web""#),
        "{json}"
    );
    assert!(json.contains(r#""targetPort":8080"#), "{json}");
    assert!(json.ends_with(r#""status":{"loadBalancer":{}}}"#), "{json}");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Arbitrary metadata strings (escapes, unicode) survive both encodings.
    #[test]
    fn pod_metadata_round_trips(
        name in "[a-z0-9]([-a-z0-9]{0,20}[a-z0-9])?",
        labels in prop::collection::btree_map("[a-z]{1,8}", "\\PC{0,12}", 1..4),
        annotations in prop::collection::btree_map("[a-z./]{1,12}", "\\PC{0,24}", 1..4),
        generation in 0_i64..1_000_000,
        secs in 0_i64..4_000_000_000,
    ) {
        let mut pod = fixtures::pod();
        pod.metadata.name = name;
        pod.metadata.labels = Some(labels);
        pod.metadata.annotations = Some(annotations);
        pod.metadata.generation = generation;
        pod.metadata.creation_timestamp = Time::from_unix(secs, 0);
        let (j, p) = wire::round_trip(&pod).map_err(TestCaseError::fail)?;
        prop_assert_eq!(&j, &pod);
        pod.type_meta = TypeMeta::default();
        prop_assert_eq!(p, pod);
    }
}
