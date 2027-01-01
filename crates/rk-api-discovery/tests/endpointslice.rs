//! EndpointSlice defaulting, validation boundaries and wire round trips.

#[path = "../../rk-api-core/tests/support/wire.rs"]
mod wire;

use proptest::prelude::*;
use rk_api_discovery::defaults::apply_defaults_endpoint_slice;
use rk_api_discovery::discovery_v1::{
    self, Endpoint, EndpointConditions, EndpointPort, EndpointSlice,
};
use rk_api_discovery::validation::{
    ErrorList, FieldErrorType as T, validate_endpoint_slice, validate_endpoint_slice_update,
};
use rk_api_meta::{ObjectMeta, TypeMeta};

fn endpoint(ip: &str) -> Endpoint {
    Endpoint {
        addresses: Some(vec![ip.to_owned()]),
        conditions: EndpointConditions {
            ready: Some(true),
            serving: Some(true),
            terminating: Some(false),
        },
        node_name: Some("node-1".into()),
        zone: Some("us-east-1a".into()),
        ..Endpoint::default()
    }
}

fn slice() -> EndpointSlice {
    let mut s = EndpointSlice {
        type_meta: EndpointSlice::type_meta(),
        metadata: ObjectMeta {
            name: "web-abc12".into(),
            namespace: "default".into(),
            resource_version: "1".into(),
            ..ObjectMeta::default()
        },
        address_type: "IPv4".into(),
        endpoints: Some(vec![endpoint("10.244.1.7"), endpoint("10.244.2.9")]),
        ports: Some(vec![EndpointPort {
            name: Some("http".into()),
            port: Some(8080),
            app_protocol: Some("kubernetes.io/h2c".into()),
            ..EndpointPort::default()
        }]),
    };
    apply_defaults_endpoint_slice(&mut s);
    s
}

#[track_caller]
fn assert_only(errs: &ErrorList, ty: T, field: &str) {
    assert!(errs.contains(ty, field), "missing {ty:?} {field} in {errs}");
    assert!(
        errs.iter().all(|e| e.field == field),
        "unexpected extra errors: {errs}"
    );
}

#[test]
fn slice_round_trips_and_validates() {
    let s = slice();
    assert_eq!(
        s.ports
            .as_ref()
            .and_then(|p| p.first())
            .and_then(|p| p.protocol.as_deref()),
        Some("TCP")
    );
    assert!(
        validate_endpoint_slice(&s).is_empty(),
        "{}",
        validate_endpoint_slice(&s)
    );
    let (j, p) = wire::round_trip(&s).expect("round trip");
    assert_eq!(j, s);
    assert_eq!(
        p,
        EndpointSlice {
            type_meta: TypeMeta::default(),
            ..s
        }
    );
}

#[test]
fn slice_boundaries() {
    let with = |f: fn(&mut EndpointSlice)| {
        let mut s = slice();
        f(&mut s);
        validate_endpoint_slice(&s)
    };
    assert_only(
        &with(|s| s.address_type = "IPX".into()),
        T::NotSupported,
        "addressType",
    );
    assert_only(
        &with(|s| {
            s.endpoints = Some(vec![Endpoint {
                addresses: None,
                ..endpoint("")
            }]);
        }),
        T::Required,
        "endpoints[0].addresses",
    );
    // Family mismatch sits on the list path (validation.go:120).
    assert_only(
        &with(|s| s.endpoints = Some(vec![endpoint("fd00::1")])),
        T::Invalid,
        "endpoints[0].addresses",
    );
    assert_only(
        &with(|s| s.endpoints = Some(vec![endpoint("127.0.0.1")])),
        T::Invalid,
        "endpoints[0].addresses[0]",
    );
    assert_only(
        &with(|s| {
            s.endpoints = Some(vec![Endpoint {
                addresses: Some(vec!["10.0.0.1".into(); 101]),
                ..endpoint("")
            }]);
        }),
        T::TooMany,
        "endpoints[0].addresses",
    );
    assert!(
        with(|s| s.endpoints = Some(vec![Endpoint {
            addresses: Some(vec!["10.0.0.1".into(); 100]),
            ..endpoint("")
        }]))
        .is_empty()
    );
    assert_only(
        &with(|s| s.endpoints = Some(vec![endpoint("10.0.0.1"); 1001])),
        T::TooMany,
        "endpoints",
    );
    assert_only(
        &with(|s| {
            s.ports
                .iter_mut()
                .flatten()
                .for_each(|p| p.protocol = Some("ICMP".into()));
        }),
        T::NotSupported,
        "ports[0].protocol",
    );
    assert_only(
        &with(|s| {
            let p = s
                .ports
                .as_ref()
                .and_then(|p| p.first())
                .cloned()
                .unwrap_or_default();
            s.ports.get_or_insert_with(Vec::new).push(p);
        }),
        T::Duplicate,
        "ports[1].name",
    );
    let old = slice();
    let new = EndpointSlice {
        address_type: "IPv6".into(),
        endpoints: None,
        ..old.clone()
    };
    assert_only(
        &validate_endpoint_slice_update(&new, &old),
        T::Immutable,
        "addressType",
    );
}

#[test]
fn update_skips_unchanged_endpoints() {
    // A stored slice that predates a tightened endpoint rule stays
    // updatable as long as its endpoints are untouched.
    let mut old = slice();
    old.endpoints = Some(vec![endpoint("127.0.0.1")]);
    assert!(!validate_endpoint_slice(&old).is_empty());
    let mut relabelled = old.clone();
    relabelled.metadata.labels = Some(
        [("kubernetes.io/service-name".to_owned(), "web".to_owned())]
            .into_iter()
            .collect(),
    );
    assert!(
        validate_endpoint_slice_update(&relabelled, &old).is_empty(),
        "{}",
        validate_endpoint_slice_update(&relabelled, &old)
    );
    let mut changed = old.clone();
    changed.endpoints = Some(vec![endpoint("127.0.0.2")]);
    assert_only(
        &validate_endpoint_slice_update(&changed, &old),
        T::Invalid,
        "endpoints[0].addresses[0]",
    );
}

#[test]
fn defaults_agree_with_generated_table() {
    let mut s = EndpointSlice {
        ports: Some(vec![EndpointPort::default()]),
        ..EndpointSlice::default()
    };
    apply_defaults_endpoint_slice(&mut s);
    let audit = wire::audit_defaults(
        &s,
        wire::Tables {
            defaults: &discovery_v1::DEFAULTS,
            name: discovery_v1::name,
        },
    );
    assert!(audit.mismatches.is_empty(), "{:#?}", audit.mismatches);
    assert_eq!(audit.checked.len(), 2);
}

proptest! {
    #[test]
    fn defaulting_is_idempotent_and_validation_total(
        name in prop::option::of("[a-z]{0,6}"),
        proto in prop::option::of("[A-Z]{0,4}"),
        addr in "\\PC{0,20}",
        ty in prop::sample::select(vec!["IPv4", "IPv6", "FQDN", ""]),
    ) {
        let mut s = slice();
        s.address_type = ty.into();
        s.endpoints = Some(vec![endpoint(&addr)]);
        s.ports = Some(vec![EndpointPort { name, protocol: proto, ..EndpointPort::default() }]);
        apply_defaults_endpoint_slice(&mut s);
        let once = s.clone();
        apply_defaults_endpoint_slice(&mut s);
        prop_assert_eq!(&s, &once);
        let errs = validate_endpoint_slice(&s);
        prop_assert!(errs.iter().all(|e| !e.field.is_empty()));
    }
}

/// SN9: byte-identical upstream v1.37.3 causes (handwritten
/// pkg/apis/discovery/validation/validation.go plus the declarative
/// validation that takes over `addresses` Required and `addressType`
/// Immutable).
#[test]
fn sn9_messages_match_upstream() {
    let causes = |errs: &ErrorList| -> Vec<(String, String)> {
        errs.iter().map(|e| (e.field.clone(), e.body())).collect()
    };
    let with = |f: fn(&mut EndpointSlice)| {
        let mut s = slice();
        f(&mut s);
        causes(&validate_endpoint_slice(&s))
    };
    let one = |f: &str, m: &str| vec![(f.to_owned(), m.to_owned())];
    assert_eq!(
        with(|s| s.endpoints = Some(vec![endpoint("fd00::1")])),
        one(
            "endpoints[0].addresses",
            "Invalid value: \"fd00::1\": must be an IPv4 address"
        )
    );
    assert_eq!(
        with(|s| s.endpoints = Some(vec![Endpoint {
            addresses: Some(Vec::new()),
            ..endpoint("")
        }])),
        one("endpoints[0].addresses", "Required value")
    );
    assert_eq!(
        with(|s| s.endpoints = Some(vec![endpoint("010.1.1.1")])),
        one(
            "endpoints[0].addresses[0]",
            "Invalid value: \"010.1.1.1\": must not have leading 0s"
        )
    );
    assert_eq!(
        with(|s| s.endpoints = Some(vec![endpoint("::ffff:10.1.1.1")])),
        one(
            "endpoints[0].addresses[0]",
            "Invalid value: \"::ffff:10.1.1.1\": must not be an IPv4-mapped IPv6 address"
        )
    );
    let v6 = |ip: &'static str| {
        let mut s = slice();
        s.address_type = "IPv6".into();
        s.endpoints = Some(vec![endpoint(ip)]);
        causes(&validate_endpoint_slice(&s))
    };
    assert_eq!(
        v6("10.1.1.1"),
        one(
            "endpoints[0].addresses",
            "Invalid value: \"10.1.1.1\": must be an IPv6 address"
        )
    );
    assert_eq!(
        v6("FD00:0:0::1"),
        one(
            "endpoints[0].addresses[0]",
            "Invalid value: \"FD00:0:0::1\": must be in canonical form (\"fd00::1\")"
        )
    );
    assert!(v6("fd00::1").is_empty());
    let old = slice();
    let new = EndpointSlice {
        address_type: "IPv6".into(),
        ..old.clone()
    };
    let got = causes(&validate_endpoint_slice_update(&new, &old));
    assert_eq!(
        got.last(),
        Some(&(
            "addressType".to_owned(),
            "Invalid value: null: field is immutable".to_owned()
        ))
    );
    assert_eq!(
        got.iter().filter(|(f, _)| f == "addressType").count(),
        1,
        "{got:?}"
    );
}

fn causes(errs: &ErrorList) -> Vec<(String, String)> {
    errs.iter().map(|e| (e.field.clone(), e.body())).collect()
}

fn cause(field: &str, body: &str) -> (String, String) {
    (field.to_owned(), body.to_owned())
}

/// `validatePorts` (v1.38.0) checks name, protocol and appProtocol only.
#[test]
fn port_number_is_not_range_checked() {
    for port in [None, Some(-1), Some(0), Some(65_535), Some(65_536)] {
        let mut s = slice();
        s.ports.iter_mut().flatten().for_each(|p| p.port = port);
        let errs = validate_endpoint_slice(&s);
        assert!(errs.is_empty(), "{port:?}: {errs}");
    }
}

/// `validate.Immutable` and `validate.RequiredValue` both report before the
/// declarative short circuit; the enum check does not run.
#[test]
fn address_type_update_reports_every_short_circuit_rule() {
    let mut old = slice();
    old.endpoints = None;
    let immutable = cause("addressType", "Invalid value: null: field is immutable");
    let update = |ty: &str| {
        let new = EndpointSlice {
            address_type: ty.into(),
            ..old.clone()
        };
        causes(&validate_endpoint_slice_update(&new, &old))
    };
    assert_eq!(
        update(""),
        [immutable.clone(), cause("addressType", "Required value")]
    );
    assert_eq!(update("IPX"), [immutable]);
}

/// `Semantic.DeepEqual` equates nil and empty slices and maps, so neither
/// spelling counts as an endpoint change.
#[test]
fn update_treats_nil_and_empty_as_unchanged() {
    let mut old = slice();
    old.endpoints = Some(vec![Endpoint {
        addresses: None,
        deprecated_topology: None,
        ..endpoint("")
    }]);
    let mut new = old.clone();
    new.endpoints = Some(vec![Endpoint {
        addresses: Some(Vec::new()),
        deprecated_topology: Some(std::collections::BTreeMap::new()),
        ..endpoint("")
    }]);
    let errs = validate_endpoint_slice_update(&new, &old);
    assert!(errs.is_empty(), "{errs}");
    assert_only(
        &validate_endpoint_slice(&new),
        T::Required,
        "endpoints[0].addresses",
    );
}

/// The endpoint limit only stops the handwritten checks; declarative
/// `addresses` rules still visit each endpoint.
#[test]
fn too_many_endpoints_still_checks_address_counts() {
    let mut s = slice();
    let mut endpoints = vec![endpoint("127.0.0.1"); 1001];
    endpoints.push(Endpoint {
        addresses: None,
        ..endpoint("")
    });
    s.endpoints = Some(endpoints);
    assert_eq!(
        causes(&validate_endpoint_slice(&s)),
        [
            cause("endpoints", "Too many: 1002: must have at most 1000 items"),
            cause("endpoints[1001].addresses", "Required value"),
        ]
    );
}

/// Handwritten errors come first, declarative ones are appended.
#[test]
fn declarative_errors_follow_handwritten_ones() {
    let mut s = slice();
    s.address_type = "IPX".into();
    s.endpoints = Some(vec![Endpoint {
        addresses: None,
        hostname: Some("Bad".into()),
        ..endpoint("")
    }]);
    s.ports
        .iter_mut()
        .flatten()
        .for_each(|p| p.protocol = Some("ICMP".into()));
    let errs = validate_endpoint_slice(&s);
    let fields: Vec<_> = errs.iter().map(|e| e.field.as_str()).collect();
    assert_eq!(
        fields,
        [
            "ports[0].protocol",
            "endpoints[0].hostname",
            "addressType",
            "endpoints[0].addresses",
        ]
    );
}

#[test]
fn update_reports_metadata_before_port_and_address_type_errors() {
    let old = slice();
    let mut new = old.clone();
    new.metadata.resource_version.clear();
    new.ports.as_mut().unwrap().first_mut().unwrap().protocol = Some("ICMP".into());
    new.address_type = "IPv6".into();
    let errs = validate_endpoint_slice_update(&new, &old);
    let fields: Vec<_> = errs.iter().map(|e| e.field.as_str()).collect();
    assert_eq!(
        fields,
        [
            "metadata.resourceVersion",
            "ports[0].protocol",
            "addressType"
        ]
    );
}

#[test]
fn reserved_zone_topology_message_matches_upstream() {
    let mut s = slice();
    s.endpoints = Some(vec![Endpoint {
        deprecated_topology: Some(
            [("topology.kubernetes.io/zone".to_owned(), "a".to_owned())]
                .into_iter()
                .collect(),
        ),
        ..endpoint("10.0.0.1")
    }]);
    assert_eq!(
        causes(&validate_endpoint_slice(&s)),
        [cause(
            "endpoints[0].deprecatedTopology[topology.kubernetes.io/zone]",
            "Internal error: reserved key was not removed in conversion"
        )]
    );
}
