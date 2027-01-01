//! NetworkPolicy / IngressClass defaulting.

#[path = "../../rk-api-core/tests/support/wire.rs"]
mod wire;

use rk_api_networking::defaults::{apply_defaults_ingress_class, apply_defaults_network_policy};
use rk_api_networking::networking_v1::{
    self, IngressClass, NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyIngressRule,
    NetworkPolicyPort,
};

#[test]
fn network_policy_defaults() {
    let mut np = NetworkPolicy::default();
    np.spec.ingress = vec![NetworkPolicyIngressRule {
        ports: vec![NetworkPolicyPort::default()],
        ..NetworkPolicyIngressRule::default()
    }];
    apply_defaults_network_policy(&mut np);
    assert_eq!(np.spec.policy_types, ["Ingress"]);
    np.spec.policy_types.clear();
    np.spec.egress = vec![NetworkPolicyEgressRule {
        ports: vec![NetworkPolicyPort::default()],
        ..NetworkPolicyEgressRule::default()
    }];
    apply_defaults_network_policy(&mut np);
    assert_eq!(np.spec.policy_types, ["Ingress", "Egress"]);
    let once = np.clone();
    apply_defaults_network_policy(&mut np);
    assert_eq!(np, once);
    let tables = wire::Tables {
        defaults: &networking_v1::DEFAULTS,
        name: networking_v1::name,
    };
    let audit = wire::audit_defaults(&np, tables);
    assert!(audit.mismatches.is_empty(), "{:#?}", audit.mismatches);
    assert_eq!(audit.checked.len(), 2, "{audit:?}");
    let mut ic = IngressClass::default();
    ic.spec.parameters = Some(Box::default());
    apply_defaults_ingress_class(&mut ic);
    let audit = wire::audit_defaults(&ic, tables);
    assert!(
        audit.mismatches.is_empty() && audit.checked.len() == 1,
        "{audit:?}"
    );
}

fn test_meta(name: &str, ns: &str) -> rk_api_meta::ObjectMeta {
    rk_api_meta::ObjectMeta {
        name: name.to_owned(),
        namespace: ns.to_owned(),
        resource_version: "1".to_owned(),
        ..rk_api_meta::ObjectMeta::default()
    }
}

#[test]
fn ingress_and_ingress_class_validation() {
    use rk_api_meta::validation::FieldErrorType as T;
    use rk_api_networking::networking_v1::{
        HTTPIngressPath, HTTPIngressRuleValue, Ingress, IngressBackend, IngressClass,
        IngressClassParametersReference, IngressClassSpec, IngressLoadBalancerIngress,
        IngressLoadBalancerStatus, IngressRule, IngressRuleValue, IngressServiceBackend,
        IngressSpec, IngressStatus, ServiceBackendPort,
    };
    use rk_api_networking::validation::{
        validate_ingress_class, validate_ingress_class_update, validate_ingress_create,
        validate_ingress_status_update,
    };

    let backend = IngressBackend {
        service: Some(Box::new(IngressServiceBackend {
            name: "s".to_owned(),
            port: ServiceBackendPort {
                name: String::new(),
                number: 80,
            },
        })),
        resource: None,
    };
    let ing_no_pt = Ingress {
        metadata: test_meta("i1", "default"),
        spec: IngressSpec {
            rules: vec![IngressRule {
                host: "foo.example.com".to_owned(),
                ingress_rule_value: IngressRuleValue {
                    http: Some(Box::new(HTTPIngressRuleValue {
                        paths: Some(vec![HTTPIngressPath {
                            path: "/".to_owned(),
                            path_type: None,
                            backend: backend.clone(),
                        }]),
                    })),
                },
            }],
            ..IngressSpec::default()
        },
        ..Ingress::default()
    };
    let errs = validate_ingress_create(&ing_no_pt);
    assert!(
        errs.contains(T::Required, "spec.rules[0].http.paths[0].pathType"),
        "{errs}"
    );

    let ing_ok = Ingress {
        metadata: test_meta("i1", "default"),
        spec: IngressSpec {
            default_backend: Some(Box::new(backend)),
            ..IngressSpec::default()
        },
        ..Ingress::default()
    };
    assert!(validate_ingress_create(&ing_ok).is_empty());

    let mut ing_bad_status = ing_ok.clone();
    ing_bad_status.status = IngressStatus {
        load_balancer: IngressLoadBalancerStatus {
            ingress: vec![IngressLoadBalancerIngress {
                ip: "abc".to_owned(),
                ..IngressLoadBalancerIngress::default()
            }],
        },
    };
    let errs = validate_ingress_status_update(&ing_bad_status, &ing_ok);
    assert!(
        errs.contains(T::Invalid, "status.loadBalancer.ingress[0].ip"),
        "{errs}"
    );

    let ic_missing = IngressClass {
        metadata: test_meta("ic1", ""),
        spec: IngressClassSpec::default(),
        ..IngressClass::default()
    };
    assert!(validate_ingress_class(&ic_missing).contains(T::Required, "spec.controller"));
    // Declarative `+k8s:required` (v1.38): one `Required` without detail.
    let bodies: Vec<_> = validate_ingress_class(&ic_missing)
        .iter()
        .map(|e| format!("{}: {}", e.field, e.body()))
        .collect();
    assert_eq!(bodies, ["spec.controller: Required value"]);
    let ic_ok = IngressClass {
        metadata: test_meta("ic1", ""),
        spec: IngressClassSpec {
            controller: "example.com/ctrl".to_owned(),
            parameters: Some(Box::new(IngressClassParametersReference {
                api_group: Some("k8s.example.com".to_owned()),
                kind: "Config".to_owned(),
                name: "cfg".to_owned(),
                scope: Some("Cluster".to_owned()),
                namespace: None,
            })),
        },
        ..IngressClass::default()
    };
    assert!(validate_ingress_class(&ic_ok).is_empty());
    let mut ic_mut = ic_ok.clone();
    ic_mut.spec.controller = "example.com/other".to_owned();
    assert!(
        validate_ingress_class_update(&ic_mut, &ic_ok).contains(T::Immutable, "spec.controller")
    );
}

#[test]
fn network_policy_ip_address_and_service_cidr_validation() {
    use rk_api_meta::validation::FieldErrorType as T;
    use rk_api_meta::{IntOrString, LabelSelector};
    use rk_api_networking::networking_v1::{
        IPAddress, IPAddressSpec, IPBlock, NetworkPolicyPeer, ParentReference, ServiceCIDR,
        ServiceCIDRSpec,
    };
    use rk_api_networking::validation::{
        validate_ip_address, validate_ip_address_update, validate_network_policy,
        validate_service_cidr, validate_service_cidr_update,
    };

    let np_bad = NetworkPolicy {
        metadata: test_meta("np1", "default"),
        spec: rk_api_networking::NetworkPolicySpec {
            pod_selector: LabelSelector::default(),
            ingress: vec![NetworkPolicyIngressRule {
                ports: vec![NetworkPolicyPort {
                    protocol: Some("TCP".to_owned()),
                    port: Some(IntOrString::from(80)),
                    end_port: Some(79),
                }],
                from: vec![
                    NetworkPolicyPeer::default(),
                    NetworkPolicyPeer {
                        ip_block: Some(Box::new(IPBlock {
                            cidr: "10.0.0.0/8".to_owned(),
                            except: vec!["10.0.0.0/8".to_owned(), "11.0.0.0/16".to_owned()],
                        })),
                        ..NetworkPolicyPeer::default()
                    },
                ],
            }],
            egress: Vec::new(),
            policy_types: vec!["Bogus".to_owned()],
        },
        ..NetworkPolicy::default()
    };
    let errs = validate_network_policy(&np_bad);
    assert!(
        errs.contains(T::Invalid, "spec.ingress[0].ports[0].endPort"),
        "{errs}"
    );
    assert!(
        errs.contains(T::Required, "spec.ingress[0].from[0]"),
        "{errs}"
    );
    assert!(
        errs.contains(T::Invalid, "spec.ingress[0].from[1].ipBlock.except[0]"),
        "{errs}"
    );
    assert!(
        errs.contains(T::Invalid, "spec.ingress[0].from[1].ipBlock.except[1]"),
        "{errs}"
    );
    assert!(
        errs.contains(T::NotSupported, "spec.policyTypes[0]"),
        "{errs}"
    );

    let ip_bad = IPAddress {
        metadata: test_meta("not-an-ip", ""),
        spec: IPAddressSpec::default(),
        ..IPAddress::default()
    };
    let errs = validate_ip_address(&ip_bad);
    assert!(errs.contains(T::Invalid, "metadata.name"), "{errs}");
    assert!(errs.contains(T::Required, "spec.parentRef"), "{errs}");

    let ip_ok = IPAddress {
        metadata: test_meta("192.168.7.7", ""),
        spec: IPAddressSpec {
            parent_ref: Some(Box::new(ParentReference {
                group: String::new(),
                resource: "services".to_owned(),
                namespace: "default".to_owned(),
                name: "web".to_owned(),
            })),
        },
        ..IPAddress::default()
    };
    assert!(validate_ip_address(&ip_ok).is_empty());
    let mut ip_mut = ip_ok.clone();
    if let Some(pr) = ip_mut.spec.parent_ref.as_deref_mut() {
        pr.name = "other".to_owned();
    }
    assert!(validate_ip_address_update(&ip_mut, &ip_ok).contains(T::Immutable, "spec.parentRef"));

    let sc_bad = ServiceCIDR {
        metadata: test_meta("bad", ""),
        spec: ServiceCIDRSpec {
            cidrs: vec!["10.0.0.0/33".to_owned()],
        },
        ..ServiceCIDR::default()
    };
    assert!(validate_service_cidr(&sc_bad).contains(T::Invalid, "spec.cidrs[0]"));

    let sc_v4 = ServiceCIDR {
        metadata: test_meta("sc1", ""),
        spec: ServiceCIDRSpec {
            cidrs: vec!["10.96.0.0/16".to_owned()],
        },
        ..ServiceCIDR::default()
    };
    assert!(validate_service_cidr(&sc_v4).is_empty());
    let mut sc_dual = sc_v4.clone();
    sc_dual.spec.cidrs.push("fd00:10:96::/112".to_owned());
    assert!(validate_service_cidr_update(&sc_dual, &sc_v4).is_empty());
    let mut sc_same_family = sc_v4.clone();
    sc_same_family.spec.cidrs.push("10.97.0.0/16".to_owned());
    assert!(
        validate_service_cidr_update(&sc_same_family, &sc_v4).contains(T::Invalid, "spec.cidrs")
    );
}

#[test]
fn rejected_values_match_upstream() {
    use rk_api_meta::validation::FieldErrorType as T;
    use rk_api_networking::networking_v1::{
        IPAddress, IPAddressSpec, Ingress, IngressSpec, ParentReference, ServiceCIDR,
        ServiceCIDRSpec,
    };
    use rk_api_networking::validation::{
        validate_ingress_create, validate_ip_address_update, validate_service_cidr,
    };

    // P2-e: Ingress `rules: []` with no defaultBackend -> rejected value is `[]`, not `null`.
    let ing_empty = Ingress {
        metadata: test_meta("ing-empty", "default"),
        spec: IngressSpec {
            rules: Vec::new(),
            default_backend: None,
            ..IngressSpec::default()
        },
        ..Ingress::default()
    };
    let errs = validate_ingress_create(&ing_empty);
    assert!(errs.contains(T::Invalid, "spec"), "{errs}");
    assert!(
        errs.to_string().contains("Invalid value: []:"),
        "expected `[]`, got: {errs}"
    );

    // P2-e: ServiceCIDR with 3 CIDRs -> rejected value is the spec object `{"CIDRs":[...]}`.
    let sc_three = ServiceCIDR {
        metadata: test_meta("sc-three", ""),
        spec: ServiceCIDRSpec {
            cidrs: vec![
                "10.96.0.0/16".to_owned(),
                "10.97.0.0/16".to_owned(),
                "10.98.0.0/16".to_owned(),
            ],
        },
        ..ServiceCIDR::default()
    };
    let errs = validate_service_cidr(&sc_three);
    assert!(errs.contains(T::Invalid, "spec.cidrs"), "{errs}");
    assert!(
        errs.to_string()
            .contains(r#"Invalid value: {"CIDRs":["10.96.0.0/16","10.97.0.0/16","10.98.0.0/16"]}"#),
        "expected spec object, got: {errs}"
    );

    // P2-e: IPAddress immutable `parentRef` -> rejected value is `null`.
    let ip_old = IPAddress {
        metadata: test_meta("192.168.7.8", ""),
        spec: IPAddressSpec {
            parent_ref: Some(Box::new(ParentReference {
                group: String::new(),
                resource: "services".to_owned(),
                namespace: "default".to_owned(),
                name: "web".to_owned(),
            })),
        },
        ..IPAddress::default()
    };
    let mut ip_new = ip_old.clone();
    if let Some(pr) = ip_new.spec.parent_ref.as_deref_mut() {
        pr.name = "other".to_owned();
    }
    let errs = validate_ip_address_update(&ip_new, &ip_old);
    assert!(errs.contains(T::Immutable, "spec.parentRef"), "{errs}");
    assert!(
        errs.to_string()
            .contains("Invalid value: null: field is immutable"),
        "expected `null`, got: {errs}"
    );
}

#[test]
fn network_policy_ratcheting_relaxes_expressions_only() {
    use std::collections::BTreeMap;

    use rk_api_meta::validation::FieldErrorType as T;
    use rk_api_meta::{LabelSelector, LabelSelectorRequirement};
    use rk_api_networking::networking_v1::NetworkPolicySpec;
    use rk_api_networking::validation::validate_network_policy_update;

    // P2-a: NetworkPolicy update ratcheting relaxes expression values only, never `matchLabels`.
    let old_np = NetworkPolicy {
        metadata: test_meta("np-ratchet", "default"),
        spec: NetworkPolicySpec {
            pod_selector: LabelSelector {
                match_labels: None,
                match_expressions: vec![LabelSelectorRequirement {
                    key: "app".to_owned(),
                    operator: "In".to_owned(),
                    values: vec!["legacy bad!".to_owned()],
                }],
            },
            ..NetworkPolicySpec::default()
        },
        ..NetworkPolicy::default()
    };
    // Keeping invalid expression value is ratcheted and allowed.
    assert!(
        validate_network_policy_update(&old_np, &old_np).is_empty(),
        "ratcheted matchExpressions must pass"
    );
    // Adding an invalid matchLabels value MUST still be rejected.
    let mut new_np = old_np.clone();
    let mut bad_ml = BTreeMap::new();
    bad_ml.insert("tier".to_owned(), "bad label!".to_owned());
    new_np.spec.pod_selector.match_labels = Some(bad_ml);
    let errs = validate_network_policy_update(&new_np, &old_np);
    assert!(
        errs.contains(T::Invalid, "spec.podSelector.matchLabels"),
        "{errs}"
    );
}

#[test]
fn ip_address_ipv6_canonical_non_canonical_and_v4_mapped() {
    use rk_api_meta::validation::FieldErrorType as T;
    use rk_api_networking::networking_v1::{IPAddress, IPAddressSpec, ParentReference};
    use rk_api_networking::validation::{
        validate_ip_address, validate_ip_address_name, validate_ip_address_update,
    };

    let make_ip = |name: &str| IPAddress {
        metadata: test_meta(name, ""),
        spec: IPAddressSpec {
            parent_ref: Some(Box::new(ParentReference {
                group: "mygroup".to_owned(),
                resource: "myresources".to_owned(),
                namespace: "foo".to_owned(),
                name: "bar".to_owned(),
            })),
        },
        ..IPAddress::default()
    };

    // Canonical IPv4 and IPv6 literals (RFC 5952) must be accepted.
    for valid in [
        "0.0.0.0",
        "192.168.1.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "fe80::42:1dff:fe84:f9e2",
        "2001:db8::1",
        "2001:4860:4860::8888",
        "2001:db8::1:0:0:1",
        "2001:db8:0:1:1:1:1:1",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ] {
        assert!(
            validate_ip_address_name(valid, false).is_empty(),
            "expected valid IPAddress name {valid:?}"
        );
        let errs = validate_ip_address(&make_ip(valid));
        assert!(errs.is_empty(), "expected {valid:?} to pass, got: {errs}");
    }

    // Non-canonical IPv6 forms must be rejected with the exact canonical hint
    // (`apimachinery/pkg/util/validation/ip.go:97`).
    for (bad, canonical) in [
        ("2001:4860:4860:0::8888", "2001:4860:4860::8888"),
        ("0:0:0:0:0:0:0:0", "::"),
        ("0:0:0:0:0:0:0:1", "::1"),
        ("0001:002:03:4::", "1:2:3:4::"),
        ("1234::ABCD", "1234::abcd"),
        ("FE80::1", "fe80::1"),
        ("2001:db8::1:1:1:1:1", "2001:db8:0:1:1:1:1:1"),
        ("2001:db8:0:0:1::1", "2001:db8::1:0:0:1"),
        ("::192.168.1.1", "::c0a8:101"),
    ] {
        let errs = validate_ip_address(&make_ip(bad));
        assert!(errs.contains(T::Invalid, "metadata.name"), "{bad}: {errs}");
        let expected = format!("must be in canonical form ({canonical:?})");
        assert!(
            errs.to_string().contains(&expected),
            "{bad}: expected {expected:?}, got: {errs}"
        );
    }

    // IPv4-mapped IPv6 addresses must be rejected under strict validation
    // (`apimachinery/pkg/util/validation/ip.go:46`).
    for mapped in [
        "::ffff:1.1.1.1",
        "::ffff:192.168.1.1",
        "::ffff:c0a8:101",
        "::ffff:0:0",
        "0:0:0:0:0:ffff:1.1.1.1",
    ] {
        let errs = validate_ip_address(&make_ip(mapped));
        assert!(
            errs.contains(T::Invalid, "metadata.name"),
            "{mapped}: {errs}"
        );
        assert!(
            errs.to_string()
                .contains("must not be an IPv4-mapped IPv6 address"),
            "{mapped}: {errs}"
        );
    }

    // Leading zeros in IPv4 octets (including embedded) must be rejected.
    for leading_zero in ["1.1.1.01", "010.0.0.1", "00.0.0.0", "::ffff:01.02.03.04"] {
        let errs = validate_ip_address(&make_ip(leading_zero));
        assert!(
            errs.contains(T::Invalid, "metadata.name"),
            "{leading_zero}: {errs}"
        );
        assert!(
            errs.to_string().contains("must not have leading 0s"),
            "{leading_zero}: {errs}"
        );
    }

    // Non-IP / CIDR / port / bracketed / zoned literals must be rejected.
    for invalid in [
        "not-an-ip",
        "1.2.3.0/24",
        "1.2.3.4:80",
        "[2001:db8::1]",
        "fe80::1%eth0",
        "fe80:::1",
    ] {
        let errs = validate_ip_address(&make_ip(invalid));
        assert!(
            errs.contains(T::Invalid, "metadata.name"),
            "{invalid}: {errs}"
        );
        assert!(
            errs.to_string()
                .contains("must be a valid IP address, (e.g. 10.9.8.7 or 2001:db8::ffff)"),
            "{invalid}: {errs}"
        );
    }

    // Update on canonical IPv6 object: metadata change passes, parentRef change fails.
    let mut old_v6 = make_ip("fe80::42:1dff:fe84:f9e2");
    old_v6.metadata.resource_version = "1".to_owned();
    let mut new_v6 = old_v6.clone();
    new_v6.metadata.annotations = Some([("updated".to_owned(), "true".to_owned())].into());
    assert!(validate_ip_address_update(&new_v6, &old_v6).is_empty());

    let mut mutated_v6 = old_v6.clone();
    if let Some(pr) = mutated_v6.spec.parent_ref.as_deref_mut() {
        pr.name = "changed".to_owned();
    }
    let errs = validate_ip_address_update(&mutated_v6, &old_v6);
    assert!(errs.contains(T::Immutable, "spec.parentRef"), "{errs}");
}

/// `ValidateIPBlock` (v1.38) checks `except` with Go's `IPNet.Contains`, which
/// treats IPv4-mapped IPv6 as IPv4. Only stored CIDRs can still be mapped.
#[test]
fn stored_ipv4_mapped_cidrs_follow_go_containment_on_update() {
    use rk_api_meta::validation::FieldErrorType as T;
    use rk_api_networking::networking_v1::{IPBlock, NetworkPolicyPeer};
    use rk_api_networking::validation::{validate_network_policy, validate_network_policy_update};

    let except_path = "spec.egress[0].to[0].ipBlock.except[0]";
    for (cidr, except, contained) in [
        ("10.0.0.0/8", "::ffff:10.1.0.0/112", true),
        ("::ffff:10.0.0.0/104", "::ffff:10.1.0.0/112", true),
        ("10.0.0.0/8", "::ffff:11.1.0.0/112", false),
        // An IPv4 address is never inside a real IPv6 network.
        ("::/0", "::ffff:10.1.0.0/112", false),
        // Contained, but upstream compares the prefix lengths as written.
        ("::ffff:10.0.0.0/104", "10.1.0.0/16", false),
        ("10.0.0.0/8", "10.1.0.0/16", true),
        ("2001:db8::/32", "2001:db8:1::/48", true),
    ] {
        let mut old = NetworkPolicy {
            metadata: test_meta("np", "default"),
            ..NetworkPolicy::default()
        };
        old.spec.egress = vec![NetworkPolicyEgressRule {
            to: vec![NetworkPolicyPeer {
                ip_block: Some(Box::new(IPBlock {
                    cidr: cidr.to_owned(),
                    except: vec![except.to_owned()],
                })),
                ..NetworkPolicyPeer::default()
            }],
            ..NetworkPolicyEgressRule::default()
        }];
        let mut new = old.clone();
        new.spec.policy_types = vec!["Egress".to_owned()];
        let errs = validate_network_policy_update(&new, &old);
        assert_eq!(errs.is_empty(), contained, "{cidr} {except}: {errs}");
        assert_eq!(errs.contains(T::Invalid, except_path), !contained, "{errs}");
        // A new mapped CIDR stays rejected.
        if except.starts_with("::ffff:") {
            let errs = validate_network_policy(&new);
            assert!(errs.contains(T::Invalid, except_path), "{errs}");
        }
    }
}
