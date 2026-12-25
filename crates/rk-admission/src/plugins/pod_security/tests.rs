//! Pod Security Standards checks and exemptions.

use super::*;

#[test]
fn version_parse() {
    assert_eq!(Version::parse("latest"), Ok(Version::LATEST));
    assert_eq!(Version::parse("v1.30"), Ok(Version::v1(30)));
    assert!(Version::parse("v1.030").is_err());
    assert!(Version::parse("1.30").is_err());
    assert!(Version::parse("v2.1").is_err());
    assert_eq!(Version::v1(99).effective_minor(), LATEST_MINOR);
    assert_eq!(Version::v1(30).to_string(), "v1.30");
}

#[test]
fn policy_defaults_warn_to_enforce() {
    let labels = BTreeMap::from([(ENFORCE_LEVEL_LABEL.to_owned(), "baseline".to_owned())]);
    let (p, errs) = policy_to_evaluate(Some(&labels));
    assert!(errs.is_empty());
    assert_eq!(p.enforce.level, Level::Baseline);
    assert_eq!(p.warn.level, Level::Baseline);
    assert_eq!(p.audit.level, Level::Privileged);

    let bad = BTreeMap::from([(ENFORCE_LEVEL_LABEL.to_owned(), "bogus".to_owned())]);
    let (p, errs) = policy_to_evaluate(Some(&bad));
    assert_eq!(p.enforce.level, Level::Restricted);
    assert_eq!(errs.len(), 1);
}

/// `warn` / `audit` reuse an already evaluated `LevelVersion` (the
/// sentinel `enforce` result surfaces) and evaluate only a distinct one.
#[test]
fn warn_and_audit_reuse_equal_level_versions() {
    let lv = |level, minor| LevelVersion {
        level,
        version: Version::v1(minor),
    };
    let meta = ObjectMeta::default();
    let spec = PodSpec {
        containers: Some(vec![Container {
            name: "c".to_owned(),
            ..Container::default()
        }]),
        ..PodSpec::default()
    };
    let sentinel = [violation("sentinel", "")];
    let audit_is_sentinel = |out: &PodSecurityResult| {
        assert_eq!(
            out.audit_annotations,
            [(
                AUDIT_ANNOTATION_AUDIT_VIOLATIONS.to_owned(),
                "would violate PodSecurity \"restricted:v1.30\": sentinel".to_owned()
            )]
        );
    };
    let run = |policy: &Policy| {
        let mut out = PodSecurityResult::default();
        warn_and_audit(policy, &meta, &spec, Some(sentinel.as_slice()), &mut out);
        out
    };

    let all_equal = Policy {
        enforce: lv(Level::Restricted, 30),
        warn: lv(Level::Restricted, 30),
        audit: lv(Level::Restricted, 30),
    };
    let out = run(&all_equal);
    assert_eq!(
        out.warnings,
        ["would violate PodSecurity \"restricted:v1.30\": sentinel"]
    );
    audit_is_sentinel(&out);

    // `audit` equal to `enforce` only; `warn` is evaluated for real.
    let audit_eq_enforce = Policy {
        enforce: lv(Level::Restricted, 30),
        warn: lv(Level::Restricted, 31),
        audit: lv(Level::Restricted, 30),
    };
    let out = run(&audit_eq_enforce);
    let real = aggregate(&evaluate(audit_eq_enforce.warn, &meta, &spec));
    assert!(!real.is_empty());
    assert_eq!(
        out.warnings,
        [format!(
            "would violate PodSecurity \"restricted:v1.31\": {real}"
        )]
    );
    audit_is_sentinel(&out);

    // Without a caller result every level is evaluated.
    let mut out = PodSecurityResult::default();
    warn_and_audit(&all_equal, &meta, &spec, None, &mut out);
    let real = aggregate(&evaluate(all_equal.warn, &meta, &spec));
    assert_eq!(
        out.warnings,
        [format!(
            "would violate PodSecurity \"restricted:v1.30\": {real}"
        )]
    );
}

/// Whether a container's image or its (`format!`ed) seccomp annotation
/// differs, for pods whose containers have the same names.
fn reference_is_significant_pod_update(new: &Pod, old: &Pod) -> bool {
    let seccomp_key = |name: &str| format!("container.seccomp.security.alpha.kubernetes.io/{name}");
    let images = |p: &Pod| -> Vec<(String, String)> {
        let ann = |name: &str| {
            p.metadata
                .annotations
                .as_ref()
                .and_then(|m| m.get(&seccomp_key(name)).cloned())
                .unwrap_or_default()
        };
        let s = &p.spec;
        s.init_containers
            .iter()
            .chain(s.containers.iter().flatten())
            .map(|c| (c.image.clone(), ann(&c.name)))
            .chain(s.ephemeral_containers.iter().map(|c| {
                let c = &c.ephemeral_container_common;
                (c.image.clone(), ann(&c.name))
            }))
            .collect()
    };
    images(new) != images(old)
}

#[test]
fn significant_pod_update_matches_reference() {
    let c = |name: &str, image: &str| Container {
        name: name.to_owned(),
        image: image.to_owned(),
        ..Container::default()
    };
    let ec = |name: &str, image: &str| rk_api_core::EphemeralContainer {
        ephemeral_container_common: rk_api_core::EphemeralContainerCommon {
            name: name.to_owned(),
            image: image.to_owned(),
            ..rk_api_core::EphemeralContainerCommon::default()
        },
        ..rk_api_core::EphemeralContainer::default()
    };
    let pod = |image: &str, annotations: Option<&[(&str, &str)]>| Pod {
        metadata: ObjectMeta {
            annotations: annotations.map(|a| {
                a.iter()
                    .map(|&(k, v)| (k.to_owned(), v.to_owned()))
                    .collect()
            }),
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            containers: Some(vec![c("app", image), c("side", "s:1")]),
            init_containers: vec![c("init", "i:1")],
            ephemeral_containers: vec![ec("debug", "d:1")],
            ..PodSpec::default()
        },
        ..Pod::default()
    };
    let key = |name: &str| format!("{SECCOMP_CONTAINER_ANNOTATION_PREFIX}{name}");
    let (app, init, debug) = (key("app"), key("init"), key("debug"));
    let annotation_sets: [Option<Vec<(&str, &str)>>; 7] = [
        None,
        Some(Vec::new()),
        Some(vec![("other", "x")]),
        Some(vec![(app.as_str(), "runtime/default")]),
        Some(vec![(app.as_str(), "unconfined")]),
        Some(vec![(init.as_str(), "runtime/default")]),
        Some(vec![(debug.as_str(), "unconfined"), ("other", "y")]),
    ];
    let mut cases = 0;
    for image in ["a:1", "a:2"] {
        for new_ann in &annotation_sets {
            for old_ann in &annotation_sets {
                let new = pod(image, new_ann.as_deref());
                let old = pod("a:1", old_ann.as_deref());
                assert_eq!(
                    is_significant_pod_update(&new, &old),
                    reference_is_significant_pod_update(&new, &old),
                    "image={image} new={new_ann:?} old={old_ann:?}"
                );
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 98);
    // Removing or reordering containers is not significant, adding is.
    let base = pod("a:1", None);
    let mut fewer = base.clone();
    fewer.spec.ephemeral_containers.clear();
    fewer.spec.containers.as_mut().unwrap().remove(0);
    assert!(!is_significant_pod_update(&fewer, &base));
    assert!(is_significant_pod_update(&base, &fewer));
    let mut swapped = base.clone();
    swapped.spec.containers.as_mut().unwrap().reverse();
    assert!(!is_significant_pod_update(&swapped, &base));
    let mut fewer_init = base.clone();
    fewer_init.spec.init_containers.clear();
    assert!(is_significant_pod_update(&fewer_init, &base));
    let mut debug_image = pod("a:1", None);
    debug_image.spec.ephemeral_containers = vec![ec("debug", "d:2")];
    assert!(is_significant_pod_update(&debug_image, &pod("a:1", None)));
}

#[test]
fn significant_pod_update_compares_volumes_by_name() {
    let pod = |volumes: &serde_json::Value| -> Pod {
        let raw = serde_json::to_vec(&serde_json::json!({
            "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"},
            "spec": {"containers": [], "volumes": volumes},
        }))
        .unwrap();
        rk_wire::decode_json(&raw, &rk_wire::DecodeOptions::default(), &mut Vec::new()).unwrap()
    };
    let mem = |limit: &str| serde_json::json!({"name": "m", "emptyDir": {"medium": "Memory", "sizeLimit": limit}});
    let secret = serde_json::json!({"name": "s", "secret": {"secretName": "a"}});
    let old = pod(&serde_json::json!([mem("1Mi"), secret]));
    for (volumes, significant) in [
        (serde_json::json!([secret, mem("2Mi")]), false),
        (serde_json::json!([secret]), false),
        (serde_json::json!([{"name": "m", "emptyDir": {}}]), true),
        (
            serde_json::json!([{"name": "m", "hostPath": {"path": "/"}}]),
            true,
        ),
        (serde_json::json!([{"name": "new", "emptyDir": {}}]), true),
    ] {
        assert_eq!(
            is_significant_pod_update(&pod(&volumes), &old),
            significant,
            "{volumes}"
        );
    }
}

/// `hostCgroupNamespace: true` is a baseline violation in every kind of
/// container; `false` and unset are not.
#[test]
fn host_cgroup_namespace_is_checked_in_every_container_kind() {
    let baseline = LevelVersion {
        level: Level::Baseline,
        version: Version::v1(30),
    };
    let check = |value: serde_json::Value| {
        let c = |name: &str| serde_json::json!({"name": name, "image": "i", "hostCgroupNamespace": value});
        let raw = serde_json::to_vec(&serde_json::json!({
            "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"},
            "spec": {
                "initContainers": [c("init")],
                "containers": [c("main")],
                "ephemeralContainers": [c("debug")],
            },
        }))
        .unwrap();
        let pod: Pod =
            rk_wire::decode_json(&raw, &rk_wire::DecodeOptions::default(), &mut Vec::new())
                .unwrap();
        aggregate(&evaluate(baseline, &pod.metadata, &pod.spec))
    };
    assert_eq!(
        check(serde_json::json!(true)),
        "host namespaces (containers \"init\", \"main\", \"debug\" must not set hostCgroupNamespace=true)"
    );
    assert_eq!(check(serde_json::json!(false)), "");
    assert_eq!(check(serde_json::Value::Null), "");
}

#[test]
fn quoting_and_plurals() {
    assert_eq!(join_quote(&["a", "b"]), "\"a\", \"b\"");
    assert_eq!(quote("x\"y"), "\"x\\\"y\"");
    assert_eq!(containers_label(&["c".to_owned()]), "container \"c\"");
}

#[test]
fn validate_namespace_rejects_invalid_psa_label() {
    let mut ns = rk_api_core::core_v1::Namespace::default();
    ns.metadata.name = "bad-ns".to_owned();
    ns.metadata.labels = Some(BTreeMap::from([(
        "pod-security.kubernetes.io/enforce".to_owned(),
        "not-a-valid-level".to_owned(),
    )]));
    let obj = AdmissionObject::Namespace(Box::new(ns));
    let attrs = AdmissionAttributes::new(
        rk_client_api::GroupVersionResource::core_v1("namespaces"),
        AdmissionOperation::Create,
        rk_client_api::Identity::default(),
    );
    let state = crate::FakeClusterState::default();
    let err = validate_namespace(&attrs, &obj, None, &state, None)
        .expect_err("invalid PSA enforce label must be rejected");
    assert_eq!(err.status_code(), 422);
}
