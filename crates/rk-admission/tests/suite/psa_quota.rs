//! `PodSecurity` fixtures (one passing and failing Pod per upstream check,
//! across levels and versions) and the `ResourceQuota` evaluator.

use std::collections::BTreeMap;

use rk_admission::plugins::pod_security::{
    self, AUDIT_ANNOTATION_AUDIT_VIOLATIONS, AUDIT_ANNOTATION_ENFORCE_POLICY, ENFORCE_LEVEL_LABEL,
    Level, LevelVersion, PodSecurityExemptions, SECCOMP_CONTAINER_ANNOTATION_PREFIX,
    SECCOMP_POD_ANNOTATION, Version, WARN_LEVEL_LABEL,
};
use rk_admission::plugins::resource_quota::{self, QuotaWrite, ResourceList};
use rk_admission::{
    AdmissionAttributes, AdmissionChain, AdmissionConfig, AdmissionObject, AdmissionOperation,
    BuiltinPlugin, FakeClusterState, NamespaceState,
};
use rk_api_core::{Pod, ResourceQuota};
use rk_api_meta::Quantity;
use rk_client_api::{GroupVersionResource, Identity};
use rk_wire::DecodeOptions;
use serde_json::{Value, json};

fn decode<M: rk_api_meta::schema::Message>(v: &Value) -> M {
    let raw = serde_json::to_vec(v).unwrap();
    rk_wire::decode_json(&raw, &DecodeOptions::default(), &mut Vec::new()).unwrap()
}

fn pod(spec: &Value) -> Pod {
    decode(&json!({"apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "p", "namespace": "ns"}, "spec": spec}))
}

/// A Pod passing `restricted:latest`, patched by `f`.
fn restricted(f: impl FnOnce(&mut Value)) -> Pod {
    let mut spec = json!({
        "securityContext": {"runAsNonRoot": true, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{"name": "c", "image": "i", "securityContext": {
            "allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}}]});
    f(&mut spec);
    pod(&spec)
}

fn lv(level: Level, version: Version) -> LevelVersion {
    LevelVersion { level, version }
}

fn eval(level: Level, version: Version, p: &Pod) -> String {
    pod_security::aggregate(&pod_security::evaluate(
        lv(level, version),
        &p.metadata,
        &p.spec,
    ))
}

const LATEST: Version = Version::LATEST;

#[test]
fn psa_restricted_baseline_pod_passes_everything() {
    let p = restricted(|_| {});
    for level in [Level::Privileged, Level::Baseline, Level::Restricted] {
        assert_eq!(eval(level, LATEST, &p), "", "{level:?}");
    }
}

/// `(name, mutation, baseline violations, restricted violations)`.
type Fixture = (&'static str, fn(&mut Value), &'static str, &'static str);

const FIXTURES: &[Fixture] = &[
    (
        "hostNamespaces",
        |s| {
            s["hostPID"] = json!(true);
            s["hostIPC"] = json!(true);
        },
        "host namespaces (hostPID=true, hostIPC=true)",
        "host namespaces (hostPID=true, hostIPC=true)",
    ),
    (
        "privileged",
        |s| s["containers"][0]["securityContext"]["privileged"] = json!(true),
        "privileged (container \"c\" must not set securityContext.privileged=true)",
        "privileged (container \"c\" must not set securityContext.privileged=true)",
    ),
    (
        "capabilities",
        |s| {
            s["containers"][0]["securityContext"]["capabilities"]["add"] =
                json!(["NET_RAW", "SYS_ADMIN", "CHOWN"]);
        },
        "non-default capabilities (container \"c\" must not include \"NET_RAW\", \"SYS_ADMIN\" in securityContext.capabilities.add)",
        "unrestricted capabilities (container \"c\" must not include \"CHOWN\", \"NET_RAW\", \"SYS_ADMIN\" in securityContext.capabilities.add)",
    ),
    (
        "capabilities_drop_missing",
        |s| {
            s["containers"][0]["securityContext"]["capabilities"] =
                json!({"add": ["NET_BIND_SERVICE"]});
        },
        "",
        "unrestricted capabilities (container \"c\" must set securityContext.capabilities.drop=[\"ALL\"])",
    ),
    (
        "hostPathVolumes",
        |s| s["volumes"] = json!([{"name": "h", "hostPath": {"path": "/"}}]),
        "hostPath volumes (volume \"h\")",
        "hostPath volumes (volume \"h\"), restricted volume types (volume \"h\" uses restricted volume type \"hostPath\")",
    ),
    (
        "restrictedVolumes",
        |s| s["volumes"] = json!([{"name": "n", "nfs": {"server": "s", "path": "/"}}, {"name": "e", "emptyDir": {}}]),
        "",
        "restricted volume types (volume \"n\" uses restricted volume type \"nfs\")",
    ),
    (
        "hostPorts",
        |s| {
            s["containers"][0]["ports"] = json!([{"containerPort": 80, "hostPort": 8080}]);
            s["initContainers"] = json!([{"name": "i", "image": "i", "ports": [{"containerPort": 1, "hostPort": 443}],
                "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}}]);
        },
        "hostPort (containers \"i\", \"c\" use hostPorts 443, 8080)",
        "hostPort (containers \"i\", \"c\" use hostPorts 443, 8080)",
    ),
    (
        "hostProbes",
        |s| {
            s["containers"][0]["livenessProbe"] =
                json!({"httpGet": {"port": 80, "host": "10.0.0.1"}});
        },
        "probe or lifecycle host (container \"c\" uses probe or lifecycle host \"10.0.0.1\")",
        "probe or lifecycle host (container \"c\" uses probe or lifecycle host \"10.0.0.1\")",
    ),
    (
        "procMount",
        |s| s["containers"][0]["securityContext"]["procMount"] = json!("Unmasked"),
        "procMount (container \"c\" must not set securityContext.procMount to \"Unmasked\")",
        "procMount (container \"c\" must not set securityContext.procMount to \"Unmasked\")",
    ),
    (
        "seLinuxOptions",
        |s| s["securityContext"]["seLinuxOptions"] = json!({"type": "spc_t", "user": "u"}),
        "seLinuxOptions (pod set forbidden securityContext.seLinuxOptions: type \"spc_t\"; user may not be set)",
        "seLinuxOptions (pod set forbidden securityContext.seLinuxOptions: type \"spc_t\"; user may not be set)",
    ),
    (
        "seccompProfile_unconfined",
        |s| s["containers"][0]["securityContext"]["seccompProfile"] = json!({"type": "Unconfined"}),
        "seccompProfile (container \"c\" must not set securityContext.seccompProfile.type to \"Unconfined\")",
        "seccompProfile (container \"c\" must not set securityContext.seccompProfile.type to \"Unconfined\")",
    ),
    (
        "seccompProfile_unset",
        |s| s["securityContext"] = json!({"runAsNonRoot": true}),
        "",
        "seccompProfile (pod or container \"c\" must set securityContext.seccompProfile.type to \"RuntimeDefault\" or \"Localhost\")",
    ),
    (
        "sysctls",
        |s| s["securityContext"]["sysctls"] = json!([{"name": "kernel.msgmax", "value": "1"}, {"name": "net.ipv4.tcp_syncookies", "value": "1"}]),
        "forbidden sysctls (kernel.msgmax)",
        "forbidden sysctls (kernel.msgmax)",
    ),
    (
        "windowsHostProcess",
        |s| s["securityContext"]["windowsOptions"] = json!({"hostProcess": true}),
        "hostProcess (pod must not set securityContext.windowsOptions.hostProcess=true)",
        "hostProcess (pod must not set securityContext.windowsOptions.hostProcess=true)",
    ),
    (
        "appArmor",
        |s| {
            s["containers"][0]["securityContext"]["appArmorProfile"] =
                json!({"type": "Unconfined"});
        },
        "forbidden AppArmor profile (container \"c\" must not set securityContext.appArmorProfile.type to \"Unconfined\")",
        "forbidden AppArmor profile (container \"c\" must not set securityContext.appArmorProfile.type to \"Unconfined\")",
    ),
    (
        "allowPrivilegeEscalation",
        |s| s["containers"][0]["securityContext"]["allowPrivilegeEscalation"] = json!(true),
        "",
        "allowPrivilegeEscalation != false (container \"c\" must set securityContext.allowPrivilegeEscalation=false)",
    ),
    (
        "runAsNonRoot",
        |s| {
            s["securityContext"]["runAsNonRoot"] = json!(false);
            s["containers"][0]["securityContext"]["runAsNonRoot"] = json!(false);
        },
        "",
        "runAsNonRoot != true (pod must not set securityContext.runAsNonRoot=false; container \"c\" must not set securityContext.runAsNonRoot=false)",
    ),
    (
        "runAsUser",
        |s| {
            s["securityContext"]["runAsUser"] = json!(0);
            s["containers"][0]["securityContext"]["runAsUser"] = json!(0);
        },
        "",
        "runAsUser=0 (pod and container \"c\" must not set runAsUser=0)",
    ),
];

#[test]
fn psa_upstream_check_fixtures() {
    for (name, f, baseline, restricted_v) in FIXTURES {
        let p = restricted(f);
        assert_eq!(eval(Level::Privileged, LATEST, &p), "", "{name}");
        assert_eq!(
            eval(Level::Baseline, LATEST, &p),
            *baseline,
            "{name} baseline"
        );
        assert_eq!(
            eval(Level::Restricted, LATEST, &p),
            *restricted_v,
            "{name} restricted"
        );
    }
}

#[test]
fn psa_minimal_pod_restricted_message_and_versions() {
    let p = pod(&json!({"containers": [{"name": "nginx", "image": "nginx"}]}));
    assert_eq!(
        eval(Level::Restricted, LATEST, &p),
        "allowPrivilegeEscalation != false (container \"nginx\" must set securityContext.allowPrivilegeEscalation=false), unrestricted capabilities (container \"nginx\" must set securityContext.capabilities.drop=[\"ALL\"]), runAsNonRoot != true (pod or container \"nginx\" must set securityContext.runAsNonRoot=true), seccompProfile (pod or container \"nginx\" must set securityContext.seccompProfile.type to \"RuntimeDefault\" or \"Localhost\")"
    );
    assert_eq!(eval(Level::Baseline, LATEST, &p), "");
    // Version gating: `runAsUser` (v1.23), restricted capabilities (v1.22),
    // probe hosts (v1.34), newer sysctls.
    let root = restricted(|s| s["securityContext"]["runAsUser"] = json!(0));
    assert_eq!(eval(Level::Restricted, Version::v1(22), &root), "");
    assert_ne!(eval(Level::Restricted, Version::v1(23), &root), "");
    let caps = restricted(|s| s["containers"][0]["securityContext"]["capabilities"] = json!({}));
    assert_eq!(eval(Level::Restricted, Version::v1(21), &caps), "");
    let probe = restricted(|s| {
        s["containers"][0]["readinessProbe"] = json!({"tcpSocket": {"port": 1, "host": "h"}});
    });
    assert_eq!(eval(Level::Baseline, Version::v1(33), &probe), "");
    assert_ne!(eval(Level::Baseline, Version::v1(34), &probe), "");
    let sysctl = restricted(|s| {
        s["securityContext"]["sysctls"] = json!([{"name": "net.ipv4.tcp_rmem", "value": "1"}]);
    });
    assert_ne!(eval(Level::Baseline, Version::v1(31), &sysctl), "");
    assert_eq!(eval(Level::Baseline, Version::v1(32), &sysctl), "");
    // Windows Pods are exempt from the Linux-only restricted checks.
    let win = pod(&json!({"os": {"name": "windows"},
        "securityContext": {"runAsNonRoot": true},
        "containers": [{"name": "w", "image": "i"}]}));
    assert_eq!(eval(Level::Restricted, LATEST, &win), "");
}

fn psa_state(labels: &[(&str, &str)]) -> FakeClusterState {
    let mut st = FakeClusterState::new();
    st.add_namespace("ns", NamespaceState::Active);
    st.set_namespace_labels(
        "ns",
        labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<BTreeMap<_, _>>(),
    );
    st
}

fn psa_chain() -> AdmissionChain {
    AdmissionChain::with_config(AdmissionConfig::only(BuiltinPlugin::PodSecurity))
}

fn pod_attrs(op: AdmissionOperation) -> AdmissionAttributes {
    AdmissionAttributes::for_pod("ns", "p", op, Identity::new("u"))
}

#[test]
fn psa_chain_enforce_warn_audit_and_updates() {
    assert!(AdmissionConfig::all().is_enabled(BuiltinPlugin::PodSecurity));
    assert!(AdmissionConfig::all().is_enabled(BuiltinPlugin::ResourceQuota));
    let chain = psa_chain();
    let bad = AdmissionObject::pod(pod(&json!({"hostNetwork": true,
        "containers": [{"name": "c", "image": "i"}]})));

    let st = psa_state(&[(ENFORCE_LEVEL_LABEL, "baseline")]);
    let err = chain
        .admit_validate(&pod_attrs(AdmissionOperation::Create), &bad, None, &st)
        .unwrap_err();
    assert_eq!(err.status_code(), 403);
    assert_eq!(
        err.to_status().message,
        "pods \"p\" is forbidden: violates PodSecurity \"baseline:latest\": host namespaces (hostNetwork=true)"
    );

    // Updates that only touch metadata are not re-evaluated.
    let mut relabeled = bad.clone();
    relabeled
        .metadata_mut()
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert("x".to_owned(), "y".to_owned());
    assert!(
        chain
            .admit_validate(
                &pod_attrs(AdmissionOperation::Update),
                &relabeled,
                Some(&bad),
                &st
            )
            .is_ok()
    );

    // warn + audit, no enforce.
    let st = psa_state(&[
        (WARN_LEVEL_LABEL, "baseline"),
        ("pod-security.kubernetes.io/audit", "baseline"),
        ("pod-security.kubernetes.io/audit-version", "v1.29"),
    ]);
    let out = chain
        .admit_validate(&pod_attrs(AdmissionOperation::Create), &bad, None, &st)
        .unwrap();
    assert_eq!(
        out.warnings,
        vec![
            "would violate PodSecurity \"baseline:latest\": host namespaces (hostNetwork=true)"
                .to_owned()
        ]
    );
    assert_eq!(
        out.audit_annotations,
        vec![(
            AUDIT_ANNOTATION_AUDIT_VIOLATIONS.to_owned(),
            "would violate PodSecurity \"baseline:v1.29\": host namespaces (hostNetwork=true)"
                .to_owned()
        )]
    );

    // Enforce records the evaluated policy; an unlabeled namespace is privileged.
    let st = psa_state(&[(ENFORCE_LEVEL_LABEL, "privileged")]);
    let out = chain
        .admit_validate(&pod_attrs(AdmissionOperation::Create), &bad, None, &st)
        .unwrap();
    assert!(out.warnings.is_empty());
    let st = psa_state(&[(ENFORCE_LEVEL_LABEL, "restricted")]);
    let good = AdmissionObject::pod(restricted(|_| {}));
    let out = chain
        .admit_validate(&pod_attrs(AdmissionOperation::Create), &good, None, &st)
        .unwrap();
    assert_eq!(
        out.audit_annotations,
        vec![(
            AUDIT_ANNOTATION_ENFORCE_POLICY.to_owned(),
            "restricted:latest".to_owned()
        )]
    );

    // Pod-template controllers warn but are never denied.
    let deploy: rk_api_apps::Deployment = decode(&json!({"apiVersion": "apps/v1",
        "kind": "Deployment", "metadata": {"name": "d", "namespace": "ns"},
        "spec": {"template": {"spec": {"hostNetwork": true,
            "containers": [{"name": "c", "image": "i"}]}}}}));
    let attrs = AdmissionAttributes::new(
        GroupVersionResource::new("apps", "v1", "deployments"),
        AdmissionOperation::Create,
        Identity::new("u"),
    )
    .with_namespace("ns")
    .with_name("d");
    let st = psa_state(&[(ENFORCE_LEVEL_LABEL, "baseline")]);
    let out = chain
        .admit_validate(&attrs, &AdmissionObject::deployment(deploy), None, &st)
        .unwrap();
    assert_eq!(out.warnings.len(), 1, "{out:?}");
}

fn quota(name: &str, hard: &Value, used: &Value) -> ResourceQuota {
    decode(&json!({"apiVersion": "v1", "kind": "ResourceQuota",
        "metadata": {"name": name, "namespace": "ns"},
        "spec": {"hard": hard}, "status": {"hard": hard, "used": used}}))
}

fn q(s: &str) -> Quantity {
    Quantity::parse(s).unwrap()
}

fn charge(
    quotas: &[ResourceQuota],
    resource: &str,
    new: Option<&AdmissionObject>,
    old: Option<&AdmissionObject>,
    enforce: bool,
) -> Result<Vec<(usize, ResourceList)>, String> {
    resource_quota::charge(
        quotas,
        &QuotaWrite {
            group: "",
            resource,
            name: "x",
            new,
            old,
            enforce,
        },
    )
    .map_err(|e| e.to_status().message)
}

#[test]
fn quota_charge_pods_compute_and_release() {
    let quotas = [quota(
        "q",
        &json!({"pods": "2", "requests.cpu": "1", "limits.memory": "1Gi"}),
        &json!({"pods": "1", "requests.cpu": "500m", "limits.memory": "512Mi"}),
    )];
    let p = AdmissionObject::pod(pod(&json!({"containers": [{"name": "c", "image": "i",
        "resources": {"requests": {"cpu": "400m"}, "limits": {"memory": "256Mi"}}}]})));
    let out = charge(&quotas, "pods", Some(&p), None, true).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].1["pods"], q("2"));
    assert_eq!(out[0].1["requests.cpu"], q("900m"));
    assert_eq!(out[0].1["limits.memory"], q("768Mi"));

    let big = AdmissionObject::pod(pod(&json!({"containers": [{"name": "c", "image": "i",
        "resources": {"requests": {"cpu": "600m"}, "limits": {"memory": "256Mi"}}}]})));
    assert_eq!(
        charge(&quotas, "pods", Some(&big), None, true).unwrap_err(),
        "pods \"x\" is forbidden: exceeded quota: q, requested: requests.cpu=600m, used: requests.cpu=500m, limited: requests.cpu=1"
    );
    // Missing requests / limits under a compute quota.
    let bare = AdmissionObject::pod(pod(&json!({"containers": [{"name": "c", "image": "i"}]})));
    assert_eq!(
        charge(&quotas, "pods", Some(&bare), None, true).unwrap_err(),
        "pods \"x\" is forbidden: failed quota: q: must specify limits.memory for: c; requests.cpu for: c"
    );
    // Removal releases (never below zero); a terminal Pod keeps only its count.
    let out = charge(&quotas, "pods", None, Some(&big), false).unwrap();
    assert_eq!(out[0].1["pods"], q("0"));
    assert_eq!(out[0].1["requests.cpu"], q("0"));
    let mut done = pod(&json!({"containers": [{"name": "c", "image": "i",
        "resources": {"requests": {"cpu": "400m"}, "limits": {"memory": "256Mi"}}}]}));
    done.status.phase = "Failed".to_owned();
    let done = AdmissionObject::pod(done);
    let out = charge(&quotas, "pods", Some(&done), Some(&p), false).unwrap();
    assert_eq!(out[0].1["pods"], q("0"));
    assert_eq!(out[0].1["requests.cpu"], q("100m"));
}

#[test]
fn quota_sidecar_aggregation_scopes_and_other_resources() {
    // Sidecars add to the regular containers; one-shot init containers max.
    let p = pod(&json!({
        "initContainers": [
            {"name": "side", "image": "i", "restartPolicy": "Always", "resources": {"requests": {"cpu": "100m"}}},
            {"name": "init", "image": "i", "resources": {"requests": {"cpu": "2"}}}],
        "containers": [{"name": "c", "image": "i", "resources": {"requests": {"cpu": "200m"}}}]}));
    assert_eq!(resource_quota::pod_requests(&p).unwrap()["cpu"], q("2100m"));

    // BestEffort / NotBestEffort scopes.
    let mut be = quota("be", &json!({"pods": "1"}), &json!({"pods": "1"}));
    be.spec.scopes = vec!["BestEffort".to_owned()];
    let mut nbe = quota("nbe", &json!({"pods": "5"}), &json!({"pods": "0"}));
    nbe.spec.scopes = vec!["NotBestEffort".to_owned()];
    let quotas = [be, nbe];
    let burstable = AdmissionObject::pod(p);
    let out = charge(&quotas, "pods", Some(&burstable), None, true).unwrap();
    assert_eq!(out.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![1]);
    let best_effort =
        AdmissionObject::pod(pod(&json!({"containers": [{"name": "c", "image": "i"}]})));
    assert!(
        charge(&quotas, "pods", Some(&best_effort), None, true)
            .unwrap_err()
            .contains("exceeded quota: be")
    );

    // Services: NodePort ports, LoadBalancers.
    let quotas = [quota(
        "svc",
        &json!({"services": "5", "services.nodeports": "2", "services.loadbalancers": "0"}),
        &json!({"services": "0", "services.nodeports": "0", "services.loadbalancers": "0"}),
    )];
    let np: rk_api_core::Service = decode(&json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "s"}, "spec": {"type": "NodePort",
            "ports": [{"port": 1}, {"port": 2}, {"port": 3}]}}));
    assert_eq!(
        charge(
            &quotas,
            "services",
            Some(&AdmissionObject::service(np)),
            None,
            true
        )
        .unwrap_err(),
        "services \"x\" is forbidden: exceeded quota: svc, requested: services.nodeports=3, used: services.nodeports=0, limited: services.nodeports=2"
    );

    // PVC storage (per StorageClass too).
    let quotas = [quota(
        "pvc",
        &json!({"requests.storage": "10Gi", "gold.storageclass.storage.k8s.io/requests.storage": "1Gi"}),
        &json!({"requests.storage": "0", "gold.storageclass.storage.k8s.io/requests.storage": "0"}),
    )];
    let claim: rk_api_core::PersistentVolumeClaim = decode(&json!({"apiVersion": "v1",
        "kind": "PersistentVolumeClaim", "metadata": {"name": "c"},
        "spec": {"storageClassName": "gold", "resources": {"requests": {"storage": "2Gi"}}}}));
    assert!(
        charge(
            &quotas,
            "persistentvolumeclaims",
            Some(&AdmissionObject::persistent_volume_claim(claim)),
            None,
            true
        )
        .unwrap_err()
        .contains("requested: gold.storageclass.storage.k8s.io/requests.storage=2Gi")
    );

    // A quota without `status.hard` (never counted) does not apply.
    let mut fresh = quota("fresh", &json!({"pods": "0"}), &json!({}));
    fresh.status.hard = None;
    assert!(
        charge(&[fresh], "pods", Some(&best_effort), None, true)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn quota_charge_proptest_never_exceeds_hard() {
    use proptest::prelude::*;
    let mut runner = proptest::test_runner::TestRunner::default();
    runner
        .run(
            &(0_i64..6, proptest::collection::vec(any::<bool>(), 1..40)),
            |(hard, ops)| {
                let mut used = 0_i64;
                let mut live = 0_i64;
                let p = AdmissionObject::pod(pod(
                    &json!({"containers": [{"name": "c", "image": "i"}]}),
                ));
                for create in ops {
                    let qs = [quota(
                        "q",
                        &json!({"pods": hard.to_string()}),
                        &json!({"pods": used.to_string()}),
                    )];
                    let r = if create {
                        charge(&qs, "pods", Some(&p), None, true)
                    } else if live > 0 {
                        charge(&qs, "pods", None, Some(&p), false)
                    } else {
                        continue;
                    };
                    if let Ok(out) = r {
                        let next = out
                            .first()
                            .map_or(used, |(_, u)| u["pods"].as_milli_i64().unwrap() / 1000);
                        live += if create { 1 } else { -1 };
                        used = next;
                    }
                    prop_assert!(used <= hard);
                    prop_assert_eq!(used, live);
                }
                Ok(())
            },
        )
        .unwrap();
}

#[test]
fn psa_version_pins_legacy_seccomp_and_v135_host_users() {
    // v1.0-v1.18 baseline seccomp checks legacy annotations.
    let mut pod_bad_ann = restricted(|_| {});
    pod_bad_ann
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(SECCOMP_POD_ANNOTATION.to_owned(), "unconfined".to_owned());
    let v18 = eval(Level::Baseline, Version::v1(18), &pod_bad_ann);
    assert!(
        v18.contains("seccompProfile") && v18.contains(SECCOMP_POD_ANNOTATION),
        "{v18}"
    );
    // restricted:v1.18 inherits baseline legacy seccomp check too.
    let v18_r = eval(Level::Restricted, Version::v1(18), &pod_bad_ann);
    assert!(
        v18_r.contains("seccompProfile") && v18_r.contains(SECCOMP_POD_ANNOTATION),
        "{v18_r}"
    );
    // Container-level legacy annotation.
    let mut ctr_bad_ann = restricted(|_| {});
    ctr_bad_ann
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(
            format!("{SECCOMP_CONTAINER_ANNOTATION_PREFIX}c"),
            "unconfined".to_owned(),
        );
    assert!(
        eval(Level::Baseline, Version::v1(18), &ctr_bad_ann).contains("seccompProfile"),
        "v1.18 must reject container seccomp unconfined annotation"
    );
    // Valid legacy annotations pass v1.18.
    for ok_val in ["runtime/default", "docker/default", "localhost/custom.json"] {
        let mut p = restricted(|_| {});
        p.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(SECCOMP_POD_ANNOTATION.to_owned(), ok_val.to_owned());
        assert_eq!(eval(Level::Baseline, Version::v1(18), &p), "", "{ok_val}");
    }
    // v1.19+ stops checking legacy annotations and checks structured seccompProfile.
    assert_eq!(eval(Level::Baseline, Version::v1(19), &pod_bad_ann), "");

    // v1.35+ relaxes runAsNonRoot (and runAsUser) when hostUsers: false.
    let userns_pod = pod(&json!({
        "hostUsers": false,
        "securityContext": {
            "runAsUser": 0,
            "seccompProfile": {"type": "RuntimeDefault"}
        },
        "containers": [{
            "name": "c",
            "image": "i",
            "securityContext": {
                "allowPrivilegeEscalation": false,
                "capabilities": {"drop": ["ALL"]}
            }
        }]
    }));
    // < v1.35 still enforces runAsNonRoot and runAsUser.
    let v34 = eval(Level::Restricted, Version::v1(34), &userns_pod);
    assert!(v34.contains("runAsNonRoot != true"), "{v34}");
    assert!(v34.contains("runAsUser=0"), "{v34}");
    // v1.35 and latest allow it.
    assert_eq!(eval(Level::Restricted, Version::v1(35), &userns_pod), "");
    assert_eq!(eval(Level::Restricted, LATEST, &userns_pod), "");
}

#[test]
fn psa_enforce_denial_still_carries_audit_and_warn() {
    let chain = psa_chain();
    let bad = AdmissionObject::pod(pod(&json!({
        "hostNetwork": true,
        "containers": [{"name": "c", "image": "i"}]
    })));
    let st = psa_state(&[
        (ENFORCE_LEVEL_LABEL, "baseline"),
        ("pod-security.kubernetes.io/audit", "restricted"),
        (WARN_LEVEL_LABEL, "restricted"),
    ]);
    let err = chain
        .admit_validate(&pod_attrs(AdmissionOperation::Create), &bad, None, &st)
        .unwrap_err();
    assert_eq!(err.status_code(), 403);
    assert!(
        err.audit_annotations()
            .iter()
            .any(|(k, v)| k == AUDIT_ANNOTATION_ENFORCE_POLICY && v == "baseline:latest"),
        "{:?}",
        err.audit_annotations()
    );
    assert!(
        err.audit_annotations().iter().any(|(k, v)| {
            k == AUDIT_ANNOTATION_AUDIT_VIOLATIONS
                && v.contains("would violate PodSecurity \"restricted:latest\"")
        }),
        "{:?}",
        err.audit_annotations()
    );
    assert!(
        err.warnings()
            .iter()
            .any(|w| w.contains("would violate PodSecurity \"restricted:latest\"")),
        "{:?}",
        err.warnings()
    );
}

#[test]
fn psa_exemptions_unit_all_three_dimensions() {
    let exemptions = PodSecurityExemptions::new()
        .with_usernames(["system:exempt-user"])
        .with_namespaces(["exempt-ns"])
        .with_runtime_classes(["kata"]);
    let chain = AdmissionChain::with_config(
        AdmissionConfig::only(BuiltinPlugin::PodSecurity).with_pod_security_exemptions(exemptions),
    );
    let mut st = psa_state(&[
        (ENFORCE_LEVEL_LABEL, "restricted"),
        ("pod-security.kubernetes.io/audit", "restricted"),
        (WARN_LEVEL_LABEL, "restricted"),
    ]);
    st.add_namespace("exempt-ns", NamespaceState::Active);
    st.set_namespace_labels(
        "exempt-ns",
        BTreeMap::from([
            (ENFORCE_LEVEL_LABEL.to_owned(), "restricted".to_owned()),
            (
                "pod-security.kubernetes.io/audit".to_owned(),
                "restricted".to_owned(),
            ),
            (WARN_LEVEL_LABEL.to_owned(), "restricted".to_owned()),
        ]),
    );

    let bad = AdmissionObject::pod(pod(&json!({
        "hostNetwork": true,
        "containers": [{"name": "c", "image": "i"}]
    })));
    // Non-exempt request is denied.
    assert!(
        chain
            .admit_validate(&pod_attrs(AdmissionOperation::Create), &bad, None, &st)
            .is_err()
    );
    // 1. Exempt username bypasses enforce, warn, and audit.
    let exempt_user_attrs = AdmissionAttributes::for_pod(
        "ns",
        "p",
        AdmissionOperation::Create,
        Identity::new("system:exempt-user"),
    );
    let out = chain
        .admit_validate(&exempt_user_attrs, &bad, None, &st)
        .unwrap();
    assert!(out.warnings.is_empty() && out.audit_annotations.is_empty());

    // 2. Exempt namespace bypasses enforce, warn, and audit.
    let exempt_ns_attrs = AdmissionAttributes::for_pod(
        "exempt-ns",
        "p",
        AdmissionOperation::Create,
        Identity::new("regular-user"),
    );
    let out = chain
        .admit_validate(&exempt_ns_attrs, &bad, None, &st)
        .unwrap();
    assert!(out.warnings.is_empty() && out.audit_annotations.is_empty());

    // 3. Exempt runtimeClassName bypasses enforce, warn, and audit.
    let bad_kata = AdmissionObject::pod(pod(&json!({
        "runtimeClassName": "kata",
        "hostNetwork": true,
        "containers": [{"name": "c", "image": "i"}]
    })));
    let out = chain
        .admit_validate(&pod_attrs(AdmissionOperation::Create), &bad_kata, None, &st)
        .unwrap();
    assert!(out.warnings.is_empty() && out.audit_annotations.is_empty());

    // Non-exempt runtimeClassName is still denied.
    let bad_runc = AdmissionObject::pod(pod(&json!({
        "runtimeClassName": "runc",
        "hostNetwork": true,
        "containers": [{"name": "c", "image": "i"}]
    })));
    assert!(
        chain
            .admit_validate(&pod_attrs(AdmissionOperation::Create), &bad_runc, None, &st)
            .is_err()
    );
}

#[test]
fn quota_pod_level_resources_and_zero_best_effort() {
    let mut be = quota("be", &json!({"pods": "1"}), &json!({"pods": "1"}));
    be.spec.scopes = vec!["BestEffort".to_owned()];
    let mut nbe = quota("nbe", &json!({"pods": "1"}), &json!({"pods": "1"}));
    nbe.spec.scopes = vec!["NotBestEffort".to_owned()];
    let compute = quota(
        "compute",
        &json!({"requests.cpu": "1", "requests.memory": "1Gi"}),
        &json!({"requests.cpu": "0", "requests.memory": "0"}),
    );

    // Positive pod-level resources with empty container maps -> NotBestEffort,
    // and satisfies compute constraints without per-container requests.
    let pod_level = AdmissionObject::pod(pod(&json!({
        "resources": {"requests": {"cpu": "250m", "memory": "128Mi"}},
        "containers": [{"name": "c", "image": "i"}]
    })));
    let err = charge(
        &[be.clone(), nbe.clone()],
        "pods",
        Some(&pod_level),
        None,
        true,
    )
    .unwrap_err();
    assert!(err.contains("exceeded quota: nbe"), "{err}");
    let out = charge(
        std::slice::from_ref(&compute),
        "pods",
        Some(&pod_level),
        None,
        true,
    )
    .unwrap();
    assert_eq!(out[0].1["requests.cpu"], q("250m"));
    assert_eq!(out[0].1["requests.memory"], q("128Mi"));

    // Zero container requests -> BestEffort (not NotBestEffort).
    let zero_ctr = AdmissionObject::pod(pod(&json!({
        "containers": [{"name": "c", "image": "i",
            "resources": {"requests": {"cpu": "0", "memory": "0"}}}]
    })));
    let err = charge(&[be, nbe], "pods", Some(&zero_ctr), None, true).unwrap_err();
    assert!(err.contains("exceeded quota: be"), "{err}");
}

#[test]
fn quota_negative_pvc_and_arithmetic_overflow_errors() {
    let quotas = [quota(
        "q",
        &json!({"requests.storage": "10Gi", "requests.cpu": "10"}),
        &json!({"requests.storage": "5Gi", "requests.cpu": "0"}),
    )];
    // Negative PVC storage is rejected before quota accounting.
    let neg_pvc: rk_api_core::PersistentVolumeClaim = decode(&json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {"name": "neg"},
        "spec": {"resources": {"requests": {"storage": "-5Gi"}}}
    }));
    let neg_obj = AdmissionObject::persistent_volume_claim(neg_pvc);
    assert!(
        charge(
            &quotas,
            "persistentvolumeclaims",
            Some(&neg_obj),
            None,
            true
        )
        .is_err(),
        "negative PVC storage must be rejected"
    );
    let mut recount_used = resource_quota::zero_used(&quotas[0]);
    assert!(
        resource_quota::accumulate(
            &quotas[0],
            "",
            "persistentvolumeclaims",
            &neg_obj,
            &mut recount_used
        )
        .is_err(),
        "recount must reject negative PVC storage"
    );

    // Arithmetic overflow during Pod container aggregation.
    let huge_pod = pod(&json!({
        "containers": [
            {"name": "c1", "image": "i", "resources": {"requests": {"cpu": "1e4096"}}},
            {"name": "c2", "image": "i", "resources": {"requests": {"cpu": "1"}}}
        ]
    }));
    assert!(resource_quota::pod_requests(&huge_pod).is_err());
    let huge_obj = AdmissionObject::pod(huge_pod);
    assert!(charge(&quotas, "pods", Some(&huge_obj), None, true).is_err());

    // Arithmetic overflow during charging loop addition (used + delta).
    let overflow_used_q = [quota(
        "ov",
        &json!({"requests.cpu": "1e4096"}),
        &json!({"requests.cpu": "1e4096"}),
    )];
    let one_cpu = AdmissionObject::pod(pod(&json!({
        "containers": [{"name": "c", "image": "i", "resources": {"requests": {"cpu": "1"}}}]
    })));
    assert!(charge(&overflow_used_q, "pods", Some(&one_cpu), None, true).is_err());

    // Arithmetic overflow during delta subtraction (new - old).
    let huge_single = AdmissionObject::pod(pod(&json!({
        "containers": [{"name": "c", "image": "i", "resources": {"requests": {"cpu": "1e1000000"}}}]
    })));
    assert!(
        charge(&quotas, "pods", Some(&huge_single), Some(&one_cpu), true).is_err(),
        "delta subtraction overflow must error"
    );

    // Arithmetic overflow during recount accumulation.
    let big_single = AdmissionObject::pod(pod(&json!({
        "containers": [{"name": "c", "image": "i", "resources": {"requests": {"cpu": "1e4096"}}}]
    })));
    let mut used = resource_quota::zero_used(&overflow_used_q[0]);
    resource_quota::accumulate(&overflow_used_q[0], "", "pods", &big_single, &mut used).unwrap();
    assert!(
        resource_quota::accumulate(&overflow_used_q[0], "", "pods", &one_cpu, &mut used).is_err(),
        "recount overflow must error"
    );
}

#[test]
fn quota_loadbalancer_explicit_nodeports_when_auto_alloc_disabled() {
    let svc_explicit: rk_api_core::Service = decode(&json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "lb"},
        "spec": {
            "type": "LoadBalancer",
            "allocateLoadBalancerNodePorts": false,
            "ports": [
                {"port": 80, "nodePort": 30123},
                {"port": 443}
            ]
        }
    }));
    let usage = resource_quota::service_usage(&svc_explicit);
    assert_eq!(usage["services.loadbalancers"], q("1"));
    assert_eq!(usage["services.nodeports"], q("1"));

    let quotas = [quota(
        "svc",
        &json!({"services.loadbalancers": "2", "services.nodeports": "0"}),
        &json!({"services.loadbalancers": "0", "services.nodeports": "0"}),
    )];
    let err = charge(
        &quotas,
        "services",
        Some(&AdmissionObject::service(svc_explicit)),
        None,
        true,
    )
    .unwrap_err();
    assert!(
        err.contains("requested: services.nodeports=1")
            && err.contains("limited: services.nodeports=0"),
        "{err}"
    );

    // Without explicit nodePort, allocateLoadBalancerNodePorts: false charges 0 nodePorts.
    let svc_none: rk_api_core::Service = decode(&json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "lb2"},
        "spec": {
            "type": "LoadBalancer",
            "allocateLoadBalancerNodePorts": false,
            "ports": [{"port": 80}]
        }
    }));
    assert_eq!(
        resource_quota::service_usage(&svc_none)["services.nodeports"],
        q("0")
    );
}
