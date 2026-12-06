//! `PodSecurity` fixtures (one passing and failing Pod per upstream check,
//! across levels and versions) and the `ResourceQuota` evaluator.

use std::collections::BTreeMap;

use rk_admission::plugins::pod_security::{
    self, AUDIT_ANNOTATION_AUDIT_VIOLATIONS, AUDIT_ANNOTATION_ENFORCE_POLICY, ENFORCE_LEVEL_LABEL,
    Level, LevelVersion, Version, WARN_LEVEL_LABEL,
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
    assert_eq!(resource_quota::pod_requests(&p)["cpu"], q("2100m"));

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
