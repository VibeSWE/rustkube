//! Served-surface R2 regression tests: what clients can read and store
//! through the kinds the shipped server newly serves (`batch/v1` Jobs,
//! `storage.k8s.io/v1`, `node.k8s.io/v1`). One section per review finding,
//! every scenario a JSON request through the REST layer of an
//! [`ApiPipeline`] configured like `rustkube-server-single` (the default
//! built-in admission chain).

use rk_admission::AdmissionChain;
use rk_apiserver::rest::RestReply;
use rk_apiserver::{ApiPipeline, PipelineConfig};
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, json_of};

type Api = ApiPipeline<MvccCacher>;

/// The pipeline `rustkube-server-single` builds (`server::new_pipeline`).
fn api() -> Api {
    ApiPipeline::new(MvccCacher::new()).with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::default()),
    })
}

fn req(api: &Api, m: Method, p: &str, body: Value) -> (u16, Value) {
    json_of(call(api, m, p, &body))
}

/// `(code, body, Warning header payloads)`.
fn req_w(api: &Api, m: Method, p: &str, body: Value) -> (u16, Value, Vec<String>) {
    match call(api, m, p, &body) {
        RestReply::Response(r) => (
            r.code,
            serde_json::from_slice(&r.body).unwrap_or(Value::Null),
            r.warnings,
        ),
        _ => (0, Value::Null, Vec::new()),
    }
}

#[track_caller]
fn ok(api: &Api, m: Method, p: &str, body: Value) -> Value {
    let (c, o) = req(api, m, p, body);
    assert!(c == 200 || c == 201, "{m:?} {p}: {c} {o}");
    o
}

fn message(o: &Value) -> &str {
    o["message"].as_str().unwrap_or_default()
}

fn causes(o: &Value) -> Vec<String> {
    o["details"]["causes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| {
            format!(
                "{} {}",
                c["field"].as_str().unwrap_or_default(),
                c["reason"].as_str().unwrap_or_default()
            )
        })
        .collect()
}

const VAS: &str = "/apis/storage.k8s.io/v1/volumeattachments";
const CSINODES: &str = "/apis/storage.k8s.io/v1/csinodes";
const OTHER_UID: &str = "22222222-2222-4222-8222-222222222222";

fn volume_attachment(name: &str) -> Value {
    json!({
        "apiVersion": "storage.k8s.io/v1", "kind": "VolumeAttachment",
        "metadata": {"name": name},
        "spec": {"attacher": "csi.example.com", "nodeName": "node-a",
                 "source": {"persistentVolumeName": "pv-1"}},
    })
}

fn csi_node(name: &str) -> Value {
    json!({
        "apiVersion": "storage.k8s.io/v1", "kind": "CSINode",
        "metadata": {"name": name},
        "spec": {"drivers": [{"name": "csi.example.com", "nodeID": "n-1"}]},
    })
}

// ---------------------------------------------------------------------------
// Finding 2: `rest.BeforeUpdate` common object-meta validation
// ---------------------------------------------------------------------------

/// A PUT carrying a different, non-empty UID is
/// `422 metadata.uid: field is immutable`, reported before the kind's own
/// rules, and the stored UID is unchanged. (`/status` writes onto the stored
/// object's metadata, so a UID sent there is never stored either.)
#[test]
fn f2_put_with_another_uid_is_rejected_for_volume_attachment_and_csi_node() {
    let a = api();
    for (base, obj) in [
        (VAS, volume_attachment("va")),
        (CSINODES, csi_node("node-a")),
    ] {
        let created = ok(&a, Method::Post, base, obj);
        let name = created["metadata"]["name"].as_str().unwrap();
        let uid = created["metadata"]["uid"].clone();
        let mut put = created.clone();
        put["metadata"]["uid"] = json!(OTHER_UID);
        // Also break a kind-specific rule: the common error comes first.
        put["spec"] = json!({});
        let (c, o) = req(&a, Method::Put, &format!("{base}/{name}"), put.clone());
        assert_eq!(c, 422, "{base}: {o}");
        assert_eq!(
            causes(&o).first().map(String::as_str),
            Some("metadata.uid FieldValueInvalid"),
            "{o}"
        );
        assert!(message(&o).contains("metadata.uid: Invalid value"), "{o}");
        assert!(message(&o).contains("field is immutable"), "{o}");
        if base == VAS {
            put["spec"] = created["spec"].clone();
            let (c, o) = req(&a, Method::Put, &format!("{base}/{name}/status"), put);
            assert!(c == 422 || o["metadata"]["uid"] == uid, "{c} {o}");
        }
        let (_, cur) = req(&a, Method::Get, &format!("{base}/{name}"), Value::Null);
        assert_eq!(cur["metadata"]["uid"], uid);
    }
}

/// While an object is being deleted no finalizer can be added.
#[test]
fn f2_no_new_finalizer_while_deleting() {
    let a = api();
    for (base, mut obj) in [
        (VAS, volume_attachment("va")),
        (CSINODES, csi_node("node-a")),
    ] {
        obj["metadata"]["finalizers"] = json!(["example.com/hold"]);
        let created = ok(&a, Method::Post, base, obj);
        let path = format!("{base}/{}", created["metadata"]["name"].as_str().unwrap());
        let (c, o) = req(&a, Method::Delete, &path, Value::Null);
        assert_eq!(c, 200, "{o}");
        let mut cur = ok(&a, Method::Get, &path, Value::Null);
        assert!(cur["metadata"]["deletionTimestamp"].is_string(), "{cur}");
        cur["metadata"]["finalizers"] = json!(["example.com/hold", "example.com/more"]);
        let (c, o) = req(&a, Method::Put, &path, cur.clone());
        assert_eq!(c, 422, "{o}");
        assert!(
            message(&o).contains(
                "metadata.finalizers: Forbidden: no new finalizers can be added if the object is being deleted"
            ),
            "{o}"
        );
        // Removing the last finalizer still completes the deletion.
        cur["metadata"]["finalizers"] = json!([]);
        let (c, o) = req(&a, Method::Put, &path, cur);
        assert_eq!(c, 200, "{o}");
        assert_eq!(req(&a, Method::Get, &path, Value::Null).0, 404);
    }
}

// ---------------------------------------------------------------------------
// Finding 3: `spec.source.inlineVolumeSpec` is a validated inline PV spec
// ---------------------------------------------------------------------------

fn inline_attachment(name: &str, spec: Value) -> Value {
    json!({
        "apiVersion": "storage.k8s.io/v1", "kind": "VolumeAttachment",
        "metadata": {"name": name},
        "spec": {"attacher": "csi.example.com", "nodeName": "node-a",
                 "source": {"inlineVolumeSpec": spec}},
    })
}

#[test]
fn f3_empty_inline_volume_spec_is_rejected() {
    let a = api();
    let (c, o) = req(&a, Method::Post, VAS, inline_attachment("va", json!({})));
    assert_eq!(c, 422, "{o}");
    assert_eq!(
        causes(&o),
        [
            "spec.source.inlineVolumeSpec.csi FieldValueRequired",
            "spec.source.inlineVolumeSpec.accessModes FieldValueRequired",
            "spec.source.inlineVolumeSpec FieldValueRequired",
        ],
        "{o}"
    );
    assert!(
        message(&o).contains(
            "spec.source.inlineVolumeSpec.csi: Required value: has to be specified in the context of inline volumes"
        ),
        "{o}"
    );
}

#[test]
fn f3_inline_volume_spec_rules_and_nested_defaults() {
    let a = api();
    let csi = json!({"driver": "csi.example.com", "volumeHandle": "vol-1"});
    // A valid inline CSI spec is stored as sent (no PV-level defaults).
    let o = ok(
        &a,
        Method::Post,
        VAS,
        inline_attachment(
            "good",
            json!({"accessModes": ["ReadWriteOnce"], "csi": csi}),
        ),
    );
    assert_eq!(
        o["spec"]["source"]["inlineVolumeSpec"],
        json!({"accessModes": ["ReadWriteOnce"], "csi": csi}),
        "{o}"
    );
    // `capacity` and `claimRef` are forbidden inline; the CSI source is checked.
    let (c, o) = req(
        &a,
        Method::Post,
        VAS,
        inline_attachment(
            "bad",
            json!({
                "accessModes": ["ReadWriteOnce"],
                "capacity": {"storage": "1Gi"},
                "claimRef": {"namespace": "ns", "name": "claim"},
                "csi": {"driver": "csi.example.com"},
            }),
        ),
    );
    assert_eq!(c, 422, "{o}");
    assert_eq!(
        causes(&o),
        [
            "spec.source.inlineVolumeSpec.claimRef FieldValueForbidden",
            "spec.source.inlineVolumeSpec.capacity FieldValueForbidden",
            "spec.source.inlineVolumeSpec.csi.volumeHandle FieldValueRequired",
        ],
        "{o}"
    );
    // A non-CSI source: `csi` is required; the nested hostPath default
    // (`type: ""`) was applied before validation.
    let (c, o) = req(
        &a,
        Method::Post,
        VAS,
        inline_attachment(
            "hp",
            json!({"accessModes": ["ReadWriteOnce"], "hostPath": {"path": "/data"}}),
        ),
    );
    assert_eq!(c, 422, "{o}");
    assert_eq!(
        causes(&o),
        ["spec.source.inlineVolumeSpec.csi FieldValueRequired"],
        "{o}"
    );
}

// ---------------------------------------------------------------------------
// Helpers for namespaces / custom caller / seeded legacy objects
// ---------------------------------------------------------------------------

const RCS: &str = "/apis/node.k8s.io/v1/runtimeclasses";
const SCS: &str = "/apis/storage.k8s.io/v1/storageclasses";
const DRIVERS: &str = "/apis/storage.k8s.io/v1/csidrivers";
const CAPS: &str = "/apis/storage.k8s.io/v1/namespaces/default/csistoragecapacities";
const VACS: &str = "/apis/storage.k8s.io/v1/volumeattributesclasses";
const JOBS: &str = "/apis/batch/v1/namespaces/default/jobs";
const PODS: &str = "/api/v1/namespaces/default/pods";
const PVCS: &str = "/api/v1/namespaces/default/persistentvolumeclaims";
const PVS: &str = "/api/v1/persistentvolumes";

fn seed_default_ns(a: &Api) {
    let _ = req(
        a,
        Method::Post,
        "/api/v1/namespaces",
        json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}),
    );
    let _ = req(
        a,
        Method::Post,
        "/api/v1/namespaces/default/serviceaccounts",
        json!({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "default"}}),
    );
}

fn call_as(
    api: &Api,
    identity: &rk_client_api::Identity,
    m: Method,
    target: &str,
    body: &Value,
) -> (u16, Value) {
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    json_of(crate::common::call_as(
        api,
        identity,
        m,
        target,
        &raw,
        "application/json",
    ))
}

fn minimal_job(name: &str) -> Value {
    json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": name},
        "spec": {
            "template": {
                "spec": {
                    "restartPolicy": "Never",
                    "containers": [{"name": "c", "image": "busybox"}],
                }
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Finding 6: RuntimeClass update validates the resulting object
// ---------------------------------------------------------------------------

#[test]
fn f6_runtime_class_update_validates_resulting_object() {
    let a = api();
    let created = ok(
        &a,
        Method::Post,
        RCS,
        json!({
            "apiVersion": "node.k8s.io/v1",
            "kind": "RuntimeClass",
            "metadata": {"name": "gvisor"},
            "handler": "runsc",
        }),
    );

    let mut bad_cpu = created.clone();
    bad_cpu["overhead"] = json!({"podFixed": {"cpu": "-100m"}});
    let (c, o) = req(&a, Method::Put, &format!("{RCS}/gvisor"), bad_cpu);
    assert_eq!(c, 422, "negative overhead cpu must be rejected: {o}");
    assert!(message(&o).contains("overhead"), "{o}");

    let mut bad_tol = created;
    bad_tol["scheduling"] = json!({
        "tolerations": [{"key": "k", "operator": "BogusOp", "effect": "NoSchedule"}]
    });
    let (c, o) = req(&a, Method::Put, &format!("{RCS}/gvisor"), bad_tol);
    assert_eq!(c, 422, "invalid toleration operator must be rejected: {o}");
    assert!(message(&o).contains("scheduling.tolerations"), "{o}");
}

// ---------------------------------------------------------------------------
// Finding 7: RuntimeClass Pod admission (missing class, overhead, scheduling)
// ---------------------------------------------------------------------------

#[test]
fn f7_runtime_class_pod_admission_overhead_scheduling_and_missing() {
    let a = api();
    seed_default_ns(&a);

    // Missing RuntimeClass is rejected.
    let (c, o) = req(
        &a,
        Method::Post,
        PODS,
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "missing-rc"},
            "spec": {
                "runtimeClassName": "nope",
                "containers": [{"name": "c", "image": "busybox"}],
            },
        }),
    );
    assert_eq!(c, 403, "{o}");
    assert!(
        message(&o).contains("RuntimeClass \"nope\" not found"),
        "{o}"
    );

    // Overhead without a RuntimeClass is rejected.
    let (c, o) = req(
        &a,
        Method::Post,
        PODS,
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "naked-overhead"},
            "spec": {
                "overhead": {"cpu": "100m"},
                "containers": [{"name": "c", "image": "busybox"}],
            },
        }),
    );
    assert_eq!(c, 403, "{o}");
    assert!(
        message(&o).contains("Pod Overhead set without corresponding RuntimeClass"),
        "{o}"
    );

    // Create RuntimeClass with overhead + scheduling.
    ok(
        &a,
        Method::Post,
        RCS,
        json!({
            "apiVersion": "node.k8s.io/v1",
            "kind": "RuntimeClass",
            "metadata": {"name": "sandbox"},
            "handler": "runsc",
            "overhead": {"podFixed": {"cpu": "250m", "memory": "120Mi"}},
            "scheduling": {
                "nodeSelector": {"runtime": "gvisor", "arch": "amd64"},
                "tolerations": [
                    {"key": "sandbox", "operator": "Equal", "value": "true", "effect": "NoSchedule"}
                ],
            },
        }),
    );

    // Pod selecting the class gets overhead, merged nodeSelector, merged tolerations.
    let pod = ok(
        &a,
        Method::Post,
        PODS,
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "good-rc"},
            "spec": {
                "runtimeClassName": "sandbox",
                "nodeSelector": {"zone": "a", "arch": "amd64"},
                "tolerations": [{"key": "app", "operator": "Exists", "effect": "NoSchedule"}],
                "containers": [{"name": "c", "image": "busybox"}],
            },
        }),
    );
    assert_eq!(
        pod["spec"]["overhead"],
        json!({"cpu": "250m", "memory": "120Mi"})
    );
    assert_eq!(
        pod["spec"]["nodeSelector"],
        json!({"zone": "a", "runtime": "gvisor", "arch": "amd64"})
    );
    let tols = pod["spec"]["tolerations"].as_array().unwrap();
    assert!(
        tols.iter()
            .any(|t| t["key"] == "sandbox" && t["value"] == "true")
    );
    assert!(tols.iter().any(|t| t["key"] == "app"));

    // Conflicting nodeSelector is rejected.
    let (c, o) = req(
        &a,
        Method::Post,
        PODS,
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "conflict-rc"},
            "spec": {
                "runtimeClassName": "sandbox",
                "nodeSelector": {"runtime": "kata"},
                "containers": [{"name": "c", "image": "busybox"}],
            },
        }),
    );
    assert_eq!(c, 403, "{o}");
    assert!(
        message(&o).contains("conflict: runtimeClass.scheduling.nodeSelector"),
        "{o}"
    );

    // Mismatched Pod overhead is rejected.
    let (c, o) = req(
        &a,
        Method::Post,
        PODS,
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "bad-overhead-rc"},
            "spec": {
                "runtimeClassName": "sandbox",
                "overhead": {"cpu": "500m"},
                "containers": [{"name": "c", "image": "busybox"}],
            },
        }),
    );
    assert_eq!(c, 403, "{o}");
    assert!(message(&o).contains("Pod's Overhead doesn't match"), "{o}");
}

// ---------------------------------------------------------------------------
// Finding 9: Job template preparation, security consistency & spec.scheduling
// ---------------------------------------------------------------------------

#[test]
fn f9_job_template_drops_disabled_fields_and_checks_security_and_scheduling() {
    let a = api();
    seed_default_ns(&a);

    // 1. Disabled Pod template field `volumes[].emptyDir.mode` is dropped on create.
    let mut job = minimal_job("drop-mode");
    job["spec"]["template"]["spec"]["volumes"] =
        json!([{"name": "scratch", "emptyDir": {"mode": 448}}]);
    let created = ok(&a, Method::Post, JOBS, job);
    assert!(
        created["spec"]["template"]["spec"]["volumes"][0]["emptyDir"]["mode"].is_null(),
        "emptyDir.mode must be dropped on create: {created}"
    );

    // 2. Conflicting seccomp annotation vs typed seccompProfile is rejected.
    let mut bad_seccomp = minimal_job("bad-seccomp");
    bad_seccomp["spec"]["template"]["metadata"] = json!({
        "annotations": {"seccomp.security.alpha.kubernetes.io/pod": "unconfined"}
    });
    bad_seccomp["spec"]["template"]["spec"]["securityContext"] =
        json!({"seccompProfile": {"type": "RuntimeDefault"}});
    let (c, o) = req(&a, Method::Post, JOBS, bad_seccomp);
    assert_eq!(c, 422, "conflicting seccomp must fail: {o}");
    assert!(
        message(&o).contains("seccomp type in annotation and field must match"),
        "{o}"
    );

    // 3. Conflicting AppArmor annotation vs typed appArmorProfile is rejected.
    let mut bad_aa = minimal_job("bad-apparmor");
    bad_aa["spec"]["template"]["metadata"] = json!({
        "annotations": {"container.apparmor.security.beta.kubernetes.io/c": "unconfined"}
    });
    bad_aa["spec"]["template"]["spec"]["securityContext"] =
        json!({"appArmorProfile": {"type": "RuntimeDefault"}});
    let (c, o) = req(&a, Method::Post, JOBS, bad_aa);
    assert_eq!(c, 422, "conflicting AppArmor must fail: {o}");
    assert!(
        message(&o).contains("apparmor type in annotation and field must match"),
        "{o}"
    );

    // 4. Stored Job already carrying `spec.scheduling`: gang minCount and
    //    basic<->gang immutability are enforced on update.
    let store = MvccCacher::new();
    let a2 = ApiPipeline::new(store.clone()).with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::default()),
    });
    seed_default_ns(&a2);
    let mut seeded = ok(&a2, Method::Post, JOBS, minimal_job("sched-job"));
    let mut stored_job: rk_api_batch::Job = rk_wire::decode_json(
        serde_json::to_vec(&seeded).unwrap().as_slice(),
        &rk_wire::DecodeOptions::default(),
        &mut Vec::new(),
    )
    .unwrap();
    stored_job.spec.parallelism = Some(4);
    stored_job.spec.scheduling = Some(Box::new(rk_api_batch::JobSchedulingConfiguration {
        scheduling_policy: Some(Box::new(
            rk_api_scheduling::generated::scheduling_v1alpha3::WorkloadPodGroupSchedulingPolicy {
                gang: Some(Box::new(
                    rk_api_scheduling::generated::scheduling_v1alpha3::WorkloadPodGroupGangSchedulingPolicy {
                        min_count: Some(2),
                    },
                )),
                basic: None,
            },
        )),
        ..Default::default()
    }));
    let key = rk_apiserver::registry::JOBS.key("default", "sched-job");
    let mut buf = Vec::new();
    rk_wire::encode_protobuf(&stored_job, &mut buf).unwrap();
    rk_dst::block_on(rk_store_api::KvStore::txn(
        &store,
        rk_store_api::TxnRequest::put(key.into_bytes(), buf),
    ))
    .unwrap();

    // Fetch the stored Job (now has spec.scheduling.schedulingPolicy.gang.minCount = 2).
    seeded = ok(&a2, Method::Get, &format!("{JOBS}/sched-job"), Value::Null);
    // Raising minCount above parallelism is rejected.
    let mut too_high = seeded.clone();
    too_high["spec"]["scheduling"]["schedulingPolicy"]["gang"]["minCount"] = json!(6);
    let (c, o) = req(&a2, Method::Put, &format!("{JOBS}/sched-job"), too_high);
    assert_eq!(c, 422, "{o}");
    assert!(
        message(&o).contains("must not be greater than parallelism (4)"),
        "{o}"
    );

    // Switching gang -> basic is rejected.
    let mut switch_basic = seeded.clone();
    switch_basic["spec"]["scheduling"]["schedulingPolicy"] = json!({"basic": {}});
    let (c, o) = req(&a2, Method::Put, &format!("{JOBS}/sched-job"), switch_basic);
    assert_eq!(c, 422, "{o}");
    assert!(
        message(&o).contains("basic/gang policy variant is immutable"),
        "{o}"
    );

    // Updating minCount within parallelism succeeds.
    let mut valid_upd = seeded;
    valid_upd["spec"]["scheduling"]["schedulingPolicy"]["gang"]["minCount"] = json!(3);
    let updated = ok(&a2, Method::Put, &format!("{JOBS}/sched-job"), valid_upd);
    assert_eq!(
        updated["spec"]["scheduling"]["schedulingPolicy"]["gang"]["minCount"],
        json!(3)
    );
}

// ---------------------------------------------------------------------------
// Finding 10: Semantic equality and legacy selector options on update
// ---------------------------------------------------------------------------

#[test]
fn f10_semantic_equality_and_legacy_selector_updates() {
    let store = MvccCacher::new();
    let a = ApiPipeline::new(store.clone()).with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::default()),
    });
    seed_default_ns(&a);

    // 1. Running Job: omitted nodeSelector vs `{}` succeeds without bumping generation.
    let created_job = ok(&a, Method::Post, JOBS, minimal_job("sem-job"));
    let gen0 = created_job["metadata"]["generation"].clone();
    let mut put_job = created_job;
    put_job["spec"]["template"]["spec"]["nodeSelector"] = json!({});
    let updated_job = ok(&a, Method::Put, &format!("{JOBS}/sem-job"), put_job);
    assert_eq!(updated_job["metadata"]["generation"], gen0);

    // 2. CSINode: absent topologyKeys vs `[]` succeeds.
    let created_cn = ok(&a, Method::Post, CSINODES, csi_node("sem-node"));
    let mut put_cn = created_cn;
    put_cn["spec"]["drivers"][0]["topologyKeys"] = json!([]);
    ok(&a, Method::Put, &format!("{CSINODES}/sem-node"), put_cn);

    // 3. CSIStorageCapacity: omitted matchLabels vs `{}` succeeds.
    let created_cap = ok(
        &a,
        Method::Post,
        CAPS,
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "CSIStorageCapacity",
            "metadata": {"name": "sem-cap"},
            "storageClassName": "fast",
            "nodeTopology": {},
        }),
    );
    let mut put_cap = created_cap;
    put_cap["nodeTopology"]["matchLabels"] = json!({});
    put_cap["capacity"] = json!("5Gi");
    let updated_cap = ok(&a, Method::Put, &format!("{CAPS}/sem-cap"), put_cap);
    assert_eq!(updated_cap["capacity"], json!("5Gi"));

    // 4. Legacy stored CSIStorageCapacity and Job with invalid label values in
    //    matchExpressions remain updatable.
    let mut legacy_cap = rk_api_storage::CSIStorageCapacity::default();
    legacy_cap.metadata.name = "legacy-cap".to_owned();
    legacy_cap.metadata.namespace = "default".to_owned();
    legacy_cap.metadata.uid = "33333333-3333-4333-8333-333333333333".to_owned();
    legacy_cap.storage_class_name = "fast".to_owned();
    legacy_cap.node_topology = Some(Box::new(rk_api_meta::generated::meta_v1::LabelSelector {
        match_labels: None,
        match_expressions: vec![rk_api_meta::generated::meta_v1::LabelSelectorRequirement {
            key: "zone".to_owned(),
            operator: "In".to_owned(),
            values: vec!["bad value with spaces!".to_owned()],
        }],
    }));
    let cap_key = rk_apiserver::registry::CSISTORAGECAPACITIES.key("default", "legacy-cap");
    let mut buf = Vec::new();
    rk_wire::encode_protobuf(&legacy_cap, &mut buf).unwrap();
    rk_dst::block_on(rk_store_api::KvStore::txn(
        &store,
        rk_store_api::TxnRequest::put(cap_key.into_bytes(), buf),
    ))
    .unwrap();
    let mut got_cap = ok(&a, Method::Get, &format!("{CAPS}/legacy-cap"), Value::Null);
    got_cap["capacity"] = json!("10Gi");
    ok(&a, Method::Put, &format!("{CAPS}/legacy-cap"), got_cap);

    // Legacy stored Job with invalid matchExpressions value remains updatable.
    let mut legacy_job_json = ok(&a, Method::Post, JOBS, minimal_job("legacy-job"));
    let mut legacy_job: rk_api_batch::Job = rk_wire::decode_json(
        serde_json::to_vec(&legacy_job_json).unwrap().as_slice(),
        &rk_wire::DecodeOptions::default(),
        &mut Vec::new(),
    )
    .unwrap();
    legacy_job
        .spec
        .selector
        .as_deref_mut()
        .unwrap()
        .match_expressions
        .push(rk_api_meta::generated::meta_v1::LabelSelectorRequirement {
            key: "env".to_owned(),
            operator: "NotIn".to_owned(),
            values: vec!["bad value!".to_owned()],
        });
    let job_key = rk_apiserver::registry::JOBS.key("default", "legacy-job");
    let mut buf = Vec::new();
    rk_wire::encode_protobuf(&legacy_job, &mut buf).unwrap();
    rk_dst::block_on(rk_store_api::KvStore::txn(
        &store,
        rk_store_api::TxnRequest::put(job_key.into_bytes(), buf),
    ))
    .unwrap();
    legacy_job_json = ok(&a, Method::Get, &format!("{JOBS}/legacy-job"), Value::Null);
    legacy_job_json["spec"]["parallelism"] = json!(2);
    ok(
        &a,
        Method::Put,
        &format!("{JOBS}/legacy-job"),
        legacy_job_json,
    );
}

// ---------------------------------------------------------------------------
// Finding 11: StorageClass governs PVC defaulting and expansion
// ---------------------------------------------------------------------------

#[test]
fn f11_storage_class_governs_pvc_default_and_resize() {
    let a = api();
    seed_default_ns(&a);

    ok(
        &a,
        Method::Post,
        SCS,
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {
                "name": "std-default",
                "annotations": {"storageclass.kubernetes.io/is-default-class": "true"},
            },
            "provisioner": "csi.example.com",
            "allowVolumeExpansion": false,
        }),
    );
    ok(
        &a,
        Method::Post,
        SCS,
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {"name": "resizable"},
            "provisioner": "csi.example.com",
            "allowVolumeExpansion": true,
        }),
    );

    // 1. Omitted storageClassName picks up the default StorageClass.
    let pvc_def = ok(
        &a,
        Method::Post,
        PVCS,
        json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "pvc-default"},
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": "1Gi"}},
            },
        }),
    );
    assert_eq!(pvc_def["spec"]["storageClassName"], json!("std-default"));

    // 2. Explicitly empty storageClassName `""` is preserved (never defaulted).
    let pvc_empty = ok(
        &a,
        Method::Post,
        PVCS,
        json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "pvc-empty"},
            "spec": {
                "storageClassName": "",
                "accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": "1Gi"}},
            },
        }),
    );
    assert_eq!(pvc_empty["spec"]["storageClassName"], json!(""));

    // 3. Bound PVC on non-expandable class cannot expand.
    let mut st = pvc_def;
    st["status"] = json!({"phase": "Bound", "capacity": {"storage": "1Gi"}});
    let mut bound_no = ok(&a, Method::Put, &format!("{PVCS}/pvc-default/status"), st);
    bound_no["spec"]["resources"]["requests"]["storage"] = json!("2Gi");
    let (c, o) = req(&a, Method::Put, &format!("{PVCS}/pvc-default"), bound_no);
    assert_eq!(
        c, 403,
        "non-expandable StorageClass must reject resize: {o}"
    );
    assert!(
        message(&o).contains("storageclass that provisions the pvc must support resize"),
        "{o}"
    );

    // 4. Bound PVC on expandable class CAN expand.
    let pvc_yes = ok(
        &a,
        Method::Post,
        PVCS,
        json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "pvc-grow"},
            "spec": {
                "storageClassName": "resizable",
                "accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": "1Gi"}},
            },
        }),
    );
    let mut st2 = pvc_yes;
    st2["status"] = json!({"phase": "Bound", "capacity": {"storage": "1Gi"}});
    let mut bound_yes = ok(&a, Method::Put, &format!("{PVCS}/pvc-grow/status"), st2);
    bound_yes["spec"]["resources"]["requests"]["storage"] = json!("3Gi");
    let grown = ok(&a, Method::Put, &format!("{PVCS}/pvc-grow"), bound_yes);
    assert_eq!(
        grown["spec"]["resources"]["requests"]["storage"],
        json!("3Gi")
    );
}

// ---------------------------------------------------------------------------
// Finding 12: VolumeAttributesClass protection finalizer on create
// ---------------------------------------------------------------------------

#[test]
fn f12_volume_attributes_class_gets_protection_finalizer_on_create() {
    let a = api();
    let created = ok(
        &a,
        Method::Post,
        VACS,
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "VolumeAttributesClass",
            "metadata": {"name": "silver"},
            "driverName": "csi.example.com",
            "parameters": {"iops": "3000"},
        }),
    );
    assert_eq!(
        created["metadata"]["finalizers"],
        json!(["kubernetes.io/vac-protection"])
    );
    // DELETE sets deletionTimestamp instead of removing immediately.
    let (c, o) = req(&a, Method::Delete, &format!("{VACS}/silver"), Value::Null);
    assert_eq!(c, 200, "{o}");
    let cur = ok(&a, Method::Get, &format!("{VACS}/silver"), Value::Null);
    assert!(cur["metadata"]["deletionTimestamp"].is_string(), "{cur}");
}

// ---------------------------------------------------------------------------
// Finding 13: NodeRestriction uses stored CSIDriver token audiences
// ---------------------------------------------------------------------------

#[test]
fn f13_node_restriction_uses_stored_csi_driver_token_audiences() {
    let ring = rk_authn::SigningKeyRing::new(rk_authn::SigningKey::generate().unwrap());
    let issuer = std::sync::Arc::new(
        rk_authn::ServiceAccountTokenAuthenticator::new(
            "https://kubernetes.default.svc",
            std::sync::Arc::new(ring),
        )
        .unwrap(),
    );
    let a = api().with_token_issuer(issuer);
    seed_default_ns(&a);

    ok(
        &a,
        Method::Post,
        DRIVERS,
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "CSIDriver",
            "metadata": {"name": "csi.example.com"},
            "spec": {
                "tokenRequests": [{"audience": "vault.example.com"}],
                "serviceAccountTokenInSecrets": true,
            },
        }),
    );

    // Inline CSI Pod.
    let inline_pod = ok(
        &a,
        Method::Post,
        PODS,
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "pod-inline"},
            "spec": {
                "nodeName": "node-a",
                "containers": [{"name": "c", "image": "busybox"}],
                "volumes": [{"name": "v", "csi": {"driver": "csi.example.com"}}],
            },
        }),
    );

    // PVC -> PV -> CSI Pod.
    ok(
        &a,
        Method::Post,
        PVS,
        json!({
            "apiVersion": "v1",
            "kind": "PersistentVolume",
            "metadata": {"name": "pv-1"},
            "spec": {
                "capacity": {"storage": "1Gi"},
                "accessModes": ["ReadWriteOnce"],
                "csi": {"driver": "csi.example.com", "volumeHandle": "vol-1"},
            },
        }),
    );
    ok(
        &a,
        Method::Post,
        PVCS,
        json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "pvc-1"},
            "spec": {
                "volumeName": "pv-1",
                "accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": "1Gi"}},
            },
        }),
    );
    let pvc_pod = ok(
        &a,
        Method::Post,
        PODS,
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "pod-pvc"},
            "spec": {
                "nodeName": "node-a",
                "containers": [{"name": "c", "image": "busybox"}],
                "volumes": [{
                    "name": "data",
                    "persistentVolumeClaim": {"claimName": "pvc-1"},
                }],
            },
        }),
    );

    let kubelet = rk_client_api::Identity::new("system:node:node-a").with_group("system:nodes");
    let token_path = "/api/v1/namespaces/default/serviceaccounts/default/token";
    for pod in [&inline_pod, &pvc_pod] {
        let make_tr = |aud: &str| {
            json!({
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "TokenRequest",
                "spec": {
                    "audiences": [aud],
                    "boundObjectRef": {
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "name": pod["metadata"]["name"],
                        "uid": pod["metadata"]["uid"],
                    },
                },
            })
        };
        // Declared audience passes NodeRestriction and mints a token (201).
        let (c, o) = call_as(
            &a,
            &kubelet,
            Method::Post,
            token_path,
            &make_tr("vault.example.com"),
        );
        assert_eq!(
            c, 201,
            "declared CSI audience must pass NodeRestriction: {o}"
        );
        assert!(
            o["status"]["token"].as_str().is_some_and(|t| !t.is_empty()),
            "expected minted token: {o}"
        );

        // Undeclared audience is denied with 403 Forbidden.
        let (c, o) = call_as(
            &a,
            &kubelet,
            Method::Post,
            token_path,
            &make_tr("rogue.example.com"),
        );
        assert_eq!(c, 403, "undeclared audience must be denied: {o}");
        assert!(
            message(&o).contains("not authorized to request tokens for audience"),
            "{o}"
        );
    }
}

// ---------------------------------------------------------------------------
// Finding 14: Strategy warnings in write responses (create & update)
// ---------------------------------------------------------------------------

#[test]
fn f14_strategy_warnings_emitted_in_write_responses() {
    let a = api();
    seed_default_ns(&a);

    // 1. CSIDriver: tokenRequests without serviceAccountTokenInSecrets.
    let (c, mut drv, w) = req_w(
        &a,
        Method::Post,
        DRIVERS,
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "CSIDriver",
            "metadata": {"name": "tok.csi.example.com"},
            "spec": {"tokenRequests": [{"audience": "a1"}]},
        }),
    );
    assert_eq!(c, 201, "{drv}");
    assert!(
        w.iter()
            .any(|s| s.contains("spec.serviceAccountTokenInSecrets is unset")),
        "{w:?}"
    );

    // Unchanged tokenRequests on update -> no warning.
    drv["metadata"]["labels"] = json!({"k": "v"});
    let (c, mut drv, w) = req_w(
        &a,
        Method::Put,
        &format!("{DRIVERS}/tok.csi.example.com"),
        drv,
    );
    assert_eq!(c, 200, "{drv}");
    assert!(w.is_empty(), "unchanged tokenRequests must not warn: {w:?}");

    // Changed tokenRequests on update -> warning emitted.
    drv["spec"]["tokenRequests"] = json!([{"audience": "a2"}]);
    let (c, _, w) = req_w(
        &a,
        Method::Put,
        &format!("{DRIVERS}/tok.csi.example.com"),
        drv,
    );
    assert_eq!(c, 200);
    assert!(
        w.iter()
            .any(|s| s.contains("spec.serviceAccountTokenInSecrets is unset")),
        "{w:?}"
    );

    // 2. Dotted Job name warns on create.
    let (c, _, w) = req_w(&a, Method::Post, JOBS, minimal_job("my.dotted.job"));
    assert_eq!(c, 201);
    assert!(
        w.iter()
            .any(|s| s.contains("metadata.name: this is used in Pod names and hostnames")),
        "{w:?}"
    );

    // 3. StorageClass deprecated topology label warns on create and update.
    let (c, mut sc, w) = req_w(
        &a,
        Method::Post,
        SCS,
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {"name": "warn-sc"},
            "provisioner": "csi.example.com",
            "allowedTopologies": [{
                "matchLabelExpressions": [{
                    "key": "failure-domain.beta.kubernetes.io/zone",
                    "values": ["z1"],
                }]
            }],
        }),
    );
    assert_eq!(c, 201, "{sc}");
    assert!(
        w.iter().any(|s| s.contains("deprecated since v1.17")),
        "{w:?}"
    );
    sc["metadata"]["labels"] = json!({"x": "y"});
    let (c, _, w) = req_w(&a, Method::Put, &format!("{SCS}/warn-sc"), sc);
    assert_eq!(c, 200);
    assert!(
        w.iter().any(|s| s.contains("deprecated since v1.17")),
        "{w:?}"
    );

    // 4. CSIStorageCapacity deprecated topology label warns on create and update.
    let (c, mut cap, w) = req_w(
        &a,
        Method::Post,
        CAPS,
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "CSIStorageCapacity",
            "metadata": {"name": "warn-cap"},
            "storageClassName": "warn-sc",
            "nodeTopology": {"matchLabels": {"beta.kubernetes.io/os": "linux"}},
        }),
    );
    assert_eq!(c, 201, "{cap}");
    assert!(
        w.iter().any(|s| s.contains("deprecated since v1.14")),
        "{w:?}"
    );
    cap["capacity"] = json!("1Gi");
    let (c, _, w) = req_w(&a, Method::Put, &format!("{CAPS}/warn-cap"), cap);
    assert_eq!(c, 200);
    assert!(
        w.iter().any(|s| s.contains("deprecated since v1.14")),
        "{w:?}"
    );

    // 5. RuntimeClass deprecated topology label warns on create and update.
    let (c, mut rc, w) = req_w(
        &a,
        Method::Post,
        RCS,
        json!({
            "apiVersion": "node.k8s.io/v1",
            "kind": "RuntimeClass",
            "metadata": {"name": "warn-rc"},
            "handler": "runsc",
            "scheduling": {"nodeSelector": {"beta.kubernetes.io/arch": "amd64"}},
        }),
    );
    assert_eq!(c, 201, "{rc}");
    assert!(
        w.iter().any(|s| s.contains("deprecated since v1.14")),
        "{w:?}"
    );
    rc["metadata"]["labels"] = json!({"k": "v"});
    let (c, _, w) = req_w(&a, Method::Put, &format!("{RCS}/warn-rc"), rc);
    assert_eq!(c, 200);
    assert!(
        w.iter().any(|s| s.contains("deprecated since v1.14")),
        "{w:?}"
    );
}
