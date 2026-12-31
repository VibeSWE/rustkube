//! Served-surface R2 regression tests: what clients can read and store
//! through the kinds the shipped server newly serves (`batch/v1` Jobs,
//! `storage.k8s.io/v1`, `node.k8s.io/v1`). One section per review finding,
//! every scenario a JSON request through the REST layer of an
//! [`ApiPipeline`] configured like `rustkube-server-single` (the default
//! built-in admission chain).

use rk_admission::AdmissionChain;
use rk_apiserver::auth::{Authorizer, AuthzAttributes, Decision};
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

/// A PUT carrying a different, non-empty UID hits the storage UID precondition
/// (`409 Conflict`, upstream `registry/rest/update.go:202` ->
/// `storage/etcd3/store.go:510`) before validation, and a merge PATCH carrying
/// a different UID hits `422 metadata.uid: field is immutable` before the
/// kind's own rules; in both cases the stored UID is unchanged.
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
        // Also break a kind-specific rule: storage UID precondition comes first.
        put["spec"] = json!({});
        // PUT: storage UID precondition (`409 Conflict`) runs before validation.
        let (c, o) = req(&a, Method::Put, &format!("{base}/{name}"), put.clone());
        assert_eq!(c, 409, "{base}: {o}");
        assert_eq!(o["reason"], "Conflict", "{o}");
        assert!(
            message(&o).contains(&format!(
                "Precondition failed: UID in precondition: {OTHER_UID}"
            )),
            "{o}"
        );
        // Merge PATCH bypasses PUT's storage UID precondition and hits
        // `ValidateObjectMetaUpdate` (`422 metadata.uid: field is immutable`)
        // before kind-specific spec validation.
        let (c, o) = json_of(crate::common::call_raw(
            &a,
            Method::Patch,
            &format!("{base}/{name}"),
            format!(r#"{{"metadata":{{"uid":"{OTHER_UID}"}},"spec":{{}}}}"#).as_bytes(),
            "application/merge-patch+json",
            "application/json",
        ));
        assert_eq!(c, 422, "{base} patch: {o}");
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
            assert_eq!(c, 409, "{c} {o}");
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
const CRONJOBS: &str = "/apis/batch/v1/namespaces/default/cronjobs";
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

    // 1. The gated-off Pod template field `schedulingGroup` is dropped on create.
    let mut job = minimal_job("drop-group");
    job["spec"]["template"]["spec"]["schedulingGroup"] = json!({"podGroupName": "g"});
    let created = ok(&a, Method::Post, JOBS, job);
    assert!(
        created["spec"]["template"]["spec"]["schedulingGroup"].is_null(),
        "schedulingGroup must be dropped on create: {created}"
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
            rk_api_scheduling::generated::scheduling_v1::WorkloadPodGroupSchedulingPolicy {
                gang: Some(Box::new(
                    rk_api_scheduling::generated::scheduling_v1::WorkloadPodGroupGangSchedulingPolicy {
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

    // Unrelated update preserving unchanged stored scheduling data succeeds
    // even while WorkloadWithJob is disabled (upstream zz_generated.validations.go:515).
    let mut unrelated = seeded;
    unrelated["metadata"]["labels"] = json!({"keep-sched": "yes"});
    let preserved = ok(&a2, Method::Put, &format!("{JOBS}/sched-job"), unrelated);
    assert_eq!(
        preserved["spec"]["scheduling"]["schedulingPolicy"]["gang"]["minCount"],
        json!(2)
    );
    assert_eq!(preserved["metadata"]["labels"]["keep-sched"], json!("yes"));

    // Modifying stored minCount (2 -> 3) while WorkloadWithJob is disabled is
    // REJECTED with 422 Forbidden on spec.scheduling.
    let mut changed_min = preserved.clone();
    changed_min["spec"]["scheduling"]["schedulingPolicy"]["gang"]["minCount"] = json!(3);
    let (c, o) = req(&a2, Method::Put, &format!("{JOBS}/sched-job"), changed_min);
    assert_eq!(c, 422, "{o}");
    assert!(
        causes(&o)
            .iter()
            .any(|cause| cause == "spec.scheduling FieldValueForbidden"),
        "expected spec.scheduling FieldValueForbidden, got {o}"
    );

    // R4 P1-5: Clearing stored `spec.scheduling` while WorkloadWithJob is
    // disabled is REJECTED (NoUnset is independent of the feature gate).
    let mut cleared = preserved;
    cleared["spec"]
        .as_object_mut()
        .unwrap()
        .remove("scheduling");
    let (c, o) = req(&a2, Method::Put, &format!("{JOBS}/sched-job"), cleared);
    assert_eq!(c, 422, "{o}");
    assert!(
        causes(&o)
            .iter()
            .any(|cause| cause == "spec.scheduling FieldValueInvalid"),
        "expected spec.scheduling FieldValueInvalid on clear, got {o}"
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

/// Allows everything except `request-serviceaccounts-token-audience`, which
/// needs the audience as the resource and the ServiceAccount as the name.
struct AudienceGrant;

impl Authorizer for AudienceGrant {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        if a.verb != "request-serviceaccounts-token-audience"
            || (a.identity.username == "system:node:node-a"
                && (a.api_group, a.api_version, a.resource) == ("", "v1", "granted.example.com")
                && (a.namespace, a.name, a.subresource) == ("default", "default", ""))
        {
            Decision::Allow
        } else {
            Decision::Deny(String::new())
        }
    }
}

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
    let a = api()
        .with_token_issuer(issuer)
        .with_authorizer(AudienceGrant);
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

        // `buildAuthorizerAttributes`: an explicit grant is an escape hatch.
        let (c, o) = call_as(
            &a,
            &kubelet,
            Method::Post,
            token_path,
            &make_tr("granted.example.com"),
        );
        assert_eq!(c, 201, "granted audience must pass NodeRestriction: {o}");
    }
}

/// A `ResourceQuota` whose request exceeds its limit warns on create (also as
/// a dry run) but not on update or a `/status` update, as upstream does.
#[test]
fn resource_quota_request_over_limit_warns_only_on_create() {
    const QUOTAS: &str = "/api/v1/namespaces/default/resourcequotas";
    let a = api();
    seed_default_ns(&a);
    let quota = |name: &str, request: &str| {
        json!({
            "apiVersion": "v1",
            "kind": "ResourceQuota",
            "metadata": {"name": name},
            "spec": {"hard": {"requests.cpu": request, "limits.cpu": "1"}},
        })
    };
    let want = ["ResourceQuota requests.cpu (2) should be less than limits.cpu (1)"];

    let dry_run = format!("{QUOTAS}?dryRun=All");
    let (c, o, w) = req_w(&a, Method::Post, &dry_run, quota("over", "2"));
    assert_eq!(c, 201, "{o}");
    assert_eq!(w, want);

    let (c, mut over, w) = req_w(&a, Method::Post, QUOTAS, quota("over", "2"));
    assert_eq!(c, 201, "{over}");
    assert_eq!(w, want);

    let (c, o, w) = req_w(&a, Method::Post, QUOTAS, quota("within", "1"));
    assert_eq!(c, 201, "{o}");
    assert!(w.is_empty(), "{w:?}");

    over["spec"]["hard"]["requests.cpu"] = json!("3");
    let (c, over, w) = req_w(&a, Method::Put, &format!("{QUOTAS}/over"), over);
    assert_eq!(c, 200, "{over}");
    assert!(w.is_empty(), "{w:?}");

    let (c, o, w) = req_w(&a, Method::Put, &format!("{QUOTAS}/over/status"), over);
    assert_eq!(c, 200, "{o}");
    assert!(w.is_empty(), "{w:?}");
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

    // 2b. Dotted CronJob name warns on create; its job template warns on
    // create and on a spec change, not on a metadata-only update.
    let template_warning = "spec.jobTemplate.spec.template.spec.nodeSelector[beta.kubernetes.io/os]: deprecated since v1.14";
    let mut job_spec = minimal_job("unused")["spec"].clone();
    job_spec["template"]["spec"]["nodeSelector"] = json!({"beta.kubernetes.io/os": "linux"});
    let (c, mut cj, w) = req_w(
        &a,
        Method::Post,
        CRONJOBS,
        json!({
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "my.dotted.cron"},
            "spec": {"schedule": "0 * * * *", "jobTemplate": {"spec": job_spec}},
        }),
    );
    assert_eq!(c, 201, "{cj}");
    assert!(
        w.iter()
            .any(|s| s.contains("metadata.name: this is used in Pod names and hostnames")),
        "{w:?}"
    );
    assert!(w.iter().any(|s| s.contains(template_warning)), "{w:?}");
    cj["metadata"]["labels"] = json!({"x": "y"});
    let cj_path = format!("{CRONJOBS}/my.dotted.cron");
    let (c, mut cj, w) = req_w(&a, Method::Put, &cj_path, cj);
    assert_eq!(c, 200, "{cj}");
    assert!(w.is_empty(), "unchanged spec must not warn: {w:?}");
    cj["spec"]["schedule"] = json!("5 * * * *");
    let (c, cj, w) = req_w(&a, Method::Put, &cj_path, cj);
    assert_eq!(c, 200, "{cj}");
    assert_eq!(cj["metadata"]["generation"], 2);
    assert!(w.iter().any(|s| s.contains(template_warning)), "{w:?}");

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

// ---------------------------------------------------------------------------
// R3 P1-3: Legacy `Binding` admission identity & mutation persistence
// ---------------------------------------------------------------------------

#[test]
fn p1_3_legacy_binding_admission_identity_and_mutation() {
    use rk_api_admissionregistration::{
        MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding, ValidatingAdmissionPolicy,
        ValidatingAdmissionPolicyBinding,
    };

    fn decode_policy<T: rk_api_meta::schema::Message>(v: &Value) -> T {
        let raw = serde_json::to_vec(v).unwrap();
        let mut w = Vec::new();
        rk_wire::decode_json(&raw, &rk_wire::DecodeOptions::default(), &mut w).unwrap()
    }

    let a = api().with_legacy_core_apis(std::sync::Arc::new(Vec::new));
    seed_default_ns(&a);

    let make_pod = |name: &str| {
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": "default"},
            "spec": {"containers": [{"name": "c", "image": "busybox:1"}]}
        })
    };
    ok(&a, Method::Post, PODS, make_pod("pod-deny"));
    ok(&a, Method::Post, PODS, make_pod("pod-subres"));
    ok(&a, Method::Post, PODS, make_pod("pod-mutate"));

    // 1. ValidatingAdmissionPolicy scoped strictly to `resources: ["bindings"]`
    //    (NOT `pods/binding`): denies `target.name == 'blocked-node'`.
    let vap: ValidatingAdmissionPolicy = decode_policy(&json!({
        "metadata": {"name": "deny-legacy-bindings-node"},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["bindings"]
                }]
            },
            "validations": [{
                "expression": "object.target.name != 'blocked-node'",
                "message": "blocked-node is forbidden on legacy bindings"
            }]
        }
    }));
    let vapb: ValidatingAdmissionPolicyBinding = decode_policy(&json!({
        "metadata": {"name": "deny-legacy-bindings-node-binding"},
        "spec": {
            "policyName": "deny-legacy-bindings-node",
            "validationActions": ["Deny"]
        }
    }));
    a.set_validating_admission_policies(&[vap], &[vapb])
        .unwrap();

    // Legacy `/api/v1/namespaces/default/bindings` MUST be denied with 403/422.
    let (c, o) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces/default/bindings",
        json!({
            "apiVersion": "v1",
            "kind": "Binding",
            "metadata": {"name": "pod-deny", "namespace": "default"},
            "target": {"apiVersion": "v1", "kind": "Node", "name": "blocked-node"}
        }),
    );
    assert_eq!(c, 422, "{o}");
    assert!(
        message(&o).contains("blocked-node is forbidden on legacy bindings"),
        "{o}"
    );
    let stored_denied = ok(&a, Method::Get, &format!("{PODS}/pod-deny"), Value::Null);
    assert!(
        stored_denied["spec"].get("nodeName").is_none(),
        "denied legacy binding must not bind pod: {stored_denied}"
    );

    // Confirm route identity separation: `pods/binding` is NOT matched by the
    // `resources: ["bindings"]` policy, so it succeeds.
    ok(
        &a,
        Method::Post,
        &format!("{PODS}/pod-subres/binding"),
        json!({
            "apiVersion": "v1",
            "kind": "Binding",
            "metadata": {"name": "pod-subres", "namespace": "default"},
            "target": {"apiVersion": "v1", "kind": "Node", "name": "blocked-node"}
        }),
    );
    let stored_sub = ok(&a, Method::Get, &format!("{PODS}/pod-subres"), Value::Null);
    assert_eq!(stored_sub["spec"]["nodeName"], json!("blocked-node"));

    // 2. MutatingAdmissionPolicy scoped to `resources: ["bindings"]` rewrites
    //    `target.name` from `requested-node` to `mutated-node` and adds a label.
    let map: MutatingAdmissionPolicy = decode_policy(&json!({
        "metadata": {"name": "rewrite-legacy-binding-target"},
        "spec": {
            "failurePolicy": "Fail",
            "reinvocationPolicy": "Never",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["bindings"]
                }]
            },
            "mutations": [{
                "patchType": "JSONPatch",
                "jsonPatch": {
                    "expression": "[JSONPatch{op: 'replace', path: '/target/name', value: 'mutated-node'}]"
                }
            }]
        }
    }));
    let mapb: MutatingAdmissionPolicyBinding = decode_policy(&json!({
        "metadata": {"name": "rewrite-legacy-binding-target-binding"},
        "spec": {"policyName": "rewrite-legacy-binding-target"}
    }));
    a.set_mutating_admission_policies(&[map], &[mapb]).unwrap();

    ok(
        &a,
        Method::Post,
        "/api/v1/namespaces/default/bindings",
        json!({
            "apiVersion": "v1",
            "kind": "Binding",
            "metadata": {"name": "pod-mutate", "namespace": "default"},
            "target": {"apiVersion": "v1", "kind": "Node", "name": "requested-node"}
        }),
    );
    let stored_mut = ok(&a, Method::Get, &format!("{PODS}/pod-mutate"), Value::Null);
    assert_eq!(
        stored_mut["spec"]["nodeName"],
        json!("mutated-node"),
        "mutated Binding target must be persisted: {stored_mut}"
    );
}

// ---------------------------------------------------------------------------
// R3 P1-4: Post-merge Pod annotation validation & label copying on Binding
// ---------------------------------------------------------------------------

#[test]
fn p1_4_binding_post_merge_annotation_validation_and_label_copy() {
    let a = api().with_legacy_core_apis(std::sync::Arc::new(Vec::new));
    seed_default_ns(&a);

    let big_val = "x".repeat(150 * 1024);

    for (suffix, use_legacy) in [("subres", false), ("legacy", true)] {
        let bind_url = |pod_name: &str| {
            if use_legacy {
                "/api/v1/namespaces/default/bindings".to_owned()
            } else {
                format!("{PODS}/{pod_name}/binding")
            }
        };

        // 1. Merged annotations exceeding 256 KiB are rejected (even though the
        //    Pod and Binding each stay under 256 KiB individually).
        let oversize_pod = format!("bind-oversize-{suffix}");
        ok(
            &a,
            Method::Post,
            PODS,
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": oversize_pod,
                    "namespace": "default",
                    "annotations": {"existing.example.com/blob": big_val}
                },
                "spec": {"containers": [{"name": "c", "image": "busybox:1"}]}
            }),
        );
        let (c, o) = req(
            &a,
            Method::Post,
            &bind_url(&oversize_pod),
            json!({
                "apiVersion": "v1",
                "kind": "Binding",
                "metadata": {
                    "name": oversize_pod,
                    "namespace": "default",
                    "annotations": {"binding.example.com/blob": big_val}
                },
                "target": {"apiVersion": "v1", "kind": "Node", "name": "node-a"}
            }),
        );
        assert_eq!(c, 422, "{suffix}: {o}");
        assert!(
            causes(&o)
                .iter()
                .any(|cause| cause == "metadata.annotations FieldValueTooLong"),
            "{suffix}: expected metadata.annotations FieldValueTooLong, got {o}"
        );
        let check = ok(
            &a,
            Method::Get,
            &format!("{PODS}/{oversize_pod}"),
            Value::Null,
        );
        assert!(
            check["spec"].get("nodeName").is_none(),
            "{suffix}: failed bind must leave pod unbound: {check}"
        );

        // 2. Forbidden Pod-specific annotation update (adding mirror pod
        //    annotation via Binding) is rejected.
        let mirror_pod = format!("bind-mirror-{suffix}");
        ok(
            &a,
            Method::Post,
            PODS,
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": mirror_pod, "namespace": "default"},
                "spec": {"containers": [{"name": "c", "image": "busybox:1"}]}
            }),
        );
        let (c, o) = req(
            &a,
            Method::Post,
            &bind_url(&mirror_pod),
            json!({
                "apiVersion": "v1",
                "kind": "Binding",
                "metadata": {
                    "name": mirror_pod,
                    "namespace": "default",
                    "annotations": {"kubernetes.io/config.mirror": "forged"}
                },
                "target": {"apiVersion": "v1", "kind": "Node", "name": "node-a"}
            }),
        );
        assert_eq!(c, 422, "{suffix}: {o}");
        assert!(
            message(&o).contains("may not add mirror pod annotation"),
            "{suffix}: {o}"
        );

        // 3. Label transfer (new labels added, conflicting labels overwritten,
        //    untouched Pod labels preserved) + valid annotation merge succeeds.
        let labels_pod = format!("bind-labels-{suffix}");
        ok(
            &a,
            Method::Post,
            PODS,
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": labels_pod,
                    "namespace": "default",
                    "labels": {"keep": "yes", "zone": "old-zone"}
                },
                "spec": {"containers": [{"name": "c", "image": "busybox:1"}]}
            }),
        );
        ok(
            &a,
            Method::Post,
            &bind_url(&labels_pod),
            json!({
                "apiVersion": "v1",
                "kind": "Binding",
                "metadata": {
                    "name": labels_pod,
                    "namespace": "default",
                    "labels": {"zone": "us-east-1a", "topology.kubernetes.io/region": "us-east-1"},
                    "annotations": {"sched.example.com/ok": "true"}
                },
                "target": {"apiVersion": "v1", "kind": "Node", "name": "node-a"}
            }),
        );
        let bound = ok(
            &a,
            Method::Get,
            &format!("{PODS}/{labels_pod}"),
            Value::Null,
        );
        assert_eq!(bound["spec"]["nodeName"], json!("node-a"));
        assert_eq!(bound["metadata"]["labels"]["keep"], json!("yes"));
        assert_eq!(bound["metadata"]["labels"]["zone"], json!("us-east-1a"));
        assert_eq!(
            bound["metadata"]["labels"]["topology.kubernetes.io/region"],
            json!("us-east-1")
        );
        assert_eq!(
            bound["metadata"]["annotations"]["sched.example.com/ok"],
            json!("true")
        );
    }
}

// ---------------------------------------------------------------------------
// R3 P2-3: Job Pod-template warning for deprecated node label in required affinity
// ---------------------------------------------------------------------------

#[test]
fn p2_3_job_required_node_affinity_deprecated_label_warning() {
    let a = api();
    seed_default_ns(&a);

    let mut job = minimal_job("warn-affinity-job");
    job["spec"]["template"]["spec"]["affinity"] = json!({
        "nodeAffinity": {
            "requiredDuringSchedulingIgnoredDuringExecution": {
                "nodeSelectorTerms": [{
                    "matchExpressions": [{
                        "key": "beta.kubernetes.io/os",
                        "operator": "In",
                        "values": ["linux"]
                    }]
                }]
            }
        }
    });
    let (c, o, w) = req_w(&a, Method::Post, JOBS, job);
    assert_eq!(c, 201, "{o}");
    assert!(
        w.iter().any(|s| {
            s.contains(
                "spec.template.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].key",
            ) && s.contains("deprecated since v1.14")
        }),
        "expected required nodeAffinity deprecated label warning, got {w:?}"
    );
}
