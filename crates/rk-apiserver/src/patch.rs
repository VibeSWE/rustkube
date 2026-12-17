//! PATCH bodies, applied by [`rk_ssa`] over the canonical JSON form of an
//! object (`k8s.io/apiserver/pkg/endpoints/handlers/patch.go`):
//!
//! * `application/json-patch+json`: RFC 6902 with the upstream budgets
//!   (`maxJSONPatchOperations` 10 000 → `413`, `JSONPatchMaxCopyBytes`
//!   3 MiB copy-bomb guard → `422`).
//! * `application/merge-patch+json`: RFC 7386.
//! * `application/strategic-merge-patch+json`: real strategic merge patch
//!   driven by the generated `patchStrategy` / `patchMergeKey` tables of
//!   every served group (merge-keyed lists such as `spec.containers` merge
//!   by `name`, `$patch` / `$retainKeys` / `$setElementOrder` /
//!   `$deleteFromPrimitiveList` directives honoured).
//!
//! `fieldValidation` (`Ignore` / `Warn` / `Strict`) is forwarded to the
//! patch decoder (duplicate / unknown patch members) and then to the typed
//! decode of the patched object (unknown fields).
//!
//! Server-side apply (`application/apply-patch+yaml`) is served by
//! [`crate::ssa`] (structured merge diff with field ownership);
//! `application/apply-patch+cbor` is `415`.

use rk_api_meta::schema::{Message, MsgId};
use rk_ssa::{
    DynDoc, GroupTables, MessageDescriptor, PatchLimits, PatchOptions, Registry, group_tables,
};

use crate::error::{ApiError, ApiResult};

/// Patch flavours served by the pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchKind {
    /// RFC 6902.
    Json,
    /// RFC 7386.
    Merge,
    /// Kubernetes strategic merge patch.
    Strategic,
}

impl PatchKind {
    const fn ssa(self) -> rk_ssa::PatchKind {
        match self {
            Self::Json => rk_ssa::PatchKind::JsonPatch,
            Self::Merge => rk_ssa::PatchKind::MergePatch,
            Self::Strategic => rk_ssa::PatchKind::StrategicMergePatch,
        }
    }
}

/// Descriptor tables of every group served by `rk-apiserver` (strategic
/// merge patch resolves nested messages across groups, e.g. `Scale` →
/// `ObjectMeta`). Every group of [`crate::registry::ALL`] and of the opt-in
/// kinds ([`crate::registry::lookup_served`]) must be listed: a kind without
/// a descriptor answers a strategic merge patch with `415` (the custom
/// resource contract), loses `managedFields` tracking and fails server-side
/// apply.
pub static SERVED_GROUPS: [GroupTables; 22] = [
    group_tables!(rk_api_meta::generated::meta_v1),
    group_tables!(rk_api_core::generated::core_v1),
    group_tables!(rk_api_apps::generated::apps_v1),
    group_tables!(rk_api_autoscaling::generated::autoscaling_v1),
    group_tables!(rk_api_autoscaling::generated::autoscaling_v2),
    group_tables!(rk_api_admissionregistration::generated::admissionregistration_v1),
    group_tables!(rk_api_certificates::generated::certificates_v1),
    group_tables!(rk_api_coordination::generated::coordination_v1),
    group_tables!(rk_api_discovery::generated::discovery_v1),
    group_tables!(rk_api_events::generated::events_v1),
    group_tables!(rk_api_flowcontrol::generated::flowcontrol_v1),
    group_tables!(rk_api_networking::generated::networking_v1),
    group_tables!(rk_api_policy::generated::policy_v1),
    group_tables!(rk_api_rbac::generated::rbac_v1),
    group_tables!(rk_api_scheduling::generated::scheduling_v1),
    group_tables!(rk_api_batch::generated::batch_v1),
    group_tables!(rk_api_storage::generated::storage_v1),
    group_tables!(rk_api_node::generated::node_v1),
    group_tables!(rk_api_apiextensions::generated::apiextensions_v1),
    group_tables!(rk_api_apiregistration::generated::apiregistration_v1),
    // Opt-in `resource.k8s.io/v1` (`with_dynamic_resources`): the DRA CRUD
    // conformance specs patch every kind with a strategic merge patch.
    group_tables!(rk_api_resource::generated::resource_v1),
    group_tables!(rk_api_storagemigration::generated::storagemigration_v1),
];

/// Strategic-merge registry over [`SERVED_GROUPS`].
pub static SERVED: Registry = Registry::new(&SERVED_GROUPS);

/// Strategic-merge descriptor of message `M`.
#[must_use]
pub fn descriptor<M: Message>() -> Option<MessageDescriptor> {
    descriptor_by_id(M::MSG)
}

/// Strategic-merge descriptor by message ID (non-generic).
#[must_use]
pub(crate) fn descriptor_by_id(msg_id: MsgId) -> Option<MessageDescriptor> {
    MessageDescriptor::new(&SERVED, msg_id)
}

const fn ssa_validation(v: rk_wire::FieldValidation) -> rk_ssa::FieldValidation {
    match v {
        rk_wire::FieldValidation::Ignore => rk_ssa::FieldValidation::Ignore,
        rk_wire::FieldValidation::Warn => rk_ssa::FieldValidation::Warn,
        rk_wire::FieldValidation::Strict => rk_ssa::FieldValidation::Strict,
    }
}

/// Applies `patch` of `kind` to an already-parsed current [`DynDoc`], returning
/// the patched [`DynDoc`], its canonical JSON, and strict-decoding warnings.
pub fn apply_doc<M: Message>(
    kind: PatchKind,
    doc: &DynDoc,
    patch: &[u8],
    validation: rk_wire::FieldValidation,
) -> ApiResult<(DynDoc, Vec<u8>, Vec<String>)> {
    apply_doc_by_id(M::MSG, kind, doc, patch, validation)
}

/// Non-generic core of [`apply_doc`] returning only the patched [`DynDoc`] and
/// strict-decoding warnings so callers can encode into a reusable scratch
/// buffer without allocating an owned canonical JSON `Vec<u8>`.
pub(crate) fn apply_doc_only_by_id(
    msg_id: MsgId,
    kind: PatchKind,
    doc: &DynDoc,
    patch: &[u8],
    validation: rk_wire::FieldValidation,
) -> ApiResult<(DynDoc, Vec<String>)> {
    let opts = PatchOptions {
        limits: PatchLimits::default(),
        field_validation: ssa_validation(validation),
    };
    let out =
        rk_ssa::apply_patch_with_options(kind.ssa(), doc, patch, descriptor_by_id(msg_id), &opts)
            .map_err(|e| ApiError::from_status(e.to_status()))?;
    Ok((out.doc, out.warnings))
}

/// Non-generic core of [`apply_doc`].
pub(crate) fn apply_doc_by_id(
    msg_id: MsgId,
    kind: PatchKind,
    doc: &DynDoc,
    patch: &[u8],
    validation: rk_wire::FieldValidation,
) -> ApiResult<(DynDoc, Vec<u8>, Vec<String>)> {
    let (patched, warnings) = apply_doc_only_by_id(msg_id, kind, doc, patch, validation)?;
    let json = crate::rest::with_stage_vec_infallible(|buf| {
        buf.reserve(patch.len().saturating_add(256));
        patched.encode_canonical(buf);
    });
    Ok((patched, json, warnings))
}

/// Applies `patch` of `kind` to the JSON document `current` (the stored
/// object of type `M`), returning the parsed current [`DynDoc`], the patched
/// canonical JSON, and the strict-decoding warnings so callers (e.g. PATCH
/// SSA tracking) can reuse `cur_doc` without re-encoding `live` to JSON.
pub fn apply_with_cur_doc<M: Message>(
    kind: PatchKind,
    current: &[u8],
    patch: &[u8],
    validation: rk_wire::FieldValidation,
) -> ApiResult<(DynDoc, Vec<u8>, Vec<String>)> {
    apply_with_cur_doc_by_id(M::MSG, kind, current, patch, validation)
}

/// Non-generic core of [`apply_with_cur_doc`].
pub(crate) fn apply_with_cur_doc_by_id(
    msg_id: MsgId,
    kind: PatchKind,
    current: &[u8],
    patch: &[u8],
    validation: rk_wire::FieldValidation,
) -> ApiResult<(DynDoc, Vec<u8>, Vec<String>)> {
    let doc = DynDoc::parse(current)
        .map_err(|e| ApiError::internal(format!("failed to decode current object: {e}")))?;
    let (_patched_doc, json, warnings) = apply_doc_by_id(msg_id, kind, &doc, patch, validation)?;
    Ok((doc, json, warnings))
}

/// Applies `patch` of `kind` to the JSON document `current` (the stored
/// object of type `M`), returning the patched canonical JSON and the
/// strict-decoding warnings.
pub fn apply<M: Message>(
    kind: PatchKind,
    current: &[u8],
    patch: &[u8],
    validation: rk_wire::FieldValidation,
) -> ApiResult<(Vec<u8>, Vec<String>)> {
    let (_doc, json, warnings) = apply_with_cur_doc::<M>(kind, current, patch, validation)?;
    Ok((json, warnings))
}

/// [`apply`] for an untyped document (custom resources): JSON and merge
/// patches only (a strategic merge patch has no Go struct to follow and is
/// `415`, like upstream).
pub fn apply_untyped(
    kind: PatchKind,
    current: &[u8],
    patch: &[u8],
    validation: rk_wire::FieldValidation,
) -> ApiResult<(Vec<u8>, Vec<String>)> {
    if kind == PatchKind::Strategic {
        return Err(ApiError::unsupported_patch(
            "the body of the request was in an unknown format - accepted media types include: application/json-patch+json, application/merge-patch+json, application/apply-patch+yaml",
        ));
    }
    let doc = DynDoc::parse(current)
        .map_err(|e| ApiError::internal(format!("failed to decode current object: {e}")))?;
    let opts = PatchOptions {
        limits: PatchLimits::default(),
        field_validation: ssa_validation(validation),
    };
    let out = rk_ssa::apply_patch_with_options(kind.ssa(), &doc, patch, None, &opts)
        .map_err(|e| ApiError::from_status(e.to_status()))?;
    let mut json = Vec::with_capacity(current.len() + patch.len());
    out.doc.encode_canonical(&mut json);
    Ok((json, out.warnings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_apps::Deployment;
    use rk_api_core::ConfigMap;
    use rk_wire::FieldValidation as Fv;

    fn json(v: &[u8]) -> serde_json::Value {
        serde_json::from_slice(v).unwrap()
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn every_served_kind_has_a_descriptor() {
        for def in crate::registry::ALL {
            crate::with_kind!(def.id, |K| assert!(
                descriptor::<K>().is_some(),
                "{}",
                def.resource
            ));
        }
        // The opt-in kinds (`lookup_served`) are not in `ALL`.
        for def in [
            &crate::registry::CUSTOMRESOURCEDEFINITIONS,
            &crate::registry::APISERVICES,
            &crate::registry::DEVICECLASSES,
            &crate::registry::RESOURCECLAIMS,
            &crate::registry::RESOURCECLAIMTEMPLATES,
            &crate::registry::RESOURCESLICES,
            &crate::registry::DEVICETAINTRULES,
        ] {
            crate::with_kind!(def.id, |K| assert!(
                descriptor::<K>().is_some(),
                "{}",
                def.resource
            ));
        }
        assert!(descriptor::<rk_api_autoscaling::Scale>().is_some());
    }

    /// `resource.k8s.io/v1` strategic merge: `ResourceClaimStatus.reservedFor`
    /// merges by `uid` (`patchStrategy=merge`, `patchMergeKey=uid`),
    /// `DeviceTaintRuleStatus.conditions` by `type`, and the atomic lists
    /// (`DeviceClassSpec.selectors`, `ResourceSliceSpec.devices`) are
    /// replaced, like upstream v1.37.3 `k8s.io/api/resource/v1`.
    #[test]
    fn strategic_merge_resource_v1() {
        use rk_api_resource::{DeviceClass, DeviceTaintRule, ResourceClaim, ResourceSlice};
        let (out, _) = apply::<ResourceClaim>(
            PatchKind::Strategic,
            br#"{"metadata":{"name":"c","labels":{"a":"1"}},
                 "status":{"reservedFor":[{"resource":"pods","name":"p1","uid":"u1"}]}}"#,
            br#"{"metadata":{"labels":{"b":"2"}},
                 "status":{"reservedFor":[{"resource":"pods","name":"p2","uid":"u2"}]}}"#,
            Fv::Strict,
        )
        .unwrap();
        let o = json(&out);
        assert_eq!(
            o["metadata"]["labels"],
            serde_json::json!({"a": "1", "b": "2"})
        );
        let mut uids: Vec<_> = o["status"]["reservedFor"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["uid"].as_str().unwrap().to_owned())
            .collect();
        uids.sort();
        assert_eq!(uids, ["u1", "u2"], "{o}");

        let cond = |t: &str, s: &str| {
            format!(
                r#"{{"type":"{t}","status":"{s}","reason":"R","message":"m","lastTransitionTime":"2026-01-01T00:00:00Z"}}"#
            )
        };
        let cur = format!(
            r#"{{"spec":{{"taint":{{"key":"k","effect":"None"}}}},"status":{{"conditions":[{},{}]}}}}"#,
            cond("A", "True"),
            cond("B", "True")
        );
        let patch = format!(
            r#"{{"spec":{{"taint":{{"effect":"NoExecute"}}}},"status":{{"conditions":[{}]}}}}"#,
            cond("B", "False")
        );
        let (out, _) = apply::<DeviceTaintRule>(
            PatchKind::Strategic,
            cur.as_bytes(),
            patch.as_bytes(),
            Fv::Strict,
        )
        .unwrap();
        let o = json(&out);
        assert_eq!(
            o["spec"]["taint"],
            serde_json::json!({"key": "k", "effect": "NoExecute"})
        );
        let conds = o["status"]["conditions"].as_array().unwrap();
        assert_eq!(conds.len(), 2, "{o}");
        assert!(
            conds
                .iter()
                .any(|c| c["type"] == "A" && c["status"] == "True")
        );
        assert!(
            conds
                .iter()
                .any(|c| c["type"] == "B" && c["status"] == "False")
        );

        let (out, _) = apply::<DeviceClass>(
            PatchKind::Strategic,
            br#"{"spec":{"selectors":[{"cel":{"expression":"false"}},{"cel":{"expression":"true"}}]}}"#,
            br#"{"spec":{"selectors":[{"cel":{"expression":"1 == 0"}}]}}"#,
            Fv::Strict,
        )
        .unwrap();
        assert_eq!(
            json(&out)["spec"]["selectors"],
            serde_json::json!([{"cel": {"expression": "1 == 0"}}])
        );

        let (out, _) = apply::<ResourceSlice>(
            PatchKind::Strategic,
            br#"{"spec":{"driver":"d","devices":[{"name":"a"},{"name":"b"}]}}"#,
            br#"{"spec":{"devices":[{"name":"device-0"}]}}"#,
            Fv::Strict,
        )
        .unwrap();
        let o = json(&out);
        assert_eq!(
            o["spec"]["devices"],
            serde_json::json!([{"name": "device-0"}])
        );
        assert_eq!(o["spec"]["driver"], "d");
    }

    #[test]
    fn merge_and_json_patch() {
        let cur = br#"{"a":{"b":1,"c":2},"l":[1,2]}"#;
        let (out, _) = apply::<ConfigMap>(
            PatchKind::Merge,
            cur,
            br#"{"a":{"b":null,"d":3},"l":[9]}"#,
            Fv::Warn,
        )
        .unwrap();
        assert_eq!(json(&out), json(br#"{"a":{"c":2,"d":3},"l":[9]}"#));
        let (out, _) = apply::<ConfigMap>(
            PatchKind::Json,
            br#"{"metadata":{"labels":{"a":"1"}},"l":[1]}"#,
            br#"[{"op":"add","path":"/metadata/labels/b","value":"2"},
                 {"op":"replace","path":"/metadata/labels/a","value":"x"},
                 {"op":"add","path":"/l/-","value":2},
                 {"op":"test","path":"/l/1","value":2},
                 {"op":"remove","path":"/l/0"}]"#,
            Fv::Warn,
        )
        .unwrap();
        assert_eq!(
            json(&out),
            json(br#"{"metadata":{"labels":{"a":"x","b":"2"}},"l":[2]}"#)
        );
        let e = apply::<ConfigMap>(
            PatchKind::Json,
            cur,
            br#"[{"op":"remove","path":"/nope"}]"#,
            Fv::Warn,
        )
        .unwrap_err();
        assert_eq!(e.code(), 422);
        // P1: empty root pointer `""` on `add` is rejected with 422 Invalid.
        let e = apply::<ConfigMap>(
            PatchKind::Json,
            br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"jp"},"data":{"a":"1"}}"#,
            br#"[{"op":"add","path":"","value":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"jp"},"data":{"b":"9"}}}]"#,
            Fv::Warn,
        )
        .unwrap_err();
        assert_eq!(e.code(), 422);
    }

    #[test]
    fn json_patch_copy_bomb_is_rejected() {
        // Each copy doubles the document; 30 doublings of 1 KiB blows far
        // past the 3 MiB `JSONPatchMaxCopyBytes` budget.
        let seed = "x".repeat(1024);
        let cur = format!(r#"{{"data":{{"a":"{seed}"}},"l":[]}}"#);
        let mut ops = vec![r#"{"op":"add","path":"/l/-","value":"seed"}"#.to_owned()];
        ops.push(r#"{"op":"copy","from":"/data","path":"/l/-"}"#.to_owned());
        for _ in 0..30 {
            ops.push(r#"{"op":"copy","from":"/l","path":"/l/-"}"#.to_owned());
        }
        let body = format!("[{}]", ops.join(","));
        let e = apply::<ConfigMap>(PatchKind::Json, cur.as_bytes(), body.as_bytes(), Fv::Warn)
            .unwrap_err();
        assert_eq!(e.code(), 422, "{}", e.message());
    }

    /// `kubectl apply` of an existing `APIService` sends a strategic merge
    /// patch: like upstream's typed `kube-aggregator` storage it is applied
    /// (never `415`), merging into the stored spec.
    #[test]
    fn strategic_merge_patches_api_services() {
        let cur = br#"{"apiVersion":"apiregistration.k8s.io/v1","kind":"APIService","metadata":{"name":"v1alpha1.wardle.example.com"},"spec":{"group":"wardle.example.com","version":"v1alpha1","service":{"namespace":"w","name":"api","port":443},"caBundle":"QQ==","groupPriorityMinimum":1000,"versionPriority":15}}"#;
        let (out, _) = apply::<rk_api_apiregistration::APIService>(
            PatchKind::Strategic,
            cur,
            br#"{"spec":{"caBundle":"Qg=="}}"#,
            Fv::Strict,
        )
        .unwrap();
        let v = json(&out);
        assert_eq!(v["spec"]["caBundle"], "Qg==");
        assert_eq!(v["spec"]["service"]["name"], "api");
        assert_eq!(v["spec"]["versionPriority"], 15);
    }

    #[test]
    fn strategic_merge_preserves_sibling_containers() {
        let cur = br#"{"apiVersion":"apps/v1","kind":"Deployment","spec":{"template":{"spec":{"containers":[{"name":"app","image":"app:1"},{"name":"sidecar","image":"side:1"}]}}}}"#;
        let (out, _) = apply::<Deployment>(
            PatchKind::Strategic,
            cur,
            br#"{"spec":{"template":{"spec":{"containers":[{"name":"app","image":"app:2"}]}}}}"#,
            Fv::Warn,
        )
        .unwrap();
        let v = json(&out);
        let cs = v["spec"]["template"]["spec"]["containers"]
            .as_array()
            .unwrap();
        assert_eq!(cs.len(), 2);
        assert_eq!(cs[0]["image"], "app:2");
        assert_eq!(cs[1]["name"], "sidecar");
        assert_eq!(cs[1]["image"], "side:1");
        // A plain merge patch replaces the list.
        let (out, _) = apply::<Deployment>(
            PatchKind::Merge,
            cur,
            br#"{"spec":{"template":{"spec":{"containers":[{"name":"app","image":"app:2"}]}}}}"#,
            Fv::Warn,
        )
        .unwrap();
        let v = json(&out);
        assert_eq!(
            v["spec"]["template"]["spec"]["containers"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn field_validation_modes() {
        let cur = br#"{"data":{"a":"1"}}"#;
        let dup = br#"{"data":{"a":"2"},"data":{"a":"3"}}"#;
        let (_, w) = apply::<ConfigMap>(PatchKind::Merge, cur, dup, Fv::Warn).unwrap();
        assert!(!w.is_empty());
        let (_, w) = apply::<ConfigMap>(PatchKind::Merge, cur, dup, Fv::Ignore).unwrap();
        assert!(w.is_empty());
        let e = apply::<ConfigMap>(PatchKind::Merge, cur, dup, Fv::Strict).unwrap_err();
        assert_eq!(e.code(), 422);
    }
}
