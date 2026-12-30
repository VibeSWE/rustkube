//! REST handlers of custom resources (upstream `crdHandler` +
//! `customresource` strategy): CRUD, deletecollection, list (label /
//! field selectors, `limit` / `continue`), watch (WatchList, bookmarks),
//! `dryRun`, JSON / merge patch and server-side apply, `/status`, `/scale`,
//! server-side Tables from `additionalPrinterColumns` and `None`-strategy
//! multi-version conversion. JSON only.
//!
//! Every write (create / update / patch / apply / `/status` / `/scale` /
//! delete / deletecollection) runs the configured admission chain and
//! plugins (mutating before validation, validating after it) with the
//! caller, operation, subresource, old object and `dryRun`. Server-side
//! apply that would create additionally requires `create` permission.
//! Every store write is ONE batch transaction fenced on the CRD's storage
//! key still being at the exact `mod_revision` it was resolved from
//! ([`ApiPipeline::cr_put`]): deletion marking, a storage-version switch or
//! a delete + recreate of the CRD commits a new revision of that key, so a
//! racing write never lands on a stale definition. `/status`, `/scale` and
//! deletion marking splice into the stored object
//! ([`super::object::splice_storage`]).

use std::sync::Arc;

use bytes::Bytes;
use rk_admission::{AdmissionObject, AdmissionOperation, CustomObject};
use rk_api_apiextensions::CustomResourceDefinition;
use rk_api_autoscaling::Scale;
use rk_api_meta::validation::{ErrorList, FieldError, FieldPath};
use rk_api_meta::{DeleteOptions, ObjectMeta, TypeMeta};
use rk_client_api::Identity;
use rk_crd::table::{TableListMeta, TableOpts};
use rk_crd::{CompiledCrd, CompiledVersion};
use rk_meta_soa::LabelSelector;
use rk_store_api::{
    BatchOp, BatchTxnRequest, ExpectRev, KvEntry, KvStore, ListBound, ListPageOpts, Revision,
    StoreError, TxnReturnFlags, WriteOp, check_batch_object_size,
};
use rk_wire::{
    EndpointKind, Negotiated, RequestInfo, ServedFormats, Target, Verb, WireError, WireFormat,
};
use serde_json::{Map, Value};

use super::convert_ctx::with_conversions;
use super::negotiate::{
    encode_cr_partial, encode_cr_partial_list_protobuf, negotiate, negotiate_scale,
};
use super::object::{
    CrRetype, Scope, Splice, check_gvk, convert, cr_gr, decode_body, decode_storage, decode_write,
    encode_storage, field_of, get_path, meta_of, put_status, ratchet_candidate, set_meta, set_path,
    set_rv, spec_view, splice_storage, status_replays, stored_meta, validate,
};
use super::terminating_error;
use super::watch::WatchTarget;
use crate::admission::{Admit, Gvr};
use crate::alloc::{ALLOC_ATTEMPTS, alloc_exhausted};
use crate::auth::{AuthzAttributes, check};
use crate::delete_flow::{Begin, DeleteFlow, Next, Phase, Rounds};
use crate::error::{ApiError, ApiResult};
use crate::patch::{self, PatchKind};
use crate::pipeline::{
    ApiPipeline, CONTINUE_EXPIRED, ClientOptions, DeleteOutcome, FRESH_LIST_RETRIES, ListParams,
    NS_FENCE_ATTEMPTS, NamespaceFence, PatchRetry, REMAINING_COUNT_BUDGET, WriteOpts,
    admitted_delete_grace, apply_gc_finalizers, check_delete_collection_options,
    dedup_owner_references, encode_continue, encode_inconsistent_continue, grow_list_fetch_limit,
    mark_as_deleting, parse_rv, rel_key, rv_string, storage_precondition_failure,
    validate_delete_options, validate_list_params,
};
use crate::quota::{ChargeReq, QuotaCharge};
use crate::rest::{
    Call, RawItem, RawList, RestReply, RestRequest, RestResponse, WatchResponse, check_apply_rv,
    check_create_uid, decode_body as decode_typed, delete_options, encode_msg,
    list_options_invalid, list_params, named_watch_selector, patch_kind, request_dry_run,
    validate_watch, with_warnings,
};
use crate::selector::FieldSelector;
use crate::ssa::{
    ApplyRequest, CrLive, CrTarget, Tracking, check_patch_options, check_write_options, cr_apply,
    cr_track, manager_or_user_agent,
};
use crate::watch::{WatchParams, watch_needs_read_index};
use crate::webhook::dispatch::{CrVersions, Retype};

const NO_RETURN: TxnReturnFlags = TxnReturnFlags {
    return_prev: false,
    return_current: false,
};

/// Re-resolutions of one write after the CRD moved on under it.
const FENCE_RETRIES: usize = 3;

/// How a fenced write ([`ApiPipeline::cr_put`]) reacts to the CRD's
/// `mod_revision` having moved on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fence {
    /// A create: reload the CRD; `405` once it is terminating.
    Create,
    /// Any other client write: reload the CRD and re-encode.
    Write,
    /// The cleanup controller: never reload, report the race (`ObjectConflict`).
    Strict,
}

/// Result of a fenced custom resource write ([`ApiPipeline::cr_put`]).
enum PutOutcome {
    /// Committed at `Put::rev`.
    Committed(Put),
    /// The custom resource's own precondition (`expect`) failed (or the CRD
    /// raced under `Fence::Strict`).
    ObjectConflict,
    /// The object and CRD are both unchanged, but a side op (e.g. a
    /// `ResourceQuota` or namespace quota generation key) raced.
    SideConflict,
    /// A create's namespace moved off its [`NamespaceFence`] (see
    /// [`ApiPipeline::cr_create`]): nothing was written; re-admit.
    NamespaceChanged,
}

/// What one cleanup pass ([`ApiPipeline::delete_all_custom_resources`])
/// left behind.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cleanup {
    /// Instances still held by finalizers.
    pub(crate) remaining: usize,
    /// The CRD or an instance changed after it was read: the pass stopped
    /// at the first fenced write that did not commit.
    pub(crate) raced: bool,
}

/// `415` body of a strategic merge patch on a custom resource (checked
/// before anything is read).
const NO_STRATEGIC_MERGE: &str = "the body of the request was in an unknown format - accepted media types include: application/json-patch+json, application/merge-patch+json, application/apply-patch+yaml";

/// Whether one JSON patch operation writes `metadata.resourceVersion`.
fn json_op_pins_rv(op: &Value) -> bool {
    let carries_rv = |meta: Option<&Value>| {
        meta.and_then(|m| m.get("resourceVersion"))
            .and_then(Value::as_str)
            .is_some_and(|rv| !rv.is_empty())
    };
    let value = op.get("value");
    let (direct, copied) = match op.get("op").and_then(Value::as_str) {
        Some("add" | "replace") => (true, false),
        Some("copy" | "move") => (false, true),
        _ => return false,
    };
    match op.get("path").and_then(Value::as_str) {
        Some("/metadata/resourceVersion") => true,
        Some("/metadata") => copied || direct && carries_rv(value),
        Some("" | "/") => copied || direct && carries_rv(value.and_then(|v| v.get("metadata"))),
        _ => false,
    }
}

/// The request-wide arguments of a custom resource DELETE
/// ([`ApiPipeline::cr_delete`]).
#[derive(Clone, Copy)]
struct CrDel<'a> {
    r: &'a CrRef,
    ns: &'a str,
    name: &'a str,
    /// The internal storage key.
    key: &'a str,
    opts: &'a DeleteOptions,
    w: CrWrite<'a>,
}

/// A custom resource DELETE's storage state machine (a read: the entry).
type CrFlow = DeleteFlow<Value, KvEntry>;

/// The custom resource a request addresses.
#[derive(Clone)]
pub(crate) struct CrRef {
    pub(crate) crd: Arc<CompiledCrd>,
    pub(crate) ver: Arc<CompiledVersion>,
}

impl CrRef {
    fn key(&self, ns: &str, name: &str) -> String {
        let mut k = self.crd.prefix();
        if self.crd.namespaced {
            k.push_str(ns);
            k.push('/');
        }
        k.push_str(name);
        k
    }

    /// The etcd key upstream reports for this object in storage error text
    /// (`customresource/etcd.go` `NewStorage`: prefix `/<group>/<plural>`
    /// under the `/registry` storage root, so
    /// `/registry/<group>/<plural>[/<ns>]/<name>`). RustKube isolates CRs
    /// under [`rk_crd::CR_STORAGE_ROOT`] internally; that layout must not
    /// leak into client-visible messages.
    fn upstream_key(&self, ns: &str, name: &str) -> String {
        let key = self.key(ns, name);
        match key.strip_prefix(rk_crd::CR_STORAGE_ROOT) {
            Some(rest) => format!("/registry/{rest}"),
            None => key,
        }
    }

    /// The never filled output of a dry-run `errDeleteNow`: the
    /// request's GVK and nothing else (the custom resource store's
    /// `NewFunc`, `customresource/etcd.go:44-74`).
    fn empty_object(&self) -> Value {
        serde_json::json!({
            "apiVersion": format!("{}/{}", self.crd.group, self.ver.name),
            "kind": self.crd.names.kind,
        })
    }

    fn collection(&self, ns: &str) -> String {
        let mut k = self.crd.prefix();
        if self.crd.namespaced && !ns.is_empty() {
            k.push_str(ns);
            k.push('/');
        }
        k
    }

    fn gr(&self) -> rk_api_meta::GroupResource<'_> {
        cr_gr(&self.crd)
    }

    fn ssa(&self) -> CrTargetOwned {
        CrTargetOwned {
            api_version: self.crd.api_version(&self.ver.name),
        }
    }

    fn target<'a>(&'a self, o: &'a CrTargetOwned) -> CrTarget<'a> {
        CrTarget {
            reg: &self.ver.ssa,
            api_version: &o.api_version,
            kind: &self.crd.names.kind,
            status: self.ver.status,
        }
    }

    fn deprecation_warning(&self) -> Option<String> {
        if !self.ver.deprecated {
            return None;
        }
        Some(self.ver.deprecation_warning.clone().unwrap_or_else(|| {
            format!(
                "{}/{} {} is deprecated",
                self.crd.group, self.ver.name, self.crd.names.kind
            )
        }))
    }
}

/// Owned strings a [`CrTarget`] borrows.
struct CrTargetOwned {
    api_version: String,
}

/// How a custom resource write runs.
#[derive(Clone, Copy)]
pub(crate) struct CrWrite<'a> {
    pub(crate) dry_run: bool,
    pub(crate) tracking: Tracking<'a>,
    /// The caller, for admission (`None`: the in-process CRD finalization
    /// controller, whose instance deletes are not admitted).
    pub(crate) identity: Option<&'a Identity>,
    /// The client's decoded operation options (`request.options`).
    pub(crate) options: ClientOptions<'a>,
}

impl<'a> CrWrite<'a> {
    const fn opts(&self, identity: &'a Identity) -> WriteOpts<'a> {
        WriteOpts {
            identity,
            dry_run: self.dry_run,
            tracking: Tracking::Off,
            patch: false,
            exact: false,
            options: self.options,
        }
    }

    /// [`WriteOpts::storage_rewrite`] for a custom resource write.
    fn storage_rewrite(&self) -> bool {
        self.identity
            .is_some_and(|id| id.username == crate::pipeline::STORAGE_VERSION_MIGRATOR_USER)
    }
}

/// What a fenced custom resource write stores (`None` at the call site: a
/// delete).
#[derive(Clone, Copy)]
enum Encode<'a> {
    /// The whole object (main resource writes).
    Full(&'a Value),
    /// Only `part` of `obj` spliced into the stored bytes `raw`.
    Splice {
        raw: &'a [u8],
        obj: &'a Value,
        part: Splice,
    },
    /// [`Self::Splice`] already encoded against the CRD the write was
    /// resolved with: `bytes`, the candidate compared with the stored
    /// bytes, is exactly what the first attempt commits (one encoding, so
    /// one storage conversion, as upstream's single encoded value,
    /// `etcd3/store.go:555-562,588,606`); a retry against a changed CRD
    /// splices again.
    Encoded {
        bytes: &'a [u8],
        raw: &'a [u8],
        obj: &'a Value,
        part: Splice,
    },
}

impl Encode<'_> {
    fn bytes(self, crd: &CompiledCrd, ver: &CompiledVersion) -> ApiResult<Vec<u8>> {
        match self {
            Self::Full(o) => encode_storage(o, crd),
            Self::Splice { raw, obj, part } | Self::Encoded { raw, obj, part, .. } => {
                splice_storage(raw, obj, part, crd, (ver, ver))
            }
        }
    }
}

/// A write retried against the live CRD ([`ApiPipeline::cr_put`]): the
/// re-pruned, re-defaulted and re-validated object at the request version,
/// and — for a subresource splice — the exact storage bytes of the full
/// candidate that was validated (committed verbatim).
struct Redone {
    obj: Value,
    bytes: Option<Vec<u8>>,
}

impl Redone {
    /// The storage bytes this retry commits.
    fn bytes(&self, crd: &CompiledCrd) -> ApiResult<Vec<u8>> {
        match &self.bytes {
            Some(b) => Ok(b.clone()),
            None => encode_storage(&self.obj, crd),
        }
    }
}

/// A namespaced custom-resource count charge that [`ApiPipeline::cr_put`]
/// evaluates on every attempt **after** the storage encoding (and any
/// conversion webhook call it makes) and right before the commit, so the
/// pipeline-wide quota lock is never held across conversion-webhook
/// network I/O (a slow webhook cannot stall quota-bearing writes in other
/// namespaces, and a webhook writing back into this API server cannot
/// deadlock on it).
#[derive(Clone, Copy, Debug)]
struct CrQuota<'a> {
    req: ChargeReq<'a>,
    /// `true` for a create, `false` for a removal.
    created: bool,
}

/// A committed fenced write ([`ApiPipeline::cr_put`]).
pub(crate) struct Put {
    /// The commit revision.
    pub(crate) rev: Revision,
    /// The object as re-pruned / re-defaulted and re-validated against the
    /// live CRD when the write was retried after the CRD moved on (`None`:
    /// committed as submitted).
    pub(crate) obj: Option<Value>,
}

/// The object of a write retried against the live CRD `crd`: pruned and
/// defaulted by the live schema of its request version `ver`, then
/// validated again (metadata, structural schema with ratcheting and CEL
/// with `oldSelf` against `old`, the stored bytes it replaces at `expect`).
fn revalidate(
    crd: &CompiledCrd,
    ver: &CompiledVersion,
    obj: &Value,
    old: Option<&[u8]>,
    expect: ExpectRev,
) -> ApiResult<Value> {
    let old = match old {
        Some(raw) => {
            let rv = match expect {
                ExpectRev::Exact(rev) => rv_string(rev),
                ExpectRev::Any | ExpectRev::Absent => String::new(),
            };
            let o = decode_storage(raw, crd, ver, &rv)?;
            let m = stored_meta(&o)?;
            Some((o, m))
        }
        None => None,
    };
    let fresh = convert(obj.clone(), crd, ver)?;
    let fresh = ratchet_candidate(fresh, ver, old.as_ref().map(|(o, _)| o))?;
    let meta = stored_meta(&fresh)?;
    validate(
        crd,
        ver,
        &fresh,
        &meta,
        old.as_ref().map(|(o, m)| (o, m)),
        Scope::Object,
    )?;
    Ok(fresh)
}

/// The full candidate of a subresource write (`/status`, `/scale`) retried
/// against the live CRD `crd`: `part` of the request-version `obj` is
/// spliced into the stored bytes `raw` it replaces ([`splice_storage`],
/// prepared at `r.ver`, written through the live request version `ver`),
/// and the **whole** resulting object — every stored field the live
/// version declares, including ones the version the request was prepared
/// with hid — is pruned, defaulted and validated (structural schema with
/// ratcheting, CEL with `oldSelf` against `raw`) before exactly those bytes
/// are committed.
///
/// The subresource must still exist on the live request version (`404`
/// otherwise, as for a fresh request). A `/status` write overwrites only
/// the members both the prepared and the live version declare, and is
/// `409` when it changed a member the live version no longer declares
/// ([`status_replays`]). A `/scale` write is `409` unless the request
/// version's `specReplicasPath`, the storage destination it is written to
/// and the replica count read back through the live `/scale` projection
/// are all unchanged: never a silent ack at a path nobody reads.
fn revalidate_splice(
    r: &CrRef,
    name: &str,
    crd: &CompiledCrd,
    ver: &CompiledVersion,
    (raw, obj, part): (&[u8], &Value, Splice),
    expect: ExpectRev,
) -> ApiResult<Redone> {
    match part {
        Splice::Status if !ver.status => return Err(ApiError::route_not_found()),
        Splice::Status if !status_replays(raw, obj, crd, &r.ver, ver)? => {
            return Err(ApiError::conflict_modified(r.gr(), name));
        }
        Splice::Scale if ver.scale.is_none() => return Err(ApiError::route_not_found()),
        Splice::Scale if !scale_destination_kept(r, crd, ver) => {
            return Err(ApiError::conflict_modified(r.gr(), name));
        }
        _ => {}
    }
    let rv = match expect {
        ExpectRev::Exact(rev) => rv_string(rev),
        ExpectRev::Any | ExpectRev::Absent => String::new(),
    };
    let old = decode_storage(raw, crd, ver, &rv)?;
    // Prune the submitted status before the splice. The merged storage
    // object includes fields hidden from this request, which must survive.
    let pruned;
    let obj = if part == Splice::Status && ver.schema.has_stored_relaxation() {
        super::convert_ctx::settled()?;
        pruned = ratchet_candidate(obj.clone(), ver, Some(&old))?;
        &pruned
    } else {
        obj
    };
    let bytes = splice_storage(raw, obj, part, crd, (&r.ver, ver))?;
    let candidate = decode_storage(&bytes, crd, ver, &rv)?;
    if part == Splice::Scale {
        let requested = r
            .ver
            .scale
            .as_ref()
            .and_then(|p| get_path(obj, &p.spec_replicas_path));
        let read_back = ver
            .scale
            .as_ref()
            .and_then(|p| get_path(&candidate, &p.spec_replicas_path));
        if requested.is_none() || requested != read_back {
            return Err(ApiError::conflict_modified(r.gr(), name));
        }
    }
    let (meta, ometa) = (stored_meta(&candidate)?, stored_meta(&old)?);
    let scope = if part == Splice::Status {
        Scope::Status
    } else {
        Scope::Object
    };
    validate(crd, ver, &candidate, &meta, Some((&old, &ometa)), scope)?;
    Ok(Redone {
        obj: candidate,
        bytes: Some(bytes),
    })
}

/// Whether a retried `/scale` write still lands where it was aimed: the
/// live request version `ver` reads replicas at the same
/// `specReplicasPath` as the prepared `r.ver`, and the live storage version
/// stores them at the same destination as the CRD the request resolved.
fn scale_destination_kept(r: &CrRef, crd: &CompiledCrd, ver: &CompiledVersion) -> bool {
    fn path(v: &CompiledVersion) -> Option<&str> {
        v.scale.as_ref().map(|s| s.spec_replicas_path.as_str())
    }
    // `splice_storage`: the storage version's path, else the request's.
    fn dest<'a>(c: &'a CompiledCrd, v: &'a CompiledVersion) -> Option<&'a str> {
        c.storage().and_then(|s| path(s)).or_else(|| path(v))
    }
    path(ver).is_some() && path(ver) == path(&r.ver) && dest(crd, ver) == dest(&r.crd, &r.ver)
}

/// The dynamic-admission view of a custom resource request: every served
/// version of the CRD is a candidate for `matchPolicy: Equivalent`.
fn cr_hook_request<S: KvStore>(
    p: &ApiPipeline<S>,
    r: &CrRef,
    a: &Admit<'_>,
    w: &WriteOpts<'_>,
) -> rk_admission::policy::RequestAttrs {
    let mut req = p.hook_request(gvr(r), &r.crd.names.kind, a, w);
    req.served_versions = CrVersions { crd: &r.crd }.served();
    req
}

/// `(group, version, resource)` of `r` for the admission attributes.
fn gvr(r: &CrRef) -> Gvr<'_> {
    (&r.crd.group, &r.ver.name, &r.crd.names.plural)
}

/// The admission view of a custom resource (`metadata` typed, the rest as
/// JSON).
fn custom_admission(r: &CrRef, obj: &Value, meta: &ObjectMeta) -> ApiResult<AdmissionObject> {
    let mut content = obj.as_object().cloned().unwrap_or_default();
    content.remove("apiVersion");
    content.remove("kind");
    content.remove("metadata");
    let content_json = serde_json::to_string(&Value::Object(content))
        .map_err(|e| ApiError::internal(format!("failed to encode object: {e}")))?;
    Ok(AdmissionObject::custom(CustomObject {
        api_version: r.crd.api_version(&r.ver.name),
        kind: r.crd.names.kind.clone(),
        metadata: meta.clone(),
        content_json,
    }))
}

/// The complete JSON object (`apiVersion`, `kind`, `metadata`) handed to
/// admission webhooks and policies.
fn full_object(r: &CrRef, obj: &Value, meta: &ObjectMeta) -> ApiResult<Value> {
    let mut full = obj.clone();
    if let Some(o) = full.as_object_mut() {
        o.insert(
            "apiVersion".to_owned(),
            Value::from(r.crd.api_version(&r.ver.name)),
        );
        o.insert("kind".to_owned(), Value::from(r.crd.names.kind.clone()));
    }
    set_meta(&mut full, meta)?;
    Ok(full)
}

/// The object a mutating admission plugin produced, pruned and defaulted
/// again by the request version's structural schema.
#[cold]
#[inline(never)]
fn from_custom_admission(r: &CrRef, ao: &AdmissionObject) -> ApiResult<(Value, ObjectMeta)> {
    let Some(c) = ao.as_custom() else {
        return Err(ApiError::internal(
            "mutating admission replaced the custom resource with another kind of object",
        ));
    };
    let content: Value = serde_json::from_str(&c.content_json).map_err(|e| {
        ApiError::internal(format!("mutating admission produced invalid JSON: {e}"))
    })?;
    let Value::Object(mut m) = content else {
        return Err(ApiError::internal(
            "mutating admission produced a non-object custom resource",
        ));
    };
    m.insert(
        "apiVersion".to_owned(),
        Value::from(r.crd.api_version(&r.ver.name)),
    );
    m.insert("kind".to_owned(), Value::from(r.crd.names.kind.clone()));
    let mut obj = Value::Object(m);
    set_meta(&mut obj, &c.metadata)?;
    let mut obj = convert(obj, &r.crd, &r.ver)?;
    set_meta(&mut obj, &c.metadata)?;
    Ok((obj, c.metadata.clone()))
}

/// Whether a JSON / merge patch payload itself sets
/// `metadata.resourceVersion` (upstream: only then is the write pinned to
/// it; otherwise a lost race re-applies the patch to the fresh object).
fn patch_pinned_rv(kind: PatchKind, body: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    match kind {
        PatchKind::Merge => v
            .get("metadata")
            .and_then(|m| m.get("resourceVersion"))
            .and_then(Value::as_str)
            .is_some_and(|rv| !rv.is_empty()),
        // Any write op reaching `metadata.resourceVersion`: the field
        // itself, `/metadata` with a value carrying one, or the whole
        // document with a `metadata.resourceVersion` (a `copy` / `move`
        // onto those targets has an unknown value: pinned).
        PatchKind::Json => v
            .as_array()
            .is_some_and(|ops| ops.iter().any(json_op_pins_rv)),
        PatchKind::Strategic => false,
    }
}

/// Label, field and shard selectors over unstructured objects.
#[derive(Default)]
pub(crate) struct CrSelectors {
    labels: Option<LabelSelector>,
    fields: FieldSelector,
    shard: Option<rk_cel::ShardSelector>,
}

impl CrSelectors {
    pub(crate) fn parse(ver: &CompiledVersion, label: &str, field: &str) -> ApiResult<Self> {
        let labels = crate::selector::parse_label_selector(label)?;
        let fields = FieldSelector::parse(field)?;
        for t in &fields.terms {
            let ok = matches!(t.field.as_str(), "metadata.name" | "metadata.namespace")
                || ver.selectable_fields.contains(&t.field);
            if !ok {
                return Err(ApiError::bad_request(format!(
                    "field label not supported: {}",
                    t.field
                )));
            }
        }
        Ok(Self {
            labels,
            fields,
            shard: None,
        })
    }

    /// The selectors of a WATCH.
    pub(crate) fn of_watch(ver: &CompiledVersion, p: &WatchParams) -> ApiResult<Self> {
        Self::parse(ver, &p.label_selector, &p.field_selector)?.with_shard(&p.shard_selector)
    }

    /// Adds the raw `shardSelector` query value (`""` = none).
    pub(crate) fn with_shard(mut self, raw: &str) -> ApiResult<Self> {
        self.shard = crate::sharding::parse(raw)?;
        Ok(self)
    }

    pub(crate) fn is_everything(&self) -> bool {
        self.labels.is_none() && self.fields.is_empty() && self.shard.is_none()
    }

    /// Evaluates ONLY the immutable storage-identity subset (`metadata.name`,
    /// `metadata.namespace` and the shard's `metadata.uid`), which conversion
    /// webhooks may never change (`rk-crd/src/conversion.rs:353`). Safe to run
    /// BEFORE webhook dispatch so name-, namespace- or shard-restricted LIST /
    /// DeleteCollection requests never convert unrelated objects.
    pub(crate) fn matches_immutable_identity(&self, ver: &CompiledVersion, obj: &Value) -> bool {
        self.fields.terms.iter().all(|t| {
            if !matches!(t.field.as_str(), "metadata.name" | "metadata.namespace") {
                return true;
            }
            let v = field_of(ver, obj, &t.field);
            (v.as_deref() == Some(t.value.as_str())) != t.negate
        }) && crate::sharding::matches_value(self.shard.as_ref(), obj)
    }

    fn exact_field(&self, field: &str) -> Option<&str> {
        let mut target: Option<&str> = None;
        for t in &self.fields.terms {
            if t.field != field {
                continue;
            }
            if !t.negate {
                if t.value.is_empty() || t.value.contains('/') {
                    return None;
                }
                match target {
                    Some(prev) if prev != t.value => return None,
                    _ => target = Some(t.value.as_str()),
                }
            }
        }
        let val = target?;
        let contradicted = self
            .fields
            .terms
            .iter()
            .any(|t| t.field == field && t.negate && t.value == val);
        (!contradicted).then_some(val)
    }

    pub(crate) fn exact_name(&self) -> Option<&str> {
        self.exact_field("metadata.name")
    }

    pub(crate) fn exact_namespace(&self) -> Option<&str> {
        self.exact_field("metadata.namespace")
    }

    pub(crate) fn matches(&self, ver: &CompiledVersion, obj: &Value) -> bool {
        let labels = obj.get("metadata").and_then(|m| m.get("labels"));
        let label_ok = self.labels.as_ref().is_none_or(|l| {
            l.matches_with(|k: &str| labels.and_then(|m| m.get(k)).and_then(Value::as_str))
        });
        label_ok
            && self.fields.terms.iter().all(|t| {
                let v = field_of(ver, obj, &t.field);
                (v.as_deref() == Some(t.value.as_str())) != t.negate
            })
            && crate::sharding::matches_value(self.shard.as_ref(), obj)
    }
}

/// Maximum candidates decoded and converted in a single `cr_list` batch.
/// Matches `convert_ctx::MAX_BATCH_OBJECTS` so cross-version webhook lists
/// send full bounded `ConversionReview`s while keeping peak decoded memory
/// bounded even for unpaginated or sparse filtered scans.
const CR_LIST_CONVERT_BATCH_MAX: usize = 64;

/// Decodes and converts a bounded batch of stored CR entries to `r.ver` in
/// key order (`apiextensions-apiserver/pkg/apiserver/customresource_handler.go:874`,
/// `conversion/webhook_converter.go:433`, `storage/etcd3/store.go:1039`).
///
/// Cross-version entries needing webhook conversion are converted together in
/// ONE `with_conversions` pass (preserving one bounded `ConversionReview` per
/// page and avoiding one sequential webhook call per candidate), while
/// same-version / `strategy: None` entries convert synchronously without
/// cloning. Callers evaluate label and field selectors AFTER conversion so
/// webhook-returned labels and version-specific fields are honored identically
/// for `LIST` and `DeleteCollection`.
async fn convert_cr_list_batch(
    batch: Vec<(usize, Bytes, Revision, Value)>,
    r: &CrRef,
    desired_api_version: &str,
) -> ApiResult<Vec<(usize, Bytes, Value)>> {
    let needs_webhook = r.crd.conversion.is_some()
        && batch.iter().any(|(_, _, _, stored)| {
            stored.get("apiVersion").and_then(Value::as_str) != Some(desired_api_version)
        });
    if needs_webhook {
        let converted = with_conversions(|| {
            batch
                .iter()
                .map(|(_, _, mod_rev, stored)| {
                    let mut obj = convert(stored.clone(), &r.crd, &r.ver)?;
                    set_rv(&mut obj, &rv_string(*mod_rev));
                    Ok(obj)
                })
                .collect::<ApiResult<Vec<_>>>()
        })
        .await?;
        Ok(batch
            .into_iter()
            .zip(converted)
            .map(|((i, key, _, _), obj)| (i, key, obj))
            .collect())
    } else {
        batch
            .into_iter()
            .map(|(i, key, mod_rev, stored)| {
                let mut obj = convert(stored, &r.crd, &r.ver)?;
                set_rv(&mut obj, &rv_string(mod_rev));
                Ok((i, key, obj))
            })
            .collect()
    }
}

/// Decodes, converts (in batches bounded by the remaining page slots), and
/// filters a storage page of CR entries in key order
/// (`customresource_handler.go:874`, `webhook_converter.go:433`,
/// `etcd3/store.go:1039,1065-1079`).
///
/// Stopping once `items.len() >= limit` drops the remaining fetched raw rows
/// undecoded and unconverted.
#[allow(clippy::too_many_arguments)]
async fn collect_cr_list_page(
    page: rk_store_api::ListPage,
    prefix: &str,
    r: &CrRef,
    sel: &CrSelectors,
    desired_api_version: &str,
    limit: usize,
    items: &mut Vec<Value>,
    cont: &mut Option<String>,
    remaining: &mut Option<u64>,
) -> ApiResult<(Option<Bytes>, Option<Bytes>)> {
    let rk_store_api::ListPage {
        entries,
        continue_after,
        remaining_item_count,
        ..
    } = page;
    let n = entries.len();
    let mut last_key: Option<Bytes> = None;
    if r.crd.conversion.is_none() {
        for (i, e) in entries.into_iter().enumerate() {
            let key = e.key;
            let mod_rev = e.mod_rev;
            let stored: Value = serde_json::from_slice(&e.value).map_err(|err| {
                ApiError::internal(format!("failed to decode stored object: {err}"))
            })?;
            drop(e.value);
            let mut obj = convert(stored, &r.crd, &r.ver)?;
            set_rv(&mut obj, &rv_string(mod_rev));
            let hit_limit = if sel.matches(&r.ver, &obj) {
                items.push(obj);
                if limit > 0 && items.len() >= limit {
                    if i + 1 < n || continue_after.is_some() {
                        *cont = Some(rel_key(&key, prefix));
                        *remaining = remaining_item_count
                            .map(|rem| rem.saturating_add(n.saturating_sub(i + 1) as u64));
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            };
            last_key = Some(key);
            if hit_limit {
                break;
            }
        }
        return Ok((continue_after, last_key));
    }

    let mut iter = entries.into_iter().enumerate().peekable();
    'batches: while iter.peek().is_some() {
        let batch_cap = if limit == 0 {
            CR_LIST_CONVERT_BATCH_MAX
        } else {
            let remaining_slots = limit.saturating_sub(items.len());
            if remaining_slots == 0 {
                break;
            }
            remaining_slots.min(CR_LIST_CONVERT_BATCH_MAX)
        };
        let mut batch = Vec::with_capacity(batch_cap.min(n));
        while batch.len() < batch_cap {
            let Some((i, e)) = iter.next() else {
                break;
            };
            let stored: Value = serde_json::from_slice(&e.value).map_err(|err| {
                ApiError::internal(format!("failed to decode stored object: {err}"))
            })?;
            drop(e.value);
            if !sel.matches_immutable_identity(&r.ver, &stored) {
                last_key = Some(e.key);
                continue;
            }
            batch.push((i, e.key, e.mod_rev, stored));
        }
        if batch.is_empty() {
            break;
        }
        for (i, key, obj) in convert_cr_list_batch(batch, r, desired_api_version).await? {
            last_key = Some(key.clone());
            if sel.matches(&r.ver, &obj) {
                items.push(obj);
                if limit > 0 && items.len() >= limit {
                    if i + 1 < n || continue_after.is_some() {
                        *cont = Some(rel_key(&key, prefix));
                        *remaining = remaining_item_count
                            .map(|rem| rem.saturating_add(n.saturating_sub(i + 1) as u64));
                    }
                    break 'batches;
                }
            }
        }
    }
    Ok((continue_after, last_key))
}

/// Formats a custom resource itself is served (and decoded) in.
pub(super) const CR_SERVED: ServedFormats = ServedFormats::JSON_ONLY.with(WireFormat::Yaml);

pub(super) fn encode_cr_value(v: &Value, format: WireFormat, pretty: bool) -> ApiResult<Vec<u8>> {
    if format == WireFormat::Yaml {
        let j = json(v, false)?;
        let mut out = Vec::new();
        crate::yaml_wire::json_to_yaml(&j, &mut out)?;
        return Ok(out);
    }
    json(v, pretty)
}

fn decode_cr_request_body(
    ver: &CompiledVersion,
    req: &RestRequest<'_>,
    fv: rk_wire::FieldValidation,
    old: Option<&Value>,
) -> ApiResult<(Value, Vec<String>)> {
    if req.body.is_empty() {
        return Err(ApiError::bad_request("the request body must not be empty"));
    }
    let format =
        rk_wire::negotiate_input(req.content_type, CR_SERVED).map_err(|e| ApiError::wire(&e))?;
    let mut warnings = Vec::new();
    let yaml_json = if format == WireFormat::Yaml {
        Some(crate::yaml_wire::yaml_to_json(req.body, fv, &mut warnings)?)
    } else {
        None
    };
    let raw = yaml_json.as_deref().unwrap_or(req.body);
    let (obj, mut w2) = match old {
        Some(old) => decode_write(ver, raw, fv, Some(old))?,
        None => decode_body(ver, raw, fv)?,
    };
    warnings.append(&mut w2);
    Ok((obj, warnings))
}

/// `v` as response (or patch-base) bytes, floats spelled as Go's
/// `encoding/json` writes them (F-347, [`rk_crd::gojson`]).
fn json(v: &Value, pretty: bool) -> ApiResult<Vec<u8>> {
    let r = if pretty {
        rk_crd::gojson::to_vec_pretty(v)
    } else {
        rk_crd::gojson::to_vec(v)
    };
    r.map_err(|e| ApiError::internal(format!("failed to encode object: {e}")))
}

fn rv_of(obj: &Value) -> String {
    obj.get("metadata")
        .and_then(|m| m.get("resourceVersion"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

/// `meta.k8s.io` `PartialObjectMetadata` of `obj` (metadata only).
pub(crate) fn partial(obj: &Value, meta_api_version: &str) -> Value {
    let mut m = Map::new();
    m.insert("kind".into(), Value::from("PartialObjectMetadata"));
    m.insert("apiVersion".into(), Value::from(meta_api_version));
    m.insert(
        "metadata".into(),
        obj.get("metadata")
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new())),
    );
    Value::Object(m)
}

fn list_meta_json(meta: &TableListMeta) -> Value {
    let mut lm = Map::new();
    lm.insert(
        "resourceVersion".into(),
        Value::from(meta.resource_version.clone()),
    );
    if !meta.continue_.is_empty() {
        lm.insert("continue".into(), Value::from(meta.continue_.clone()));
    }
    if let Some(n) = meta.remaining_item_count {
        lm.insert("remainingItemCount".into(), Value::from(n));
    }
    if let Some(info) = &meta.shard_info {
        lm.insert(
            "shardInfo".into(),
            serde_json::json!({ "selector": info.selector }),
        );
    }
    Value::Object(lm)
}

/// `rest.EnsureObjectNamespaceMatchesRequestNamespace`.
fn ensure_ns(crd: &CompiledCrd, ns: &str, meta: &mut ObjectMeta) -> ApiResult<()> {
    if !crd.namespaced {
        meta.namespace.clear();
        return Ok(());
    }
    if meta.namespace.is_empty() {
        ns.clone_into(&mut meta.namespace);
    } else if meta.namespace != ns {
        return Err(ApiError::bad_request(
            "the namespace of the provided object does not match the namespace sent on the request",
        ));
    }
    Ok(())
}

/// `storage.Preconditions.Check`.
fn check_preconditions(c: &CrRef, meta: &ObjectMeta, opts: &DeleteOptions) -> ApiResult<()> {
    let Some(p) = opts.preconditions.as_deref() else {
        return Ok(());
    };
    if let Some(uid) = p.uid.as_deref().filter(|u| *u != meta.uid) {
        return Err(ApiError::delete_precondition_uid(
            &c.crd.group,
            &c.crd.names.kind,
            &meta.name,
            uid,
            &meta.uid,
        ));
    }
    if let Some(rv) = p
        .resource_version
        .as_deref()
        .filter(|r| *r != meta.resource_version)
    {
        return Err(ApiError::precondition_rv(
            &c.crd.group,
            &c.crd.names.kind,
            &meta.name,
            rv,
            &meta.resource_version,
        ));
    }
    Ok(())
}

/// `storage.Preconditions.Check` of `uid` then `rv` on the current object:
/// a storage `409` (`storage/interfaces.go:155-170`) naming the key upstream
/// reports ([`CrRef::upstream_key`]).
fn storage_preconditions(
    r: &CrRef,
    ns: &str,
    name: &str,
    uid: Option<&str>,
    rv: Option<&str>,
    meta: &ObjectMeta,
) -> ApiResult<()> {
    match storage_precondition_failure(uid, rv, meta) {
        None => Ok(()),
        Some(failed) => Err(ApiError::storage_invalid_obj_conflict(
            r.gr(),
            name,
            &r.upstream_key(ns, name),
            &failed,
        )),
    }
}

/// Split a CRD `specReplicasPath` (e.g. `.spec.replicas`) into field segments.
fn scale_path_segments(spec_replicas_path: &str) -> Vec<&str> {
    spec_replicas_path
        .trim_start_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .collect()
}

/// Per-version `(apiVersion, Option<specReplicasPath segments>)` map across
/// every declared CRD version (`Some(path)` when `subresources.scale` is
/// enabled, `None` when disabled; retired/undeclared versions are absent so
/// `scalehandler.go:112-125` drops retired entries and preserves declared
/// non-scale entries), per `apiextensions-apiserver/pkg/apiserver/customresource_handler.go:708-725`.
fn cr_scale_version_paths(r: &CrRef) -> Vec<(String, Option<Vec<&str>>)> {
    r.crd
        .versions
        .iter()
        .map(|v| {
            (
                r.crd.api_version(&v.name),
                v.scale
                    .as_ref()
                    .map(|scale| scale_path_segments(&scale.spec_replicas_path)),
            )
        })
        .collect()
}

/// The `Scale` of a custom resource (`scaleFromCustomResource`); `strict`
/// (GET) fails when the `specReplicasPath` field does not exist, a write
/// reads it as `0`.
fn scale_of(c: &CrRef, obj: &Value, strict: bool) -> ApiResult<Scale> {
    let mut s = Scale {
        type_meta: TypeMeta::new("autoscaling/v1", "Scale"),
        ..Scale::default()
    };
    if let Ok(meta) = stored_meta(obj) {
        s.metadata.name = meta.name;
        s.metadata.namespace = meta.namespace;
        s.metadata.uid = meta.uid;
        s.metadata.resource_version = meta.resource_version;
        s.metadata.creation_timestamp = meta.creation_timestamp;
    }
    if let Some(p) = c.ver.scale.as_ref() {
        if strict && get_path(obj, &p.spec_replicas_path).is_none() {
            return Err(missing_replicas(&p.spec_replicas_path));
        }
        let int = |path: &str| {
            get_path(obj, path)
                .and_then(Value::as_i64)
                .and_then(|v| i32::try_from(v).ok())
                .unwrap_or(0)
        };
        s.spec.replicas = int(&p.spec_replicas_path);
        s.status.replicas = int(&p.status_replicas_path);
        if let Some(ls) = p.label_selector_path.as_deref() {
            get_path(obj, ls)
                .and_then(Value::as_str)
                .unwrap_or("")
                .clone_into(&mut s.status.selector);
        }
    }
    Ok(s)
}

#[cold]
#[inline(never)]
fn missing_replicas(path: &str) -> ApiError {
    ApiError::internal(format!("the spec replicas field \"{path}\" does not exist"))
}

fn validate_scale(c: &CrRef, s: &Scale) -> ApiResult<()> {
    if s.spec.replicas >= 0 {
        return Ok(());
    }
    let mut errs = ErrorList::new();
    errs.push(FieldError::invalid(
        &FieldPath::new("spec").child("replicas"),
        i64::from(s.spec.replicas),
        "must be greater than or equal to 0",
    ));
    let _ = c;
    Err(ApiError::invalid(
        "autoscaling",
        "Scale",
        &s.metadata.name,
        &errs,
    ))
}

#[allow(clippy::too_many_arguments)]
fn cr_merge_update_fields(
    r: &CrRef,
    sub: &str,
    new: Value,
    nmeta: ObjectMeta,
    old: &Value,
    ometa: &ObjectMeta,
    tracking: Tracking<'_>,
    now: rk_api_meta::Time,
) -> ApiResult<(Value, ObjectMeta)> {
    let (mut obj, mut meta) = if sub == "status" {
        let mut o = old.clone();
        put_status(&mut o, new.get("status").cloned());
        let mut m = ometa.clone();
        m.managed_fields.clone_from(&nmeta.managed_fields);
        m.resource_version.clone_from(&nmeta.resource_version);
        (o, m)
    } else {
        let mut o = new;
        if r.ver.status {
            put_status(&mut o, old.get("status").cloned());
        }
        let mut m = nmeta;
        m.generation = ometa.generation;
        if spec_view(&o, r.ver.status) != spec_view(old, r.ver.status) {
            m.generation = ometa.generation.saturating_add(1);
        }
        (o, m)
    };
    // `fillObjectMetaSystemFields` / `BeforeUpdate` identity.
    if meta.uid.is_empty() {
        meta.uid.clone_from(&ometa.uid);
    }
    meta.creation_timestamp = ometa.creation_timestamp;
    meta.deletion_timestamp = ometa.deletion_timestamp;
    if meta.deletion_grace_period_seconds.is_none() {
        meta.deletion_grace_period_seconds = ometa.deletion_grace_period_seconds;
    }
    meta.self_link.clear();
    match tracking {
        Tracking::Off => meta.managed_fields.clone_from(&ometa.managed_fields),
        Tracking::Applied => {}
        Tracking::Update(manager) => {
            set_meta(&mut obj, &meta)?;
            let o = r.ssa();
            let live = CrLive {
                obj: old,
                managed: &ometa.managed_fields,
                uid: &ometa.uid,
            };
            match cr_track(
                &r.target(&o),
                Some(&live),
                &obj,
                &meta.managed_fields,
                manager,
                sub,
                now,
            ) {
                Some(m) => meta.managed_fields = m,
                None if meta.managed_fields.is_empty() => {
                    meta.managed_fields.clone_from(&ometa.managed_fields);
                }
                None => {}
            }
        }
    }
    Ok((obj, meta))
}

impl<S: KvStore> ApiPipeline<S>
where
    S::Watch: 'static,
{
    /// Serves one custom resource request (`crdHandler.ServeHTTP`).
    pub(crate) async fn cr_resource(
        &self,
        info: &RequestInfo<'_>,
        query_err: Option<WireError>,
        req: &RestRequest<'_>,
        c: CrRef,
        pre_authorized: bool,
        confirmed_read_index: Option<Revision>,
    ) -> ApiResult<RestReply> {
        let sub_ok = match info.subresource {
            "" => true,
            "status" => c.ver.status,
            "scale" => c.ver.scale.is_some(),
            _ => false,
        };
        // Upstream `staging/src/k8s.io/apiextensions-apiserver/pkg/apiserver/customresource_handler.go:226,278`:
        // for namespaced CRDs, only `list` and `watch` (`possiblyAcrossAllNamespacesVerbs`)
        // are allowed without a namespace segment; every other verb (including
        // `deletecollection` and `patch`) delegates to a `404`.
        let across_all_namespaces = matches!(info.verb, Verb::List | Verb::Watch);
        let scope_ok = if c.crd.namespaced {
            across_all_namespaces || !info.namespace.is_empty()
        } else {
            info.namespace.is_empty()
        };
        if !scope_ok {
            return Err(ApiError::page_not_found());
        }
        if !sub_ok || !info.rest.is_empty() {
            return Err(ApiError::route_not_found());
        }
        let verb = info.verb;
        let ns = if c.crd.namespaced { info.namespace } else { "" };
        if !pre_authorized {
            let no_frag = req.target.split_once('#').map_or(req.target, |(t, _)| t);
            let (field_selector, label_selector) = crate::auth::extract_request_selectors(
                info.path,
                verb.as_str(),
                no_frag.split_once('?').map(|(_, q)| q),
            );
            check(
                &*self.authz,
                &AuthzAttributes {
                    identity: req.identity,
                    verb: verb.as_str(),
                    resource_request: true,
                    api_group: &c.crd.group,
                    api_version: info.api_version,
                    resource: &c.crd.names.plural,
                    subresource: info.subresource,
                    namespace: ns,
                    name: &info.name,
                    path: info.path,
                    field_selector: &field_selector,
                    label_selector: &label_selector,
                },
            )?;
        }
        let verb_sub_ok = matches!(
            (verb, info.subresource),
            (
                Verb::Get | Verb::Update | Verb::Patch,
                "" | "status" | "scale"
            ) | (
                Verb::List | Verb::Watch | Verb::Create | Verb::Delete | Verb::DeleteCollection,
                ""
            )
        );
        let not_allowed = !verb_sub_ok
            || match verb {
                Verb::Create => info.subresource.is_empty() && !info.name.is_empty(),
                Verb::Update => info.name.is_empty(),
                _ => false,
            };
        if not_allowed {
            return Err(ApiError::method_not_allowed());
        }
        // Upstream `endpoints/handlers/patch.go:86-96`: reject unsupported patch
        // media types (`415`, including strategic-merge on CRDs) and missing
        // object names (`400`) before converting query parameters (`PatchOptions`).
        if verb == Verb::Patch {
            let kind = patch_kind(req.content_type)?;
            if kind == Some(PatchKind::Strategic) {
                return Err(ApiError::unsupported_patch(NO_STRATEGIC_MERGE));
            }
            if info.name.is_empty() {
                return Err(ApiError::bad_request("name must be provided"));
            }
        }
        if let Some(e) = query_err {
            return Err(ApiError::wire(&e));
        }
        if !info.name.is_empty() && !matches!(verb, Verb::List | Verb::Watch) {
            if let Some(err) = ApiError::invalid_name_param(&info.name) {
                return Err(err);
            }
        }
        if c.crd.namespaced
            && !ns.is_empty()
            && (ApiError::has_dot_segment(ns) || ApiError::has_dot_segment(&info.name))
        {
            ApiError::validate_storage_key(&c.key(ns, &info.name))?;
        }
        let call = Call {
            info,
            req,
            ns,
            verb,
            manager: manager_or_user_agent(info.query.field_manager, req.user_agent),
            confirmed_read_index,
            stream_body: false,
        };
        let out = Box::pin(self.cr_dispatch(&call, &c)).await;
        let mutating = matches!(
            verb,
            Verb::Create | Verb::Update | Verb::Patch | Verb::Delete | Verb::DeleteCollection
        );
        // A dry run (query or DELETE body) changed nothing finalization
        // could be waiting on.
        if mutating && c.crd.terminating && out.is_ok() && !request_dry_run(info, req) {
            // Finalization waits on these objects: re-check now.
            self.request_crd_reconcile();
            let _ignored = Box::pin(self.crd_refresh(false)).await;
        }
        match c.deprecation_warning() {
            Some(w) => with_warnings(out, vec![w]),
            None => out,
        }
    }

    async fn cr_dispatch(&self, c: &Call<'_, '_>, r: &CrRef) -> ApiResult<RestReply> {
        let ns = c.ns;
        match (c.verb, c.info.subresource) {
            (Verb::Get, "" | "status") => {
                let n = negotiate(c.req.accept, EndpointKind::Get)?;
                Self::validate_table_opts(c, n)?;
                self.read_barrier_with_confirmed(c.q().resource_version, c.confirmed_read_index)
                    .await?;
                let (_, obj) = self.cr_fetch(r, ns, c.name()).await?;
                self.cr_object_reply(c, r, n, 200, &obj, Vec::new())
            }
            (Verb::Get, "scale") => {
                let n = negotiate_scale(c.req.accept, EndpointKind::Get)?;
                Self::validate_table_opts(c, n)?;
                let (_, obj) = self.cr_fetch(r, ns, c.name()).await?;
                self.scale_object_reply(c, n, 200, &scale_of(r, &obj, true)?)
            }
            (Verb::List, "") => self.cr_list_reply(c, r).await,
            (Verb::Watch, "") => self.cr_watch_reply(c, r).await,
            (Verb::Create, "") => self.cr_create_reply(c, r).await,
            (Verb::Update, "" | "status") => self.cr_update_reply(c, r).await,
            (Verb::Update, "scale") => self.cr_put_scale_reply(c, r).await,
            (Verb::Patch, "" | "status") => self.cr_patch_reply(c, r).await,
            (Verb::Patch, "scale") => self.cr_patch_scale_reply(c, r).await,
            (Verb::Delete, "") => self.cr_delete_reply(c, r).await,
            (Verb::DeleteCollection, "") => self.cr_delete_collection_reply(c, r).await,
            (_, _) => Err(ApiError::method_not_allowed()),
        }
    }

    // -----------------------------------------------------------------------
    // Storage primitives
    // -----------------------------------------------------------------------

    async fn cr_entry(&self, r: &CrRef, key: &str, name: &str) -> ApiResult<Option<KvEntry>> {
        self.fetch(key)
            .await
            .map_err(|e| ApiError::store(r.gr(), name, &e))
    }

    /// The stored object `ns/name` at the request version.
    async fn cr_fetch(&self, r: &CrRef, ns: &str, name: &str) -> ApiResult<(KvEntry, Value)> {
        let entry = self
            .cr_entry(r, &r.key(ns, name), name)
            .await?
            .ok_or_else(|| ApiError::not_found(r.gr(), name))?;
        let rv = rv_string(entry.mod_rev);
        let obj = with_conversions(|| decode_storage(&entry.value, &r.crd, &r.ver, &rv)).await?;
        Ok((entry, obj))
    }

    /// Copies `value` into an exact-sized [`Bytes`]: the store keeps this
    /// buffer, so wrapping the encoder's `Vec` would retain its growth slack
    /// (up to the object's own size). `Vec::shrink_to_fit` is not enough:
    /// `mimalloc` keeps the old block while at most half of it is unused.
    fn put(value: &[u8]) -> WriteOp {
        WriteOp::Put {
            value: Bytes::copy_from_slice(value),
            ttl_secs: None,
            rv_offset: None,
        }
    }

    /// The fenced write of a custom resource: ONE atomic batch puts the
    /// object (or, with `enc == None`, deletes it) under `expect`, compares
    /// the CRD's storage key against exactly the `mod_revision` the request
    /// resolved it at ([`CompiledCrd::mod_rev`]), and applies any `side` ops
    /// (such as `ResourceQuota` usage updates and the namespace generation
    /// fence).
    ///
    /// When the CRD key moved on (deletion marking, a storage-version
    /// switch, a delete + recreate, any spec / status write) nothing was
    /// written; the pipeline is marked for reconcile and, except for the
    /// cleanup controller ([`Fence::Strict`], which reports the race), the
    /// live CRD is reloaded: a create on a terminating CRD is `405`, a
    /// request version the live CRD no longer serves is `404`, and the
    /// object is pruned, defaulted and validated (schema + CEL, `422`)
    /// against the live version's schema again ([`revalidate`], `old`: the
    /// stored bytes an update replaces) before it is re-encoded at the
    /// (possibly new) storage version and retried against the new revision.
    /// A subresource splice validates the full stored candidate instead
    /// ([`revalidate_splice`]): fields the request's version hid but the
    /// live version declares take part in the schema and CEL rules.
    #[allow(clippy::too_many_arguments)]
    async fn cr_put(
        &self,
        r: &CrRef,
        name: &str,
        key: &str,
        expect: ExpectRev,
        enc: Option<Encode<'_>>,
        old: Option<&[u8]>,
        side: &[BatchOp],
        mode: Fence,
        quota: Option<&CrQuota<'_>>,
        ns_fence: Option<&NamespaceFence>,
    ) -> ApiResult<PutOutcome> {
        let mut crd = Arc::clone(&r.crd);
        let mut ver = Arc::clone(&r.ver);
        let mut redone: Option<Redone> = None;
        // Lease-fenced controller writes: the leader-election fence joins the
        // same atomic batch (see `crate::fence`).
        let mut lease_fence = crate::fence::current_storage_fence();
        for _ in 0..FENCE_RETRIES {
            // Storage encoding may call a conversion webhook: never under
            // the quota lock (taken just below, released after the commit).
            let op = match (enc, &redone) {
                (Some(_), Some(d)) => Self::put(&with_conversions(|| d.bytes(&crd)).await?),
                (Some(Encode::Encoded { bytes, .. }), None) if Arc::ptr_eq(&crd, &r.crd) => {
                    Self::put(bytes)
                }
                (Some(e), None) => Self::put(&with_conversions(|| e.bytes(&crd, &ver)).await?),
                (None, _) => WriteOp::Delete,
            };
            let charge = if let Some(q) = quota {
                Box::pin(self.quota_charge_cr(&q.req, &r.crd.group, &r.crd.spec_plural, q.created))
                    .await?
            } else {
                QuotaCharge::none()
            };
            // the primary custom-resource write labels the commit (the CRD
            // check / fence / quota keys are companions)
            let kind = crate::pipeline::StorageCommit::of_txn(expect, &op);
            let mut ops = Vec::with_capacity(
                3 + usize::from(lease_fence.is_some()) + side.len() + charge.ops.len(),
            );
            ops.push(BatchOp {
                key: Bytes::copy_from_slice(key.as_bytes()),
                op,
                expect,
            });
            ops.push(BatchOp::check(
                Bytes::copy_from_slice(crd.key.as_bytes()),
                ExpectRev::Exact(Revision(crd.mod_rev)),
            ));
            if let Some(f) = &lease_fence {
                ops.push(f.check_op());
                // Re-checked before EVERY attempt (CRD-race retries too): an
                // expired / revoked term never proposes, even when the Lease
                // revision is unchanged.
                f.ensure_live(r.gr(), name)?;
            }
            ops.extend_from_slice(side);
            ops.extend(charge.ops.iter().cloned());
            if let Some(f) = ns_fence {
                ops.push(BatchOp::check(
                    Bytes::copy_from_slice(f.key.as_bytes()),
                    f.expect,
                ));
            }
            let req = BatchTxnRequest::new(ops).with_return_flags(NO_RETURN);
            check_batch_object_size(&req).map_err(|e| ApiError::store(r.gr(), name, &e))?;
            // No mutation starts after the request deadline; while it is
            // in flight the request is not dropped at its deadline.
            let submitting = crate::request_deadline::begin_write()?;
            let started = self.commit_clock();
            let committed = self.store.batch_txn(req).await;
            drop(charge);
            drop(submitting);
            match committed {
                Ok(resp) => {
                    self.observe_commit(kind, r.gr(), started);
                    return Ok(PutOutcome::Committed(Put {
                        rev: resp.rev,
                        obj: redone.map(|d| d.obj),
                    }));
                }
                Err(StoreError::Conflict { .. }) => {}
                Err(e) => return Err(ApiError::store(r.gr(), name, &e)),
            }
            if let Some(f) = &mut lease_fence {
                if self.check_or_refresh_fence(f, r.gr(), name, true).await? {
                    continue;
                }
            }
            if let Some(f) = ns_fence {
                if !self.cr_namespace_unchanged(r, name, f).await? {
                    return Ok(PutOutcome::NamespaceChanged);
                }
            }
            if mode == Fence::Strict {
                return Ok(PutOutcome::ObjectConflict);
            }
            let (live, _) = self
                .store
                .get(crd.key.as_bytes(), None)
                .await
                .map_err(|e| ApiError::store(r.gr(), name, &e))?;
            if live.is_some_and(|e| e.mod_rev == Revision(crd.mod_rev)) {
                if !side.is_empty() || quota.is_some() {
                    let (cur, _) = self
                        .store
                        .get(key.as_bytes(), None)
                        .await
                        .map_err(|e| ApiError::store(r.gr(), name, &e))?;
                    if expect.check(cur.map(|e| e.mod_rev)).is_ok() {
                        return Ok(PutOutcome::SideConflict);
                    }
                }
                return Ok(PutOutcome::ObjectConflict);
            }
            crd = self.reload_crd(r, &crd, name, mode).await?;
            // The live CRD must still serve the request version, and the
            // object must be valid under the live schema of that version.
            ver = crd
                .served_version(&r.ver.name)
                .cloned()
                .ok_or_else(ApiError::route_not_found)?;
            redone = match enc {
                Some(Encode::Full(o)) => Some(Redone {
                    obj: with_conversions(|| revalidate(&crd, &ver, o, old, expect)).await?,
                    bytes: None,
                }),
                Some(
                    Encode::Splice { raw, obj, part } | Encode::Encoded { raw, obj, part, .. },
                ) if part != Splice::Metadata => Some(
                    with_conversions(|| {
                        revalidate_splice(r, name, &crd, &ver, (raw, obj, part), expect)
                    })
                    .await?,
                ),
                // Metadata-only bookkeeping is never schema-validated.
                Some(Encode::Splice { .. } | Encode::Encoded { .. }) | None => None,
            };
        }
        Err(ApiError::conflict_modified(r.gr(), name).storage_race())
    }

    /// Whether the namespace a create fenced (see [`Self::cr_put`]) is
    /// still at the fenced revision (or still absent).
    #[cold]
    #[inline(never)]
    async fn cr_namespace_unchanged(
        &self,
        r: &CrRef,
        name: &str,
        f: &NamespaceFence,
    ) -> ApiResult<bool> {
        let (cur, _) = self
            .store
            .get(f.key.as_bytes(), None)
            .await
            .map_err(|e| ApiError::store(r.gr(), name, &e))?;
        let cur = cur.map(|e| e.mod_rev);
        Ok(match f.expect {
            ExpectRev::Any => true,
            ExpectRev::Absent => cur.is_none(),
            ExpectRev::Exact(rev) => cur == Some(rev),
        })
    }

    /// The live CRD behind a stale snapshot entry, re-pointed at its
    /// current `mod_revision` (recompiled only when its definition changed;
    /// the pipeline is marked for reconcile: its snapshot is behind). A CRD
    /// that is gone or was recreated under a new uid fails the write; a
    /// create on a terminating CRD is `405`.
    #[cold]
    #[inline(never)]
    async fn reload_crd(
        &self,
        r: &CrRef,
        stale: &CompiledCrd,
        name: &str,
        mode: Fence,
    ) -> ApiResult<Arc<CompiledCrd>> {
        if let Some(st) = &self.crds {
            st.mark_dirty();
        }
        let stored = self
            .lookup::<CustomResourceDefinition>("", &stale.name)
            .await?
            .filter(|c| c.metadata.uid == stale.uid);
        let Some(stored) = stored else {
            return Err(if mode == Fence::Create {
                terminating_error(stale, "create")
            } else {
                ApiError::conflict_modified(r.gr(), name)
            });
        };
        let reserved = self.crd_reserved_names();
        let fresh = match super::refresh_compiled(stale, &stored, reserved) {
            Some(c) => c,
            None => {
                let mut c = super::compile_served(&stored, reserved).map_err(|e| {
                    ApiError::internal(format!(
                        "failed to compile custom resource definition {}: {e:?}",
                        stale.name
                    ))
                })?;
                if let Some(st) = &self.crds {
                    st.registry.attach_conversion(&mut c);
                }
                c
            }
        };
        if mode == Fence::Create {
            Self::check_not_terminating(&fresh, "create")?;
        }
        if fresh.storage().is_none() {
            return Err(ApiError::conflict_modified(r.gr(), name));
        }
        Ok(Arc::new(fresh))
    }

    /// `create` permission for a server-side apply that would create
    /// (checked on its own: `patch` alone never creates, dry run or not;
    /// upstream `staging/src/k8s.io/apiserver/pkg/endpoints/handlers/patch.go:214-225`).
    fn authorize_cr_create(
        &self,
        r: &CrRef,
        ns: &str,
        name: &str,
        identity: &Identity,
    ) -> ApiResult<()> {
        check(
            &*self.authz,
            &AuthzAttributes {
                identity,
                verb: "create",
                resource_request: true,
                api_group: &r.crd.group,
                api_version: &r.ver.name,
                resource: &r.crd.names.plural,
                subresource: "",
                namespace: ns,
                name,
                path: "",
                field_selector: "",
                label_selector: "",
            },
        )
    }

    // -----------------------------------------------------------------------
    // Admission
    // -----------------------------------------------------------------------

    /// Mutating admission of a custom resource write: a changed object is
    /// re-pruned and re-defaulted, then replaces `obj` / `meta`.
    #[allow(clippy::too_many_arguments)]
    async fn cr_admit_mutate(
        &self,
        r: &CrRef,
        a: &Admit<'_>,
        obj: &mut Value,
        meta: &mut ObjectMeta,
        old: Option<(&Value, &ObjectMeta)>,
        w: CrWrite<'_>,
    ) -> ApiResult<()> {
        let Some(id) = w.identity.filter(|_| self.admits()) else {
            return Ok(());
        };
        if self.static_admits() {
            let mut ao = custom_admission(r, obj, meta)?;
            let before = ao.clone();
            let old_ao = match old {
                Some((o, m)) => Some(custom_admission(r, o, m)?),
                None => None,
            };
            let _ = self
                .admit_mutate_gvr(gvr(r), a, &mut ao, old_ao.as_ref(), &w.opts(id))
                .await?;
            if ao != before {
                let (o, m) = from_custom_admission(r, &ao)?;
                *obj = ratchet_candidate(o, &r.ver, old.map(|(v, _)| v))?;
                *meta = m;
            }
        }
        if self.hooks.active() {
            let req = cr_hook_request(self, r, a, &w.opts(id));
            let mut full = full_object(r, obj, meta)?;
            let old_full = old.map(|(o, m)| full_object(r, o, m)).transpose()?;
            let versions = Some(CrVersions { crd: &r.crd });
            // Structural defaulting at the REQUEST version after every
            // mutation (upstream's CR `unstructuredDefaulter`).
            let retype: &dyn Retype = &CrRetype { ver: &r.ver };
            if Box::pin(self.hooks_mutate_retyped(
                &req,
                &mut full,
                old_full.as_ref(),
                versions,
                Some(retype),
            ))
            .await?
            {
                let m = stored_meta(&full)?;
                let mut o = with_conversions(|| convert(full.clone(), &r.crd, &r.ver)).await?;
                set_meta(&mut o, &m)?;
                *obj = ratchet_candidate(o, &r.ver, old.map(|(v, _)| v))?;
                *meta = m;
            }
        }
        Ok(())
    }

    /// Validating admission of a custom resource write.
    async fn cr_admit_validate(
        &self,
        r: &CrRef,
        a: &Admit<'_>,
        obj: &Value,
        meta: &ObjectMeta,
        old: Option<(&Value, &ObjectMeta)>,
        w: CrWrite<'_>,
    ) -> ApiResult<()> {
        let Some(id) = w.identity.filter(|_| self.admits()) else {
            return Ok(());
        };
        if self.static_admits() {
            let ao = custom_admission(r, obj, meta)?;
            let old_ao = match old {
                Some((o, m)) => Some(custom_admission(r, o, m)?),
                None => None,
            };
            self.admit_validate_gvr(gvr(r), a, &ao, old_ao.as_ref(), &w.opts(id))
                .await?;
        }
        if self.hooks.active() {
            let req = cr_hook_request(self, r, a, &w.opts(id));
            let full = full_object(r, obj, meta)?;
            let old_full = old.map(|(o, m)| full_object(r, o, m)).transpose()?;
            let versions = Some(CrVersions { crd: &r.crd });
            Box::pin(self.hooks_validate(&req, Some(&full), old_full.as_ref(), versions)).await?;
        }
        Ok(())
    }

    /// DELETE admission (mutate + validate) of the stored object.
    async fn cr_admit_delete(
        &self,
        r: &CrRef,
        name: &str,
        obj: &Value,
        meta: &ObjectMeta,
        w: CrWrite<'_>,
    ) -> ApiResult<()> {
        let Some(id) = w.identity.filter(|_| self.admits()) else {
            return Ok(());
        };
        let a = Admit {
            op: AdmissionOperation::Delete,
            ns: &meta.namespace,
            name,
            sub: "",
            ns_pin: None,
        };
        let opts = w.opts(id);
        if self.static_admits() {
            let old = custom_admission(r, obj, meta)?;
            let mut cur = old.clone();
            let snap = self
                .admit_mutate_gvr(gvr(r), &a, &mut cur, Some(&old), &opts)
                .await?;
            self.admit_validate_gvr_with_snap(gvr(r), &a, &old, Some(&old), &opts, snap)
                .await?;
        }
        if self.hooks.active() {
            let mut req = cr_hook_request(self, r, &a, &opts);
            // Only a named DELETE: a collection's items see its original options.
            if let (ClientOptions::Delete(_), rk_admission::policy::OperationOptions::Delete(o)) =
                (w.options, &mut req.options)
            {
                o.grace_period_seconds =
                    admitted_delete_grace(meta, o.grace_period_seconds, |_| None);
            }
            let old_full = full_object(r, obj, meta)?;
            let versions = Some(CrVersions { crd: &r.crd });
            Box::pin(self.hooks_delete(&req, &old_full, versions)).await?;
        }
        Ok(())
    }

    /// Admission of a `/scale` write on the full `Scale` objects (old and
    /// proposed: `spec.replicas`, `status.replicas`, `status.selector`;
    /// subresource `scale`), like the built-in scalable kinds, in upstream
    /// order: the built-in mutating chain, then the dynamic mutating hooks,
    /// and only then static validation and the dynamic validating hooks (on
    /// the final, post-mutation `Scale`). The hooks see every served
    /// version of the CRD that exposes `/scale` (`matchPolicy: Equivalent`
    /// on another such version's `/scale`; a version without `/scale` can
    /// neither match nor, through an exclusion, suppress enforcement). Returns the admitted `Scale` (its
    /// `spec.replicas` is what gets written).
    /// Mutating admission phase of a custom resource `/scale` write
    /// (`apiextensions-apiserver/pkg/registry/customresource/etcd.go:336`):
    /// built-in mutating plugins then dynamic mutating hooks. Runs BEFORE the
    /// RV comparison on client PUT.
    async fn cr_admit_scale_mutate(
        &self,
        r: &CrRef,
        ns: &str,
        name: &str,
        old: &Scale,
        new: &Scale,
        w: CrWrite<'_>,
    ) -> ApiResult<Scale> {
        let Some(id) = w.identity.filter(|_| self.admits()) else {
            return Ok(new.clone());
        };
        let a = Admit {
            op: AdmissionOperation::Update,
            ns,
            name,
            sub: "scale",
            ns_pin: None,
        };
        let old_ao = AdmissionObject::scale(old.clone());
        let opts = w.opts(id);
        let mut scale = new.clone();
        if self.static_admits() {
            let mut ao = AdmissionObject::scale(scale);
            let _ = self
                .admit_mutate_gvr(gvr(r), &a, &mut ao, Some(&old_ao), &opts)
                .await?;
            scale = crate::subresource::scale_of_admission(&ao)?;
        }
        if self.hooks.active() {
            let mut req = cr_hook_request(self, r, &a, &opts);
            // `Equivalent` candidates: only served versions exposing `/scale`
            // (a rule or exclusion naming a version WITHOUT `/scale` can
            // neither match nor suppress this request).
            req.served_versions = r
                .crd
                .served_versions()
                .into_iter()
                .filter(|v| v.scale.is_some())
                .map(|v| v.name.clone())
                .collect();
            "Scale".clone_into(&mut req.kind);
            req.kind_gv = Some(("autoscaling".to_owned(), "v1".to_owned()));
            let ov = crate::subresource::scale_value(old)?;
            let mut v = crate::subresource::scale_value(&scale)?;
            Box::pin(self.hooks_mutate(&req, &mut v, Some(&ov), None)).await?;
            scale = crate::webhook::dispatch::from_value(&v).map_err(|e| {
                ApiError::internal(format!("mutating admission produced an invalid Scale: {e}"))
            })?;
        }
        Ok(scale)
    }

    /// Validating admission phase of a custom resource `/scale` write
    /// (`apiextensions-apiserver/pkg/registry/customresource/etcd.go:230`):
    /// static validating plugins then dynamic validating hooks. Runs AFTER the
    /// RV comparison.
    async fn cr_admit_scale_validate(
        &self,
        r: &CrRef,
        ns: &str,
        name: &str,
        old: &Scale,
        scale: &Scale,
        w: CrWrite<'_>,
    ) -> ApiResult<()> {
        let Some(id) = w.identity.filter(|_| self.admits()) else {
            return Ok(());
        };
        let a = Admit {
            op: AdmissionOperation::Update,
            ns,
            name,
            sub: "scale",
            ns_pin: None,
        };
        let old_ao = AdmissionObject::scale(old.clone());
        let opts = w.opts(id);
        if self.static_admits() {
            let ao = AdmissionObject::scale(scale.clone());
            self.admit_validate_gvr(gvr(r), &a, &ao, Some(&old_ao), &opts)
                .await?;
        }
        if self.hooks.active() {
            let mut req = cr_hook_request(self, r, &a, &opts);
            req.served_versions = r
                .crd
                .served_versions()
                .into_iter()
                .filter(|v| v.scale.is_some())
                .map(|v| v.name.clone())
                .collect();
            "Scale".clone_into(&mut req.kind);
            req.kind_gv = Some(("autoscaling".to_owned(), "v1".to_owned()));
            let ov = crate::subresource::scale_value(old)?;
            let v = crate::subresource::scale_value(scale)?;
            Box::pin(self.hooks_validate(&req, Some(&v), Some(&ov), None)).await?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Replies
    // -----------------------------------------------------------------------

    /// Validates negotiated `Table` query options (upstream
    /// `handlers/response.go:288`: invalid `includeObject` -> `400 BadRequest`).
    fn cr_table_opts<'m>(&self, c: &Call<'_, '_>, n: Negotiated) -> ApiResult<TableOpts<'m>> {
        let include_object = if n.target == Target::Table {
            c.q()
                .table_include_object()
                .map_err(|e| ApiError::wire(&e))?
        } else {
            c.q().include_object
        };
        Ok(TableOpts {
            meta_api_version: n.meta_version.api_version(),
            include_object,
            no_headers: false,
            now_unix: self.now().unix_seconds(),
        })
    }

    fn cr_object_reply(
        &self,
        c: &Call<'_, '_>,
        r: &CrRef,
        n: Negotiated,
        code: u16,
        obj: &Value,
        warnings: Vec<String>,
    ) -> ApiResult<RestReply> {
        let pretty = c.pretty(n);
        let body = match n.target {
            Target::Object => encode_cr_value(obj, n.format, pretty)?,
            Target::Table => {
                let opts = self.cr_table_opts(c, n)?;
                let meta = TableListMeta {
                    resource_version: rv_of(obj),
                    ..TableListMeta::default()
                };
                let t = rk_crd::table::table(&r.ver, core::iter::once(obj), &meta, &opts);
                encode_cr_value(&t, n.format, pretty)?
            }
            Target::PartialObjectMetadata => encode_cr_partial(obj, n, pretty)?,
            // Upstream `endpoints/handlers/response.go:438`.
            Target::PartialObjectMetadataList => {
                return Err(ApiError::not_acceptable(
                    "you requested PartialObjectMetadataList, but the requested object is not a list (*unstructured.Unstructured)",
                ));
            }
        };
        Ok(RestReply::Response(RestResponse {
            code,
            content_type: n.content_type(),
            body,
            shared_body: None,
            warnings,
            resource_version: rv_of(obj),
            is_status: false,
            headers: Vec::new(),
        }))
    }

    fn cr_items_reply(
        &self,
        c: &Call<'_, '_>,
        r: &CrRef,
        n: Negotiated,
        meta: &TableListMeta,
        items: Vec<Value>,
    ) -> ApiResult<RestReply> {
        if c.req.raw_items {
            let mut raw = Vec::with_capacity(items.len());
            for it in &items {
                raw.push(RawItem {
                    body: json(it, false)?,
                    resource_version: rv_of(it),
                });
            }
            let lm = rk_api_meta::ListMeta {
                resource_version: meta.resource_version.clone(),
                continue_: meta.continue_.clone(),
                remaining_item_count: meta.remaining_item_count,
                shard_info: meta.shard_info.clone(),
                ..rk_api_meta::ListMeta::default()
            };
            return Ok(RestReply::List(RawList {
                format: WireFormat::Json,
                meta: lm,
                items: raw,
            }));
        }
        let pretty = c.pretty(n);
        let body = match n.target {
            Target::Object => {
                let mut l = Map::new();
                l.insert(
                    "apiVersion".into(),
                    Value::from(r.crd.api_version(&r.ver.name)),
                );
                l.insert("kind".into(), Value::from(r.crd.names.list_kind.clone()));
                l.insert("metadata".into(), list_meta_json(meta));
                l.insert("items".into(), Value::Array(items));
                encode_cr_value(&Value::Object(l), n.format, pretty)?
            }
            Target::Table => {
                let opts = self.cr_table_opts(c, n)?;
                let t = rk_crd::table::table(&r.ver, &items, meta, &opts);
                encode_cr_value(&t, n.format, pretty)?
            }
            // Upstream `endpoints/handlers/response.go:418`.
            Target::PartialObjectMetadata => {
                return Err(ApiError::not_acceptable(
                    "you requested PartialObjectMetadata, but the requested object is a list (*unstructured.UnstructuredList)",
                ));
            }
            Target::PartialObjectMetadataList if n.format == WireFormat::Protobuf => {
                encode_cr_partial_list_protobuf(meta, &items, n.meta_version)?
            }
            Target::PartialObjectMetadataList => {
                let mav = n.meta_version.api_version();
                let mut l = Map::new();
                l.insert("kind".into(), Value::from("PartialObjectMetadataList"));
                l.insert("apiVersion".into(), Value::from(mav));
                l.insert("metadata".into(), list_meta_json(meta));
                l.insert(
                    "items".into(),
                    Value::Array(items.iter().map(|o| partial(o, mav)).collect()),
                );
                encode_cr_value(&Value::Object(l), n.format, pretty)?
            }
        };
        Ok(RestReply::Response(RestResponse {
            code: 200,
            content_type: n.content_type(),
            body,
            ..RestResponse::default()
        }))
    }

    // -----------------------------------------------------------------------
    // LIST / WATCH
    // -----------------------------------------------------------------------

    /// LIST of custom resources at the request version.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn cr_list(
        &self,
        r: &CrRef,
        ns: &str,
        p: &ListParams,
    ) -> ApiResult<(TableListMeta, Vec<Value>)> {
        validate_list_params(p)?;
        let sel = CrSelectors::parse(&r.ver, &p.label_selector, &p.field_selector)?
            .with_shard(&p.shard_selector)?;
        let prefix = r.collection(ns);
        let (at, start_from) = self.list_start(p, &prefix).await?;
        let is_continuation = start_from.is_some();
        let mut require_lease = at.is_some() && is_continuation;
        // Upstream `cacher.go:701-715`: `resourceVersion=0` without `continue` ignores `limit`.
        let limit = if p.resource_version == "0" && p.continue_token.is_empty() {
            0
        } else {
            usize::try_from(p.limit).unwrap_or(0)
        };
        let desired_api_version = r.crd.api_version(&r.ver.name);
        // Upstream `registry/generic/registry/store.go:474-489`: narrow an
        // exact-name LIST without a continue token to a single storage key
        // before decoding or webhook conversion so unrelated objects in the
        // namespace are never sent to a conversion webhook.
        if !is_continuation {
            if let Some(exact_name) = sel.exact_name() {
                let eff_ns = if !r.crd.namespaced {
                    ""
                } else if !ns.is_empty() {
                    ns
                } else {
                    sel.exact_namespace().unwrap_or("")
                };
                if !r.crd.namespaced || !eff_ns.is_empty() {
                    let single_key = r.key(eff_ns, exact_name);
                    let (entry, rev) = self
                        .store
                        .get(single_key.as_bytes(), at)
                        .await
                        .map_err(|e| ApiError::store(r.gr(), "", &e))?;
                    let mut items = Vec::new();
                    if let Some(e) = entry {
                        let stored: Value = serde_json::from_slice(&e.value).map_err(|err| {
                            ApiError::internal(format!("failed to decode stored object: {err}"))
                        })?;
                        drop(e.value);
                        if sel.matches_immutable_identity(&r.ver, &stored) {
                            for (_, _, obj) in convert_cr_list_batch(
                                vec![(0, e.key, e.mod_rev, stored)],
                                r,
                                &desired_api_version,
                            )
                            .await?
                            {
                                if sel.matches(&r.ver, &obj) {
                                    items.push(obj);
                                }
                            }
                        }
                    }
                    let meta = TableListMeta {
                        resource_version: rv_string(rev),
                        shard_info: crate::sharding::list_info(sel.shard.as_ref()),
                        ..TableListMeta::default()
                    };
                    return Ok((meta, items));
                }
            }
        }
        let mut fresh_retries = 0u8;
        let (pinned, cont, remaining, items) = 'fresh: loop {
            let mut cursor = start_from.clone();
            let mut items: Vec<Value> = Vec::new();
            let mut pinned = at;
            let mut cont: Option<String> = None;
            let mut remaining: Option<u64> = None;
            // Start at the caller's requested `limit` (`0` = unbounded) and double
            // on selector-miss refills up to `LIST_REFILL_MAX_LIMIT`
            // (`staging/src/k8s.io/apiserver/pkg/storage/etcd3/store.go:909-916`).
            let mut fetch_limit = limit;
            loop {
                let page = match self
                    .list_page_with_lease_fallback(
                        prefix.as_bytes(),
                        ListPageOpts {
                            bound: cursor.as_deref().map_or(ListBound::Prefix, ListBound::From),
                            limit: fetch_limit,
                            at: pinned,
                            require_lease,
                        },
                        &mut require_lease,
                    )
                    .await
                {
                    Ok(page) => page,
                    Err(StoreError::Compacted { .. })
                        if at.is_none() && fresh_retries < FRESH_LIST_RETRIES =>
                    {
                        fresh_retries += 1;
                        continue 'fresh;
                    }
                    Err(e) => {
                        return Err(
                            if let (true, StoreError::Compacted { .. }) = (is_continuation, &e) {
                                // Encode the incoming continuation cursor (`start_from`,
                                // strictly after the last RETURNED item) — never the
                                // advanced internal refill cursor, because buffered
                                // matches in `items` are discarded on 410
                                // (`etcd3/store.go:880-906`, `errors.go:66-89`).
                                let rel = start_from
                                    .as_deref()
                                    .map(|b| rel_key(b, &prefix))
                                    .unwrap_or_default();
                                ApiError::expired_with_continue(
                                    CONTINUE_EXPIRED,
                                    encode_inconsistent_continue(&rel),
                                )
                            } else {
                                ApiError::store(r.gr(), "", &e)
                            },
                        );
                    }
                };
                pinned = Some(page.rev);
                let (continue_after, last_key) = collect_cr_list_page(
                    page,
                    &prefix,
                    r,
                    &sel,
                    &desired_api_version,
                    limit,
                    &mut items,
                    &mut cont,
                    &mut remaining,
                )
                .await?;
                if cont.is_some() || continue_after.is_none() || (limit > 0 && items.len() >= limit)
                {
                    break;
                }
                cursor = continue_after.or(last_key).map(|b| {
                    let mut next = b.to_vec();
                    next.push(0);
                    next
                });
                fetch_limit = grow_list_fetch_limit(fetch_limit);
            }
            break 'fresh (pinned, cont, remaining, items);
        };
        let rev = pinned.unwrap_or_else(|| self.store.current_revision());
        let mut meta = TableListMeta {
            resource_version: rv_string(rev),
            shard_info: crate::sharding::list_info(sel.shard.as_ref()),
            ..TableListMeta::default()
        };
        if let Some(start) = cont {
            if sel.is_everything() {
                meta.remaining_item_count = remaining
                    .filter(|&n| n <= REMAINING_COUNT_BUDGET as u64)
                    .and_then(|n| i64::try_from(n).ok());
            }
            meta.continue_ = encode_continue(rev, &start);
        }
        Ok((meta, items))
    }

    async fn cr_list_reply(&self, c: &Call<'_, '_>, r: &CrRef) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::List)?;
        Self::validate_table_opts(c, n)?;
        if c.q().send_initial_events().is_some() {
            let mut errs = ErrorList::new();
            errs.push(FieldError::forbidden(
                &FieldPath::new("sendInitialEvents"),
                "sendInitialEvents is forbidden for list",
            ));
            return Err(list_options_invalid(&errs));
        }
        let (meta, items) = self.cr_list(r, c.ns, &list_params(c.q())).await?;
        self.cr_items_reply(c, r, n, &meta, items)
    }

    async fn cr_watch_reply(&self, c: &Call<'_, '_>, r: &CrRef) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Watch)?;
        let q = c.q();
        validate_watch(q)?;
        let field_selector = named_watch_selector(c.name(), q)?;
        let p = WatchParams {
            label_selector: q.label_selector.to_owned(),
            field_selector,
            shard_selector: q.shard_selector.to_owned(),
            resource_version: q.resource_version.to_owned(),
            send_initial_events: q.send_initial_events(),
            allow_bookmarks: q.allow_watch_bookmarks(),
        };
        let target = match n.target {
            Target::Object => WatchTarget::Object,
            Target::Table => WatchTarget::Table(
                self.cr_table_opts(c, n)?.include_object,
                n.meta_version.api_version(),
            ),
            Target::PartialObjectMetadata | Target::PartialObjectMetadataList => {
                WatchTarget::Partial(n.meta_version.api_version(), n.format)
            }
        };
        // Unset RV (omitted or `""`) is a linearizable "most recent" watch —
        // with or without `sendInitialEvents` — so a restarted replica never
        // serves initial events below what the cluster already served.
        let linear_rev = if watch_needs_read_index(&p) {
            if let Some(rev) = c
                .confirmed_read_index
                .filter(|&r| self.store.current_revision() >= r)
            {
                Some(self.store.current_revision().max(rev))
            } else {
                Some(
                    self.store
                        .read_index()
                        .await
                        .map_err(|e| ApiError::store(r.gr(), "", &e))?,
                )
            }
        } else {
            None
        };
        let stream = self.cr_watch_with_min_rev(r.clone(), c.ns, &p, target, linear_rev)?;
        let jitter = u64::from_le_bytes(self.random_bytes());
        let timeout = Some(crate::rest::watch_timeout(q.timeout_seconds(), jitter));
        Ok(RestReply::Watch(WatchResponse {
            content_type: n.content_type(),
            format: target.format(),
            stream: Box::new(stream),
            timeout,
            warnings: Vec::new(),
        }))
    }

    // -----------------------------------------------------------------------
    // CREATE
    // -----------------------------------------------------------------------

    async fn cr_create_reply(&self, c: &Call<'_, '_>, r: &CrRef) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        check_write_options("CreateOptions", c.q().field_manager)?;
        Self::check_not_terminating(&r.crd, "create")?;
        let fv = c.q().field_validation;
        let (mut obj, mut warnings) = decode_cr_request_body(&r.ver, c.req, fv, None)?;
        check_gvk(&obj, &r.crd, &r.ver)?;
        let mut meta = meta_of(&obj, fv, &mut warnings)?;
        if let Some(w_msg) = dedup_owner_references(&mut meta.owner_references, false) {
            warnings.push(w_msg);
            set_meta(&mut obj, &meta)?;
        }
        let w = CrWrite {
            dry_run: c.q().dry_run(),
            tracking: Tracking::Update(&c.manager),
            identity: Some(c.req.identity),
            options: ClientOptions::write(c.q()),
        };
        let out = self.cr_create(r, c.ns, obj, meta, w).await?;
        self.cr_object_reply(c, r, n, 201, &out, warnings)
    }

    /// CREATE: mutating admission, `BeforeCreate`, validation, validating
    /// admission and the fenced `RetryGenerateName` store write.
    ///
    /// A namespaced create (admitted, not a dry run) reads its namespace
    /// ONCE, exactly like a built-in create (`ApiPipeline::create`):
    /// admission (`NamespaceLifecycle`) evaluates that pinned read and the
    /// create transaction asserts the namespace's storage revision next to
    /// the object and CRD revisions. A namespace that started terminating,
    /// or was finalized and deleted, between admission and commit fails the
    /// commit atomically; the whole create is re-admitted against the fresh
    /// namespace and rejected (`403` terminating / `404` gone), so no
    /// orphaned custom resource survives. Benign namespace updates merely
    /// retry (a bounded number of times, then `409`).
    pub(crate) async fn cr_create(
        &self,
        r: &CrRef,
        ns: &str,
        obj: Value,
        mut meta: ObjectMeta,
        w: CrWrite<'_>,
    ) -> ApiResult<Value> {
        Self::check_not_terminating(&r.crd, "create")?;
        ensure_ns(&r.crd, ns, &mut meta)?;
        for _ in 1..NS_FENCE_ATTEMPTS {
            let Some(fence) = self.cr_namespace_fence(r, ns, w).await? else {
                return Box::pin(self.cr_create_admitted(r, ns, obj, meta, w, None))
                    .await?
                    .ok_or_else(|| cr_namespace_kept_changing(r, ns));
            };
            let attempt = Box::pin(self.cr_create_admitted(
                r,
                ns,
                obj.clone(),
                meta.clone(),
                w,
                Some(&fence),
            ))
            .await?;
            if let Some(out) = attempt {
                return Ok(out);
            }
        }
        let fence = self.cr_namespace_fence(r, ns, w).await?;
        Box::pin(self.cr_create_admitted(r, ns, obj, meta, w, fence.as_ref()))
            .await?
            .ok_or_else(|| cr_namespace_kept_changing(r, ns))
    }

    /// The namespace fence of a custom-resource create in `ns` (see
    /// [`Self::cr_create`]); `None` for cluster-scoped CRDs, dry runs,
    /// unadmitted internal writes and pipelines without built-in admission
    /// (nothing consults the namespace then).
    async fn cr_namespace_fence(
        &self,
        r: &CrRef,
        ns: &str,
        w: CrWrite<'_>,
    ) -> ApiResult<Option<NamespaceFence>> {
        if !r.crd.namespaced || w.dry_run || w.identity.is_none() {
            return Ok(None);
        }
        self.namespace_fence_in(r.gr(), ns).await
    }

    /// One attempt of [`Self::cr_create`]; `Ok(None)` when the namespace
    /// moved off `ns_fence` before the commit (nothing was written;
    /// re-admit).
    async fn cr_create_admitted(
        &self,
        r: &CrRef,
        ns: &str,
        mut obj: Value,
        mut meta: ObjectMeta,
        w: CrWrite<'_>,
        ns_fence: Option<&NamespaceFence>,
    ) -> ApiResult<Option<Value>> {
        let name = meta.name.clone();
        let a = Admit {
            op: AdmissionOperation::Create,
            ns,
            name: &name,
            sub: "",
            ns_pin: ns_fence.map(|f| &f.pin),
        };
        self.cr_admit_mutate(r, &a, &mut obj, &mut meta, None, w)
            .await?;
        let _ = dedup_owner_references(&mut meta.owner_references, true);
        ensure_ns(&r.crd, ns, &mut meta)?;
        let now = self.now();
        meta.deletion_timestamp = None;
        meta.deletion_grace_period_seconds = None;
        meta.self_link.clear();
        if !w.tracking.is_on() {
            meta.managed_fields.clear();
        }
        if r.ver.status {
            put_status(&mut obj, None);
        }
        meta.creation_timestamp = now;
        meta.uid = self.new_uid();
        meta.generation = 1;
        let generated = meta.name.is_empty() && !meta.generate_name.is_empty();
        if generated {
            meta.name = self.generate_name(&meta.generate_name);
        }
        set_meta(&mut obj, &meta)?;
        if let Tracking::Update(manager) = w.tracking {
            let o = r.ssa();
            if let Some(m) = cr_track(
                &r.target(&o),
                None,
                &obj,
                &meta.managed_fields,
                manager,
                "",
                now,
            ) {
                meta.managed_fields = m;
                set_meta(&mut obj, &meta)?;
            }
        }
        validate(&r.crd, &r.ver, &obj, &meta, None, Scope::Object)?;
        self.cr_admit_validate(r, &a, &obj, &meta, None, w).await?;
        Box::pin(self.cr_store_create(r, obj, meta, generated, w.dry_run, ns_fence)).await
    }

    /// Commits a validated custom-resource create with `ResourceQuota` count
    /// charging and bounded retries on `generateName` or quota races.
    /// `Ok(None)`: the namespace moved off `ns_fence` (nothing was written;
    /// re-admit, see [`Self::cr_create`]).
    async fn cr_store_create(
        &self,
        r: &CrRef,
        mut obj: Value,
        mut meta: ObjectMeta,
        generated: bool,
        dry_run: bool,
        ns_fence: Option<&NamespaceFence>,
    ) -> ApiResult<Option<Value>> {
        if !meta.resource_version.is_empty() {
            if crate::rest::parse_rv_u64(&meta.resource_version).is_some_and(|v| v != 0) {
                return Err(ApiError::internal(
                    "resourceVersion should not be set on objects to be created",
                ));
            }
            meta.resource_version.clear();
            set_meta(&mut obj, &meta)?;
        }
        let (mut renames, mut quota_races) = (0usize, 0usize);
        loop {
            let key = r.key(&meta.namespace, &meta.name);
            let quota = r.crd.namespaced.then(|| CrQuota {
                req: ChargeReq {
                    ns: &meta.namespace,
                    name: &meta.name,
                    key: &key,
                    enforce: true,
                    dry_run,
                    bump_gen: false,
                },
                created: true,
            });
            if dry_run {
                if let Some(q) = &quota {
                    // Evaluate (and reject); a dry run never writes.
                    drop(
                        Box::pin(self.quota_charge_cr(
                            &q.req,
                            &r.crd.group,
                            &r.crd.spec_plural,
                            true,
                        ))
                        .await?,
                    );
                }
                if self.cr_entry(r, &key, &meta.name).await?.is_some() {
                    return Err(ApiError::already_exists(r.gr(), &meta.name));
                }
                return Ok(Some(obj));
            }
            // The count charge is evaluated inside `cr_put`, after the
            // storage encoding's conversion webhook call (never under the
            // quota lock).
            let res = self
                .cr_put(
                    r,
                    &meta.name,
                    &key,
                    ExpectRev::Absent,
                    Some(Encode::Full(&obj)),
                    None,
                    &[],
                    Fence::Create,
                    quota.as_ref(),
                    ns_fence,
                )
                .await?;
            match res {
                PutOutcome::Committed(put) => {
                    if let Some(o) = put.obj {
                        obj = o;
                    }
                    set_rv(&mut obj, &rv_string(put.rev));
                    return Ok(Some(obj));
                }
                PutOutcome::NamespaceChanged => return Ok(None),
                PutOutcome::SideConflict => {
                    quota_races += 1;
                    if quota_races >= ALLOC_ATTEMPTS {
                        return Err(alloc_exhausted());
                    }
                }
                PutOutcome::ObjectConflict if generated && renames + 1 < 8 => {
                    renames += 1;
                    meta.name = self.generate_name(&meta.generate_name);
                    set_meta(&mut obj, &meta)?;
                }
                PutOutcome::ObjectConflict => {
                    return Err(ApiError::already_exists(r.gr(), &meta.name));
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // UPDATE
    // -----------------------------------------------------------------------

    /// HTTP PUT on the main resource or `/status`: runs the `GuaranteedUpdate`
    /// loop (`is_put = true`, upstream
    /// `apiextensions-apiserver/pkg/registry/customresource/etcd.go:46-142`,
    /// `apiserver/pkg/registry/generic/registry/store.go:697-860`,
    /// `apiserver/pkg/registry/rest/update.go:202-217`,
    /// `apiserver/pkg/storage/etcd3/store.go:493-525, 617`), enforcing a
    /// non-empty body `metadata.uid` as the storage UID precondition (`409`),
    /// running mutating admission before the RV check, and retrying from the
    /// original input on CAS conflict.
    async fn cr_update_reply(&self, c: &Call<'_, '_>, r: &CrRef) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        check_write_options("UpdateOptions", c.q().field_manager)?;
        let fv = c.q().field_validation;
        let w = CrWrite {
            dry_run: c.q().dry_run(),
            tracking: Tracking::Update(&c.manager),
            identity: Some(c.req.identity),
            options: ClientOptions::write(c.q()),
        };
        let mut budget = PatchRetry::new();
        while budget.next_round().await {
            // F-320 R7-1: compare the original body with the same object
            // used for admission and CAS. On a lost CAS retry both together.
            let live = if r.ver.schema.has_stored_relaxation() {
                Some(self.cr_fetch(r, c.ns, c.name()).await?)
            } else {
                None
            };
            let old = live.as_ref().map(|(_, obj)| obj);
            let (mut obj, mut warnings) = decode_cr_request_body(&r.ver, c.req, fv, old)?;
            check_gvk(&obj, &r.crd, &r.ver)?;
            let mut meta = meta_of(&obj, fv, &mut warnings)?;
            if let Some(w_msg) = dedup_owner_references(&mut meta.owner_references, false) {
                warnings.push(w_msg);
                set_meta(&mut obj, &meta)?;
            }
            Self::cr_check_update_name(r, c.ns, c.name(), &mut meta)?;
            if let Some(out) = Box::pin(self.cr_update_attempt(
                r,
                c.ns,
                c.name(),
                obj,
                meta,
                c.info.subresource,
                w,
                None,
                live,
            ))
            .await?
            {
                return self.cr_object_reply(c, r, n, 200, &out, warnings);
            }
        }
        Err(ApiError::patch_retry_timeout())
    }

    fn cr_check_update_name(
        r: &CrRef,
        ns: &str,
        name: &str,
        nmeta: &mut ObjectMeta,
    ) -> ApiResult<()> {
        ensure_ns(&r.crd, ns, nmeta)?;
        if nmeta.name != name {
            return Err(ApiError::bad_request(format!(
                "the name of the object ({}) does not match the name on the URL ({name})",
                nmeta.name
            )));
        }
        Ok(())
    }

    /// Non-PUT update on the main resource, `/status`, or `/scale` (PATCH /
    /// SSA / `/scale` commit / internal tests): single pinned attempt returning
    /// `storage_race` to the caller's outer retry loop.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn cr_update(
        &self,
        r: &CrRef,
        ns: &str,
        name: &str,
        new: Value,
        mut nmeta: ObjectMeta,
        sub: &str,
        w: CrWrite<'_>,
    ) -> ApiResult<Value> {
        Self::cr_check_update_name(r, ns, name, &mut nmeta)?;
        let Some(want) = parse_rv(&nmeta.resource_version)? else {
            return Err(cr_unconditional_update_invalid(r, name));
        };
        self.cr_update_attempt(r, ns, name, new, nmeta, sub, w, Some(want), None)
            .await?
            .ok_or_else(|| ApiError::conflict_modified(r.gr(), name).storage_race())
    }

    /// Executes one CR `GuaranteedUpdate` attempt. Returns `Ok(None)` on a CAS
    /// conflict during a client PUT (`is_put = true`) so the caller retries
    /// from the original input against the winning stored object
    /// (`etcd3/store.go:617`).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn cr_update_attempt(
        &self,
        r: &CrRef,
        ns: &str,
        name: &str,
        mut new: Value,
        mut nmeta: ObjectMeta,
        sub: &str,
        w: CrWrite<'_>,
        pre_want: Option<Revision>,
        live: Option<(KvEntry, Value)>,
    ) -> ApiResult<Option<Value>> {
        let is_put = pre_want.is_none();
        let key = r.key(ns, name);
        let (entry, old) = if let Some(live) = live {
            live
        } else {
            let entry = self
                .cr_entry(r, &key, name)
                .await?
                .ok_or_else(|| ApiError::not_found(r.gr(), name).storage_race())?;
            if let Some(want) = pre_want {
                if entry.mod_rev != want {
                    return Err(ApiError::conflict_modified(r.gr(), name).storage_race());
                }
            }
            let rv = rv_string(entry.mod_rev);
            let old =
                with_conversions(|| decode_storage(&entry.value, &r.crd, &r.ver, &rv)).await?;
            (entry, old)
        };
        let ometa = stored_meta(&old)?;
        if is_put && !nmeta.uid.is_empty() && nmeta.uid != ometa.uid {
            return Err(ApiError::update_precondition_uid(
                r.gr(),
                name,
                &r.upstream_key(ns, name),
                &nmeta.uid,
                &ometa.uid,
            ));
        }
        let a = Admit {
            op: AdmissionOperation::Update,
            ns,
            name,
            sub,
            ns_pin: None,
        };
        if sub != "scale" {
            self.cr_admit_mutate(r, &a, &mut new, &mut nmeta, Some((&old, &ometa)), w)
                .await?;
            let _ = dedup_owner_references(&mut nmeta.owner_references, true);
        }
        if is_put {
            // Upstream `registry/generic/registry/store.go:730-809`:
            // RV check runs AFTER mutating admission on client PUT.
            let Some(want) = parse_rv(&nmeta.resource_version)? else {
                return Err(cr_unconditional_update_invalid(r, name));
            };
            if entry.mod_rev != want {
                return Err(ApiError::conflict_modified(r.gr(), name).storage_race());
            }
        }
        if sub != "scale" {
            nmeta.resource_version = rv_string(entry.mod_rev);
        }
        let (mut obj, meta) =
            cr_merge_update_fields(r, sub, new, nmeta, &old, &ometa, w.tracking, self.now())?;
        set_meta(&mut obj, &meta)?;
        let scope = if sub == "status" {
            Scope::Status
        } else {
            Scope::Object
        };
        validate(&r.crd, &r.ver, &obj, &meta, Some((&old, &ometa)), scope)?;
        if sub == "scale" {
            // Upstream `store.go:825` (parent CRD schema validation) ->
            // `store.go:849` (`toScaleUpdateValidation`,
            // `customresource/etcd.go:230-241`): project `Scale` from the
            // updated CR AFTER parent schema validation, then run validating
            // admission.
            let new_scale = scale_of(r, &obj, false)?;
            let old_scale = scale_of(r, &old, false)?;
            self.cr_admit_scale_validate(r, ns, name, &old_scale, &new_scale, w)
                .await?;
        } else {
            self.cr_admit_validate(r, &a, &obj, &meta, Some((&old, &ometa)), w)
                .await?;
        }
        let expect = ExpectRev::Exact(entry.mod_rev);
        let delete_now = meta.finalizers.is_empty()
            && ometa.deletion_timestamp.is_some()
            && ometa.deletion_grace_period_seconds.is_none_or(|g| g == 0);
        if delete_now {
            // The removal's own revision (`deleteWithoutFinalizers`,
            // `generic/registry/store.go:723-753`).
            let mut at = entry.mod_rev;
            if !w.dry_run {
                let mut deleted = false;
                for _ in 0..ALLOC_ATTEMPTS {
                    let charge = if r.crd.namespaced {
                        let req = ChargeReq {
                            ns,
                            name,
                            key: &key,
                            enforce: false,
                            dry_run: false,
                            bump_gen: false,
                        };
                        Box::pin(self.quota_charge_cr(
                            &req,
                            &r.crd.group,
                            &r.crd.spec_plural,
                            false,
                        ))
                        .await?
                    } else {
                        QuotaCharge::none()
                    };
                    let res = self
                        .cr_put(
                            r,
                            name,
                            &key,
                            expect,
                            None,
                            None,
                            &charge.ops,
                            Fence::Write,
                            None,
                            None,
                        )
                        .await?;
                    drop(charge);
                    match res {
                        PutOutcome::Committed(put) => {
                            deleted = true;
                            at = put.rev;
                            break;
                        }
                        // No namespace fence on an update: unreachable.
                        PutOutcome::SideConflict | PutOutcome::NamespaceChanged => {}
                        PutOutcome::ObjectConflict => {
                            return if is_put {
                                Ok(None)
                            } else {
                                Err(ApiError::conflict_modified(r.gr(), name).storage_race())
                            };
                        }
                    }
                }
                if !deleted {
                    return Err(alloc_exhausted());
                }
            }
            set_rv(&mut obj, &rv_string(at));
            return Ok(Some(obj));
        }
        if w.dry_run {
            set_rv(&mut obj, &rv_string(entry.mod_rev));
            return Ok(Some(obj));
        }
        let enc = match sub {
            "status" => Encode::Splice {
                raw: &entry.value,
                obj: &obj,
                part: Splice::Status,
            },
            "scale" => Encode::Splice {
                raw: &entry.value,
                obj: &obj,
                part: Splice::Scale,
            },
            _ => Encode::Full(&obj),
        };
        // A storage migration rewrite always commits (see
        // `WriteOpts::storage_rewrite`); a changed storage version already
        // differs in bytes, a rotated KMS key does not.
        if !w.storage_rewrite()
            && with_conversions(|| enc.bytes(&r.crd, &r.ver)).await? == entry.value.as_ref()
        {
            return Ok(Some(old));
        }
        let PutOutcome::Committed(put) = self
            .cr_put(
                r,
                name,
                &key,
                expect,
                Some(enc),
                Some(&entry.value),
                &[],
                Fence::Write,
                None,
                None,
            )
            .await?
        else {
            return if is_put {
                Ok(None)
            } else {
                Err(ApiError::conflict_modified(r.gr(), name).storage_race())
            };
        };
        if let Some(o) = put.obj {
            obj = o;
        }
        set_rv(&mut obj, &rv_string(put.rev));
        Ok(Some(obj))
    }

    // -----------------------------------------------------------------------
    // PATCH / APPLY
    // -----------------------------------------------------------------------

    /// Upstream `staging/src/k8s.io/apiextensions-apiserver/pkg/apiserver/customresource_handler.go:397`
    /// -> `staging/src/k8s.io/apiserver/pkg/endpoints/handlers/patch.go:86-96`:
    /// check patch content-type (`415` for strategic-merge or unsupported) first,
    /// then require a non-empty object name (`400 "name must be provided"`),
    /// before negotiating output and validating `PatchOptions`.
    async fn cr_patch_reply(&self, c: &Call<'_, '_>, r: &CrRef) -> ApiResult<RestReply> {
        let kind = patch_kind(c.req.content_type)?;
        if kind == Some(PatchKind::Strategic) {
            // Before anything is read: an absent object is `415`, not `404`.
            return Err(ApiError::unsupported_patch(NO_STRATEGIC_MERGE));
        }
        if c.name().is_empty() {
            return Err(ApiError::bad_request("name must be provided"));
        }
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        check_patch_options(kind.is_none(), c.q().field_manager, c.q().force())?;
        match kind {
            Some(kind) => self.cr_merge_patch(c, r, n, kind).await,
            None => self.cr_apply(c, r, n).await,
        }
    }

    async fn cr_merge_patch(
        &self,
        c: &Call<'_, '_>,
        r: &CrRef,
        n: Negotiated,
        kind: PatchKind,
    ) -> ApiResult<RestReply> {
        crate::rest::validate_json_patch_syntax(c.req.body)?;
        let fv = c.q().field_validation;
        let ns = c.ns;
        let w = CrWrite {
            dry_run: c.q().dry_run(),
            tracking: Tracking::Update(&c.manager),
            identity: Some(c.req.identity),
            options: ClientOptions::write(c.q()),
        };
        let pinned = patch_pinned_rv(kind, c.req.body);
        let mut budget = PatchRetry::new();
        while budget.next_round().await {
            let (entry, cur) = self.cr_fetch(r, ns, c.name()).await?;
            let cur_json = json(&cur, false)?;
            let (patched, mut warnings) = patch::apply_untyped(kind, &cur_json, c.req.body, fv)?;
            let (submitted_av, submitted_kind) = inspect_cr_patch_type_meta(&patched, c.req.body)?;
            let decode_ver = if c.info.subresource == "status" {
                resolve_status_patch_version(&r.crd, &submitted_av, c.req.body)?
            } else {
                r.ver.as_ref()
            };
            // A /status patch can select a different declared version.
            // Compare against that version's view of the same revision,
            // including its defaults. A conversion failure has the same
            // redacted decode error in either direction.
            let submitted_old;
            let old = if decode_ver.name != r.ver.name && decode_ver.schema.has_stored_relaxation()
            {
                let rv = rv_string(entry.mod_rev);
                submitted_old =
                    with_conversions(|| decode_storage(&entry.value, &r.crd, decode_ver, &rv))
                        .await
                        .map_err(|_conversion_err| {
                            crate::rest::patch_decode_invalid(
                                c.req.body,
                                STATUS_PATCH_CONVERT_FAILED,
                            )
                        })?;
                &submitted_old
            } else {
                &cur
            };
            let (mut obj, w2) = decode_write(decode_ver, &patched, fv, Some(old)).map_err(|e| {
                map_cr_patch_decode_err(c.req.body, "failed to decode patched object", e)
            })?;
            warnings.extend(w2);
            let mut meta = meta_of(&obj, fv, &mut warnings).map_err(|e| {
                map_cr_patch_decode_err(c.req.body, "failed to decode patched object metadata", e)
            })?;
            if let Some(w_msg) = dedup_owner_references(&mut meta.owner_references, true) {
                warnings.push(w_msg);
                set_meta(&mut obj, &meta)?;
            }
            if c.info.subresource == "status" {
                if decode_ver.name != r.ver.name {
                    if let Some(map) = obj.as_object_mut() {
                        map.insert("kind".to_owned(), Value::from(r.crd.names.kind.clone()));
                    }
                    // Upstream `patch.go` converts the patched object while
                    // decoding it, so any conversion failure is a `422`
                    // decode error citing only the submitted patch bytes —
                    // never a `500`, and never webhook-returned text (which
                    // may quote stored field values).
                    obj = with_conversions(|| convert(obj.clone(), &r.crd, &r.ver))
                        .await
                        .map_err(|_conversion_err| {
                            crate::rest::patch_decode_invalid(
                                c.req.body,
                                STATUS_PATCH_CONVERT_FAILED,
                            )
                        })?;
                    // Conversion uses stored-mode pruning so unchanged legacy
                    // fields survive, so finish pruning the request-version
                    // candidate against `cur` from this same fetch before
                    // admission. Decode diagnostics and defaults stay tied to
                    // the submitted version.
                    obj = ratchet_candidate(obj, &r.ver, Some(&cur))?;
                } else {
                    stamp_cr_gvk(&mut obj, &r.crd, &r.ver);
                }
            } else {
                check_cr_patch_gvk(&submitted_av, &submitted_kind, &r.crd, &r.ver, c.req.body)?;
            }
            let read_rv = rv_string(entry.mod_rev);
            let matched = check_apply_rv(
                r.gr(),
                c.name(),
                Some(&meta.resource_version),
                entry.mod_rev,
            )?;
            if matched {
                meta.resource_version = read_rv;
            } else {
                meta.resource_version.clear();
            }
            match self
                .cr_update(r, ns, c.name(), obj, meta, c.info.subresource, w)
                .await
            {
                Ok(out) => return self.cr_object_reply(c, r, n, 200, &out, warnings),
                Err(e) if e.is_storage_race() && !pinned => {}
                Err(e) => return Err(e),
            }
        }
        Err(ApiError::patch_retry_timeout())
    }

    /// Server-side apply (`application/apply-patch+yaml`).
    async fn cr_apply(&self, c: &Call<'_, '_>, r: &CrRef, n: Negotiated) -> ApiResult<RestReply> {
        let ns = c.ns;
        let name = c.name();
        let sub = c.info.subresource;
        let o = r.ssa();
        let w = CrWrite {
            dry_run: c.q().dry_run(),
            tracking: Tracking::Applied,
            identity: Some(c.req.identity),
            options: ClientOptions::write(c.q()),
        };
        let mut create_ok = false;
        let mut budget = PatchRetry::new();
        while budget.next_round().await {
            let key = r.key(ns, name);
            let live = match self.cr_entry(r, &key, name).await? {
                Some(e) => {
                    let rv = rv_string(e.mod_rev);
                    let v =
                        with_conversions(|| decode_storage(&e.value, &r.crd, &r.ver, &rv)).await?;
                    Some((e.mod_rev, v))
                }
                None => None,
            };
            if live.is_none() && !sub.is_empty() {
                return Err(ApiError::not_found(r.gr(), name));
            }
            if live.is_none() && !create_ok {
                // Apply-create is a create: `patch` permission alone is
                // not enough (dry run included).
                self.authorize_cr_create(r, ns, name, c.req.identity)?;
                create_ok = true;
            }
            let live_meta = match &live {
                Some((_, v)) => Some(stored_meta(v)?),
                None => None,
            };
            let req = ApplyRequest {
                body: c.req.body,
                manager: &c.manager,
                force: c.q().force() == Some(true),
                validation: c.q().field_validation,
                sub,
                now: self.now(),
            };
            let applied = {
                let lv = live
                    .as_ref()
                    .zip(live_meta.as_ref())
                    .map(|((_, v), m)| CrLive {
                        obj: v,
                        managed: &m.managed_fields,
                        uid: &m.uid,
                    });
                cr_apply(&r.target(&o), lv.as_ref(), &req)?
            };
            let obj: Value = serde_json::from_slice(&applied.json)
                .map_err(|e| ApiError::internal(format!("failed to decode applied object: {e}")))?;
            let obj = with_conversions(|| convert(obj.clone(), &r.crd, &r.ver)).await?;
            let mut obj = ratchet_candidate(obj, &r.ver, live.as_ref().map(|(_, v)| v))?;
            check_gvk(&obj, &r.crd, &r.ver)?;
            let mut meta = stored_meta(&obj)?;
            meta.managed_fields = applied.managed;
            if meta.name.is_empty() {
                name.clone_into(&mut meta.name);
            }
            if meta.name != name {
                return Err(ApiError::bad_request(format!(
                    "the name of the object ({}) does not match the name on the URL ({name})",
                    meta.name
                )));
            }
            set_meta(&mut obj, &meta)?;
            let Some((rev, _)) = live else {
                check_create_uid(r.gr(), name, &meta.uid)?;
                meta.uid.clear();
                meta.resource_version.clear();
                match self.cr_create(r, ns, obj, meta, w).await {
                    Ok(out) => return self.cr_object_reply(c, r, n, 201, &out, applied.warnings),
                    Err(e) if e.code() == 409 && e.reason() == "AlreadyExists" => continue,
                    Err(e) => return Err(e),
                }
            };
            let pinned = check_apply_rv(r.gr(), name, applied.pinned.as_deref(), rev)?;
            if applied.pinned.is_some() && !pinned {
                return Err(cr_unconditional_update_invalid(r, name));
            }
            meta.resource_version = rv_string(rev);
            match self.cr_update(r, ns, name, obj, meta, sub, w).await {
                Ok(out) => return self.cr_object_reply(c, r, n, 200, &out, applied.warnings),
                Err(e) if e.is_storage_race() && !pinned => {}
                Err(e) => return Err(e),
            }
        }
        Err(ApiError::patch_retry_timeout())
    }

    // -----------------------------------------------------------------------
    // SCALE
    // -----------------------------------------------------------------------

    async fn cr_put_scale_reply(&self, c: &Call<'_, '_>, r: &CrRef) -> ApiResult<RestReply> {
        let n = negotiate_scale(c.req.accept, EndpointKind::Other)?;
        check_write_options("UpdateOptions", c.q().field_manager)?;
        let (scale, warnings) = decode_typed::<Scale>(c.req, c.q())?;
        let out = self.cr_write_scale(c, r, &scale, None).await?;
        with_warnings(scale_reply(c, n, 200, &out), warnings)
    }

    async fn cr_patch_scale_reply(&self, c: &Call<'_, '_>, r: &CrRef) -> ApiResult<RestReply> {
        let n = negotiate_scale(c.req.accept, EndpointKind::Other)?;
        let kind = patch_kind(c.req.content_type)?;
        if kind == Some(PatchKind::Strategic) {
            return Err(ApiError::unsupported_patch(NO_STRATEGIC_MERGE));
        }
        check_patch_options(kind.is_none(), c.q().field_manager, c.q().force())?;
        let Some(kind) = kind else {
            return self.cr_apply_scale(c, r, n).await;
        };
        crate::rest::validate_json_patch_syntax(c.req.body)?;
        let fv = c.q().field_validation;
        let opts = rk_wire::DecodeOptions::with_validation(fv);
        let pinned = patch_pinned_rv(kind, c.req.body);
        let mut budget = PatchRetry::new();
        while budget.next_round().await {
            let (entry, obj) = self.cr_fetch(r, c.ns, c.name()).await?;
            let cur = scale_of(r, &obj, false)?;
            let cur_json = encode_msg(&cur, WireFormat::Json, false)?;
            let (patched, mut warnings) = patch::apply::<Scale>(kind, &cur_json, c.req.body, fv)?;
            let scale: Scale = crate::rest::decode_patched_typed(
                kind,
                &patched,
                c.req.body,
                &opts,
                &mut warnings,
                |s: &mut Scale| &mut s.type_meta,
                ("autoscaling/v1", "Scale"),
                crate::rest::MissingApiVersionPolicy::StampCanonical,
            )?;
            // Preserve the patched object's inherited `metadata.resourceVersion`
            // independently of the client's retry precondition (`pinned`), matching
            // upstream `endpoints/handlers/patch.go:334`.
            match self.cr_write_scale(c, r, &scale, Some((entry, obj))).await {
                Ok(out) => return with_warnings(scale_reply(c, n, 200, &out), warnings),
                Err(e) if e.is_storage_race() && !pinned => {}
                Err(e) => return Err(e),
            }
        }
        Err(ApiError::patch_retry_timeout())
    }

    /// Writes `scale.spec.replicas` through the `specReplicasPath` (onto
    /// `base`, the object the scale was computed from, when given).
    ///
    /// For client PUT (`base.is_none()`), follows upstream
    /// `apiextensions-apiserver/pkg/registry/customresource/etcd.go:188-368` +
    /// `store.go:721-809` + `etcd3/store.go:617`: each attempt reads the
    /// current CR, checks the UID precondition, runs `Scale` mutating admission
    /// once, validates `Scale` and checks RV (`409` / explicit `"0"` `422`),
    /// runs `Scale` validating admission, and commits with retry on CAS conflict.
    #[allow(clippy::too_many_lines)]
    async fn cr_write_scale(
        &self,
        c: &Call<'_, '_>,
        r: &CrRef,
        scale: &Scale,
        mut base: Option<(KvEntry, Value)>,
    ) -> ApiResult<Scale> {
        let Some(paths) = r.ver.scale.as_ref() else {
            return Err(ApiError::route_not_found());
        };
        // Upstream `endpoints/handlers/update.go:145-154` + `registry/rest/meta.go:47`:
        // fill an omitted namespace from the URL (clear on cluster-scoped) and
        // reject mismatched namespace or name with `400` BEFORE admission runs.
        let mut scale = scale.clone();
        ensure_ns(&r.crd, c.ns, &mut scale.metadata)?;
        crate::subresource::check_scale_name(c.name(), &scale)?;
        let is_put = base.is_none();
        let w = CrWrite {
            dry_run: c.q().dry_run(),
            tracking: Tracking::Update(&c.manager),
            identity: Some(c.req.identity),
            options: ClientOptions::write(c.q()),
        };
        let segs = scale_path_segments(&paths.spec_replicas_path);
        let version_paths_owned = cr_scale_version_paths(r);
        let version_paths: Vec<(&str, Option<&[&str]>)> = version_paths_owned
            .iter()
            .map(|(v, p)| (v.as_str(), p.as_deref()))
            .collect();
        let api_version = r.crd.api_version(&r.ver.name);
        // F-308: a PUT retries lost races until the request deadline; a
        // PATCH runs one attempt here (its own loop re-reads and re-patches).
        let mut budget = PatchRetry::new();
        while base.is_some() || (is_put && budget.next_round().await) {
            let (entry, mut obj) = match base.take() {
                Some(b) => b,
                None => self.cr_fetch(r, c.ns, c.name()).await?,
            };
            let ometa = stored_meta(&obj)?;
            // `ScaleREST.Update` (`customresource/etcd.go:188-206, 308-310`):
            // `scaleUpdatedObjectInfo.Preconditions` forwards the PUT body's
            // `metadata.uid` to `genericregistry.Store.Update`.
            if !scale.metadata.uid.is_empty() && scale.metadata.uid != ometa.uid {
                return if is_put {
                    Err(ApiError::update_precondition_uid(
                        r.gr(),
                        c.name(),
                        &r.upstream_key(c.ns, c.name()),
                        &scale.metadata.uid,
                        &ometa.uid,
                    ))
                } else {
                    Err(ApiError::conflict(
                        r.gr(),
                        c.name(),
                        &format!(
                            "Precondition failed: UID in precondition: {}, UID in object meta: {}",
                            scale.metadata.uid, ometa.uid
                        ),
                    ))
                };
            }
            if !is_put {
                validate_scale(r, &scale)?;
                let pinned = check_apply_rv(
                    r.gr(),
                    c.name(),
                    Some(&scale.metadata.resource_version),
                    entry.mod_rev,
                )?;
                if !scale.metadata.resource_version.is_empty() && !pinned {
                    return Err(cr_unconditional_update_invalid(r, c.name()));
                }
            }
            let old = scale_of(r, &obj, false)?;
            // Upstream `apiextensions-apiserver/pkg/registry/customresource/etcd.go:336`:
            // pass the submitted `Scale` (with URL namespace filled) to mutating
            // admission (never copy the parent's `status.replicas` or RV in beforehand).
            let mut admitted = self
                .cr_admit_scale_mutate(r, c.ns, c.name(), &old, &scale, w)
                .await?;
            ensure_ns(&r.crd, c.ns, &mut admitted.metadata)?;
            crate::subresource::check_scale_name(c.name(), &admitted)?;
            validate_scale(r, &admitted)?;
            if !admitted.metadata.uid.is_empty() && admitted.metadata.uid != ometa.uid {
                return Err(ApiError::conflict(
                    r.gr(),
                    c.name(),
                    &format!(
                        "Precondition failed: UID in precondition: {}, UID in object meta: {}",
                        admitted.metadata.uid, ometa.uid
                    ),
                ));
            }
            let post_pinned = check_apply_rv(
                r.gr(),
                c.name(),
                Some(&admitted.metadata.resource_version),
                entry.mod_rev,
            )?;
            if !admitted.metadata.resource_version.is_empty() && !post_pinned {
                return Err(cr_unconditional_update_invalid(r, c.name()));
            }
            // Upstream `apiextensions-apiserver/pkg/apiserver/customresource_handler.go:708`
            // + `etcd.go:316-367`: track `/scale` updates in `autoscaling/v1.Scale`
            // space via `ScaleHandler` mapping the replicas path of every served
            // CRD version so cross-version ownership transfers cleanly, unowned
            // replicas stay untracked, and new entries sort without a timestamp.
            let mut attempt_w = w;
            let mut new_scale = old.clone();
            new_scale.spec.replicas = admitted.spec.replicas;
            let mut meta = stored_meta(&obj)?;
            match crate::ssa::track_scale_at(
                &api_version,
                &meta.managed_fields,
                &old,
                &new_scale,
                &c.manager,
                self.now(),
                &segs,
                &version_paths,
            ) {
                Some(m) => {
                    meta.managed_fields = m;
                    attempt_w.tracking = Tracking::Applied;
                }
                None => attempt_w.tracking = Tracking::Off,
            }
            set_path(
                &mut obj,
                &paths.spec_replicas_path,
                Value::from(admitted.spec.replicas),
            );
            set_meta(&mut obj, &meta)?;
            // `cr_update` runs parent CRD schema validation (`422`, `store.go:825`)
            // BEFORE `cr_admit_scale_validate` (`store.go:849`, projected `Scale`).
            match self
                .cr_update(r, c.ns, c.name(), obj, meta, "scale", attempt_w)
                .await
            {
                Ok(out) => return scale_of(r, &out, false),
                Err(e) if is_put && e.is_storage_race() => {}
                Err(e) => return Err(e),
            }
        }
        Err(if is_put {
            ApiError::patch_retry_timeout()
        } else {
            ApiError::conflict_modified(r.gr(), c.name())
        })
    }

    /// Server-side apply of an `autoscaling/v1.Scale` through `/scale`:
    /// the owners of the CRD's `specReplicasPath` become `Scale`
    /// `spec.replicas` managers, the apply runs in `Scale` space (conflicts,
    /// `force`), and the resulting ownership maps back onto that path.
    async fn cr_apply_scale(
        &self,
        c: &Call<'_, '_>,
        r: &CrRef,
        n: Negotiated,
    ) -> ApiResult<RestReply> {
        let Some(paths) = r.ver.scale.as_ref() else {
            return Err(ApiError::route_not_found());
        };
        let segs = scale_path_segments(&paths.spec_replicas_path);
        let version_paths_owned = cr_scale_version_paths(r);
        let version_paths: Vec<(&str, Option<&[&str]>)> = version_paths_owned
            .iter()
            .map(|(v, p)| (v.as_str(), p.as_deref()))
            .collect();
        let api_version = r.crd.api_version(&r.ver.name);
        let name = c.name();
        let req = ApplyRequest {
            body: c.req.body,
            manager: &c.manager,
            force: c.q().force() == Some(true),
            validation: c.q().field_validation,
            sub: "scale",
            now: self.now(),
        };
        let w = CrWrite {
            dry_run: c.q().dry_run(),
            tracking: Tracking::Applied,
            identity: Some(c.req.identity),
            options: ClientOptions::write(c.q()),
        };
        let mut budget = PatchRetry::new();
        while budget.next_round().await {
            let (entry, mut obj) = self.cr_fetch(r, c.ns, name).await?;
            let mut meta = stored_meta(&obj)?;
            let mut live = scale_of(r, &obj, false)?;
            live.metadata.managed_fields.clear();
            let out = crate::ssa::apply_cr_scale(
                &api_version,
                &meta.managed_fields,
                &live,
                &req,
                &segs,
                &version_paths,
            )?;
            let scale = &out.obj.scale;
            validate_scale(r, scale)?;
            if !scale.metadata.name.is_empty() && scale.metadata.name != name {
                return Err(ApiError::bad_request(format!(
                    "the name of the object ({}) does not match the name on the URL ({name})",
                    scale.metadata.name
                )));
            }
            let pinned = check_apply_rv(r.gr(), name, out.pinned.as_deref(), entry.mod_rev)?;
            if out.pinned.is_some() && !pinned {
                return Err(cr_unconditional_update_invalid(r, name));
            }
            let mut proposed = scale.clone();
            proposed.status = live.status.clone();
            proposed
                .metadata
                .resource_version
                .clone_from(&rv_string(entry.mod_rev));
            let scale = &self
                .cr_admit_scale_mutate(r, c.ns, name, &live, &proposed, w)
                .await?;
            validate_scale(r, scale)?;
            let post_pinned = check_apply_rv(
                r.gr(),
                name,
                Some(&scale.metadata.resource_version),
                entry.mod_rev,
            )?;
            if !scale.metadata.resource_version.is_empty() && !post_pinned {
                return Err(cr_unconditional_update_invalid(r, name));
            }
            set_path(
                &mut obj,
                &paths.spec_replicas_path,
                Value::from(scale.spec.replicas),
            );
            meta.managed_fields = out.obj.parent_managed;
            meta.resource_version = rv_string(entry.mod_rev);
            set_meta(&mut obj, &meta)?;
            match self.cr_update(r, c.ns, name, obj, meta, "scale", w).await {
                Ok(written) => {
                    let s = scale_of(r, &written, false)?;
                    return with_warnings(scale_reply(c, n, 200, &s), out.warnings);
                }
                Err(e) if !pinned && e.is_storage_race() => {}
                Err(e) => return Err(e),
            }
        }
        Err(ApiError::patch_retry_timeout())
    }

    // -----------------------------------------------------------------------
    // DELETE
    // -----------------------------------------------------------------------

    /// Removes a corrupt (undecodable) custom resource entry under
    /// `ignoreStoreReadErrorWithClusterBreakingPotential: true`; returns
    /// `Ok(None)` on CAS race. Re-checks `unsafe-delete-ignore-read-errors`
    /// (with fresh RBAC) and any pinned `preconditions.resourceVersion` on
    /// every retry as defense-in-depth.
    #[allow(clippy::too_many_arguments)]
    async fn cr_unsafe_delete_corrupt(
        &self,
        r: &CrRef,
        ns: &str,
        name: &str,
        key: &str,
        entry: &KvEntry,
        opts: &DeleteOptions,
        w: CrWrite<'_>,
    ) -> ApiResult<Option<Value>> {
        self.authorize_cr_unsafe_delete(r, ns, name, w.identity)
            .await?;
        if let Some(want) = opts
            .preconditions
            .as_deref()
            .and_then(|p| p.resource_version.as_deref())
        {
            let have = rv_string(entry.mod_rev);
            if want != have {
                return Err(ApiError::precondition_rv(
                    &r.crd.group,
                    &r.crd.names.kind,
                    name,
                    want,
                    &have,
                ));
            }
        }
        if !w.dry_run
            && !matches!(
                self.cr_put(
                    r,
                    name,
                    key,
                    ExpectRev::Exact(entry.mod_rev),
                    None,
                    None,
                    &[],
                    Fence::Write,
                    None,
                    None,
                )
                .await?,
                PutOutcome::Committed(_)
            )
        {
            return Ok(None);
        }
        let mut meta = Map::new();
        meta.insert("name".to_owned(), Value::from(name));
        if !ns.is_empty() {
            meta.insert("namespace".to_owned(), Value::from(ns));
        }
        meta.insert(
            "resourceVersion".to_owned(),
            Value::from(rv_string(entry.mod_rev)),
        );
        let mut synth = Map::new();
        synth.insert(
            "apiVersion".to_owned(),
            Value::from(r.crd.api_version(&r.ver.name)),
        );
        synth.insert("kind".to_owned(), Value::from(r.crd.names.kind.clone()));
        synth.insert("metadata".to_owned(), Value::Object(meta));
        Ok(Some(Value::Object(synth)))
    }

    /// Authorizes the extra `unsafe-delete-ignore-read-errors` verb up front
    /// before reading storage (`endpoints/handlers/delete.go:157`).
    async fn authorize_cr_unsafe_delete(
        &self,
        r: &CrRef,
        ns: &str,
        name: &str,
        identity: Option<&Identity>,
    ) -> ApiResult<()> {
        let Some(id) = identity else {
            return Ok(());
        };
        self.ensure_rbac_fresh().await?;
        check(
            &*self.authz,
            &AuthzAttributes {
                identity: id,
                verb: "unsafe-delete-ignore-read-errors",
                resource_request: true,
                api_group: &r.crd.group,
                api_version: &r.ver.name,
                resource: &r.crd.names.plural,
                subresource: "",
                namespace: ns,
                name,
                path: "",
                field_selector: "",
                label_selector: "",
            },
        )
    }

    /// Computes the quota release ops for deleting a namespaced custom resource.
    async fn cr_delete_quota_charge(
        &self,
        r: &CrRef,
        ns: &str,
        name: &str,
        key: &str,
    ) -> ApiResult<QuotaCharge<'_>> {
        if !r.crd.namespaced {
            return Ok(QuotaCharge::none());
        }
        let req = ChargeReq {
            ns,
            name,
            key,
            enforce: false,
            dry_run: false,
            bump_gen: false,
        };
        Box::pin(self.quota_charge_cr(&req, &r.crd.group, &r.crd.spec_plural, false)).await
    }

    /// DELETE of one custom resource, upstream's generic `Store.Delete`
    /// (`apiextensions-apiserver/pkg/registry/customresource/etcd.go:44-74`,
    /// `apiserver/pkg/registry/generic/registry/store.go:1203-1301`) for a
    /// strategy without graceful deletion, driven by the same [`DeleteFlow`]
    /// as built-in kinds. `identity` is the admitted caller (`None`: the
    /// finalization controller); `collection`: an item of a DELETE
    /// collection, whose admission sees the original options.
    ///
    /// The first read chooses, once (`store.go:1236-1247`): an object with
    /// finalizers, or whose GC finalizers the options change, takes the
    /// finalizer update ([`Self::cr_delete_update`]); any other is removed
    /// directly ([`Self::cr_delete_remove`]). Storage errors name the key
    /// upstream reports ([`CrRef::upstream_key`]). Rounds run until the
    /// request deadline ([`Rounds`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn cr_delete(
        &self,
        r: &CrRef,
        ns: &str,
        name: &str,
        opts: &DeleteOptions,
        dry_run: bool,
        identity: Option<&Identity>,
        collection: bool,
    ) -> ApiResult<DeleteOutcome<Value>> {
        validate_delete_options(opts)?;
        let unsafe_ignore_read_errors =
            opts.ignore_store_read_error_with_cluster_breaking_potential == Some(true);
        if unsafe_ignore_read_errors {
            self.authorize_cr_unsafe_delete(r, ns, name, identity)
                .await?;
        }
        let key = r.key(ns, name);
        let w = CrWrite {
            dry_run,
            tracking: Tracking::Off,
            identity,
            options: ClientOptions::delete(opts, collection),
        };
        let d = CrDel {
            r,
            ns,
            name,
            key: &key,
            opts,
            w,
        };
        let pinned_rv = opts
            .preconditions
            .as_deref()
            .is_some_and(|p| p.resource_version.is_some());
        let mut flow = CrFlow::new(pinned_rv, dry_run);
        // Refreshes, phase changes and lost writes retry until the request
        // deadline.
        let mut rounds = Rounds::of_request();
        while rounds.next().await {
            let read = match flow.take_read() {
                Some(read) => read,
                None => self.cr_entry(r, &key, name).await?,
            };
            let entry = read.ok_or_else(|| ApiError::not_found(r.gr(), name))?;
            let rv = rv_string(entry.mod_rev);
            let obj = match with_conversions(|| decode_storage(&entry.value, &r.crd, &r.ver, &rv))
                .await
            {
                // Upstream `storage/etcd3/store.go:1233-1235` +
                // `corrupt_obj_deleter.go:135`: a decodable object returns
                // 409 Conflict even for a fully authorized caller.
                Ok(_) if unsafe_ignore_read_errors => {
                    return Err(ApiError::storage_invalid_obj_conflict(
                        r.gr(),
                        name,
                        &r.upstream_key(ns, name),
                        "unsafe deletion is not allowed because the object is decodable from storage",
                    ));
                }
                Ok(obj) => obj,
                Err(_) if unsafe_ignore_read_errors => {
                    match self
                        .cr_unsafe_delete_corrupt(r, ns, name, &key, &entry, opts, w)
                        .await?
                    {
                        Some(synth) => return Ok(DeleteOutcome::Deleted(synth)),
                        None => continue,
                    }
                }
                Err(e) => return Err(e),
            };
            match flow.begin(entry.mod_rev) {
                Begin::Run => {}
                Begin::Fail(e) => return Err(e),
                Begin::AlreadyDeleting(found) => return Ok(DeleteOutcome::Pending(found)),
            }
            if let Some(out) = Box::pin(self.cr_delete_round(d, &entry, obj, &mut flow)).await? {
                return Ok(out);
            }
        }
        Err(ApiError::patch_retry_timeout())
    }

    /// One round of [`Self::cr_delete`] on the object read at `entry`: the
    /// preconditions (the registry's on the first read, storage's on every
    /// later one), then the chosen step. `Ok(None)` = read again.
    async fn cr_delete_round(
        &self,
        d: CrDel<'_>,
        entry: &KvEntry,
        obj: Value,
        flow: &mut CrFlow,
    ) -> ApiResult<Option<DeleteOutcome<Value>>> {
        let meta = stored_meta(&obj)?;
        if flow.is_first() {
            // `rest.BeforeDelete` (`rest/delete.go:84-103`).
            check_preconditions(d.r, &meta, d.opts)?;
            let mut probe = meta.clone();
            let gc_changed = apply_gc_finalizers(
                &mut probe,
                d.opts,
                crate::kind::GarbageCollectionPolicy::DeleteDependents,
            );
            flow.enter(if meta.finalizers.is_empty() && !gc_changed {
                Phase::Remove {
                    last: None,
                    rv: None,
                    recount: false,
                }
            } else {
                Phase::Update
            });
        } else {
            let p = d.opts.preconditions.as_deref();
            let uid = p.and_then(|p| p.uid.as_deref());
            let rv = flow.storage_rv(p.and_then(|p| p.resource_version.as_deref()));
            if let Err(e) = storage_preconditions(d.r, d.ns, d.name, uid, rv, &meta) {
                flow.failed(entry.mod_rev, e)?;
                return Ok(None);
            }
        }
        if matches!(flow.phase, Phase::Update) {
            self.cr_delete_update(d, entry, obj, meta, flow).await
        } else {
            self.cr_delete_remove(d, entry, obj, &meta, flow).await
        }
    }

    /// The finalizer update (`store.go:1116-1199`) on `obj` for a strategy
    /// without graceful deletion: admission, the GC finalizers, then the
    /// object marked as deleting while finalizers remain
    /// ([`DeleteOutcome::Pending`]) or `errDeleteNow` when none do. A
    /// candidate whose storage bytes equal the stored ones is not written
    /// ([`Self::cr_confirm_unchanged`]); a preview never writes. `Ok(None)`
    /// = read again.
    async fn cr_delete_update(
        &self,
        d: CrDel<'_>,
        entry: &KvEntry,
        mut obj: Value,
        mut meta: ObjectMeta,
        flow: &mut CrFlow,
    ) -> ApiResult<Option<DeleteOutcome<Value>>> {
        if let Err(e) = self.cr_admit_delete(d.r, d.name, &obj, &meta, d.w).await {
            flow.failed(entry.mod_rev, e)?;
            return Ok(None);
        }
        apply_gc_finalizers(
            &mut meta,
            d.opts,
            crate::kind::GarbageCollectionPolicy::DeleteDependents,
        );
        if meta.finalizers.is_empty() {
            return Ok(match flow.delete_now(entry.mod_rev) {
                Next::Done(()) => Some(DeleteOutcome::Unfilled(d.r.empty_object())),
                Next::Retry => None,
            });
        }
        // `markAsDeleting` (`store.go:1094-1101`): a later (or missing)
        // `deletionTimestamp` moves to now, the period to 0.
        mark_as_deleting(&mut meta, self.now());
        set_meta(&mut obj, &meta)?;
        if d.w.dry_run {
            return Ok(Some(DeleteOutcome::Pending(obj)));
        }
        let enc = Encode::Splice {
            raw: &entry.value,
            obj: &obj,
            part: Splice::Metadata,
        };
        // `etcd3/store.go:555-585`: only a candidate whose storage bytes
        // equal the stored ones is not written.
        let candidate = with_conversions(|| enc.bytes(&d.r.crd, &d.r.ver)).await?;
        // The compared bytes are the ones committed (no second encoding).
        let enc = Encode::Encoded {
            bytes: &candidate,
            raw: &entry.value,
            obj: &obj,
            part: Splice::Metadata,
        };
        if candidate == entry.value {
            match self.cr_confirm_unchanged(d, entry, flow).await? {
                Some(rev) => set_rv(&mut obj, &rv_string(rev)),
                None => return Ok(None),
            }
        } else {
            let expect = ExpectRev::Exact(entry.mod_rev);
            match self
                .cr_put(
                    d.r,
                    d.name,
                    d.key,
                    expect,
                    Some(enc),
                    Some(&entry.value),
                    &[],
                    Fence::Write,
                    None,
                    None,
                )
                .await?
            {
                PutOutcome::Committed(put) => set_rv(&mut obj, &rv_string(put.rev)),
                PutOutcome::ObjectConflict
                | PutOutcome::SideConflict
                | PutOutcome::NamespaceChanged => {
                    flow.write_conflict();
                    return Ok(None);
                }
            }
        }
        Ok(Some(DeleteOutcome::Pending(obj)))
    }

    /// The finalizer update's result equals the stored bytes
    /// (`etcd3/store.go:562-585`): the revision it stands at, or `None` to
    /// read again. On a suggested state storage is read again
    /// ([`DeleteFlow::confirm_unchanged`]): the same bytes, the result
    /// stands at the revision read; changed or gone, the update runs again
    /// on that read ([`DeleteFlow::restart_on`]).
    async fn cr_confirm_unchanged(
        &self,
        d: CrDel<'_>,
        entry: &KvEntry,
        flow: &mut CrFlow,
    ) -> ApiResult<Option<Revision>> {
        if !flow.confirm_unchanged() {
            return Ok(Some(entry.mod_rev));
        }
        match self.cr_entry(d.r, d.key, d.name).await? {
            Some(fresh) if fresh.value == entry.value => Ok(Some(fresh.mod_rev)),
            read => {
                flow.restart_on(read);
                Ok(None)
            }
        }
    }

    /// `Storage.Delete` (`etcd3/store.go:371-470`) of the stored `obj`:
    /// removal admission of that object (its original finalizers included)
    /// and the fenced removal with its quota release. As on built-in kinds,
    /// an object that gained finalizers meanwhile is never removed: it
    /// returns to the finalizer update. `Ok(None)` = read again.
    async fn cr_delete_remove(
        &self,
        d: CrDel<'_>,
        entry: &KvEntry,
        obj: Value,
        meta: &ObjectMeta,
        flow: &mut CrFlow,
    ) -> ApiResult<Option<DeleteOutcome<Value>>> {
        let mut probe = meta.clone();
        apply_gc_finalizers(
            &mut probe,
            d.opts,
            crate::kind::GarbageCollectionPolicy::DeleteDependents,
        );
        if !probe.finalizers.is_empty() {
            flow.back_to_update();
            return Ok(None);
        }
        if let Err(e) = self.cr_admit_delete(d.r, d.name, &obj, meta, d.w).await {
            flow.failed(entry.mod_rev, e)?;
            return Ok(None);
        }
        let removed = self
            .cr_remove(d.r, d.ns, d.name, d.key, entry, obj, d.w.dry_run)
            .await?;
        if removed.is_none() {
            flow.write_conflict();
        }
        Ok(removed.map(DeleteOutcome::Deleted))
    }

    /// The fenced removal of the stored `obj` at exactly `entry`'s revision,
    /// releasing its quota usage in the same batch: the deleted object
    /// stamped with the delete revision, or `None` on a write conflict.
    #[allow(clippy::too_many_arguments)]
    async fn cr_remove(
        &self,
        r: &CrRef,
        ns: &str,
        name: &str,
        key: &str,
        entry: &KvEntry,
        mut obj: Value,
        dry_run: bool,
    ) -> ApiResult<Option<Value>> {
        if dry_run {
            return Ok(Some(obj));
        }
        let charge = self.cr_delete_quota_charge(r, ns, name, key).await?;
        let res = self
            .cr_put(
                r,
                name,
                key,
                ExpectRev::Exact(entry.mod_rev),
                None,
                None,
                &charge.ops,
                Fence::Write,
                None,
                None,
            )
            .await?;
        drop(charge);
        Ok(match res {
            // Upstream `etcd3/store.go:462`: stamp the deleted object with
            // the delete transaction's revision (for named DELETE;
            // `DeleteCollection` returns items as originally listed).
            PutOutcome::Committed(put) => {
                set_rv(&mut obj, &rv_string(put.rev));
                Some(obj)
            }
            PutOutcome::ObjectConflict
            | PutOutcome::SideConflict
            | PutOutcome::NamespaceChanged => None,
        })
    }

    async fn cr_delete_reply(&self, c: &Call<'_, '_>, r: &CrRef) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::Other)?;
        let opts = delete_options(c.req, c.q())?;
        let out = self
            .cr_delete(
                r,
                c.ns,
                c.name(),
                &opts,
                !opts.dry_run.is_empty(),
                Some(c.req.identity),
                false,
            )
            .await?;
        let obj = match out {
            DeleteOutcome::Deleted(obj) => {
                // DL6: custom resource stores keep `ReturnDeletedObject: false`
                // (`apiextensions-apiserver/pkg/registry/customresource/etcd.go:46-80`),
                // so a completed delete returns `Status{Success}` naming the
                // group and plural resource (`store.go:1458-1483`).
                let m = stored_meta(&obj)?;
                let gr = r.gr();
                let status = crate::rest::deleted_status(gr.group, gr.resource, &m);
                return crate::rest::status_reply(n, c.pretty(n), 200, &status);
            }
            // A dry-run `errDeleteNow` returns the empty object itself, not
            // a `Status` (`store.go:1272-1277`).
            DeleteOutcome::Unfilled(obj) => {
                return self.cr_object_reply(c, r, n, 200, &obj, Vec::new());
            }
            DeleteOutcome::Pending(obj) => obj,
        };
        let code = if opts.orphan_dependents == Some(false) {
            202
        } else {
            200
        };
        self.cr_object_reply(c, r, n, code, &obj, Vec::new())
    }

    async fn cr_delete_collection_reply(
        &self,
        c: &Call<'_, '_>,
        r: &CrRef,
    ) -> ApiResult<RestReply> {
        let n = negotiate(c.req.accept, EndpointKind::List)?;
        Self::validate_table_opts(c, n)?;
        // Upstream `endpoints/handlers/delete.go:242-247` validates
        // `ListOptions` (including `sendInitialEvents`) before decoding
        // `DeleteOptions` and before listing.
        let list = list_params(c.q());
        validate_list_params(&list)?;
        let opts = delete_options(c.req, c.q())?;
        check_delete_collection_options(&opts)?;
        let dry_run = !opts.dry_run.is_empty();
        let (meta, items) = self.cr_list(r, c.ns, &list).await?;
        for it in &items {
            // The collection's request deadline bounds every item: none
            // starts after it.
            crate::request_deadline::check()?;
            let m = stored_meta(it)?;
            match self
                .cr_delete(
                    r,
                    &m.namespace,
                    &m.name,
                    &opts,
                    dry_run,
                    Some(c.req.identity),
                    true,
                )
                .await
            {
                Ok(_) => {}
                Err(e) if e.code() == 404 => {}
                Err(e) => return Err(e),
            }
        }
        // Return the original list snapshot (upstream
        // `staging/src/k8s.io/apiserver/pkg/registry/generic/registry/store.go:1353,1452`).
        self.cr_items_reply(c, r, n, &meta, items)
    }

    /// Whether any custom resource is stored under `crd`'s own isolated
    /// prefix ([`isolated_prefix`]; one key is read): the finalization
    /// controller's probe of a CRD that is not `Established` now. The prefix
    /// comes from the immutable `spec.group` / `spec.names.plural` (a revoked
    /// CRD's `status.acceptedNames` may differ), and every failure — a prefix
    /// the CRD cannot own, a store error — propagates (the reconcile fails
    /// and stays dirty) instead of reading as "nothing stored".
    pub(crate) async fn has_custom_resources(&self, crd: &CompiledCrd) -> ApiResult<bool> {
        let prefix = isolated_prefix(crd)?;
        let page = self
            .store
            .list_page(prefix.as_bytes(), None, 1, None)
            .await
            .map_err(|e| ApiError::store(cr_gr(crd), "", &e))?;
        Ok(!page.entries.is_empty())
    }

    /// The finalization controller's `deleteInstances`: deletes every
    /// listed custom resource of `crd` (all namespaces), honouring their
    /// finalizers. Refuses to touch a prefix the CRD does not own
    /// ([`rk_crd::owns_prefix`]) or that overlaps any built-in storage
    /// prefix.
    ///
    /// Every delete (or deletion marking) is ONE transaction comparing the
    /// instance at exactly its **listed** `mod_revision` and the CRD key at
    /// exactly `crd.mod_rev` (the terminating revision the controller read)
    /// — nothing is ever re-fetched by name, so an instance of a CRD that
    /// was deleted and recreated meanwhile is never touched: the pass stops
    /// with [`Cleanup::raced`]. Store errors propagate (the reconcile fails
    /// and stays dirty).
    pub(crate) async fn delete_all_custom_resources(
        &self,
        crd: &Arc<CompiledCrd>,
    ) -> ApiResult<Cleanup> {
        let mut out = Cleanup::default();
        let Some(storage) = crd.storage().cloned() else {
            return Ok(out);
        };
        let prefix = isolated_prefix(crd)?;
        let r = CrRef {
            crd: Arc::clone(crd),
            ver: storage,
        };
        let (entries, _) = self
            .list_entries(&prefix, None)
            .await
            .map_err(|e| ApiError::store(r.gr(), "", &e))?;
        let opts = DeleteOptions::default();
        for e in entries {
            let rv = rv_string(e.mod_rev);
            let mut obj =
                with_conversions(|| decode_storage(&e.value, &r.crd, &r.ver, &rv)).await?;
            let mut m = stored_meta(&obj)?;
            if m.deletion_timestamp.is_some() && !m.finalizers.is_empty() {
                out.remaining += 1;
                continue;
            }
            let Ok(key) = core::str::from_utf8(&e.key) else {
                continue;
            };
            let expect = ExpectRev::Exact(e.mod_rev);
            apply_gc_finalizers(
                &mut m,
                &opts,
                crate::kind::GarbageCollectionPolicy::DeleteDependents,
            );
            let committed = if m.finalizers.is_empty() {
                let charge = if r.crd.namespaced {
                    let req = ChargeReq {
                        ns: &m.namespace,
                        name: &m.name,
                        key,
                        enforce: false,
                        dry_run: false,
                        bump_gen: false,
                    };
                    Box::pin(self.quota_charge_cr(&req, &r.crd.group, &r.crd.spec_plural, false))
                        .await?
                } else {
                    QuotaCharge::none()
                };
                let res = self
                    .cr_put(
                        &r,
                        &m.name,
                        key,
                        expect,
                        None,
                        None,
                        &charge.ops,
                        Fence::Strict,
                        None,
                        None,
                    )
                    .await?;
                drop(charge);
                res
            } else {
                mark_as_deleting(&mut m, self.now());
                set_meta(&mut obj, &m)?;
                out.remaining += 1;
                let enc = Encode::Splice {
                    raw: &e.value,
                    obj: &obj,
                    part: Splice::Metadata,
                };
                self.cr_put(
                    &r,
                    &m.name,
                    key,
                    expect,
                    Some(enc),
                    None,
                    &[],
                    Fence::Strict,
                    None,
                    None,
                )
                .await?
            };
            if !matches!(committed, PutOutcome::Committed(_)) {
                out.raced = true;
                return Ok(out);
            }
        }
        Ok(out)
    }
}

/// The storage prefix of `crd`'s custom resources, refused unless it is
/// exactly the isolated `/registry/crds/<spec.group>/<spec.names.plural>/`
/// of the CRD named `<spec.names.plural>.<spec.group>`
/// ([`rk_crd::owns_prefix`]) and overlaps no built-in storage prefix. Only
/// the immutable spec names are used: the served `status.acceptedNames` of
/// a revoked CRD may differ from them.
fn isolated_prefix(crd: &CompiledCrd) -> ApiResult<String> {
    let prefix = crd.prefix();
    let named = crd
        .name
        .strip_prefix(crd.spec_plural.as_str())
        .and_then(|rest| rest.strip_prefix('.'))
        == Some(crd.group.as_str());
    if !named
        || !rk_crd::owns_prefix(&prefix, &crd.group, &crd.spec_plural)
        || super::overlaps_builtin_storage(&prefix)
    {
        return Err(foreign_prefix(&prefix, &crd.name));
    }
    Ok(prefix)
}

/// `409` after [`NS_FENCE_ATTEMPTS`] namespace changes during one
/// custom-resource create.
#[cold]
#[inline(never)]
fn cr_namespace_kept_changing(r: &CrRef, ns: &str) -> ApiError {
    ApiError::conflict(
        r.gr(),
        ns,
        "the namespace kept changing while the object was being created; retry",
    )
}

#[cold]
#[inline(never)]
fn foreign_prefix(prefix: &str, crd: &str) -> ApiError {
    ApiError::internal(format!(
        "refusing to delete custom resources under {prefix}: not owned by custom resource definition {crd}"
    ))
}

#[cold]
#[inline(never)]
fn cr_unconditional_update_invalid(r: &CrRef, name: &str) -> ApiError {
    let mut errs = ErrorList::new();
    errs.push(FieldError::invalid(
        &FieldPath::new("metadata").child("resourceVersion"),
        "",
        "must be specified for an update",
    ));
    ApiError::invalid(&r.crd.group, &r.crd.names.kind, name, &errs)
}

/// Validates that `av` is a non-empty `<version>` or `<group>/<version>`
/// (matching upstream `schema.ParseGroupVersion` non-empty version rules).
fn is_valid_cr_api_version(av: &str) -> bool {
    match av.split_once('/') {
        None => !av.is_empty(),
        Some((group, ver)) => !group.is_empty() && !ver.is_empty() && !ver.contains('/'),
    }
}

/// Validates the patched custom-resource document's root object shape and
/// `TypeMeta` (`kind` and `apiVersion` types and non-emptiness) before
/// schema pruning/defaulting, returning `(apiVersion, kind)` without ever
/// echoing merged-document values into `422` diagnostics.
fn inspect_cr_patch_type_meta(
    patched: &[u8],
    submitted_patch: &[u8],
) -> ApiResult<(String, String)> {
    let raw: Value = serde_json::from_slice(patched).map_err(|_decode_err| {
        crate::rest::patch_decode_invalid(submitted_patch, "failed to decode patched object")
    })?;
    let Some(map) = raw.as_object() else {
        return Err(crate::rest::patch_decode_invalid(
            submitted_patch,
            "the patched object must be a JSON object",
        ));
    };
    let kind = match map.get("kind") {
        None | Some(Value::Null) => {
            return Err(crate::rest::patch_decode_invalid(
                submitted_patch,
                "Object 'Kind' is missing in patched object",
            ));
        }
        Some(Value::String(s)) if s.is_empty() => {
            return Err(crate::rest::patch_decode_invalid(
                submitted_patch,
                "Object 'Kind' is missing in patched object",
            ));
        }
        Some(Value::String(s)) => s.clone(),
        Some(_) => {
            return Err(crate::rest::patch_decode_invalid(
                submitted_patch,
                "failed to decode patched object: field 'kind' must be a string",
            ));
        }
    };
    let api_version = match map.get("apiVersion") {
        None | Some(Value::Null) => {
            return Err(crate::rest::patch_decode_invalid(
                submitted_patch,
                "Object 'apiVersion' is missing in patched object",
            ));
        }
        Some(Value::String(s)) if s.is_empty() => {
            return Err(crate::rest::patch_decode_invalid(
                submitted_patch,
                "Object 'apiVersion' is missing in patched object",
            ));
        }
        Some(Value::String(s)) => {
            if !is_valid_cr_api_version(s) {
                return Err(crate::rest::patch_decode_invalid(
                    submitted_patch,
                    "failed to decode patched object: invalid 'apiVersion'",
                ));
            }
            s.clone()
        }
        Some(_) => {
            return Err(crate::rest::patch_decode_invalid(
                submitted_patch,
                "failed to decode patched object: field 'apiVersion' must be a string",
            ));
        }
    };
    Ok((api_version, kind))
}

/// Fixed `422` detail for a `/status` PATCH whose patched `apiVersion` is
/// not a declared group/version of the CRD (upstream `converter.go`
/// `request to convert CR from an invalid group/version`). The submitted
/// `apiVersion` is deliberately not quoted: a JSON patch may have copied it
/// from a stored field.
const STATUS_PATCH_UNDECLARED_VERSION: &str =
    "failed to decode patched object: request to convert CR from an invalid group/version";

/// Fixed `422` detail for a failed cross-version `/status` PATCH conversion
/// (never echoes the conversion webhook's message).
const STATUS_PATCH_CONVERT_FAILED: &str =
    "failed to decode patched object: conversion to the requested version failed";

/// Resolves the declared CRD version matching the patched `apiVersion` for
/// `/status` PATCH decoding/defaulting. Like upstream's CR converter
/// (`validVersions` holds every `spec.versions[*]`, served or not), any
/// declared version of the CRD's own group is accepted; any other
/// group/version (wrong group, undeclared version, group-less) is a
/// `422 Invalid` decode error raised before anything is written.
fn resolve_status_patch_version<'a>(
    crd: &'a CompiledCrd,
    submitted_av: &str,
    submitted_patch: &[u8],
) -> ApiResult<&'a CompiledVersion> {
    submitted_av
        .split_once('/')
        .filter(|(group, _)| *group == crd.group)
        .and_then(|(_, ver_name)| crd.version(ver_name))
        .map(AsRef::as_ref)
        .ok_or_else(|| {
            crate::rest::patch_decode_invalid(submitted_patch, STATUS_PATCH_UNDECLARED_VERSION)
        })
}

/// Stamps the endpoint's canonical `apiVersion` / `kind` onto a patched CR
/// object (used for `/status` PATCH, where upstream preserves the stored
/// object's TypeMeta and updates only status).
fn stamp_cr_gvk(obj: &mut Value, crd: &CompiledCrd, ver: &CompiledVersion) {
    if let Some(map) = obj.as_object_mut() {
        map.insert(
            "apiVersion".to_owned(),
            Value::from(crd.api_version(&ver.name)),
        );
        map.insert("kind".to_owned(), Value::from(crd.names.kind.clone()));
    }
}

/// Validates `apiVersion` / `kind` of a patched main custom resource without
/// ever echoing merged-document field values into the `422` response.
fn check_cr_patch_gvk(
    av: &str,
    kind: &str,
    crd: &CompiledCrd,
    ver: &CompiledVersion,
    submitted_patch: &[u8],
) -> ApiResult<()> {
    let want_av = crd.api_version(&ver.name);
    if av != want_av {
        return Err(crate::rest::patch_decode_invalid(
            submitted_patch,
            format!("patched object apiVersion does not match expected \"{want_av}\""),
        ));
    }
    if kind != crd.names.kind {
        return Err(crate::rest::patch_decode_invalid(
            submitted_patch,
            format!(
                "patched object kind does not match expected \"{}\"",
                crd.names.kind
            ),
        ));
    }
    Ok(())
}

/// Maps post-patch custom-resource decode errors (`400 BadRequest` from
/// `decode_body` or `meta_of`) to `422 Invalid` citing only the submitted
/// patch bytes and a static error class (never forwarding merged-document
/// values or keys from `err.message()`).
#[cold]
#[inline(never)]
fn map_cr_patch_decode_err(
    submitted_patch: &[u8],
    detail: &'static str,
    err: ApiError,
) -> ApiError {
    if err.code() == 400 {
        crate::rest::patch_decode_invalid(submitted_patch, detail)
    } else {
        err
    }
}

fn scale_reply(c: &Call<'_, '_>, n: Negotiated, code: u16, s: &Scale) -> ApiResult<RestReply> {
    Ok(RestReply::Response(RestResponse {
        code,
        content_type: n.content_type(),
        body: encode_msg(s, n.format, c.pretty(n))?,
        resource_version: s.metadata.resource_version.clone(),
        ..RestResponse::default()
    }))
}
