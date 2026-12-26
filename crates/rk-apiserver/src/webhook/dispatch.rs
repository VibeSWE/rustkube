//! Running the installed hooks on one admitted request.
//!
//! Mutating phase (after the built-in mutating chain): every
//! `MutatingAdmissionPolicy` binding (binding-name order), then every
//! mutating webhook (configuration-name order), on the JSON object. Hooks
//! with `reinvocationPolicy: IfNeeded` run once more — in a single, final
//! second pass — when a hook **after** them changed the object
//! ([`ReinvocationTracker`]); reinvocation is therefore bounded by
//! [`MAX_MUTATING_PASSES`] and can never loop. On `DELETE` mutating
//! webhooks see `object: null` / the stored `oldObject` and may veto, never
//! patch.
//!
//! Validating phase (after schema validation and the built-in validating
//! chain): `ValidatingAdmissionPolicy` bindings, then validating webhooks,
//! sequentially (the first rejection wins).
//!
//! Every webhook call carries a fresh, unique `request.uid` (also each
//! reinvocation pass) that the response must echo. A hook matched at an
//! equivalent served version (`matchPolicy: Equivalent`, custom resources)
//! sees the objects converted to that version, with `requestKind` /
//! `requestResource` naming the original request; a mutated object is
//! converted back.
//!
//! Policy / webhook warnings reach the response `Warning` headers through a
//! task-local sink installed by [`crate::ApiPipeline::handle`] while hooks
//! are configured; audit annotations are recorded
//! ([`super::AdmissionHooks::audit_records`]).

use core::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::time::Duration;

use rk_admission::policy::jsonpatch::{
    BuiltinMergeSchema, MergeSchema, OpenApiMergeSchema, patched,
};
use rk_admission::policy::matching::MatchInputs;
use rk_admission::policy::mutating::{
    MutateInputs, Mutated, MutatingPolicyHook, MutationDefaulter, ReinvocationTracker,
};
use rk_admission::policy::params::{ParamSnapshot, ParamSource};
use rk_admission::policy::validating::{EvalInputs, VersionView};
use rk_admission::policy::webhook::{
    CompiledWebhook, ReviewResponse, check_immutable_metadata, request_json,
};
use rk_admission::policy::{MAX_MUTATING_PASSES, RequestAttrs};
use rk_admission::{AdmissionError, AdmissionOperation};
use rk_api_meta::schema::Message;
use rk_cel::{AuthzCheck, AuthzDecision, CelAuthorizer};
use rk_client_api::Identity;
use rk_crd::CompiledCrd;
use rk_store_api::KvStore;
use rk_wire::{DecodeOptions, FieldValidation};
use serde_json::Value;

use super::client::{CallError, Endpoint};
use super::{AuditRecord, HookSet};
use crate::admission::{Admit, Gvr};
use crate::auth::{Authorizer, AuthzAttributes};
use crate::crd::convert_ctx::with_conversions;
use crate::crd::object::CrRetype;
use crate::error::{ApiError, ApiResult};
use crate::pipeline::{ApiPipeline, WriteOpts};

tokio::task_local! {
    static WEBHOOK_DURATION: Cell<Duration>;
    static WARNINGS: RefCell<Vec<String>>;
    static AUDIT_ANNOTATIONS: RefCell<Vec<(String, String)>>;
}

/// Measures the serial mutating and validating admission webhook calls
/// in one request. Local policy evaluation stays in the request SLI.
pub async fn scope_webhook_duration<F: Future>(fut: F) -> (F::Output, Duration) {
    WEBHOOK_DURATION
        .scope(Cell::default(), async move {
            let result = fut.await;
            (result, WEBHOOK_DURATION.with(Cell::get))
        })
        .await
}

/// Runs `fut` with a per-request admission audit-annotation sink; returns its
/// output together with every `(key, value)` audit annotation recorded during
/// admission (both allowed and denied requests).
pub async fn scope_audit_annotations<F: core::future::Future>(
    fut: F,
) -> (F::Output, Vec<(String, String)>) {
    AUDIT_ANNOTATIONS
        .scope(RefCell::new(Vec::new()), async move {
            let out = fut.await;
            let annotations = AUDIT_ANNOTATIONS.with(RefCell::take);
            (out, annotations)
        })
        .await
}

/// Records `annotations` into the active per-request admission audit sink, if
/// any.
pub(crate) fn push_audit_annotations(annotations: &[(String, String)]) {
    if annotations.is_empty() {
        return;
    }
    let _absent = AUDIT_ANNOTATIONS.try_with(|c| {
        c.borrow_mut().extend(annotations.iter().cloned());
    });
}

/// Runs `fut` with an admission warning sink; returns its output and the
/// warnings hooks emitted meanwhile.
pub(crate) async fn collect_warnings<F: core::future::Future>(fut: F) -> (F::Output, Vec<String>) {
    WARNINGS
        .scope(RefCell::new(Vec::new()), async move {
            let out = fut.await;
            let w = WARNINGS.with(RefCell::take);
            (out, w)
        })
        .await
}

/// Runs one whole HTTP request, authentication included, with a warning
/// sink; returns its output and the warnings recorded OUTSIDE the
/// dispatch-time sink of [`collect_warnings`] (which nests inside and keeps
/// its own). Upstream records the auto-generated legacy ServiceAccount token
/// warning during authentication (v1.37.3 `pkg/serviceaccount/legacy.go:165`
/// `warning.AddWarning`) into a recorder installed OUTSIDE authentication
/// (`staging/src/k8s.io/apiserver/pkg/server/config.go:1082`
/// `WithWarningRecorder` wraps `WithAuthentication` at `:1075`), so it
/// reaches the response even before any dispatch sink exists (F-231); the
/// serving loop appends these as `Warning: 299` headers.
pub async fn scope_request_warnings<F: core::future::Future>(fut: F) -> (F::Output, Vec<String>) {
    collect_warnings(fut).await
}

/// Adds `w` to the request's warning sink (identical warnings are
/// recorded once, like upstream's per-request warning recorder; a request
/// without a sink drops them).
pub(crate) fn push_warnings(w: Vec<String>) {
    if w.is_empty() {
        return;
    }
    let _absent = WARNINGS.try_with(|c| {
        let mut c = c.borrow_mut();
        for x in w {
            if !c.contains(&x) {
                c.push(x);
            }
        }
    });
}

/// `m` as a JSON value, staging canonical JSON through the thread-local buffer.
pub(crate) fn to_value<M: Message>(m: &M) -> Result<Value, String> {
    crate::rest::with_stage_buf(|out| {
        rk_wire::encode_json(m, out)
            .map_err(|e| ApiError::internal(format!("failed to encode object: {e}")))?;
        serde_json::from_slice(out)
            .map_err(|e| ApiError::internal(format!("failed to encode object: {e}")))
    })
    .map_err(|e| e.message().to_owned())
}

/// `v` decoded as `M` (unknown fields ignored), staging JSON through the
/// thread-local buffer.
pub(crate) fn from_value<M: Message>(v: &Value) -> Result<M, String> {
    let opts = DecodeOptions {
        validation: FieldValidation::Ignore,
        ..DecodeOptions::default()
    };
    let mut ignored = Vec::new();
    crate::rest::with_stage_buf(|bytes| {
        serde_json::to_writer(&mut *bytes, v).map_err(|e| ApiError::internal(e.to_string()))?;
        rk_wire::decode_json(bytes, &opts, &mut ignored)
            .map_err(|e| ApiError::internal(e.to_string()))
    })
    .map_err(|e| e.message().to_owned())
}

fn rejected(e: &AdmissionError) -> ApiError {
    ApiError::from_status(e.to_status())
}

/// Upstream `fmt.Errorf("failed to call webhook: %w", err)` for a failed
/// `r.Do(ctx)`; a trust failure (never sent) is left as is.
#[cold]
#[inline(never)]
fn failed_to_call(e: CallError) -> CallError {
    match e {
        CallError::Call(m) => CallError::Call(format!("failed to call webhook: {m}")),
        trust @ CallError::Trust(_) => trust,
    }
}

/// `path` plus the `?timeout=` query upstream's `rest.Request.Timeout`
/// adds: the time `left`, rounded UP to whole seconds (`callHook`:
/// "if it's not an even number of seconds, round up"), in Go
/// `time.Duration.String` form (`1s`, `10s`, `30s`). The path never
/// carries a query of its own (`service.path` / `url` validation).
fn timeout_path(path: &str, left: Duration) -> String {
    let secs = left
        .as_secs()
        .saturating_add(u64::from(left.subsec_nanos() > 0));
    format!("{path}?timeout={secs}s")
}

/// The `authorizer` CEL library of one request: the pipeline's authorizer
/// consulted as the requesting user (or the service account a check names).
struct CelAuthz<'a> {
    authz: &'a dyn Authorizer,
    identity: &'a Identity,
}

impl CelAuthorizer for CelAuthz<'_> {
    fn authorize(&self, c: &AuthzCheck) -> AuthzDecision {
        let sa;
        let identity = match &c.service_account {
            Some((ns, name)) => {
                sa = Identity::new(format!("system:serviceaccount:{ns}:{name}"))
                    .with_group("system:serviceaccounts")
                    .with_group(format!("system:serviceaccounts:{ns}"))
                    .with_group("system:authenticated");
                &sa
            }
            None => self.identity,
        };
        let attrs = AuthzAttributes {
            identity,
            verb: &c.verb,
            resource_request: c.path.is_none(),
            api_group: &c.group,
            api_version: "",
            resource: &c.resource,
            subresource: &c.subresource,
            namespace: &c.namespace,
            name: &c.name,
            path: c.path.as_deref().unwrap_or(""),
            field_selector: "",
            label_selector: "",
        };
        let r = self.authz.explain_authz(&attrs);
        AuthzDecision {
            allowed: r.decision == rk_authz::Decision::Allow,
            reason: r.reason,
            error: r.error,
        }
    }
}

/// The served versions of a custom resource request: objects are converted
/// between them for hooks matched at an equivalent version.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CrVersions<'a> {
    pub(crate) crd: &'a CompiledCrd,
}

impl CrVersions<'_> {
    /// `obj` converted to the served `version` (conversion webhook made
    /// asynchronously for `strategy: Webhook`).
    async fn to(&self, obj: &Value, version: &str) -> ApiResult<Value> {
        let ver = self.crd.served_version(version).ok_or_else(|| {
            ApiError::internal(format!(
                "version {version:?} of {} is not served",
                self.crd.name
            ))
        })?;
        with_conversions(|| crate::crd::object::convert(obj.clone(), self.crd, ver)).await
    }

    /// Every served version name.
    pub(crate) fn served(self) -> Vec<String> {
        self.crd
            .served_versions()
            .into_iter()
            .map(|v| v.name.clone())
            .collect()
    }
}

/// The request presented at an equivalent version.
struct View {
    req: RequestAttrs,
    object: Option<Value>,
    old: Option<Value>,
}

/// What one mutating hook did.
enum Outcome {
    /// Did not apply (no match, false condition, ignored failure).
    Skipped,
    /// Ran without changing the object.
    Unchanged,
    /// Produced a different object.
    Changed(Value),
    /// A `MutatingAdmissionPolicy` that changed the object (already decided
    /// per mutation, [`Mutated::changed`]): re-defaulted at the request
    /// version and recorded as a change even when the bytes match.
    Retyped(Value),
}

struct Ns<'a> {
    labels: Option<&'a BTreeMap<String, String>>,
    object: Option<&'a Value>,
}

/// Collected audit annotations of one phase.
#[derive(Default)]
struct Audit(Vec<(String, String)>);

impl<S: KvStore> ApiPipeline<S> {
    /// The policy-engine view of an admitted request (built-in kinds: the
    /// kind lives in the resource's group / version).
    pub(crate) fn hook_request(
        &self,
        gvr: Gvr<'_>,
        kind: &str,
        a: &Admit<'_>,
        w: &WriteOpts<'_>,
    ) -> RequestAttrs {
        RequestAttrs {
            uid: self.hooks.next_uid(),
            group: gvr.0.to_owned(),
            version: gvr.1.to_owned(),
            resource: gvr.2.to_owned(),
            subresource: a.sub.to_owned(),
            kind: kind.to_owned(),
            name: a.name.to_owned(),
            namespace: a.ns.to_owned(),
            operation: a.op,
            identity: w.identity.clone(),
            dry_run: w.dry_run,
            kind_gv: None,
            served_versions: self.dynamic_resources.equivalent_versions(gvr.0, gvr.2),
            original: None,
            options: w.options.to_admission(),
        }
    }

    fn cel_authz<'a>(&'a self, req: &'a RequestAttrs) -> CelAuthz<'a> {
        CelAuthz {
            authz: &*self.authz,
            identity: &req.identity,
        }
    }

    /// `req` and its objects at `version` (`None`: the request version, or
    /// no other served version exists).
    async fn view_at(
        req: &RequestAttrs,
        version: &str,
        object: Option<&Value>,
        old: Option<&Value>,
        versions: Option<CrVersions<'_>>,
    ) -> ApiResult<Option<View>> {
        if version == req.version {
            return Ok(None);
        }
        let Some(cv) = versions else {
            // A payload that is not the stored object (a custom resource's
            // `autoscaling/v1 Scale`) is the same at every served version:
            // only the request is presented at `version`. The versions of a
            // built-in with several (`resource.k8s.io`) differ in the
            // `apiVersion` alone.
            let label = Relabel::new(&req.group, &req.version, version);
            return Ok(Some(View {
                req: req.at_version(version),
                object: object.map(|o| label.applied(o.clone())),
                old: old.map(|o| label.applied(o.clone())),
            }));
        };
        let object = match object {
            Some(o) => Some(cv.to(o, version).await?),
            None => None,
        };
        let old = match old {
            Some(o) => Some(cv.to(o, version).await?),
            None => None,
        };
        Ok(Some(View {
            req: req.at_version(version),
            object,
            old,
        }))
    }

    /// Mutating hooks over a JSON object; `true` when it changed.
    pub(crate) async fn hooks_mutate(
        &self,
        req: &RequestAttrs,
        object: &mut Value,
        old: Option<&Value>,
        versions: Option<CrVersions<'_>>,
    ) -> ApiResult<bool> {
        Box::pin(self.hooks_mutate_retyped(req, object, old, versions, None)).await
    }

    /// [`Self::hooks_mutate`] re-typing the object with `retype` after
    /// EVERY mutating webhook / policy mutation that changed it (upstream
    /// `mutating/dispatcher.go` and `policy/mutating/dispatcher.go`: decode
    /// into the versioned object, `DeepEqual` against the previous one, then
    /// `o.GetObjectDefaulter().Default(...)`), so later hooks, validating
    /// admission and validation all see a defaulted object.
    ///
    /// A hook counts as having changed the object (the `IfNeeded`
    /// reinvocation signal) only when its DECODED result, before
    /// defaulting, differs from the previous object — a patch that only adds
    /// a field the decode drops changes nothing.
    pub(crate) async fn hooks_mutate_retyped(
        &self,
        req: &RequestAttrs,
        object: &mut Value,
        old: Option<&Value>,
        versions: Option<CrVersions<'_>>,
        retype: Option<&dyn Retype>,
    ) -> ApiResult<bool> {
        let set = self.hooks.load();
        let pols: &[MutatingPolicyHook] = if exempt_policy(req) {
            &[]
        } else {
            set.mutating_policies.hooks()
        };
        let webhooks = if exempt_webhook(req) {
            &[]
        } else {
            set.mutating_webhooks.as_slice()
        };
        if pols.is_empty() && webhooks.is_empty() {
            return Ok(false);
        }
        let ns = self.hook_namespace(&req.namespace).await?;
        let ns = Ns {
            labels: ns.as_ref().map(|(l, _)| l),
            object: ns.as_ref().map(|(_, v)| v),
        };
        let mut reinvocation: Vec<_> = pols.iter().map(MutatingPolicyHook::reinvocation).collect();
        reinvocation.extend(webhooks.iter().map(|w| w.reinvocation));
        let total = reinvocation.len();
        let mut tracker = ReinvocationTracker::new(reinvocation);
        let mut params = ParamSnapshot::default();
        let mut audit = Audit::default();
        let mut changed = false;
        for pass in 0..MAX_MUTATING_PASSES {
            if pass > 0 && !tracker.needs_reinvocation() {
                break;
            }
            for i in 0..total {
                if !tracker.should_invoke(pass, i) {
                    continue;
                }
                let outcome = if let Some(h) = pols.get(i) {
                    Box::pin(self.invoke_policy(
                        h,
                        req,
                        &ns,
                        object,
                        old,
                        &mut params,
                        versions,
                        retype,
                    ))
                    .await?
                } else if let Some(w) = i.checked_sub(pols.len()).and_then(|j| webhooks.get(j)) {
                    Box::pin(self.invoke_mutating_webhook(
                        w,
                        req,
                        &ns,
                        Some(&*object),
                        old,
                        versions,
                        &mut audit,
                    ))
                    .await?
                } else {
                    Outcome::Skipped
                };
                match outcome {
                    Outcome::Skipped => {}
                    Outcome::Unchanged => tracker.record(i, false),
                    // Untyped objects keep the plain byte comparison.
                    Outcome::Retyped(next) if retype.is_none() && next == *object => {
                        tracker.record(i, false);
                    }
                    Outcome::Retyped(mut next) => {
                        if let Some(r) = retype {
                            r.defaulted(&mut next).map_err(|e| mutated_invalid(&e))?;
                        }
                        *object = next;
                        changed = true;
                        tracker.record(i, true);
                    }
                    Outcome::Changed(next) => match retyped(retype, next, object)? {
                        Some(next) => {
                            *object = next;
                            changed = true;
                            tracker.record(i, true);
                        }
                        None => tracker.record(i, false),
                    },
                }
            }
        }
        self.record(req, audit);
        Ok(changed)
    }

    fn record(&self, req: &RequestAttrs, audit: Audit) {
        self.hooks.record_audit(AuditRecord {
            request_uid: req.uid.clone(),
            annotations: audit.0,
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke_policy(
        &self,
        h: &MutatingPolicyHook,
        req: &RequestAttrs,
        ns: &Ns<'_>,
        object: &Value,
        old: Option<&Value>,
        params: &mut ParamSnapshot,
        versions: Option<CrVersions<'_>>,
        retype: Option<&dyn Retype>,
    ) -> ApiResult<Outcome> {
        let inp = MatchInputs {
            req,
            object: Some(object),
            old_object: old,
            namespace_labels: ns.labels,
        };
        // The (policy, binding) match — the binding's `matchResources`
        // included — is decided once, against the ORIGINAL incoming
        // request, before any conversion; the converted view is never
        // re-matched.
        let Some(version) = h.matched_version(&inp).map_err(|e| rejected(&e))? else {
            return Ok(Outcome::Skipped);
        };
        let view = Self::view_at(req, &version, Some(object), old, versions).await?;
        let (vreq, vobj, vold) = match &view {
            Some(v) => (&v.req, v.object.as_ref().unwrap_or(object), v.old.as_ref()),
            None => (req, object, old),
        };
        let request = request_json(vreq, Some(vobj), vold);
        let inp = MatchInputs {
            req: vreq,
            object: Some(vobj),
            old_object: vold,
            namespace_labels: ns.labels,
        };
        if let Some(q) = h.matched_param_query(inp.req) {
            if !params.contains(&q) {
                let r = self.resolve_params(&q).await;
                params.insert(&q, r);
            }
        }
        // Synchronous evaluation (nothing non-`Send` lives across an await).
        let next = {
            let crd_openapi = versions
                .and_then(|cv| cv.crd.served_version(&vreq.version))
                .map(|v| v.openapi_json());
            let crd_schema = crd_openapi.as_ref().map(OpenApiMergeSchema);
            let schema: &dyn MergeSchema = match &crd_schema {
                Some(s) => s,
                None => &BuiltinMergeSchema,
            };
            let authz = self.cel_authz(req);
            // Upstream `dispatchOne`: every single mutation of the policy is
            // followed by decode + `Default` AT THE VERSION THE POLICY SEES,
            // so its NEXT mutation sees defaulted fields: a custom resource
            // viewed at another served version uses that version's schema;
            // a built-in view only relabels the request (same payload).
            let view_cr = versions
                .filter(|_| retype.is_some() && view.is_some())
                .and_then(|cv| cv.crd.served_version(&vreq.version))
                .map(|v| CrRetype { ver: v });
            // The built-in's codec speaks the request version; the policy's
            // next mutation still expects the viewed one.
            let relabelled = retype
                .filter(|_| view.is_some())
                .map(|inner| RelabelRetype {
                    inner,
                    label: Relabel::new(&req.group, &req.version, &vreq.version),
                });
            let per_mutation: Option<&dyn Retype> = match (&view_cr, view.is_some()) {
                (Some(cr), _) => Some(cr as &dyn Retype),
                (None, false) => retype,
                (None, true) if versions.is_none() => relabelled.as_ref().map(|r| r as &dyn Retype),
                (None, true) => None,
            };
            let retype_one = |before: &Value, after: &mut Value| -> Result<bool, String> {
                let Some(r) = per_mutation else {
                    return Ok(*after != *before);
                };
                let (canonical, defaulted) = r.canonical_and_defaulted(after)?;
                *after = defaulted;
                Ok(canonical != *before)
            };
            let retype_ref: &MutationDefaulter<'_> = &retype_one;
            let defaulter = per_mutation.is_some().then_some(retype_ref);
            let m = MutateInputs {
                inp,
                request: &request,
                namespace_object: ns.object,
                merge_schema: schema,
                authorizer: Some(&authz),
                defaulter,
            };
            let src: &dyn ParamSource = params;
            h.invoke_matched_tracked(vobj, &m, src)
                .map_err(|e| rejected(&e))?
        };
        let Some(Mutated {
            object: next,
            changed: mutated,
        }) = next
        else {
            return Ok(Outcome::Skipped);
        };
        check_immutable_metadata(vobj, &next).map_err(|e| {
            ApiError::internal(format!(
                "MutatingAdmissionPolicy '{}' with binding '{}' failed: {e}",
                h.policy.name, h.binding.name
            ))
        })?;
        // The policy's own per-mutation verdict (decoded, pre-default): a
        // mutation removing a defaulted field is a change even though
        // defaulting restored the bytes.
        if !mutated {
            return Ok(Outcome::Unchanged);
        }
        let next = match (view.is_some(), versions) {
            (true, Some(cv)) => cv.to(&next, &req.version).await?,
            (true, None) => Relabel::new(&req.group, &vreq.version, &req.version).applied(next),
            (false, _) => next,
        };
        Ok(Outcome::Retyped(next))
    }

    /// The version a webhook matches the request at (`None`: no match);
    /// errors go through its `failurePolicy`.
    fn webhook_version(w: &CompiledWebhook, inp: &MatchInputs<'_>) -> ApiResult<Option<String>> {
        match w.matched_version(inp) {
            Ok(v) => Ok(v),
            Err(e) => match w.call_failure(&e) {
                Some(err) => Err(rejected(&err)),
                None => Ok(None),
            },
        }
    }

    /// The webhook's `matchConditions`; errors go through its
    /// `failurePolicy`.
    fn conditions_hold(
        w: &CompiledWebhook,
        inp: &MatchInputs<'_>,
        request: &Value,
        authz: &dyn CelAuthorizer,
    ) -> ApiResult<bool> {
        match w.match_conditions_hold(inp, request, Some(authz)) {
            Ok(b) => Ok(b),
            Err(e) => match w.call_failure(&e) {
                Some(err) => Err(rejected(&err)),
                None => Ok(false),
            },
        }
    }

    /// One mutating webhook. `object == None` on `DELETE`: the webhook may
    /// veto, a patch is an error.
    #[allow(clippy::too_many_arguments)]
    async fn invoke_mutating_webhook(
        &self,
        w: &CompiledWebhook,
        req: &RequestAttrs,
        ns: &Ns<'_>,
        object: Option<&Value>,
        old: Option<&Value>,
        versions: Option<CrVersions<'_>>,
        audit: &mut Audit,
    ) -> ApiResult<Outcome> {
        let inp = MatchInputs {
            req,
            object,
            old_object: old,
            namespace_labels: ns.labels,
        };
        let Some(version) = Self::webhook_version(w, &inp)? else {
            return Ok(Outcome::Skipped);
        };
        let view = Self::view_at(req, &version, object, old, versions).await?;
        let (vreq, vobj, vold) = match &view {
            Some(v) => (&v.req, v.object.as_ref(), v.old.as_ref()),
            None => (req, object, old),
        };
        let request = request_json(vreq, vobj, vold);
        let vinp = MatchInputs {
            req: vreq,
            object: vobj,
            old_object: vold,
            namespace_labels: ns.labels,
        };
        if !Self::conditions_hold(w, &vinp, &request, &self.cel_authz(req))? {
            return Ok(Outcome::Skipped);
        }
        w.check_dry_run(req).map_err(|e| rejected(&e))?;
        let Some(resp) = self.call_admission_webhook(w, request).await? else {
            return Ok(Outcome::Unchanged);
        };
        if !resp.allowed {
            return Err(rejected(&w.denial(&resp)));
        }
        push_warnings(w.warnings(&resp));
        audit.0.extend(w.audit_annotations(&resp));
        let Some(patch) = resp.patch.as_ref() else {
            return Ok(Outcome::Unchanged);
        };
        let Some(cur) = vobj else {
            if patch.as_array().is_some_and(Vec::is_empty) {
                return Ok(Outcome::Unchanged);
            }
            return Err(ApiError::internal(format!(
                "admission webhook {:?} attempted to modify the object, which is not supported for this operation",
                w.name
            )));
        };
        // `patched` bounds the object's size / depth BEFORE cloning it.
        let next = patched(cur, patch)
            .and_then(|next| check_immutable_metadata(cur, &next).map(|()| next))
            .map_err(|e| rejected(&w.hard_failure(&e)))?;
        if next == *cur {
            return Ok(Outcome::Unchanged);
        }
        let next = match (view.is_some(), versions) {
            (true, Some(cv)) => cv.to(&next, &req.version).await?,
            (true, None) => Relabel::new(&req.group, &vreq.version, &req.version).applied(next),
            (false, _) => next,
        };
        Ok(if object == Some(&next) {
            Outcome::Unchanged
        } else {
            Outcome::Changed(next)
        })
    }

    /// One `AdmissionReview` round trip with a fresh `request.uid` the
    /// response must echo: `Ok(None)` for a call failure ignored under
    /// `failurePolicy: Ignore`. An unusable `caBundle` (or any other trust
    /// failure) is a call failure that never sends a byte: `Fail` → `500`,
    /// `Ignore` → the webhook is skipped.
    async fn call_admission_webhook(
        &self,
        w: &CompiledWebhook,
        mut request: Value,
    ) -> ApiResult<Option<ReviewResponse>> {
        // ONE absolute deadline (upstream `context.WithTimeout`), taken
        // BEFORE the TLS setup: TLS setup, lookup, dial, handshake and the
        // exchange all share the same budget, bounded by the request's
        // (`dispatcher.go:275-297` derives it from the request context).
        let started = tokio::time::Instant::now();
        let deadline = started
            .checked_add(w.timeout)
            .map(crate::request_deadline::bound);
        let uid = self.hooks.next_uid();
        if let Some(o) = request.as_object_mut() {
            o.insert("uid".to_owned(), Value::from(uid.as_str()));
        }
        let r = match self.hooks.client.tls_config(&w.ca_bundle) {
            Err(e) => Err(e),
            // F-347: webhooks decode with Go; send Go's float spelling.
            Ok(_cached) => {
                let body = rk_crd::gojson::to_vec(&w.review(&request)).unwrap_or_default();
                self.post_review(w, body, deadline).await
            }
        };
        let parsed = r.and_then(|body| w.parse_response(&body, &uid).map_err(CallError::Call));
        let _absent = WEBHOOK_DURATION.try_with(|total| {
            total.set(total.get().saturating_add(started.elapsed()));
        });
        match parsed {
            Ok(resp) => Ok(Some(resp)),
            Err(CallError::Trust(e) | CallError::Call(e)) => match w.call_failure(&e) {
                Some(err) => Err(rejected(&err)),
                None => Ok(None),
            },
        }
    }

    /// One `AdmissionReview` POST under the webhook's `timeoutSeconds`
    /// (upstream `validating/dispatcher.go` / `mutating/dispatcher.go`
    /// `callHook`): ONE deadline covers address resolution, dial, TLS and
    /// the exchange. Like upstream `r.Timeout(...)`, the request carries
    /// `?timeout=<time left, rounded UP to whole seconds>s` to inform the
    /// backend. Every call failure reads `failed to call webhook: <reason>`;
    /// a transport failure (deadline included) is Go's `*url.Error` form
    /// `Post "<url>": <reason>`, the URL carrying that `?timeout=` query.
    fn post_review<'a>(
        &'a self,
        w: &'a CompiledWebhook,
        body: Vec<u8>,
        deadline: Option<tokio::time::Instant>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, CallError>> + Send + 'a>>
    {
        Box::pin(async move {
            // A stored path the upstream rule refuses is never sent (and never
            // echoed): a call failure under this webhook's `failurePolicy`.
            w.target.checked_service_path().map_err(CallError::Trust)?;
            let port = super::target_port(&w.target);
            let fallback_name = w.target.server_name();
            let post_failed = |server_name: &str, left: Duration, reason: &str| {
                let path = timeout_path(w.target.path(), left);
                failed_to_call(CallError::Call(format!(
                    "Post {:?}: {reason}",
                    super::client::request_url(server_name, port, &path)
                )))
            };
            // The caller's ONE absolute deadline (taken before the TLS setup)
            // for lookup, destination checks, dial, handshake and the exchange;
            // an already passed one never dials.
            let Some(deadline) = deadline.filter(|dl| *dl > tokio::time::Instant::now()) else {
                return Err(post_failed(
                    &fallback_name,
                    w.timeout,
                    "context deadline exceeded",
                ));
            };
            let resolved = tokio::time::timeout_at(deadline, self.webhook_address(&w.target)).await;
            let (addrs, server_name) = match resolved {
                Err(_elapsed) => {
                    return Err(post_failed(
                        &fallback_name,
                        w.timeout,
                        "context deadline exceeded",
                    ));
                }
                Ok(Err(CallError::Call(m))) => {
                    return Err(post_failed(&fallback_name, w.timeout, &m));
                }
                Ok(Err(trust @ CallError::Trust(_))) => return Err(trust),
                Ok(Ok(r)) => r,
            };
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(post_failed(
                    &server_name,
                    w.timeout,
                    "context deadline exceeded",
                ));
            }
            // Informs the backend of the time left (upstream `r.Timeout`).
            let path = timeout_path(w.target.path(), left);
            let ep = Endpoint {
                addrs: &addrs,
                port,
                server_name: &server_name,
                path: &path,
                ca_bundle: &w.ca_bundle,
            };
            self.hooks
                .client
                .post_until(&ep, body, deadline)
                .await
                .map_err(failed_to_call)
        })
    }

    /// Validating policies, then validating webhooks.
    pub(crate) async fn hooks_validate(
        &self,
        req: &RequestAttrs,
        object: Option<&Value>,
        old: Option<&Value>,
        versions: Option<CrVersions<'_>>,
    ) -> ApiResult<()> {
        let set = self.hooks.load();
        let run_policies = !exempt_policy(req) && !set.validating_policies.is_empty();
        let run_webhooks = !exempt_webhook(req) && !set.validating_webhooks.is_empty();
        if !run_policies && !run_webhooks {
            return Ok(());
        }
        let ns = self.hook_namespace(&req.namespace).await?;
        let ns = Ns {
            labels: ns.as_ref().map(|(l, _)| l),
            object: ns.as_ref().map(|(_, v)| v),
        };
        let inp = MatchInputs {
            req,
            object,
            old_object: old,
            namespace_labels: ns.labels,
        };
        let mut audit = Audit::default();
        let r = self
            .validate_all(
                &set,
                &inp,
                &ns,
                versions,
                run_policies,
                run_webhooks,
                &mut audit,
            )
            .await;
        self.record(req, audit);
        r
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn validate_all(
        &self,
        set: &HookSet,
        inp: &MatchInputs<'_>,
        ns: &Ns<'_>,
        versions: Option<CrVersions<'_>>,
        run_policies: bool,
        run_webhooks: bool,
        audit: &mut Audit,
    ) -> ApiResult<()> {
        let req = inp.req;
        if run_policies {
            Box::pin(self.validate_policies(set, inp, ns.object, versions, audit)).await?;
        }
        if !run_webhooks || set.validating_webhooks.is_empty() {
            return Ok(());
        }
        // Deduplicate version-converted views across webhooks and retain only
        // lightweight descriptors `(webhook, view_idx)` here; each per-call
        // `AdmissionReview` request tree is materialized lazily only when a
        // bounded concurrency slot becomes available.
        let mut views: Vec<(String, Option<View>)> = Vec::new();
        let mut pending: Vec<(&CompiledWebhook, usize)> = Vec::new();
        for w in &set.validating_webhooks {
            let Some(version) = Self::webhook_version(w, inp)? else {
                continue;
            };
            let view_idx = if let Some(idx) = views.iter().position(|(v, _)| v == &version) {
                idx
            } else {
                let view =
                    Self::view_at(req, &version, inp.object, inp.old_object, versions).await?;
                let idx = views.len();
                views.push((version, view));
                idx
            };
            if w.has_match_conditions() {
                let (vreq, vobj, vold) = match views.get(view_idx).and_then(|(_, v)| v.as_ref()) {
                    Some(v) => (&v.req, v.object.as_ref(), v.old.as_ref()),
                    None => (req, inp.object, inp.old_object),
                };
                let vinp = MatchInputs {
                    req: vreq,
                    object: vobj,
                    old_object: vold,
                    namespace_labels: ns.labels,
                };
                let cond_req = request_json(vreq, vobj, vold);
                if !Self::conditions_hold(w, &vinp, &cond_req, &self.cel_authz(req))? {
                    continue;
                }
            }
            w.check_dry_run(req).map_err(|e| rejected(&e))?;
            pending.push((w, view_idx));
        }
        if pending.is_empty() {
            return Ok(());
        }
        let build_request = |view_idx: usize| -> Value {
            let (vreq, vobj, vold) = match views.get(view_idx).and_then(|(_, v)| v.as_ref()) {
                Some(v) => (&v.req, v.object.as_ref(), v.old.as_ref()),
                None => (req, inp.object, inp.old_object),
            };
            request_json(vreq, vobj, vold)
        };
        // Fast path: 1 matching webhook runs directly inline with zero boxing.
        if pending.len() == 1 {
            if let Some((w, view_idx)) = pending.pop() {
                let request = build_request(view_idx);
                if let Some(resp) = self.call_admission_webhook(w, request).await? {
                    push_warnings(w.warnings(&resp));
                    audit.0.extend(w.audit_annotations(&resp));
                    if !resp.allowed {
                        return Err(rejected(&w.denial(&resp)));
                    }
                }
            }
            return Ok(());
        }
        // Execute multiple validating webhooks concurrently (bounded fan-out)
        // and apply warnings, audit annotations, and denials in deterministic
        // webhook configuration order (upstream `validating/dispatcher.go`).
        const MAX_CONCURRENT_VALIDATING_WEBHOOKS: usize = 16;
        type ValidatingFuture<'a> = core::pin::Pin<
            Box<dyn core::future::Future<Output = ApiResult<Option<ReviewResponse>>> + Send + 'a>,
        >;
        let total = pending.len();
        let mut results: Vec<Option<ApiResult<Option<ReviewResponse>>>> =
            (0..total).map(|_| None).collect();
        let mut next_launch = 0_usize;
        let mut active: Vec<(usize, ValidatingFuture<'_>)> =
            Vec::with_capacity(total.min(MAX_CONCURRENT_VALIDATING_WEBHOOKS));
        core::future::poll_fn(|cx| {
            while active.len() < MAX_CONCURRENT_VALIDATING_WEBHOOKS && next_launch < total {
                if let Some(&(w, view_idx)) = pending.get(next_launch) {
                    let request = build_request(view_idx);
                    active.push((
                        next_launch,
                        Box::pin(self.call_admission_webhook(w, request)),
                    ));
                }
                next_launch += 1;
            }
            let mut i = 0_usize;
            while i < active.len() {
                if let Some((idx, fut)) = active.get_mut(i) {
                    if let core::task::Poll::Ready(res) = fut.as_mut().poll(cx) {
                        let done_idx = *idx;
                        if let Some(slot) = results.get_mut(done_idx) {
                            *slot = Some(res);
                        }
                        // Drops the finished future and its `request_json` before
                        // materializing the next queued webhook call.
                        drop(active.swap_remove(i));
                        while active.len() < MAX_CONCURRENT_VALIDATING_WEBHOOKS
                            && next_launch < total
                        {
                            if let Some(&(w, view_idx)) = pending.get(next_launch) {
                                let request = build_request(view_idx);
                                active.push((
                                    next_launch,
                                    Box::pin(self.call_admission_webhook(w, request)),
                                ));
                            }
                            next_launch += 1;
                        }
                        continue;
                    }
                }
                i += 1;
            }
            if active.is_empty() && next_launch >= total {
                core::task::Poll::Ready(())
            } else {
                core::task::Poll::Pending
            }
        })
        .await;
        for ((w, _), res) in pending.into_iter().zip(results) {
            let Some(res) = res else {
                continue;
            };
            let Some(resp) = res? else {
                continue;
            };
            push_warnings(w.warnings(&resp));
            audit.0.extend(w.audit_annotations(&resp));
            if !resp.allowed {
                return Err(rejected(&w.denial(&resp)));
            }
        }
        Ok(())
    }

    async fn validate_policies(
        &self,
        set: &HookSet,
        inp: &MatchInputs<'_>,
        namespace_object: Option<&Value>,
        versions: Option<CrVersions<'_>>,
        audit: &mut Audit,
    ) -> ApiResult<()> {
        if set.validating_policies.is_empty() {
            return Ok(());
        }
        let req = inp.req;
        let mut params = ParamSnapshot::default();
        for q in set.validating_policies.param_queries(inp) {
            if !params.contains(&q) {
                let r = self.resolve_params(&q).await;
                params.insert(&q, r);
            }
        }
        // The request at every equivalent version a policy matched at; a
        // failed conversion leaves its view out (the policy then fails
        // under its own `failurePolicy`).
        let mut views = Vec::new();
        for v in set.validating_policies.matched_versions(inp) {
            if let Ok(Some(view)) =
                Self::view_at(req, &v, inp.object, inp.old_object, versions).await
            {
                let request = request_json(&view.req, view.object.as_ref(), view.old.as_ref());
                for q in set.validating_policies.param_queries(&MatchInputs {
                    req: &view.req,
                    object: view.object.as_ref(),
                    old_object: view.old.as_ref(),
                    namespace_labels: inp.namespace_labels,
                }) {
                    if !params.contains(&q) {
                        let r = self.resolve_params(&q).await;
                        params.insert(&q, r);
                    }
                }
                views.push(VersionView {
                    req: view.req,
                    object: view.object,
                    old_object: view.old,
                    request,
                });
            }
        }
        let request = request_json(req, inp.object, inp.old_object);
        let authz = self.cel_authz(req);
        let e = EvalInputs {
            inp: *inp,
            request: &request,
            namespace_object,
            views: &views,
            authorizer: Some(&authz),
        };
        let d = set.validating_policies.evaluate(&e, &params);
        push_warnings(d.warnings);
        audit.0.extend(d.audit_annotations);
        match d.denial {
            Some(err) => Err(rejected(&err)),
            None => Ok(()),
        }
    }

    /// `DELETE` hooks over the stored object `old`: mutating webhooks (with
    /// `object: null`; a veto rejects, a patch is an error), then the
    /// validating hooks.
    pub(crate) async fn hooks_delete(
        &self,
        req: &RequestAttrs,
        old: &Value,
        versions: Option<CrVersions<'_>>,
    ) -> ApiResult<()> {
        let set = self.hooks.load();
        if !exempt_webhook(req) && !set.mutating_webhooks.is_empty() {
            let nsv = self.hook_namespace(&req.namespace).await?;
            let ns = Ns {
                labels: nsv.as_ref().map(|(l, _)| l),
                object: nsv.as_ref().map(|(_, v)| v),
            };
            let mut audit = Audit::default();
            for w in &set.mutating_webhooks {
                Box::pin(self.invoke_mutating_webhook(
                    w,
                    req,
                    &ns,
                    None,
                    Some(old),
                    versions,
                    &mut audit,
                ))
                .await?;
            }
            self.record(req, audit);
        }
        Box::pin(self.hooks_validate(req, None, Some(old), versions)).await
    }

    /// Mutating hooks over a type-erased built-in object.
    pub(crate) async fn hooks_mutate_erased(
        &self,
        ops: &'static crate::erased::KindOps,
        a: &Admit<'_>,
        obj: &mut crate::erased::ErasedObj,
        old: Option<&crate::erased::ErasedObj>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        if !self.hooks.load().has_mutating() {
            return Ok(());
        }
        let d = ops.def;
        let req = self.hook_request((d.group, d.version, d.resource), d.kind, a, w);
        let mut cur = erased_value(obj)?;
        let old_v = old.map(erased_value).transpose()?;
        let retype: &dyn Retype = &ErasedRetype { ops };
        if Box::pin(self.hooks_mutate_retyped(&req, &mut cur, old_v.as_ref(), None, Some(retype)))
            .await?
        {
            let mut next = from_value_erased(ops, &cur).map_err(|e| mutated_invalid(&e))?;
            next.stamp_type_meta();
            *obj = next;
        }
        Ok(())
    }

    /// Validating hooks over a type-erased built-in object.
    pub(crate) async fn hooks_validate_erased(
        &self,
        ops: &'static crate::erased::KindOps,
        a: &Admit<'_>,
        obj: &crate::erased::ErasedObj,
        old: Option<&crate::erased::ErasedObj>,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        if !self.hooks.load().has_validating() {
            return Ok(());
        }
        let d = ops.def;
        let req = self.hook_request((d.group, d.version, d.resource), d.kind, a, w);
        let cur = erased_value(obj)?;
        let old = old.map(erased_value).transpose()?;
        let old = if a.op == AdmissionOperation::Create {
            None
        } else {
            old
        };
        self.hooks_validate(&req, Some(&cur), old.as_ref(), None)
            .await
    }

    /// `DELETE` hooks over a stored type-erased built-in object.
    pub(crate) async fn hooks_delete_erased(
        &self,
        ops: &'static crate::erased::KindOps,
        a: &Admit<'_>,
        stored: &crate::erased::ErasedObj,
        w: &WriteOpts<'_>,
    ) -> ApiResult<()> {
        let set = self.hooks.load();
        if !set.has_mutating() && !set.has_validating() {
            return Ok(());
        }
        let d = ops.def;
        // `w.options` already holds what upstream admission reads
        // (`ApiPipeline::delete_with`).
        let req = self.hook_request((d.group, d.version, d.resource), d.kind, a, w);
        let old = erased_value(stored)?;
        self.hooks_delete(&req, &old, None).await
    }
}

/// Upstream webhook `IsExemptAdmissionConfigurationResource`: requests on all
/// six `admissionregistration.k8s.io` configuration resources never reach
/// admission webhooks.
fn exempt_webhook(req: &RequestAttrs) -> bool {
    crate::registry::is_admission_configuration(&req.group, &req.resource)
}

/// Upstream `policy/generic/plugin.go` `IsExemptAdmissionConfigurationResource`:
/// requests on the four policy / binding resources never reach CEL admission
/// policies, while `ValidatingWebhookConfiguration` and
/// `MutatingWebhookConfiguration` remain subject to VAP/MAP.
fn exempt_policy(req: &RequestAttrs) -> bool {
    crate::registry::is_admission_policy_configuration(&req.group, &req.resource)
}

/// How a mutated object is re-typed between mutating hooks (upstream: the
/// patched object is decoded into the versioned object, compared with the
/// previous one, then defaulted by the scheme's / CRD's defaulter).
pub(crate) trait Retype: Send + Sync {
    /// `v` decoded and re-encoded WITHOUT defaulting (fields the decode
    /// drops are gone: what upstream compares), and the same object
    /// defaulted.
    ///
    /// # Errors
    /// `v` does not decode (the mutation fails closed).
    fn canonical_and_defaulted(&self, v: &Value) -> Result<(Value, Value), String>;

    /// `v` decoded, defaulted and re-encoded in place.
    ///
    /// # Errors
    /// `v` does not decode.
    fn defaulted(&self, v: &mut Value) -> Result<(), String>;
}

/// [`Retype`] of a typed kind `M`: decode as `M` (unknown fields dropped),
/// `default`, `encode`.
pub(crate) struct TypedRetype<M> {
    /// Scheme defaulting (`SetObjectDefaults_*`).
    pub(crate) default: fn(&mut M),
    /// The admission JSON form (type meta stamped).
    pub(crate) encode: fn(&M) -> ApiResult<Value>,
}

impl<M: Message> Retype for TypedRetype<M> {
    fn canonical_and_defaulted(&self, v: &Value) -> Result<(Value, Value), String> {
        let mut m: M = from_value(v)?;
        let canonical = (self.encode)(&m).map_err(|e| e.message().to_owned())?;
        (self.default)(&mut m);
        let defaulted = (self.encode)(&m).map_err(|e| e.message().to_owned())?;
        Ok((canonical, defaulted))
    }

    fn defaulted(&self, v: &mut Value) -> Result<(), String> {
        let mut m: M = from_value(v)?;
        (self.default)(&mut m);
        *v = (self.encode)(&m).map_err(|e| e.message().to_owned())?;
        Ok(())
    }
}

/// The object a hook's `Changed(next)` leaves behind: `next` as is without
/// a `retype`; otherwise its defaulted form, or `None` when its decoded,
/// not-yet-defaulted form equals `cur` (no change, no reinvocation). An
/// undecodable result fails closed (`500`).
fn retyped(retype: Option<&dyn Retype>, next: Value, cur: &Value) -> ApiResult<Option<Value>> {
    let Some(r) = retype else {
        return Ok(Some(next));
    };
    let (canonical, defaulted) = r
        .canonical_and_defaulted(&next)
        .map_err(|e| mutated_invalid(&e))?;
    Ok((canonical != *cur).then_some(defaulted))
}

#[cold]
#[inline(never)]
fn mutated_invalid(e: &str) -> ApiError {
    ApiError::internal(format!(
        "mutating admission produced an invalid object: {e}"
    ))
}

/// Moves an object between versions of a built-in group that differ only in
/// the `apiVersion` (`resource.k8s.io` `v1` / `v1beta2`).
struct Relabel {
    from: String,
    to: String,
}

impl Relabel {
    fn new(group: &str, from: &str, to: &str) -> Self {
        Self {
            from: format!("{group}/{from}"),
            to: format!("{group}/{to}"),
        }
    }

    /// `v` with its `apiVersion` moved; a payload of another group-version
    /// (`autoscaling/v1 Scale`) is left alone.
    fn applied(&self, mut v: Value) -> Value {
        if let Some(Value::String(av)) = v.get_mut("apiVersion") {
            if *av == self.from {
                av.clone_from(&self.to);
            }
        }
        v
    }
}

/// `inner` for an object viewed at another version: its results carry the
/// request's `apiVersion` and are moved back to the viewed one, so the move
/// itself never counts as a mutation.
struct RelabelRetype<'a> {
    inner: &'a dyn Retype,
    label: Relabel,
}

impl Retype for RelabelRetype<'_> {
    fn canonical_and_defaulted(&self, v: &Value) -> Result<(Value, Value), String> {
        let (canonical, defaulted) = self.inner.canonical_and_defaulted(v)?;
        Ok((self.label.applied(canonical), self.label.applied(defaulted)))
    }

    fn defaulted(&self, v: &mut Value) -> Result<(), String> {
        self.inner.defaulted(v)?;
        *v = self.label.applied(core::mem::take(v));
        Ok(())
    }
}

struct ErasedRetype {
    ops: &'static crate::erased::KindOps,
}

impl Retype for ErasedRetype {
    fn canonical_and_defaulted(&self, v: &Value) -> Result<(Value, Value), String> {
        let mut m = from_value_erased(self.ops, v)?;
        let canonical = erased_value(&m).map_err(|e| e.message().to_owned())?;
        m.apply_defaults();
        let defaulted = erased_value(&m).map_err(|e| e.message().to_owned())?;
        Ok((canonical, defaulted))
    }

    fn defaulted(&self, v: &mut Value) -> Result<(), String> {
        let mut m = from_value_erased(self.ops, v)?;
        m.apply_defaults();
        *v = erased_value(&m).map_err(|e| e.message().to_owned())?;
        Ok(())
    }
}

fn from_value_erased(
    ops: &'static crate::erased::KindOps,
    v: &Value,
) -> Result<crate::erased::ErasedObj, String> {
    let raw = serde_json::to_vec(v).map_err(|e| e.to_string())?;
    let opts = rk_wire::DecodeOptions {
        validation: rk_wire::FieldValidation::Ignore,
        ..rk_wire::DecodeOptions::default()
    };
    let mut ignored = Vec::new();
    (ops.decode_json)(&raw, &opts, &mut ignored).map_err(|e| e.to_string())
}

fn erased_value(obj: &crate::erased::ErasedObj) -> ApiResult<Value> {
    let mut o = obj.clone();
    o.stamp_type_meta();
    let mut buf = Vec::new();
    o.encode_json(&mut buf)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    serde_json::from_slice(&buf).map_err(|e| ApiError::internal(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Upstream `callHook`: the time left, rounded UP to whole seconds.
    #[test]
    fn timeout_query_rounds_up_like_upstream() {
        let cases = [
            (Duration::from_secs(1), "/p?timeout=1s"),
            (Duration::from_millis(999), "/p?timeout=1s"),
            (Duration::from_millis(1), "/p?timeout=1s"),
            (Duration::from_millis(9_998), "/p?timeout=10s"),
            (Duration::from_secs(30), "/p?timeout=30s"),
        ];
        for (left, want) in cases {
            assert_eq!(timeout_path("/p", left), want, "{left:?}");
        }
    }

    fn token_request_retype() -> TypedRetype<rk_api_authentication::TokenRequest> {
        TypedRetype {
            default: rk_api_authentication::defaults::apply_defaults_token_request,
            encode: |tr| to_value(tr).map_err(ApiError::internal),
        }
    }

    /// A mutator clearing `expirationSeconds` gets it back (3600); the
    /// pre-default form is what reinvocation compares.
    #[test]
    fn typed_retype_defaults_token_request() {
        let r = token_request_retype();
        let v = serde_json::json!({"spec": {"audiences": ["a"]}});
        let (canonical, defaulted) = r.canonical_and_defaulted(&v).unwrap();
        assert!(
            canonical["spec"]["expirationSeconds"].is_null(),
            "{canonical}"
        );
        assert_eq!(defaulted["spec"]["expirationSeconds"], 3600, "{defaulted}");
        let mut w = v;
        r.defaulted(&mut w).unwrap();
        assert_eq!(w, defaulted);
    }

    /// Fields the decode drops vanish from the canonical form; a mutation
    /// that no longer decodes is an error (fails closed upstream).
    #[test]
    fn typed_retype_drops_unknown_fields_and_refuses_garbage() {
        let r = token_request_retype();
        let v = serde_json::json!({"spec": {"audiences": ["a"], "expirationSeconds": 600},
                                   "bogusTopLevel": "x"});
        let (canonical, _) = r.canonical_and_defaulted(&v).unwrap();
        assert!(canonical.get("bogusTopLevel").is_none(), "{canonical}");
        assert_eq!(canonical["spec"]["expirationSeconds"], 600);
        let garbage = serde_json::json!({"spec": "not-an-object"});
        assert!(r.canonical_and_defaulted(&garbage).is_err());
        assert!(r.defaulted(&mut garbage.clone()).is_err());
        let dyn_r: &dyn Retype = &r;
        assert!(retyped(Some(dyn_r), garbage, &Value::Null).is_err());
    }

    #[test]
    fn erased_retype_enforces_default_decode_max_len() {
        let r = ErasedRetype {
            ops: crate::erased::kind_ops_of::<rk_api_core::ConfigMap>(),
        };
        let oversized = "x".repeat(rk_wire::DecodeOptions::default().max_len + 1024);
        let v = serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "big", "namespace": "default" },
            "data": { "blob": oversized }
        });
        assert!(
            r.canonical_and_defaulted(&v).is_err(),
            "ErasedRetype::canonical_and_defaulted must enforce default wire max_len"
        );
        let mut w = v;
        assert!(
            r.defaulted(&mut w).is_err(),
            "ErasedRetype::defaulted must enforce default wire max_len"
        );
    }

    #[test]
    fn call_failures_read_like_upstream() {
        let e = failed_to_call(CallError::Call("Post \"u\": x".to_owned()));
        assert_eq!(e.to_string(), "failed to call webhook: Post \"u\": x");
        let t = failed_to_call(CallError::Trust("bad bundle".to_owned()));
        assert!(matches!(t, CallError::Trust(m) if m == "bad bundle"));
    }
}
