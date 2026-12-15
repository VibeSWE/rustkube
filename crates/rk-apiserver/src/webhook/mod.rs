//! Dynamic admission (`admissionregistration.k8s.io`) and CRD conversion
//! webhooks: the Tier-2 transport and request-pipeline integration of the
//! pure policy engine in [`rk_admission::policy`].
//!
//! * [`AdmissionHooks`] — the installed `MutatingWebhookConfiguration`s,
//!   `ValidatingWebhookConfiguration`s, `MutatingAdmissionPolicy` /
//!   `ValidatingAdmissionPolicy` (+ bindings), published as one atomically
//!   swapped [`HookSet`]. With nothing installed the request path pays a
//!   single relaxed atomic load ([`AdmissionHooks::active`]).
//! * [`client`] — the pooled HTTPS client trusting **only** each
//!   configuration's `caBundle` (validated at install: empty / malformed
//!   bundles are `400`) and refusing loopback, link-local / metadata,
//!   unspecified and multicast destinations
//!   ([`client::check_destination`], every resolved address, before
//!   dialing).
//! * `dispatch` — the admission order: built-in mutating → mutating
//!   policies + mutating webhooks (bounded `reinvocationPolicy: IfNeeded`
//!   reinvocation) → schema / object validation → built-in validating →
//!   validating policies → validating webhooks (sequential).
//! * `conversion` — the [`rk_crd::ConversionTransport`] of `strategy:
//!   Webhook` CRDs.
//!
//! The `admissionregistration.k8s.io/v1` REST resources are served by the
//! generic pipeline ([`crate::registry::ADMISSION_CONFIGURATION`]); the
//! embedding server feeds the stored objects back in with
//! [`crate::ApiPipeline::install_stored_admission_config`] (a store watch),
//! and tests can install configurations programmatically
//! ([`crate::ApiPipeline::set_mutating_webhook_configurations`] & co.).

pub mod client;
mod conversion;
pub(crate) mod dispatch;

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use rk_admission::policy::cache::{DEFAULT_POLICY_CACHE_CAPACITY, PolicyCache, fingerprint};
use rk_admission::policy::mutating::{self, CompiledMutatingPolicy, MutatingPolicySet};
use rk_admission::policy::params::ParamQuery;
use rk_admission::policy::validating::{self, CompiledValidatingPolicy, ValidatingPolicySet};
use rk_admission::policy::webhook::{self, CompiledWebhook, WebhookTarget};
use rk_api_admissionregistration::{
    MutatingAdmissionPolicy, MutatingAdmissionPolicyBinding, MutatingWebhookConfiguration,
    ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding, ValidatingWebhookConfiguration,
};
use rk_api_core::{ConfigMap, Namespace, Secret, Service};
use rk_store_api::KvStore;
use serde_json::Value;

pub use client::{
    CallError, ClientIdentity, Endpoint, MAX_RESPONSE_BYTES, WebhookClient, check_destination,
};
pub(crate) use dispatch::{collect_warnings, push_audit_annotations, push_warnings};
pub use dispatch::{scope_audit_annotations, scope_request_warnings, scope_webhook_duration};

use crate::error::{ApiError, ApiResult};
use crate::kind::ApiKind;
use crate::pipeline::ApiPipeline;

/// Maps the resolved webhook address before dialing (tests / development
/// clusters whose Service ClusterIPs are not routable from the server).
pub type DialOverride = Arc<dyn Fn(SocketAddr) -> SocketAddr + Send + Sync>;

/// Webhook transport options ([`ApiPipeline::with_webhook_options`]).
#[derive(Default)]
pub struct WebhookOptions {
    /// Client certificate presented to webhooks (mTLS).
    pub client_identity: Option<ClientIdentity>,
    /// Address rewrite applied after resolution.
    pub dial_override: Option<DialOverride>,
    /// Allow loopback webhook destinations (tests against local mock
    /// servers ONLY; default `false`). Link-local / metadata, unspecified
    /// and multicast destinations stay refused.
    pub allow_loopback_for_tests: bool,
}

impl core::fmt::Debug for WebhookOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WebhookOptions")
            .field("client_identity", &self.client_identity)
            .field("dial_override", &self.dial_override.is_some())
            .field("allow_loopback_for_tests", &self.allow_loopback_for_tests)
            .finish()
    }
}

/// The audit annotations one admitted request collected
/// (`ValidatingAdmissionPolicy` `auditAnnotations` / `Audit` actions and
/// admission webhook `auditAnnotations`), keyed like upstream
/// (`<policy binding>/<key>`, `<webhook>/<key>`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditRecord {
    /// `AdmissionRequest.uid` of the first hook call of the request.
    pub request_uid: String,
    /// `(key, value)` pairs in collection order.
    pub annotations: Vec<(String, String)>,
}

/// Most audit records kept ([`AdmissionHooks::audit_records`]).
pub const MAX_AUDIT_RECORDS: usize = 1024;

/// One immutable view of every installed hook.
#[derive(Debug, Default)]
pub(crate) struct HookSet {
    pub(crate) mutating_webhooks: Vec<Arc<CompiledWebhook>>,
    pub(crate) validating_webhooks: Vec<Arc<CompiledWebhook>>,
    pub(crate) mutating_policies: MutatingPolicySet,
    pub(crate) validating_policies: ValidatingPolicySet,
}

impl HookSet {
    /// Any mutating policy or webhook.
    pub(crate) fn has_mutating(&self) -> bool {
        !self.mutating_webhooks.is_empty() || !self.mutating_policies.is_empty()
    }

    /// Any validating policy or webhook.
    pub(crate) fn has_validating(&self) -> bool {
        !self.validating_webhooks.is_empty() || !self.validating_policies.is_empty()
    }

    fn is_empty(&self) -> bool {
        self.mutating_webhooks.is_empty()
            && self.validating_webhooks.is_empty()
            && self.mutating_policies.is_empty()
            && self.validating_policies.is_empty()
    }

    fn with(&self) -> Self {
        Self {
            mutating_webhooks: self.mutating_webhooks.clone(),
            validating_webhooks: self.validating_webhooks.clone(),
            mutating_policies: self.mutating_policies.clone(),
            validating_policies: self.validating_policies.clone(),
        }
    }
}

/// The installed dynamic admission hooks of one pipeline.
pub struct AdmissionHooks {
    active: AtomicBool,
    set: RwLock<Arc<HookSet>>,
    /// Serializes installs (read-modify-publish of [`Self::set`]).
    install: Mutex<()>,
    pub(crate) client: Arc<WebhookClient>,
    pub(crate) dial: Option<DialOverride>,
    vap_cache: Mutex<PolicyCache<CompiledValidatingPolicy>>,
    map_cache: Mutex<PolicyCache<CompiledMutatingPolicy>>,
    seq: AtomicU64,
    audit: Mutex<VecDeque<AuditRecord>>,
}

impl core::fmt::Debug for AdmissionHooks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AdmissionHooks")
            .field("active", &self.active())
            .finish_non_exhaustive()
    }
}

impl Default for AdmissionHooks {
    fn default() -> Self {
        Self::new(WebhookOptions::default())
    }
}

impl AdmissionHooks {
    /// No hooks, transport configured by `opts`.
    #[must_use]
    pub fn new(opts: WebhookOptions) -> Self {
        Self {
            active: AtomicBool::new(false),
            set: RwLock::new(Arc::new(HookSet::default())),
            install: Mutex::new(()),
            client: Arc::new(WebhookClient::new(
                opts.client_identity,
                opts.allow_loopback_for_tests,
            )),
            dial: opts.dial_override,
            vap_cache: Mutex::new(PolicyCache::new(DEFAULT_POLICY_CACHE_CAPACITY)),
            map_cache: Mutex::new(PolicyCache::new(DEFAULT_POLICY_CACHE_CAPACITY)),
            seq: AtomicU64::new(1),
            audit: Mutex::new(VecDeque::new()),
        }
    }

    /// The audit annotations recently admitted requests collected (oldest
    /// first, at most [`MAX_AUDIT_RECORDS`]; requests without any are not
    /// recorded).
    #[must_use]
    pub fn audit_records(&self) -> Vec<AuditRecord> {
        self.audit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    pub(crate) fn record_audit(&self, rec: AuditRecord) {
        if rec.annotations.is_empty() {
            return;
        }
        push_audit_annotations(&rec.annotations);
        let mut log = self.audit.lock().unwrap_or_else(PoisonError::into_inner);
        if log.len() >= MAX_AUDIT_RECORDS {
            log.pop_front();
        }
        log.push_back(rec);
    }

    /// Any hook installed (one atomic load: the whole cost of dynamic
    /// admission when nothing is configured).
    #[inline]
    #[must_use]
    pub fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub(crate) fn load(&self) -> Arc<HookSet> {
        Arc::clone(&self.set.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn publish(&self, f: impl FnOnce(&mut HookSet)) {
        let _guard = self.install.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = self.load().with();
        f(&mut next);
        let active = !next.is_empty();
        *self.set.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(next);
        self.active.store(active, Ordering::Release);
    }

    /// A fresh, unique `AdmissionRequest.uid` (one per webhook call, also
    /// per reinvocation pass).
    pub(crate) fn next_uid(&self) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("rk-admission-{n:016x}")
    }

    /// Number of distinct `caBundle` TLS configurations cached.
    #[must_use]
    pub fn cached_tls_configs(&self) -> usize {
        self.client.cached_configs()
    }

    /// Number of policy compilations so far (validating + mutating):
    /// unchanged policies (same `uid` / `resourceVersion`) are never
    /// recompiled.
    #[must_use]
    pub fn policy_compilations(&self) -> u64 {
        let v = self
            .vap_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .compiles();
        let m = self
            .map_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .compiles();
        v + m
    }
}

fn sorted_by_name<T>(items: &[T], name: impl Fn(&T) -> &str) -> Vec<&T> {
    let mut v: Vec<&T> = items.iter().collect();
    v.sort_by(|a, b| name(a).cmp(name(b)));
    v
}

#[cold]
#[inline(never)]
fn config_error(what: &str, e: &str) -> ApiError {
    ApiError::bad_request(format!("invalid {what}: {e}"))
}

impl<S: KvStore> ApiPipeline<S> {
    /// Replaces the webhook transport options (client identity, dial
    /// override). Installed hooks are kept.
    #[must_use]
    pub fn with_webhook_options(mut self, opts: WebhookOptions) -> Self {
        let next = AdmissionHooks::new(opts);
        let cur = self.hooks.load();
        next.publish(|s| *s = cur.with());
        self.hooks = Arc::new(next);
        self
    }

    /// The dynamic admission hooks.
    pub fn admission_hooks(&self) -> &AdmissionHooks {
        &self.hooks
    }

    /// Installs every `MutatingWebhookConfiguration` (replacing the previous
    /// set; invoked in configuration-name order).
    ///
    /// # Errors
    /// `400` for an invalid configuration, including an empty, malformed or
    /// partly invalid `caBundle` (nothing is installed).
    pub fn set_mutating_webhook_configurations(
        &self,
        cfgs: &[MutatingWebhookConfiguration],
    ) -> ApiResult<()> {
        let mut hooks = Vec::new();
        for c in sorted_by_name(cfgs, |c| c.metadata.name.as_str()) {
            let compiled = webhook::compile_mutating(c)
                .map_err(|e| config_error("MutatingWebhookConfiguration", &e))?;
            check_bundles(&compiled, "MutatingWebhookConfiguration")?;
            hooks.extend(compiled.into_iter().map(Arc::new));
        }
        self.hooks.publish(|s| s.mutating_webhooks = hooks);
        Ok(())
    }

    /// Installs every `ValidatingWebhookConfiguration` (replacing the
    /// previous set).
    ///
    /// # Errors
    /// `400` for an invalid configuration, including an empty, malformed or
    /// partly invalid `caBundle` (nothing is installed).
    pub fn set_validating_webhook_configurations(
        &self,
        cfgs: &[ValidatingWebhookConfiguration],
    ) -> ApiResult<()> {
        let mut hooks = Vec::new();
        for c in sorted_by_name(cfgs, |c| c.metadata.name.as_str()) {
            let compiled = webhook::compile_validating(c)
                .map_err(|e| config_error("ValidatingWebhookConfiguration", &e))?;
            check_bundles(&compiled, "ValidatingWebhookConfiguration")?;
            hooks.extend(compiled.into_iter().map(Arc::new));
        }
        self.hooks.publish(|s| s.validating_webhooks = hooks);
        Ok(())
    }

    /// Installs the stored `admissionregistration.k8s.io/v1` configuration
    /// (everything served through the REST API), replacing every installed
    /// hook in ONE atomic swap.
    ///
    /// Unlike the `set_*` installers (and like upstream API validation) a
    /// webhook's `caBundle` is not required to parse here: an empty or
    /// malformed bundle makes every call of that webhook fail with a trust
    /// error under its `failurePolicy` (`Fail` rejects, `Ignore` admits) —
    /// the transport never falls back to system roots and never skips
    /// verification. Policy expression compile errors likewise surface per
    /// request under the policy's `failurePolicy`.
    ///
    /// A webhook configuration or binding the engine refuses (never stored
    /// by this server: REST validation runs the same compile step) is
    /// skipped; the returned list names each skipped object and why.
    pub fn install_stored_admission_config(&self, cfg: &StoredAdmissionConfig) -> Vec<String> {
        let mut skipped = Vec::new();
        let mutating_webhooks = compile_stored(
            &cfg.mutating_webhooks,
            |c| c.metadata.name.as_str(),
            webhook::compile_mutating,
            "MutatingWebhookConfiguration",
            &mut skipped,
        );
        let validating_webhooks = compile_stored(
            &cfg.validating_webhooks,
            |c| c.metadata.name.as_str(),
            webhook::compile_validating,
            "ValidatingWebhookConfiguration",
            &mut skipped,
        );
        let vap_bindings = compile_stored_bindings(
            &cfg.validating_bindings,
            validating::compile_binding,
            &mut skipped,
        );
        let map_bindings = compile_stored_bindings(
            &cfg.mutating_bindings,
            mutating::compile_binding,
            &mut skipped,
        );
        let validating_policies =
            self.validating_policy_set(&cfg.validating_policies, vap_bindings);
        let mutating_policies = self.mutating_policy_set(&cfg.mutating_policies, map_bindings);
        self.hooks.publish(|s| {
            *s = HookSet {
                mutating_webhooks,
                validating_webhooks,
                mutating_policies,
                validating_policies,
            };
        });
        skipped
    }

    /// Compiles `policies` through the bounded `uid` / `resourceVersion`
    /// cache (an unchanged policy is never recompiled).
    fn validating_policy_set(
        &self,
        policies: &[ValidatingAdmissionPolicy],
        bindings: Vec<validating::CompiledBinding>,
    ) -> ValidatingPolicySet {
        let compiled = {
            let mut cache = self
                .hooks
                .vap_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let out: Vec<_> = policies
                .iter()
                .map(|p| {
                    let fp = fingerprint(&p.metadata, &p.spec);
                    cache.get_or_compile(&p.metadata.name, &fp, || validating::compile_policy(p))
                })
                .collect();
            cache.retain(|n| policies.iter().any(|p| p.metadata.name == n));
            out
        };
        ValidatingPolicySet::new(compiled, bindings)
    }

    /// [`Self::validating_policy_set`] for mutating policies.
    fn mutating_policy_set(
        &self,
        policies: &[MutatingAdmissionPolicy],
        bindings: Vec<mutating::CompiledMutatingBinding>,
    ) -> MutatingPolicySet {
        let compiled = {
            let mut cache = self
                .hooks
                .map_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let out: Vec<_> = policies
                .iter()
                .map(|p| {
                    let fp = fingerprint(&p.metadata, &p.spec);
                    cache.get_or_compile(&p.metadata.name, &fp, || mutating::compile_policy(p))
                })
                .collect();
            cache.retain(|n| policies.iter().any(|p| p.metadata.name == n));
            out
        };
        MutatingPolicySet::new(&compiled, bindings)
    }

    /// Installs every `ValidatingAdmissionPolicy` and binding (replacing the
    /// previous set). Policies are compiled through a bounded cache keyed by
    /// `uid` / `resourceVersion`: an unchanged policy is never recompiled.
    /// Expression compile errors do not fail the install: they surface per
    /// request under the policy's `failurePolicy` (upstream behaviour).
    ///
    /// # Errors
    /// `400` for an invalid binding (nothing is installed).
    pub fn set_validating_admission_policies(
        &self,
        policies: &[ValidatingAdmissionPolicy],
        bindings: &[ValidatingAdmissionPolicyBinding],
    ) -> ApiResult<()> {
        let bindings = bindings
            .iter()
            .map(validating::compile_binding)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| config_error("ValidatingAdmissionPolicyBinding", &e))?;
        let set = self.validating_policy_set(policies, bindings);
        self.hooks.publish(|s| s.validating_policies = set);
        Ok(())
    }

    /// Installs every `MutatingAdmissionPolicy` and binding (replacing the
    /// previous set; cached compilation as for validating policies).
    ///
    /// # Errors
    /// `400` for an invalid binding (nothing is installed).
    pub fn set_mutating_admission_policies(
        &self,
        policies: &[MutatingAdmissionPolicy],
        bindings: &[MutatingAdmissionPolicyBinding],
    ) -> ApiResult<()> {
        let bindings = bindings
            .iter()
            .map(mutating::compile_binding)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| config_error("MutatingAdmissionPolicyBinding", &e))?;
        let set = self.mutating_policy_set(policies, bindings);
        self.hooks.publish(|s| s.mutating_policies = set);
        Ok(())
    }

    /// Resolves a webhook target to `(candidate addresses, TLS server name)`.
    ///
    /// Service references resolve to the Service's ClusterIP and the given
    /// port; `ExternalName` and headless Services are refused (never dialed
    /// by DNS name). EVERY resolved address — and EVERY address finally
    /// dialed, after the dial override — must pass the destination policy
    /// ([`client::check_destination`]): one disallowed address refuses the
    /// target before any connection is made.
    pub(crate) async fn webhook_address(
        &self,
        target: &WebhookTarget,
    ) -> Result<(Vec<SocketAddr>, String), CallError> {
        let allow_loopback = self.hooks.client.allows_loopback();
        let resolved = match target {
            WebhookTarget::Url { host, port, .. } => {
                if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
                    vec![SocketAddr::new(ip, *port)]
                } else {
                    let all: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), *port))
                        .await
                        .map_err(|e| CallError::Call(format!("dial tcp: lookup {host}: {e}")))?
                        .collect();
                    if all.is_empty() {
                        return Err(CallError::Call(format!(
                            "dial tcp: lookup {host}: no such host"
                        )));
                    }
                    all
                }
            }
            WebhookTarget::Service {
                namespace,
                name,
                port,
                ..
            } => {
                let svc = self
                    .lookup::<Service>(namespace, name)
                    .await
                    .map_err(|e| {
                        CallError::Call(format!("service {namespace}/{name}: {}", e.message()))
                    })?
                    .ok_or_else(|| {
                        CallError::Call(format!(
                            "service \"{name}\" not found in namespace {namespace:?}"
                        ))
                    })?;
                vec![service_addr(&svc, *port)?]
            }
        };
        let addrs = finalize_addrs(resolved, self.hooks.dial.as_ref(), allow_loopback)?;
        Ok((addrs, target.server_name()))
    }

    /// `ConfigMap` / `Secret` (core `v1`) or custom resource parameters of
    /// `q`.
    ///
    /// A namespaced parameter kind referenced without an explicit
    /// `paramRef.namespace` from a cluster-scoped request is an error
    /// (upstream: there is no namespace to look the parameters up in).
    pub(crate) async fn resolve_params(&self, q: &ParamQuery) -> Result<Vec<Value>, String> {
        let ns = if q.namespace.is_empty() {
            q.request_namespace.as_str()
        } else {
            q.namespace.as_str()
        };
        if ns.is_empty() && self.param_kind_namespaced(q) {
            return Err(
                "cannot use namespaced paramRef in policy binding that matches cluster-scoped resources"
                    .to_owned(),
            );
        }
        match (q.api_version.as_str(), q.kind.as_str()) {
            ("v1", "ConfigMap") => self.typed_params::<ConfigMap>(ns, q).await,
            ("v1", "Secret") => self.typed_params::<Secret>(ns, q).await,
            _ => self.custom_params(ns, q).await,
        }
    }

    /// Whether the parameter kind of `q` is namespaced (`ConfigMap`,
    /// `Secret`, or a namespaced custom resource).
    fn param_kind_namespaced(&self, q: &ParamQuery) -> bool {
        match (q.api_version.as_str(), q.kind.as_str()) {
            ("v1", "ConfigMap" | "Secret") => true,
            _ => {
                let group = q.api_version.rsplit_once('/').map_or("", |(g, _)| g);
                self.crds.as_ref().is_some_and(|st| {
                    st.registry
                        .load()
                        .iter()
                        .any(|c| c.group == group && c.names.kind == q.kind && c.namespaced)
                })
            }
        }
    }

    async fn typed_params<K: ApiKind>(
        &self,
        ns: &str,
        q: &ParamQuery,
    ) -> Result<Vec<Value>, String> {
        let objs: Vec<K> = if q.name.is_empty() || q.name == "*" {
            self.list_all::<K>(ns)
                .await
                .map_err(|e| e.message().to_owned())?
        } else {
            self.lookup::<K>(ns, &q.name)
                .await
                .map_err(|e| e.message().to_owned())?
                .into_iter()
                .collect()
        };
        let mut out = Vec::with_capacity(objs.len());
        for mut o in objs {
            o.stamp_type_meta();
            let v = dispatch::to_value(&o)?;
            if selected(q, &v)? {
                out.push(v);
            }
        }
        Ok(out)
    }

    async fn custom_params(&self, ns: &str, q: &ParamQuery) -> Result<Vec<Value>, String> {
        let (group, version) = q
            .api_version
            .rsplit_once('/')
            .unwrap_or(("", q.api_version.as_str()));
        let crd_and_ver = self.crds.as_ref().and_then(|st| {
            let snap = st.registry.load();
            snap.iter()
                .find(|c| c.established && c.group == group && c.names.kind == q.kind)
                .and_then(|c| {
                    c.served_version(version)
                        .map(|v| (Arc::clone(c), Arc::clone(v)))
                })
        });
        let Some((crd, ver)) = crd_and_ver else {
            return Err(format!(
                "failed to find resource referenced by paramKind: '{}, Kind={}'",
                q.api_version, q.kind
            ));
        };
        let mut prefix = crd.prefix();
        if crd.namespaced {
            prefix.push_str(ns);
            prefix.push('/');
        }
        let (entries, _) = self
            .list_entries(&prefix, None)
            .await
            .map_err(|e| e.to_string())?;
        let decoded = crate::crd::convert_ctx::with_conversions(|| {
            entries
                .iter()
                .map(|e| {
                    let rv = crate::pipeline::rv_string(e.mod_rev);
                    crate::crd::object::decode_storage(&e.value, &crd, &ver, &rv)
                })
                .collect::<ApiResult<Vec<_>>>()
        })
        .await
        .map_err(|e| e.message().to_owned())?;
        let mut out = Vec::new();
        for v in decoded {
            let name_ok = q.name.is_empty()
                || q.name == "*"
                || v.pointer("/metadata/name").and_then(Value::as_str) == Some(q.name.as_str());
            if name_ok && selected(q, &v)? {
                out.push(v);
            }
        }
        Ok(out)
    }

    /// Labels and JSON of the request namespace (`None` when cluster-scoped
    /// or absent).
    pub(crate) async fn hook_namespace(
        &self,
        ns: &str,
    ) -> ApiResult<Option<(BTreeMap<String, String>, Value)>> {
        if ns.is_empty() {
            return Ok(None);
        }
        let Some(mut n) = self.lookup::<Namespace>("", ns).await? else {
            return Ok(None);
        };
        n.stamp_type_meta();
        let labels = n.metadata.labels.clone().unwrap_or_default();
        let v = dispatch::to_value(&n).map_err(ApiError::internal)?;
        Ok(Some((labels, v)))
    }
}

/// Every stored `admissionregistration.k8s.io/v1` configuration object
/// ([`ApiPipeline::install_stored_admission_config`]).
#[derive(Clone, Debug, Default)]
pub struct StoredAdmissionConfig {
    /// `mutatingwebhookconfigurations`.
    pub mutating_webhooks: Vec<MutatingWebhookConfiguration>,
    /// `validatingwebhookconfigurations`.
    pub validating_webhooks: Vec<ValidatingWebhookConfiguration>,
    /// `validatingadmissionpolicies`.
    pub validating_policies: Vec<ValidatingAdmissionPolicy>,
    /// `validatingadmissionpolicybindings`.
    pub validating_bindings: Vec<ValidatingAdmissionPolicyBinding>,
    /// `mutatingadmissionpolicies`.
    pub mutating_policies: Vec<MutatingAdmissionPolicy>,
    /// `mutatingadmissionpolicybindings`.
    pub mutating_bindings: Vec<MutatingAdmissionPolicyBinding>,
}

/// Compiles stored webhook configurations in name order, skipping (and
/// reporting) any the engine refuses.
fn compile_stored<C>(
    cfgs: &[C],
    name: impl Fn(&C) -> &str,
    compile: fn(&C) -> Result<Vec<CompiledWebhook>, String>,
    what: &str,
    skipped: &mut Vec<String>,
) -> Vec<Arc<CompiledWebhook>> {
    let mut hooks = Vec::new();
    for c in sorted_by_name(cfgs, &name) {
        match compile(c) {
            Ok(compiled) => hooks.extend(compiled.into_iter().map(Arc::new)),
            Err(e) => skipped.push(format!("{what} {:?}: {e}", name(c))),
        }
    }
    hooks
}

/// Compiles stored bindings, skipping (and reporting) any the engine refuses.
fn compile_stored_bindings<B, C>(
    bindings: &[B],
    compile: fn(&B) -> Result<C, String>,
    skipped: &mut Vec<String>,
) -> Vec<C> {
    bindings
        .iter()
        .filter_map(|b| compile(b).map_err(|e| skipped.push(e)).ok())
        .collect()
}

/// Install-time `caBundle` validation of compiled webhooks: an empty,
/// malformed or partly invalid bundle is refused (`400`).
fn check_bundles(hooks: &[CompiledWebhook], what: &str) -> ApiResult<()> {
    for h in hooks {
        client::parse_ca_bundle(&h.ca_bundle).map_err(|e| {
            config_error(
                what,
                &format!("webhook {:?}: clientConfig.caBundle: {e}", h.name),
            )
        })?;
    }
    Ok(())
}

fn selected(q: &ParamQuery, v: &Value) -> Result<bool, String> {
    if !q.name.is_empty() && q.name != "*" {
        return Ok(true);
    }
    match &q.selector {
        None => Ok(true),
        Some(sel) => sel
            .matches(&rk_admission::policy::labels_of(v))
            .map_err(|e| e.to_string()),
    }
}

/// Configured port of `target` (used for the HTTP `Host` authority).
pub(crate) const fn target_port(target: &WebhookTarget) -> u16 {
    match target {
        WebhookTarget::Url { port, .. } | WebhookTarget::Service { port, .. } => *port,
    }
}

/// Validates every resolved address under [`client::check_destination`],
/// applies `dial` (if configured), re-validates every rewritten address, and
/// deduplicates while preserving order. Fails closed if empty or if any
/// candidate address before or after `dial` is disallowed.
fn finalize_addrs(
    resolved: Vec<SocketAddr>,
    dial: Option<&DialOverride>,
    allow_loopback: bool,
) -> Result<Vec<SocketAddr>, CallError> {
    if resolved.is_empty() {
        return Err(CallError::Call(
            "webhook resolved to no destination addresses".to_owned(),
        ));
    }
    for addr in &resolved {
        client::check_destination(addr.ip(), allow_loopback)?;
    }
    let mut seen = HashSet::with_capacity(resolved.len());
    let mut out = Vec::with_capacity(resolved.len());
    for addr in resolved {
        let mapped = dial.map_or(addr, |f| f(addr));
        client::check_destination(mapped.ip(), allow_loopback)?;
        if seen.insert(mapped) {
            out.push(mapped);
        }
    }
    Ok(out)
}

/// `ClusterIP:port` of a webhook Service.
fn service_addr(svc: &Service, port: u16) -> Result<SocketAddr, CallError> {
    let name = &svc.metadata.name;
    if svc.spec.type_ == "ExternalName" {
        return Err(CallError::Trust(format!(
            "service {name:?} is of type ExternalName: webhooks are never dialed through ExternalName services"
        )));
    }
    let ip = svc.spec.cluster_ip.as_str();
    if ip.is_empty() || ip == "None" {
        return Err(CallError::Call(format!(
            "service {name:?} has no ClusterIP"
        )));
    }
    let ip: IpAddr = ip.parse().map_err(|_bad| {
        CallError::Call(format!("service {name:?} has an invalid ClusterIP {ip:?}"))
    })?;
    Ok(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use rk_admission::ConnectOptions;
    use rk_api_admissionregistration::{
        ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding,
    };
    use rk_api_authentication::TokenRequest;
    use rk_client_api::Identity;
    use rk_mvcc_cacher::MvccCacher;
    use serde_json::json;

    use super::dispatch::from_value;
    use crate::pipeline::{ApiPipeline, WriteOpts};
    use crate::registry;

    fn policy(
        name: &str,
        resource: &str,
        op: &str,
        expr: &str,
        msg: &str,
    ) -> (ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding) {
        let p = from_value(&json!({
            "metadata": {"name": name},
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {"resourceRules": [{"operations": [op], "apiGroups": [""],
                                                        "apiVersions": ["v1"], "resources": [resource]}]},
                "validations": [{"expression": expr, "message": msg}]
            }
        }))
        .unwrap();
        let b = from_value(&json!({
            "metadata": {"name": format!("{name}-binding")},
            "spec": {"policyName": name, "validationActions": ["Deny"]}
        }))
        .unwrap();
        (p, b)
    }

    /// `serviceaccounts/token` (`TokenRequest`, kind
    /// `authentication.k8s.io/v1`) and `CONNECT pods/exec`
    /// (`PodExecOptions`) reach the dynamic admission policies.
    #[tokio::test(flavor = "current_thread")]
    async fn token_and_connect_reach_dynamic_admission() {
        let p = ApiPipeline::new(MvccCacher::new());
        let (tp, tb) = policy(
            "no-evil-audience",
            "serviceaccounts/token",
            "CREATE",
            "request.kind.group == 'authentication.k8s.io' && object.kind == 'TokenRequest' && !object.spec.audiences.exists(a, a == 'evil')",
            "evil audience",
        );
        let (cp, cb) = policy(
            "no-rm",
            "pods/exec",
            "CONNECT",
            "request.operation == 'CONNECT' && object.kind == 'PodExecOptions' && !object.command.exists(c, c == 'rm')",
            "rm is not allowed",
        );
        p.set_validating_admission_policies(&[tp, cp], &[tb, cb])
            .unwrap();
        let id = Identity::new("alice");
        let w = WriteOpts::new(&id, false);

        let tr = |aud: &str| -> TokenRequest {
            from_value(&json!({"spec": {"audiences": [aud]}})).unwrap()
        };
        let e = p
            .admit_sa_token_request("default", "sa", tr("evil"), &w)
            .await
            .unwrap_err();
        assert!(e.message().contains("evil audience"), "{}", e.message());
        let ok = p
            .admit_sa_token_request("default", "sa", tr("api"), &w)
            .await
            .unwrap();
        assert_eq!(ok.spec.audiences, Some(vec!["api".to_owned()]));

        let exec = |cmd: &str| {
            ConnectOptions::PodExec(
                from_value(&json!({"command": [cmd], "container": "c", "stdout": true})).unwrap(),
            )
        };
        let noop: fn(&mut ConnectOptions) -> crate::error::ApiResult<()> = |_| Ok(());
        let target = ("default", "p", "exec");
        let e = p
            .admit_connect(&registry::PODS, target, exec("rm"), &id, noop)
            .await
            .unwrap_err();
        assert!(e.message().contains("rm is not allowed"), "{}", e.message());
        let ok = p
            .admit_connect(&registry::PODS, target, exec("ls"), &id, noop)
            .await
            .unwrap();
        assert_eq!(ok.kind(), "PodExecOptions");
    }

    #[test]
    fn finalize_addrs_checks_every_address_before_and_after_dial() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
        use std::sync::Arc;

        use super::{DialOverride, finalize_addrs};

        let a1 = SocketAddr::from((Ipv4Addr::new(10, 96, 0, 1), 443));
        let a2 = SocketAddr::from((Ipv4Addr::new(10, 96, 0, 2), 443));
        let meta = SocketAddr::from((Ipv4Addr::new(169, 254, 169, 254), 443));
        let v4_lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 8443));
        let v6_lo = SocketAddr::from((Ipv6Addr::LOCALHOST, 8443));

        // Empty list fails closed.
        assert!(finalize_addrs(Vec::new(), None, true).is_err());

        // Disallowed candidate in ANY position fails BEFORE invoking dial override.
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let dial: DialOverride = Arc::new(move |addr| {
            c.fetch_add(1, Ordering::SeqCst);
            addr
        });
        let err = finalize_addrs(vec![a1, meta], Some(&dial), true).unwrap_err();
        assert!(err.to_string().contains("is not allowed"), "{err}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let err = finalize_addrs(vec![a1, v6_lo], Some(&dial), false).unwrap_err();
        assert!(err.to_string().contains("is not allowed"), "{err}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Post-override disallowed address in ANY position fails closed.
        let bad_after: DialOverride = Arc::new(move |addr| if addr == a2 { meta } else { addr });
        let err = finalize_addrs(vec![a1, a2], Some(&bad_after), true).unwrap_err();
        assert!(err.to_string().contains("is not allowed"), "{err}");

        let loopback_after: DialOverride =
            Arc::new(move |addr| if addr == a2 { v4_lo } else { addr });
        let err = finalize_addrs(vec![a1, a2], Some(&loopback_after), false).unwrap_err();
        assert!(err.to_string().contains("is not allowed"), "{err}");

        // Valid addresses preserve order and deduplicate both pre- and post-override.
        let got = finalize_addrs(vec![v6_lo, v4_lo, v6_lo], None, true).unwrap();
        assert_eq!(got, vec![v6_lo, v4_lo]);

        let collapse: DialOverride = Arc::new(move |_| v4_lo);
        let got = finalize_addrs(vec![a1, a2], Some(&collapse), true).unwrap();
        assert_eq!(got, vec![v4_lo]);
    }
}
