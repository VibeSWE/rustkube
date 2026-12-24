//! Two-phase compiled-in admission chain ([`AdmissionChain`], [`AdmissionConfig`],
//! [`BuiltinPlugin`], [`AdmissionOutcome`]).
//!
//! Execution order and phase placement match upstream Kubernetes v1.38.0
//! `pkg/kubeapiserver/options/plugins.go`:
//! * **Phase 1 — Mutating (`admit_mutate`):**
//!   1. `BuiltinDefaulting` (`rk-api-core` / `rk-api-apps` / `rk-api-authentication` defaults)
//!   2. `NamespaceLifecycle` (existence / terminating / immortal namespace check)
//!   3. `LimitRanger` (apply container defaults and `kubernetes.io/limit-ranger` annotation)
//!   4. `ServiceAccount` (default SA, copy `imagePullSecrets`, mount projected token, validate)
//!   5. `NodeRestriction` (restrict `system:node:<name>` callers right after `ServiceAccount`)
//!   6. `TaintNodesByCondition` (add `not-ready:NoSchedule` taint to new Nodes)
//!   7. `Priority` (resolve `priorityClassName` / default class on Create; preserve on Update)
//!   8. `DefaultTolerationSeconds` (inject 300s `not-ready` / `unreachable` tolerations)
//!   9. `DefaultStorageClass` (default `spec.storageClassName` on PVC Create when omitted)
//!  10. `StorageObjectInUseProtection` (`kubernetes.io/pvc-protection` /
//!      `kubernetes.io/pv-protection` / `kubernetes.io/vac-protection` on Create)
//!  11. `RuntimeClass` (resolve `spec.runtimeClassName`, apply overhead and merge scheduling)
//!  12. `DefaultIngressClass` (set `spec.ingressClassName` from cluster default
//!      `IngressClass` on `Ingress` Create when neither field nor legacy annotation is set)
//! * **Phase 2 — Validating (`admit_validate`):**
//!   1. `LimitRanger` (enforce `Container`, `Pod`, and `PersistentVolumeClaim` bounds)
//!   2. `ServiceAccount` (validate mirror pods, SA existence, mountable secrets, ephemeral containers)
//!   3. `PodSecurity` (namespace `pod-security.kubernetes.io/*` enforce / warn / audit)
//!   4. `Priority` (enforce unique `globalDefault` on `PriorityClass` Create/Update)
//!   5. `PersistentVolumeClaimResize` (allow expansion only on bound PVCs whose StorageClass allows it)
//!   6. `RuntimeClass` (validate `pod.spec.overhead` matches the selected RuntimeClass)
//!   7. `CertificateSubjectRestriction` (reject `kubernetes.io/kube-apiserver-client`
//!      CSRs requesting `O=system:masters` on Create)
//!
//! `ResourceQuota` (upstream's last validating plugin) is only a
//! configuration bit here: the API server evaluates
//! [`crate::plugins::resource_quota::charge`] after every other admission
//! step and commits the usage atomically with the object write.

use core::fmt;
use std::sync::Arc;

use crate::defaults;
use crate::error::AdmissionError;
use crate::lookup::ClusterStateLookup;
use crate::object::{AdmissionAttributes, AdmissionObject};
use crate::plugins::{
    certificate_subject_restriction, default_ingress_class, default_storage_class,
    default_toleration_seconds, limit_ranger, namespace_lifecycle, node_restriction, pod_security,
    priority, pvc_resize, resource_quota, runtime_class, service_account,
    storage_object_in_use_protection, taint_nodes_by_condition,
};

/// Identifiers for every built-in admission plugin and hook.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum BuiltinPlugin {
    /// Built-in object defaulting (`rk-api-core` / `rk-api-apps` / `rk-api-authentication`).
    BuiltinDefaulting = 0,
    /// `NamespaceLifecycle` (missing/terminating namespace + immortal namespace delete guard).
    NamespaceLifecycle = 1,
    /// `LimitRanger` (namespace `LimitRange` defaults and min/max/ratio enforcement).
    LimitRanger = 2,
    /// `ServiceAccount` (default SA, `imagePullSecrets`, projected token volume mount).
    ServiceAccount = 3,
    /// `TaintNodesByCondition` (`node.kubernetes.io/not-ready:NoSchedule` on new Nodes).
    TaintNodesByCondition = 4,
    /// `Priority` (`priorityClassName` / default class resolution and `PriorityClass` validation).
    Priority = 5,
    /// `DefaultTolerationSeconds` (`not-ready` / `unreachable` `NoExecute` tolerations).
    DefaultTolerationSeconds = 6,
    /// `NodeRestriction` (`system:node:<name>` node/label/taint/pod/token/lease/PVC isolation).
    NodeRestriction = 7,
    /// `StorageObjectInUseProtection` (PVC / PV / VAC protection finalizers on Create).
    StorageObjectInUseProtection = 8,
    /// `DefaultStorageClass` (apply default `StorageClass` to PVCs omitting `storageClassName`).
    DefaultStorageClass = 9,
    /// `PersistentVolumeClaimResize` (require bound PVC and `allowVolumeExpansion: true`).
    PersistentVolumeClaimResize = 10,
    /// `RuntimeClass` (resolve class, apply overhead & scheduling, validate overhead).
    RuntimeClass = 11,
    /// `CertificateSubjectRestriction` (reject `kubernetes.io/kube-apiserver-client`
    /// CSRs carrying `O=system:masters`).
    CertificateSubjectRestriction = 12,
    /// `DefaultIngressClass` (default `Ingress.spec.ingressClassName` from cluster
    /// default `IngressClass`).
    DefaultIngressClass = 13,
    /// `PodSecurity` (Pod Security Standards from namespace labels).
    PodSecurity = 14,
    /// `ResourceQuota` (namespace quota enforcement and usage accounting,
    /// evaluated by the API server's write path).
    ResourceQuota = 15,
}

const _: () = assert!(core::mem::size_of::<BuiltinPlugin>() == 1);

impl BuiltinPlugin {
    /// Canonical upstream Kubernetes plugin name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BuiltinDefaulting => defaults::PLUGIN_NAME,
            Self::NamespaceLifecycle => namespace_lifecycle::PLUGIN_NAME,
            Self::LimitRanger => limit_ranger::PLUGIN_NAME,
            Self::ServiceAccount => service_account::PLUGIN_NAME,
            Self::TaintNodesByCondition => taint_nodes_by_condition::PLUGIN_NAME,
            Self::Priority => priority::PLUGIN_NAME,
            Self::DefaultTolerationSeconds => default_toleration_seconds::PLUGIN_NAME,
            Self::NodeRestriction => node_restriction::PLUGIN_NAME,
            Self::StorageObjectInUseProtection => storage_object_in_use_protection::PLUGIN_NAME,
            Self::DefaultStorageClass => default_storage_class::PLUGIN_NAME,
            Self::PersistentVolumeClaimResize => pvc_resize::PLUGIN_NAME,
            Self::RuntimeClass => runtime_class::PLUGIN_NAME,
            Self::CertificateSubjectRestriction => certificate_subject_restriction::PLUGIN_NAME,
            Self::DefaultIngressClass => default_ingress_class::PLUGIN_NAME,
            Self::PodSecurity => pod_security::PLUGIN_NAME,
            Self::ResourceQuota => resource_quota::PLUGIN_NAME,
        }
    }

    #[inline]
    const fn bit(self) -> u16 {
        1u16 << (self as u8)
    }
}

impl BuiltinPlugin {
    /// Every built-in plugin, in discriminant (bit) order.
    pub const ALL: [Self; 16] = [
        Self::BuiltinDefaulting,
        Self::NamespaceLifecycle,
        Self::LimitRanger,
        Self::ServiceAccount,
        Self::TaintNodesByCondition,
        Self::Priority,
        Self::DefaultTolerationSeconds,
        Self::NodeRestriction,
        Self::StorageObjectInUseProtection,
        Self::DefaultStorageClass,
        Self::PersistentVolumeClaimResize,
        Self::RuntimeClass,
        Self::CertificateSubjectRestriction,
        Self::DefaultIngressClass,
        Self::PodSecurity,
        Self::ResourceQuota,
    ];

    /// The per-object cluster state this plugin may read in `phase` for a
    /// request with (canonical) `attrs` — a superset of its actual
    /// [`ClusterStateLookup`] reads of the [`StateNeeds`] fields.
    ///
    /// The match is exhaustive on purpose: a new plugin does not compile
    /// until it declares its reads (declare [`StateNeeds::ALL`] when unsure,
    /// which keeps the host fetching everything).
    #[must_use]
    pub fn state_needs(self, phase: AdmissionPhase, attrs: &AdmissionAttributes) -> StateNeeds {
        match self {
            Self::LimitRanger => limit_ranger::state_needs(phase, attrs),
            Self::ServiceAccount => service_account::state_needs(phase, attrs),
            Self::Priority => priority::state_needs(phase, attrs),
            Self::NodeRestriction => node_restriction::state_needs(phase, attrs),
            Self::RuntimeClass => runtime_class::state_needs(attrs),
            // None of these read any `StateNeeds` field (namespace, ingress /
            // storage classes, PVCs / PVs, Pods and CSI drivers are outside
            // `StateNeeds` and are always prefetched).
            Self::BuiltinDefaulting
            | Self::NamespaceLifecycle
            | Self::TaintNodesByCondition
            | Self::DefaultTolerationSeconds
            | Self::StorageObjectInUseProtection
            | Self::DefaultStorageClass
            | Self::PersistentVolumeClaimResize
            | Self::CertificateSubjectRestriction
            | Self::DefaultIngressClass
            | Self::PodSecurity
            | Self::ResourceQuota => StateNeeds::NONE,
        }
    }
}

/// An admission phase of [`AdmissionChain`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AdmissionPhase {
    /// [`AdmissionChain::admit_mutate`].
    Mutate,
    /// [`AdmissionChain::admit_validate`].
    Validate,
}

/// The per-object cluster state a host must prefetch into its
/// [`ClusterStateLookup`] for one chain phase ([`AdmissionChain::state_needs`]).
/// A `false` field means no enabled plugin reads it, so the host may skip the
/// storage reads (e.g. a Pod `status` update reads none of them).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct StateNeeds {
    /// All `PriorityClass`es (`get_priority_class` / `default_priority_class`).
    pub priority_classes: bool,
    /// The namespace's `LimitRange`s (`get_limit_ranges`).
    pub limit_ranges: bool,
    /// The Pod's `ServiceAccount` (`get_service_account`).
    pub service_account: bool,
    /// The Pod's `RuntimeClass` (`get_runtime_class`).
    pub runtime_class: bool,
    /// The `Node` a Pod's `kind: Node` owner reference names (`get_node`).
    pub owner_node: bool,
}

impl StateNeeds {
    /// Nothing.
    pub const NONE: Self = Self {
        priority_classes: false,
        limit_ranges: false,
        service_account: false,
        runtime_class: false,
        owner_node: false,
    };

    /// Everything (the fail-safe default).
    pub const ALL: Self = Self {
        priority_classes: true,
        limit_ranges: true,
        service_account: true,
        runtime_class: true,
        owner_node: true,
    };

    /// Field-wise `or`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self {
            priority_classes: self.priority_classes || other.priority_classes,
            limit_ranges: self.limit_ranges || other.limit_ranges,
            service_account: self.service_account || other.service_account,
            runtime_class: self.runtime_class || other.runtime_class,
            owner_node: self.owner_node || other.owner_node,
        }
    }
}

impl fmt::Display for BuiltinPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration for [`AdmissionChain`] (zero heap allocations by default).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionConfig {
    /// Bitmask of enabled [`BuiltinPlugin`]s (the 8 Phase-1 plugins plus
    /// `PodSecurity` and `ResourceQuota` by default; opt-in plugins start
    /// disabled).
    enabled_mask: u16,
    /// Global `ServiceAccount.LimitSecretReferences` override (default `false`;
    /// individual SAs may still opt in via `kubernetes.io/enforce-mountable-secrets: "true"`).
    pub limit_secret_references: bool,
    /// Default `tolerationSeconds` for `node.kubernetes.io/not-ready:NoExecute` (`300`).
    pub default_not_ready_toleration_seconds: i64,
    /// Default `tolerationSeconds` for `node.kubernetes.io/unreachable:NoExecute` (`300`).
    pub default_unreachable_toleration_seconds: i64,
    /// Default `expirationSeconds` for projected `ServiceAccount` tokens (`3607`).
    pub token_expiration_seconds: i64,
    /// Optional `PodSecurity` admission exemptions (`usernames`, `namespaces`,
    /// `runtimeClasses`).
    pub pod_security_exemptions: Option<Arc<pod_security::PodSecurityExemptions>>,
}

const _: () = assert!(core::mem::size_of::<AdmissionConfig>() <= 48);

/// All 16 default-on built-in plugins [`AdmissionConfig::all`] enables.
const DEFAULT_ON_MASK: u16 = 0xFFFF;

impl Default for AdmissionConfig {
    fn default() -> Self {
        Self::all()
    }
}

impl AdmissionConfig {
    /// Configuration with all default-on built-in plugins enabled and upstream
    /// defaults.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            enabled_mask: DEFAULT_ON_MASK,
            limit_secret_references: false,
            default_not_ready_toleration_seconds:
                default_toleration_seconds::DEFAULT_TOLERATION_SECONDS,
            default_unreachable_toleration_seconds:
                default_toleration_seconds::DEFAULT_TOLERATION_SECONDS,
            token_expiration_seconds: service_account::DEFAULT_TOKEN_EXPIRATION_SECONDS,
            pod_security_exemptions: None,
        }
    }

    /// Configuration with no plugins enabled (start here to opt in selectively).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            enabled_mask: 0,
            limit_secret_references: false,
            default_not_ready_toleration_seconds:
                default_toleration_seconds::DEFAULT_TOLERATION_SECONDS,
            default_unreachable_toleration_seconds:
                default_toleration_seconds::DEFAULT_TOLERATION_SECONDS,
            token_expiration_seconds: service_account::DEFAULT_TOKEN_EXPIRATION_SECONDS,
            pod_security_exemptions: None,
        }
    }

    /// Configuration enabling only a single [`BuiltinPlugin`].
    #[must_use]
    pub fn only(plugin: BuiltinPlugin) -> Self {
        Self::none().with_plugin(plugin, true)
    }

    /// Enables or disables `plugin`.
    #[must_use]
    pub fn with_plugin(mut self, plugin: BuiltinPlugin, enabled: bool) -> Self {
        if enabled {
            self.enabled_mask |= plugin.bit();
        } else {
            self.enabled_mask &= !plugin.bit();
        }
        self
    }

    /// Returns `true` if `plugin` is enabled in this configuration.
    #[inline]
    #[must_use]
    pub const fn is_enabled(&self, plugin: BuiltinPlugin) -> bool {
        (self.enabled_mask & plugin.bit()) != 0
    }

    /// Enables or disables global `ServiceAccount` mountable-secrets enforcement.
    #[must_use]
    pub fn with_limit_secret_references(mut self, limit: bool) -> Self {
        self.limit_secret_references = limit;
        self
    }

    /// Overrides the default `not-ready` and `unreachable` toleration durations.
    #[must_use]
    pub fn with_default_toleration_seconds(
        mut self,
        not_ready_seconds: i64,
        unreachable_seconds: i64,
    ) -> Self {
        self.default_not_ready_toleration_seconds = not_ready_seconds;
        self.default_unreachable_toleration_seconds = unreachable_seconds;
        self
    }

    /// Overrides the projected ServiceAccount token `expirationSeconds`.
    #[must_use]
    pub fn with_token_expiration_seconds(mut self, seconds: i64) -> Self {
        self.token_expiration_seconds = seconds;
        self
    }

    /// Configures `PodSecurity` admission exemptions (`usernames`,
    /// `namespaces`, `runtimeClasses`).
    #[must_use]
    pub fn with_pod_security_exemptions(
        mut self,
        exemptions: pod_security::PodSecurityExemptions,
    ) -> Self {
        self.pod_security_exemptions = Some(Arc::new(exemptions));
        self
    }

    /// Returns the configured `PodSecurity` exemptions, if any.
    #[inline]
    #[must_use]
    pub fn pod_security_exemptions(&self) -> Option<&pod_security::PodSecurityExemptions> {
        self.pod_security_exemptions.as_deref()
    }
}

/// Result metadata returned by a successful admission phase or full chain run.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AdmissionOutcome {
    /// Non-fatal Kubernetes `Warning` headers accumulated during admission.
    pub warnings: Vec<String>,
    /// Audit annotations `(key, value)` (e.g. `PodSecurity`'s
    /// `pod-security.kubernetes.io/audit-violations`).
    pub audit_annotations: Vec<(String, String)>,
}

/// Compiled-in, zero-async, static-dispatch Kubernetes admission chain.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AdmissionChain {
    config: AdmissionConfig,
}

const _: () = assert!(core::mem::size_of::<AdmissionChain>() <= 48);

impl AdmissionChain {
    /// Creates an [`AdmissionChain`] with all Phase-1 built-in plugins enabled.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            config: AdmissionConfig::all(),
        }
    }

    /// Creates an [`AdmissionChain`] with an explicit [`AdmissionConfig`].
    #[must_use]
    pub fn with_config(config: AdmissionConfig) -> Self {
        Self { config }
    }

    /// Returns the active [`AdmissionConfig`].
    #[inline]
    #[must_use]
    pub const fn config(&self) -> &AdmissionConfig {
        &self.config
    }

    /// The per-object cluster state the enabled plugins may read when
    /// running `phase` for `attrs` (union of [`BuiltinPlugin::state_needs`]).
    #[must_use]
    pub fn state_needs(&self, phase: AdmissionPhase, attrs: &AdmissionAttributes) -> StateNeeds {
        let attrs = attrs.with_canonical_subresource();
        BuiltinPlugin::ALL
            .iter()
            .filter(|p| self.config.is_enabled(**p))
            .fold(StateNeeds::NONE, |acc, p| {
                acc.union(p.state_needs(phase, &attrs))
            })
    }

    /// Executes **Phase 1 (Mutating)** in exact upstream Kubernetes v1.38.0 order.
    ///
    /// Idempotent across all built-in plugins: running `admit_mutate` twice on
    /// the same object yields an equal object.
    pub fn admit_mutate(
        &self,
        attrs: &AdmissionAttributes,
        obj: &mut AdmissionObject,
        old_obj: Option<&AdmissionObject>,
        state: &dyn ClusterStateLookup,
    ) -> Result<AdmissionOutcome, AdmissionError> {
        let attrs = attrs.with_canonical_subresource();
        let attrs = attrs.as_ref();
        let mut outcome = AdmissionOutcome::default();

        if self.config.is_enabled(BuiltinPlugin::BuiltinDefaulting) {
            defaults::apply_object_defaults(attrs, obj);
        }

        if self.config.is_enabled(BuiltinPlugin::NamespaceLifecycle) {
            namespace_lifecycle::check(attrs, obj, state)?;
        }

        if self.config.is_enabled(BuiltinPlugin::LimitRanger) {
            let audit = &mut outcome.audit_annotations;
            limit_ranger::mutate(attrs, obj, old_obj, state, audit);
        }

        if self.config.is_enabled(BuiltinPlugin::ServiceAccount) {
            service_account::mutate(
                attrs,
                obj,
                state,
                self.config.token_expiration_seconds,
                self.config.limit_secret_references,
            )?;
        }

        if self.config.is_enabled(BuiltinPlugin::NodeRestriction) {
            node_restriction::admit(attrs, obj, old_obj, state)?;
        }

        if self.config.is_enabled(BuiltinPlugin::TaintNodesByCondition) {
            taint_nodes_by_condition::mutate(attrs, obj);
        }

        if self.config.is_enabled(BuiltinPlugin::Priority) {
            priority::mutate(attrs, obj, old_obj, state)?;
        }

        if self
            .config
            .is_enabled(BuiltinPlugin::DefaultTolerationSeconds)
        {
            default_toleration_seconds::mutate(
                attrs,
                obj,
                self.config.default_not_ready_toleration_seconds,
                self.config.default_unreachable_toleration_seconds,
            );
        }

        if self.config.is_enabled(BuiltinPlugin::DefaultStorageClass) {
            default_storage_class::mutate(attrs, obj, state);
        }

        if self
            .config
            .is_enabled(BuiltinPlugin::StorageObjectInUseProtection)
        {
            storage_object_in_use_protection::mutate(attrs, obj);
        }

        if self.config.is_enabled(BuiltinPlugin::RuntimeClass) {
            runtime_class::mutate(attrs, obj, state)?;
        }

        if self.config.is_enabled(BuiltinPlugin::DefaultIngressClass) {
            default_ingress_class::mutate(attrs, obj, state)?;
        }

        Ok(outcome)
    }

    /// Executes **Phase 2 (Validating)** in exact upstream Kubernetes v1.38.0 order.
    pub fn admit_validate(
        &self,
        attrs: &AdmissionAttributes,
        obj: &AdmissionObject,
        old_obj: Option<&AdmissionObject>,
        state: &dyn ClusterStateLookup,
    ) -> Result<AdmissionOutcome, AdmissionError> {
        let attrs = attrs.with_canonical_subresource();
        let attrs = attrs.as_ref();
        let mut outcome = AdmissionOutcome::default();

        if self.config.is_enabled(BuiltinPlugin::LimitRanger) {
            limit_ranger::validate(attrs, obj, old_obj, state)?;
        }

        if self.config.is_enabled(BuiltinPlugin::ServiceAccount) {
            let limit = self.config.limit_secret_references;
            service_account::validate(attrs, obj, old_obj, state, limit)?;
        }

        if self.config.is_enabled(BuiltinPlugin::PodSecurity) {
            let r = pod_security::validate_with_exemptions(
                attrs,
                obj,
                old_obj,
                state,
                self.config.pod_security_exemptions.as_deref(),
            )?;
            outcome.warnings.extend(r.warnings);
            outcome.audit_annotations.extend(r.audit_annotations);
        }

        if self.config.is_enabled(BuiltinPlugin::Priority) {
            if let Err(err) = priority::validate(attrs, obj, state) {
                return Err(err
                    .with_warnings(outcome.warnings)
                    .with_audit_annotations(outcome.audit_annotations));
            }
        }

        if self
            .config
            .is_enabled(BuiltinPlugin::PersistentVolumeClaimResize)
        {
            if let Err(err) = pvc_resize::validate(attrs, obj, old_obj, state) {
                return Err(err
                    .with_warnings(outcome.warnings)
                    .with_audit_annotations(outcome.audit_annotations));
            }
        }

        if self.config.is_enabled(BuiltinPlugin::RuntimeClass) {
            if let Err(err) = runtime_class::validate(attrs, obj, state) {
                return Err(err
                    .with_warnings(outcome.warnings)
                    .with_audit_annotations(outcome.audit_annotations));
            }
        }

        if self
            .config
            .is_enabled(BuiltinPlugin::CertificateSubjectRestriction)
        {
            if let Err(err) = certificate_subject_restriction::validate(attrs, obj) {
                return Err(err
                    .with_warnings(outcome.warnings)
                    .with_audit_annotations(outcome.audit_annotations));
            }
        }

        Ok(outcome)
    }

    /// Executes the full two-phase admission chain: **Phase 1 (Mutating)**
    /// followed by **Phase 2 (Validating)**.
    pub fn admit(
        &self,
        attrs: &AdmissionAttributes,
        obj: &mut AdmissionObject,
        old_obj: Option<&AdmissionObject>,
        state: &dyn ClusterStateLookup,
    ) -> Result<AdmissionOutcome, AdmissionError> {
        let mut out = self.admit_mutate(attrs, obj, old_obj, state)?;
        let val = self.admit_validate(attrs, obj, old_obj, state)?;
        out.warnings.extend(val.warnings);
        out.audit_annotations.extend(val.audit_annotations);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`BuiltinPlugin::ALL`] lists every plugin exactly once, in bit order,
    /// so [`AdmissionChain::state_needs`] consults every enabled plugin.
    #[test]
    fn all_lists_every_plugin_once_in_bit_order() {
        let mask = BuiltinPlugin::ALL.iter().fold(0u16, |m, p| {
            assert_eq!(m & p.bit(), 0, "{p} listed twice");
            m | p.bit()
        });
        assert_eq!(mask, DEFAULT_ON_MASK);
        for (i, p) in BuiltinPlugin::ALL.iter().enumerate() {
            assert_eq!(*p as usize, i);
        }
    }
}
