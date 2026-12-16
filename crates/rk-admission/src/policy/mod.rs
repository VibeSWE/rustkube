//! Dynamic admission control (`admissionregistration.k8s.io/v1`): the pure,
//! synchronous half of `ValidatingAdmissionPolicy`, `MutatingAdmissionPolicy`
//! and the `MutatingWebhookConfiguration` / `ValidatingWebhookConfiguration`
//! webhooks.
//!
//! * [`matching`] — `rules` / `matchResources` / `matchPolicy`
//!   (`Exact` / `Equivalent`) / `namespaceSelector` / `objectSelector`
//!   matching over a [`RequestAttrs`] view of the request.
//! * [`cel`] — the admission CEL environment (`object`, `oldObject`,
//!   `request`, `params`, `namespaceObject`, ordered and lazily evaluated
//!   `variables`) over `rk-cel`, with the KEP-2876 per-call
//!   ([`cel::PER_CALL_COST_LIMIT`]) and per-policy
//!   ([`cel::RUNTIME_COST_BUDGET`]) runtime cost budgets.
//! * [`jsonpatch`] — RFC 6902 JSON patches and apply-configuration merges.
//! * [`validating`] / [`mutating`] — compiled policies, bindings, `paramRef`
//!   resolution, `validationActions`, `auditAnnotations` and mutations.
//! * [`cache`] — the bounded compiled-policy cache (invalidated on
//!   `resourceVersion` change).
//! * [`webhook`] — compiled webhook configurations (strict
//!   `timeoutSeconds` / `failurePolicy` / `sideEffects` validation),
//!   `AdmissionReview` `v1` / `v1beta1` encoding and response validation,
//!   and the post-mutation metadata immutability check.
//!
//! Transport (pooled mTLS HTTP/1.1 + HTTP/2) and the ordered admission
//! pipeline live in `rk-apiserver`; nothing here performs I/O.

pub mod cache;
pub mod cel;
pub mod jsonpatch;
pub mod matching;
pub mod mutating;
pub mod params;
pub mod validating;
pub mod webhook;

pub use matching::{OperationOptions, RequestAttrs, labels_of};

/// `failurePolicy` (`Fail` by default).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum FailurePolicy {
    /// A call / evaluation error rejects the request.
    #[default]
    Fail,
    /// A call / evaluation error is ignored (the hook is skipped).
    Ignore,
}

impl FailurePolicy {
    /// Parses an optional `failurePolicy` (`None` / `""` = `Fail`).
    ///
    /// # Errors
    /// An unsupported value.
    pub fn parse(v: Option<&str>) -> Result<Self, String> {
        match v.unwrap_or("") {
            "" | "Fail" => Ok(Self::Fail),
            "Ignore" => Ok(Self::Ignore),
            other => Err(unsupported("failurePolicy", other, &["Fail", "Ignore"])),
        }
    }
}

/// `matchPolicy` (`Equivalent` by default in `v1`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum MatchPolicy {
    /// Only the exact rule group / version / resource matches.
    Exact,
    /// A rule also matches an equivalent request: the same group and
    /// resource served in another version.
    #[default]
    Equivalent,
}

impl MatchPolicy {
    /// Parses an optional `matchPolicy` (`None` / `""` = `Equivalent`).
    ///
    /// # Errors
    /// An unsupported value.
    pub fn parse(v: Option<&str>) -> Result<Self, String> {
        match v.unwrap_or("") {
            "" | "Equivalent" => Ok(Self::Equivalent),
            "Exact" => Ok(Self::Exact),
            other => Err(unsupported("matchPolicy", other, &["Equivalent", "Exact"])),
        }
    }
}

/// `reinvocationPolicy` of a mutating webhook / `MutatingAdmissionPolicy`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ReinvocationPolicy {
    /// Invoked at most once per admission.
    #[default]
    Never,
    /// Re-invoked once more if a later mutation changed the object after
    /// its first invocation (bounded: exactly one extra pass).
    IfNeeded,
}

impl ReinvocationPolicy {
    /// Parses an optional `reinvocationPolicy` (`None` / `""` = `Never`).
    ///
    /// # Errors
    /// An unsupported value.
    pub fn parse(v: Option<&str>) -> Result<Self, String> {
        match v.unwrap_or("") {
            "" | "Never" => Ok(Self::Never),
            "IfNeeded" => Ok(Self::IfNeeded),
            other => Err(unsupported(
                "reinvocationPolicy",
                other,
                &["Never", "IfNeeded"],
            )),
        }
    }
}

/// Upper bound on the mutating admission passes: the first pass plus at
/// most one reinvocation pass (`reinvocationPolicy: IfNeeded`), exactly
/// like upstream (never an unbounded fixed-point loop).
pub const MAX_MUTATING_PASSES: usize = 2;

/// Builds an upstream-style `Unsupported value` message.
#[cold]
#[inline(never)]
pub(crate) fn unsupported(field: &str, got: &str, supported: &[&str]) -> String {
    let list: Vec<String> = supported.iter().map(|s| format!("{s:?}")).collect();
    format!(
        "{field}: Unsupported value: {got:?}: supported values: {}",
        list.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_defaults_and_parsing() {
        assert_eq!(FailurePolicy::parse(None), Ok(FailurePolicy::Fail));
        assert_eq!(
            FailurePolicy::parse(Some("Ignore")),
            Ok(FailurePolicy::Ignore)
        );
        assert!(FailurePolicy::parse(Some("ignore")).is_err());
        assert_eq!(MatchPolicy::parse(None), Ok(MatchPolicy::Equivalent));
        assert_eq!(MatchPolicy::parse(Some("Exact")), Ok(MatchPolicy::Exact));
        assert!(MatchPolicy::parse(Some("Fuzzy")).is_err());
        assert_eq!(
            ReinvocationPolicy::parse(None),
            Ok(ReinvocationPolicy::Never)
        );
        assert_eq!(
            ReinvocationPolicy::parse(Some("IfNeeded")),
            Ok(ReinvocationPolicy::IfNeeded)
        );
        let e = ReinvocationPolicy::parse(Some("Always")).unwrap_err();
        assert!(e.contains("\"Never\", \"IfNeeded\""), "{e}");
        assert_eq!(core::mem::size_of::<FailurePolicy>(), 1);
    }
}
