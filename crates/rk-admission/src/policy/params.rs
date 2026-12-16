//! Policy parameter (`paramKind` / `paramRef`) resolution.
//!
//! Policy evaluation is synchronous, parameter lookup is not: the API
//! server first collects the [`ParamQuery`]s of every matching binding
//! ([`crate::policy::validating::ValidatingPolicySet::param_queries`] /
//! [`crate::policy::mutating::MutatingPolicySet::param_queries`]), resolves
//! them against storage, and evaluates against the resolved
//! [`ParamSource`].

use std::collections::HashMap;

use rk_api_admissionregistration::{ParamKind, ParamRef};
use rk_api_meta::LabelSelector;
use serde_json::Value;

use super::matching::RequestAttrs;

/// `parameterNotFoundAction`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum NotFoundAction {
    /// No parameters: the binding is skipped (the request is allowed).
    Allow,
    /// No parameters: a configuration error, handled by `failurePolicy`.
    #[default]
    Deny,
}

impl NotFoundAction {
    /// Parses an optional `parameterNotFoundAction` (`None` = `Deny`).
    ///
    /// # Errors
    /// An unsupported value.
    pub fn parse(v: Option<&str>) -> Result<Self, String> {
        match v.unwrap_or("") {
            "" | "Deny" => Ok(Self::Deny),
            "Allow" => Ok(Self::Allow),
            other => Err(super::unsupported(
                "parameterNotFoundAction",
                other,
                &["Allow", "Deny"],
            )),
        }
    }
}

/// One parameter lookup: a single object by `name`, or every object
/// matching `selector`, of `paramKind` in the effective namespace.
#[derive(Clone, Debug, PartialEq)]
pub struct ParamQuery {
    /// `paramKind.apiVersion`.
    pub api_version: String,
    /// `paramKind.kind`.
    pub kind: String,
    /// `paramRef.namespace` (`""` = unset).
    pub namespace: String,
    /// The request namespace (the default for namespaced parameter kinds).
    pub request_namespace: String,
    /// `paramRef.name` (`""` = use `selector`).
    pub name: String,
    /// `paramRef.selector`.
    pub selector: Option<LabelSelector>,
}

impl ParamQuery {
    /// The query of `param_ref` for `kind` under `req`.
    #[must_use]
    pub fn new(kind: &ParamKind, param_ref: &ParamRef, req: &RequestAttrs) -> Self {
        Self {
            api_version: kind.api_version.clone(),
            kind: kind.kind.clone(),
            namespace: param_ref.namespace.clone(),
            request_namespace: req.namespace.clone(),
            name: param_ref.name.clone(),
            selector: param_ref.selector.as_deref().cloned(),
        }
    }

    /// Stable lookup key of this query.
    #[must_use]
    pub fn key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{:?}",
            self.api_version,
            self.kind,
            self.namespace,
            self.request_namespace,
            self.name,
            self.selector
        )
    }
}

/// Resolved parameter objects.
pub trait ParamSource {
    /// The parameter objects of `q` (empty when none exist).
    ///
    /// # Errors
    /// An unknown parameter kind or a storage error.
    fn params(&self, q: &ParamQuery) -> Result<Vec<Value>, String>;
}

/// A prefetched [`ParamSource`].
#[derive(Debug, Default)]
pub struct ParamSnapshot {
    resolved: HashMap<String, Result<Vec<Value>, String>>,
}

impl ParamSnapshot {
    /// Records the result of `q`.
    pub fn insert(&mut self, q: &ParamQuery, result: Result<Vec<Value>, String>) {
        self.resolved.insert(q.key(), result);
    }

    /// Whether `q` was already resolved.
    #[must_use]
    pub fn contains(&self, q: &ParamQuery) -> bool {
        self.resolved.contains_key(&q.key())
    }
}

impl ParamSource for ParamSnapshot {
    fn params(&self, q: &ParamQuery) -> Result<Vec<Value>, String> {
        self.resolved
            .get(&q.key())
            .cloned()
            .unwrap_or_else(|| Err(format!("parameters of kind {} were not resolved", q.kind)))
    }
}

/// The parameter sets one (policy, binding) pair evaluates against.
#[derive(Debug)]
pub(crate) enum Params {
    /// Evaluate once per entry (`None` = the policy has no `paramKind`).
    Each(Vec<Option<Value>>),
    /// `parameterNotFoundAction: Allow` without parameters: skip.
    Skip,
}

/// The query of a (policy, binding) pair, if it has parameters.
pub(crate) fn query_of(
    kind: Option<&ParamKind>,
    param_ref: Option<&ParamRef>,
    req: &RequestAttrs,
) -> Option<ParamQuery> {
    match (kind, param_ref) {
        (Some(k), Some(r)) => Some(ParamQuery::new(k, r, req)),
        _ => None,
    }
}

/// Resolves the parameter sets of a (policy, binding) pair.
///
/// # Errors
/// A configuration error (lookup failure, or no parameters under
/// `parameterNotFoundAction: Deny`), subject to the policy's
/// `failurePolicy`.
pub(crate) fn resolve(
    kind: Option<&ParamKind>,
    param_ref: Option<&ParamRef>,
    req: &RequestAttrs,
    src: &dyn ParamSource,
) -> Result<Params, String> {
    let Some(kind) = kind else {
        return Ok(Params::Each(vec![None]));
    };
    // Upstream: a policy with `paramKind` bound without `paramRef` is
    // evaluated exactly once with `params == null`.
    let Some(param_ref) = param_ref else {
        return Ok(Params::Each(vec![None]));
    };
    let action = NotFoundAction::parse(param_ref.parameter_not_found_action.as_deref())?;
    let q = ParamQuery::new(kind, param_ref, req);
    let found = src.params(&q)?;
    if found.is_empty() {
        return match action {
            NotFoundAction::Allow => Ok(Params::Skip),
            NotFoundAction::Deny => Err(
                "failed to configure binding: no params found for policy binding with `Deny` parameterNotFoundAction"
                    .to_owned(),
            ),
        };
    }
    Ok(Params::Each(found.into_iter().map(Some).collect()))
}

#[cfg(test)]
mod tests {
    use rk_client_api::Identity;
    use serde_json::json;

    use super::*;
    use crate::object::AdmissionOperation;

    fn req() -> RequestAttrs {
        RequestAttrs {
            uid: String::new(),
            group: String::new(),
            version: "v1".to_owned(),
            resource: "pods".to_owned(),
            subresource: String::new(),
            kind: "Pod".to_owned(),
            name: "p".to_owned(),
            namespace: "ns".to_owned(),
            operation: AdmissionOperation::Create,
            identity: Identity::new("u"),
            dry_run: false,
            kind_gv: None,
            served_versions: Vec::new(),
            original: None,
            options: crate::policy::OperationOptions::Implied,
        }
    }

    #[test]
    fn resolution_and_not_found_actions() {
        let kind = ParamKind {
            api_version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
        };
        let mut r = ParamRef {
            name: "limits".to_owned(),
            ..ParamRef::default()
        };
        let q = ParamQuery::new(&kind, &r, &req());
        let mut snap = ParamSnapshot::default();
        snap.insert(&q, Ok(Vec::new()));
        assert!(
            resolve(Some(&kind), Some(&r), &req(), &snap)
                .unwrap_err()
                .contains("`Deny` parameterNotFoundAction")
        );
        r.parameter_not_found_action = Some("Allow".to_owned());
        assert!(matches!(
            resolve(Some(&kind), Some(&r), &req(), &snap),
            Ok(Params::Skip)
        ));
        snap.insert(&q, Ok(vec![json!({"data": {"max": "3"}})]));
        assert!(snap.contains(&q));
        assert!(matches!(
            resolve(Some(&kind), Some(&r), &req(), &snap),
            Ok(Params::Each(v)) if v.len() == 1
        ));
        // `paramKind` without `paramRef`: evaluated once with null params.
        assert!(matches!(
            resolve(Some(&kind), None, &req(), &snap),
            Ok(Params::Each(v)) if v == vec![None]
        ));
        assert!(matches!(
            resolve(None, None, &req(), &snap),
            Ok(Params::Each(v)) if v == vec![None]
        ));
        r.parameter_not_found_action = Some("Maybe".to_owned());
        assert!(resolve(Some(&kind), Some(&r), &req(), &snap).is_err());
        let other = ParamQuery {
            name: "other".to_owned(),
            ..q
        };
        assert!(snap.params(&other).is_err());
    }
}
