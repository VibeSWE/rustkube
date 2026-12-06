//! Kubernetes CEL `authorizer` library (`authorizer.group(..).resource(..).check(verb)`,
//! `authorizer.path(..).check(verb)`, `authorizer.serviceAccount(ns, name)`, and the
//! decision accessors `allowed()` / `reason()` / `errored()` / `error()`).
//!
//! Builder stages and decisions are represented at runtime as string-keyed CEL maps whose
//! first entry carries a reserved, NUL-prefixed marker key (never produced by Kubernetes
//! JSON field names), so no new [`CelValue`] variant (and no size-guard growth) is needed.
//! Decisions are obtained from the host [`CelAuthorizer`] bound via
//! [`crate::EvalContext::with_authorizer`].

use crate::cost::CostTracker;
use crate::error::{CelError, CelErrorKind, err_cold, err_msg2};
use crate::value::CelValue;

/// One authorization question asked by a CEL `authorizer` expression.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthzCheck {
    /// `Some((namespace, name))` when asked via `authorizer.serviceAccount(ns, name)`.
    pub service_account: Option<(String, String)>,
    /// Non-resource URL path (`authorizer.path(..)`); `None` for resource checks.
    pub path: Option<String>,
    /// API group (`authorizer.group(..)`; `""` is the core group).
    pub group: String,
    /// Resource (`.resource(..)`).
    pub resource: String,
    /// Subresource (`.subresource(..)`).
    pub subresource: String,
    /// Namespace (`.namespace(..)`).
    pub namespace: String,
    /// Object name (`.name(..)`).
    pub name: String,
    /// Verb passed to `.check(verb)`.
    pub verb: String,
}

/// The authorizer's answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthzDecision {
    /// `true` when the request is allowed.
    pub allowed: bool,
    /// Human-readable reason (`decision.reason()`).
    pub reason: String,
    /// Authorizer error (`decision.error()`); non-empty means `decision.errored()`.
    pub error: String,
}

/// Host authorizer consulted by `authorizer.….check(verb)`.
pub trait CelAuthorizer: Sync {
    /// Answers one authorization question.
    fn authorize(&self, check: &AuthzCheck) -> AuthzDecision;
}

/// Reserved marker key of the first entry of every authorizer builder / decision map.
const AUTHZ_MARKER: &str = "\u{0}rk-cel-authz";

/// Name of the CEL identifier bound to the authorizer root object.
pub(crate) const AUTHORIZER_IDENT: &str = "authorizer";

const K_SA_NS: &str = "serviceAccountNamespace";
const K_SA_NAME: &str = "serviceAccountName";
const K_PATH: &str = "path";
const K_GROUP: &str = "group";
const K_RESOURCE: &str = "resource";
const K_SUBRESOURCE: &str = "subresource";
const K_NAMESPACE: &str = "namespace";
const K_NAME: &str = "name";
const K_ALLOWED: &str = "allowed";
const K_REASON: &str = "reason";
const K_ERROR: &str = "error";

/// Builder stage (or final decision) of an authorizer value.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum AuthzStage {
    /// `authorizer` / `authorizer.serviceAccount(..)`.
    Authorizer,
    /// `authorizer.path(..)`.
    Path,
    /// `authorizer.group(..)`.
    Group,
    /// `….resource(..)` (+ `subresource` / `namespace` / `name`).
    Resource,
    /// `….check(verb)`.
    Decision,
}

impl AuthzStage {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Authorizer => "authorizer",
            Self::Path => "pathCheck",
            Self::Group => "groupCheck",
            Self::Resource => "resourceCheck",
            Self::Decision => "decision",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "authorizer" => Self::Authorizer,
            "pathCheck" => Self::Path,
            "groupCheck" => Self::Group,
            "resourceCheck" => Self::Resource,
            "decision" => Self::Decision,
            _ => return None,
        })
    }
}

/// Root `authorizer` object (no service-account impersonation).
pub(crate) fn authz_root<'a>() -> CelValue<'a> {
    encode_check(AuthzStage::Authorizer, &AuthzCheck::default())
}

/// Returns the stage when `v` is an authorizer builder / decision value.
#[inline]
pub(crate) fn authz_stage(v: &CelValue<'_>) -> Option<AuthzStage> {
    let CelValue::Map(entries) = v else {
        return None;
    };
    let (k, stage) = entries.first()?;
    if k.as_str()? != AUTHZ_MARKER {
        return None;
    }
    AuthzStage::parse(stage.as_str()?)
}

fn entry<'a>(stage: AuthzStage) -> (CelValue<'a>, CelValue<'a>) {
    (CelValue::Str(AUTHZ_MARKER), CelValue::Str(stage.as_str()))
}

fn kv<'a>(k: &'static str, v: &str) -> (CelValue<'a>, CelValue<'a>) {
    (CelValue::Str(k), CelValue::OwnedStr(v.to_owned()))
}

fn encode_check<'a>(stage: AuthzStage, c: &AuthzCheck) -> CelValue<'a> {
    let mut out = Vec::with_capacity(9);
    out.push(entry(stage));
    if let Some((ns, name)) = &c.service_account {
        out.push(kv(K_SA_NS, ns));
        out.push(kv(K_SA_NAME, name));
    }
    if let Some(p) = &c.path {
        out.push(kv(K_PATH, p));
    }
    out.push(kv(K_GROUP, &c.group));
    out.push(kv(K_RESOURCE, &c.resource));
    out.push(kv(K_SUBRESOURCE, &c.subresource));
    out.push(kv(K_NAMESPACE, &c.namespace));
    out.push(kv(K_NAME, &c.name));
    CelValue::Map(out)
}

fn encode_decision<'a>(d: AuthzDecision) -> CelValue<'a> {
    CelValue::Map(vec![
        entry(AuthzStage::Decision),
        (CelValue::Str(K_ALLOWED), CelValue::Bool(d.allowed)),
        (CelValue::Str(K_REASON), CelValue::OwnedStr(d.reason)),
        (CelValue::Str(K_ERROR), CelValue::OwnedStr(d.error)),
    ])
}

fn field<'v, 'a>(v: &'v CelValue<'a>, key: &str) -> Option<&'v CelValue<'a>> {
    let CelValue::Map(entries) = v else {
        return None;
    };
    entries
        .iter()
        .find(|(k, _)| k.as_str() == Some(key))
        .map(|(_, val)| val)
}

fn field_str(v: &CelValue<'_>, key: &str) -> String {
    field(v, key)
        .and_then(CelValue::as_str)
        .unwrap_or("")
        .to_owned()
}

fn decode_check(v: &CelValue<'_>) -> AuthzCheck {
    let service_account = match (
        field(v, K_SA_NS).and_then(CelValue::as_str),
        field(v, K_SA_NAME).and_then(CelValue::as_str),
    ) {
        (Some(ns), Some(name)) => Some((ns.to_owned(), name.to_owned())),
        _ => None,
    };
    AuthzCheck {
        service_account,
        path: field(v, K_PATH)
            .and_then(CelValue::as_str)
            .map(str::to_owned),
        group: field_str(v, K_GROUP),
        resource: field_str(v, K_RESOURCE),
        subresource: field_str(v, K_SUBRESOURCE),
        namespace: field_str(v, K_NAMESPACE),
        name: field_str(v, K_NAME),
        verb: String::new(),
    }
}

/// Returns all arguments as strings after checking the exact arity.
fn str_args<'v>(
    func: &str,
    args: &'v [CelValue<'_>],
    arity: usize,
) -> Result<Vec<&'v str>, CelError> {
    if args.len() != arity {
        return Err(err_msg2(
            CelErrorKind::TypeError,
            "wrong argument count for authorizer method ",
            func,
            "",
        ));
    }
    let mut out = Vec::with_capacity(arity);
    for a in args {
        let Some(s) = a.as_str() else {
            return Err(err_msg2(
                CelErrorKind::TypeError,
                "expected string argument for authorizer method ",
                func,
                "",
            ));
        };
        out.push(s);
    }
    Ok(out)
}

fn one_str<'v>(func: &str, args: &'v [CelValue<'_>]) -> Result<&'v str, CelError> {
    let v = str_args(func, args, 1)?;
    Ok(v.first().copied().unwrap_or(""))
}

#[cold]
#[inline(never)]
fn err_bad_method(stage: AuthzStage, func: &str) -> CelError {
    err_msg2(
        CelErrorKind::UnknownIdentifier,
        "no such authorizer method ",
        func,
        &format!(" on {}", stage.as_str()),
    )
}

#[cold]
#[inline(never)]
pub(crate) fn err_no_authorizer() -> CelError {
    err_cold(
        CelErrorKind::UnknownIdentifier,
        "authorizer is not available in this context; unbound identifier: authorizer",
    )
}

/// Evaluates an `authorizer` library method on a builder / decision receiver of `stage`.
pub(crate) fn eval_authz_method<'a>(
    stage: AuthzStage,
    recv: &CelValue<'a>,
    func: &str,
    args: &[CelValue<'a>],
    authz: Option<&dyn CelAuthorizer>,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    cost.charge(1)?;
    match (stage, func) {
        (AuthzStage::Authorizer, "path") => {
            let mut c = decode_check(recv);
            c.path = Some(one_str(func, args)?.to_owned());
            Ok(encode_check(AuthzStage::Path, &c))
        }
        (AuthzStage::Authorizer, "group") => {
            let mut c = decode_check(recv);
            one_str(func, args)?.clone_into(&mut c.group);
            Ok(encode_check(AuthzStage::Group, &c))
        }
        (AuthzStage::Authorizer, "serviceAccount") => {
            let v = str_args(func, args, 2)?;
            let (Some(ns), Some(name)) = (v.first(), v.get(1)) else {
                return Err(err_bad_method(stage, func));
            };
            let mut c = decode_check(recv);
            c.service_account = Some(((*ns).to_owned(), (*name).to_owned()));
            Ok(encode_check(AuthzStage::Authorizer, &c))
        }
        (AuthzStage::Group, "resource") => {
            let mut c = decode_check(recv);
            one_str(func, args)?.clone_into(&mut c.resource);
            Ok(encode_check(AuthzStage::Resource, &c))
        }
        (AuthzStage::Resource, "subresource" | "namespace" | "name") => {
            let mut c = decode_check(recv);
            let s = one_str(func, args)?.to_owned();
            match func {
                "subresource" => c.subresource = s,
                "namespace" => c.namespace = s,
                _ => c.name = s,
            }
            Ok(encode_check(AuthzStage::Resource, &c))
        }
        (AuthzStage::Path | AuthzStage::Resource, "check") => {
            let verb = one_str(func, args)?;
            let Some(authz) = authz else {
                return Err(err_no_authorizer());
            };
            cost.charge(1)?;
            let mut c = decode_check(recv);
            verb.clone_into(&mut c.verb);
            Ok(encode_decision(authz.authorize(&c)))
        }
        (AuthzStage::Decision, "allowed" | "errored" | "reason" | "error") => {
            str_args(func, args, 0)?;
            Ok(match func {
                "allowed" => {
                    CelValue::Bool(field(recv, K_ALLOWED).and_then(CelValue::as_bool) == Some(true))
                }
                "errored" => CelValue::Bool(!field_str(recv, K_ERROR).is_empty()),
                "reason" => CelValue::OwnedStr(field_str(recv, K_REASON)),
                _ => CelValue::OwnedStr(field_str(recv, K_ERROR)),
            })
        }
        _ => Err(err_bad_method(stage, func)),
    }
}
