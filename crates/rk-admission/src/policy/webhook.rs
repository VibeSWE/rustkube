//! Compiled `MutatingWebhookConfiguration` / `ValidatingWebhookConfiguration`
//! webhooks and the `admission.k8s.io` `AdmissionReview` (`v1` / `v1beta1`)
//! codec.
//!
//! Configuration is validated strictly at install time, like the upstream
//! API validation: `timeoutSeconds` in `1..=30` (default `10`), a known
//! `failurePolicy` / `matchPolicy` / `sideEffects` / `reinvocationPolicy`,
//! exactly one of `clientConfig.url` (`https`, no user info / query /
//! fragment) or `clientConfig.service`, an `admissionReviewVersions` list
//! naming `v1` or `v1beta1`, unique webhook names and compilable
//! `matchConditions`.
//!
//! The `caBundle` is not parsed here (no TLS stack in this tier): the API
//! server validates it when a configuration is installed and the transport
//! trusts it alone (never system roots).
//!
//! Every call carries its own fresh `request.uid`, and every response — in
//! `v1` **and** `v1beta1` — must echo it exactly.

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine as _;
use rk_api_admissionregistration::{
    MatchCondition, MutatingWebhook, MutatingWebhookConfiguration, RuleWithOperations,
    ValidatingWebhook, ValidatingWebhookConfiguration, WebhookClientConfig,
};
use rk_api_meta::validation::{ErrorList, FieldPath, first_webhook_service_path_error};
use rk_api_meta::{LabelSelector, Status};
use serde_json::{Map, Value, json};

use super::cel::{Activation, CompiledExpr, Evaluator};
use super::matching::{
    MatchInputs, OperationOptions, RequestAttrs, namespace_selector_matches,
    object_selector_matches, rules_match_version, validate_rule_with_operations,
};
use super::validating::{compile_match_conditions, eval_match_conditions};
use super::{FailurePolicy, MatchPolicy, ReinvocationPolicy};
use crate::error::AdmissionError;

/// Default `timeoutSeconds`.
pub const DEFAULT_TIMEOUT_SECONDS: i32 = 10;
/// Maximum `timeoutSeconds`.
pub const MAX_TIMEOUT_SECONDS: i32 = 30;
/// Plugin name of mutating webhook rejections.
pub const MUTATING_PLUGIN: &str = "MutatingAdmissionWebhook";
/// Plugin name of validating webhook rejections.
pub const VALIDATING_PLUGIN: &str = "ValidatingAdmissionWebhook";
/// Maximum characters kept of one webhook warning.
pub const MAX_WARNING_LEN: usize = 4096;

/// Mutating or validating.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum WebhookKind {
    /// `MutatingWebhookConfiguration`.
    Mutating,
    /// `ValidatingWebhookConfiguration`.
    Validating,
}

/// `sideEffects`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SideEffects {
    /// No side effects.
    None,
    /// No side effects for `dryRun` requests.
    NoneOnDryRun,
    /// Side effects (`v1beta1` only).
    Some,
    /// Unknown (`v1beta1` default).
    Unknown,
}

impl SideEffects {
    /// Parses `sideEffects` (unset = `Unknown`, the `v1beta1` default).
    ///
    /// # Errors
    /// An unsupported value.
    pub fn parse(v: Option<&str>) -> Result<Self, String> {
        match v.unwrap_or("Unknown") {
            "None" => Ok(Self::None),
            "NoneOnDryRun" => Ok(Self::NoneOnDryRun),
            "Some" => Ok(Self::Some),
            "Unknown" => Ok(Self::Unknown),
            other => Err(super::unsupported(
                "sideEffects",
                other,
                &["None", "NoneOnDryRun", "Some", "Unknown"],
            )),
        }
    }

    /// Whether the webhook may be called for a `dryRun` request.
    #[must_use]
    pub const fn supports_dry_run(self) -> bool {
        matches!(self, Self::None | Self::NoneOnDryRun)
    }
}

/// `AdmissionReview` version spoken with a webhook.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ReviewVersion {
    /// `admission.k8s.io/v1`.
    V1,
    /// `admission.k8s.io/v1beta1`.
    V1beta1,
}

impl ReviewVersion {
    /// `apiVersion`.
    #[must_use]
    pub const fn api_version(self) -> &'static str {
        match self {
            Self::V1 => "admission.k8s.io/v1",
            Self::V1beta1 => "admission.k8s.io/v1beta1",
        }
    }
}

/// Where a webhook is reached.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WebhookTarget {
    /// `clientConfig.url`.
    Url {
        /// Host (DNS name or IP literal, IPv6 without brackets).
        host: String,
        /// Port (default `443`).
        port: u16,
        /// Request path (default `/`).
        path: String,
    },
    /// `clientConfig.service`.
    Service {
        /// Service namespace.
        namespace: String,
        /// Service name.
        name: String,
        /// Service port (default `443`).
        port: u16,
        /// Request path (default `/`).
        path: String,
    },
}

impl WebhookTarget {
    /// TLS server name: the URL host, or `<service>.<namespace>.svc`.
    #[must_use]
    pub fn server_name(&self) -> String {
        match self {
            Self::Url { host, .. } => host.clone(),
            Self::Service {
                namespace, name, ..
            } => format!("{name}.{namespace}.svc"),
        }
    }

    /// Request path.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Url { path, .. } | Self::Service { path, .. } => path,
        }
    }

    /// Re-checks a Service target's `path` against the upstream
    /// `ValidateWebhookService` rule before any byte is sent (a stored
    /// configuration compiles whatever its path — REST validation refuses
    /// bad paths on every write — so this per-call guard is what keeps a
    /// legacy relative / traversal / query / fragment / control-character
    /// path off the request line). Allocation-free when the path is valid;
    /// the error never echoes the path (a legacy query may carry
    /// credentials). `Url` targets were checked by [`parse_webhook_url`].
    ///
    /// # Errors
    /// A fixed reason, for the caller to treat as a call failure under the
    /// webhook's `failurePolicy` (only that webhook fails; its siblings
    /// stay installed and active).
    pub fn checked_service_path(&self) -> Result<(), String> {
        match self {
            Self::Url { .. } => Ok(()),
            Self::Service { path, .. } => match first_webhook_service_path_error(path) {
                None => Ok(()),
                Some(why) => Err(invalid_service_path(why)),
            },
        }
    }
}

#[cold]
#[inline(never)]
fn invalid_service_path(why: &'static str) -> String {
    format!("configured webhook service path is invalid: {why}")
}

/// Parses and validates an `https` webhook URL (upstream
/// `ValidateWebhookURL`: `https` scheme, a host, no user info, no query, no
/// fragment).
///
/// # Errors
/// An invalid URL.
pub fn parse_webhook_url(url: &str) -> Result<WebhookTarget, String> {
    let bad = |why: &str| format!("clientConfig.url: Invalid value: {url:?}: {why}");
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| bad("'https' is the only allowed URL scheme"))?;
    if rest.contains(['?', '#']) {
        return Err(bad("query parameters and fragments are not allowed"));
    }
    let (authority, path) = rest.find('/').map_or((rest, "/"), |i| {
        (rest.get(..i).unwrap_or(""), rest.get(i..).unwrap_or("/"))
    });
    if authority.contains('@') {
        return Err(bad("user information is not permitted in the URL"));
    }
    let (host, port) = split_host_port(authority).ok_or_else(|| bad("host must be specified"))?;
    if host.is_empty() {
        return Err(bad("host must be specified"));
    }
    Ok(WebhookTarget::Url {
        host: host.to_owned(),
        port,
        path: path.to_owned(),
    })
}

fn split_host_port(authority: &str) -> Option<(&str, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after {
            "" => 443,
            p => p.strip_prefix(':')?.parse().ok().filter(|p| *p > 0)?,
        };
        return Some((host, port));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => Some((h, p.parse().ok().filter(|p: &u16| *p > 0)?)),
        None => Some((authority, 443)),
    }
}

fn parse_target(c: &WebhookClientConfig) -> Result<WebhookTarget, String> {
    match (&c.url, &c.service) {
        (Some(url), None) => parse_webhook_url(url),
        (None, Some(svc)) => {
            if svc.namespace.is_empty() || svc.name.is_empty() {
                return Err(
                    "clientConfig.service: Required value: namespace and name are required"
                        .to_owned(),
                );
            }
            // `""` / unset → `/` (upstream `ValidateWebhookService` accepts
            // both). Any other path compiles AS IS: the upstream rule is
            // enforced by REST validation on every write and again per call
            // ([`WebhookTarget::checked_service_path`], under this webhook's
            // `failurePolicy`) — never here, where a refusal would skip the
            // whole stored configuration (its valid siblings included) and
            // fail open.
            let path = match svc.path.as_deref() {
                None | Some("") => "/".to_owned(),
                Some(p) => p.to_owned(),
            };
            let port = svc.port.unwrap_or(443);
            let port = u16::try_from(port).ok().filter(|p| *p > 0).ok_or_else(|| {
                format!("clientConfig.service.port: Invalid value: {port}: port is not valid: must be between 1 and 65535, inclusive")
            })?;
            Ok(WebhookTarget::Service {
                namespace: svc.namespace.clone(),
                name: svc.name.clone(),
                port,
                path,
            })
        }
        _ => Err(
            "clientConfig: Required value: exactly one of url or service is required".to_owned(),
        ),
    }
}

/// A compiled, validated webhook.
#[derive(Clone, Debug)]
pub struct CompiledWebhook {
    /// Webhook name (unique within its configuration).
    pub name: String,
    /// Owning configuration name.
    pub configuration: String,
    /// Mutating or validating.
    pub kind: WebhookKind,
    /// Endpoint.
    pub target: WebhookTarget,
    /// Raw `caBundle` (PEM); verified by the transport.
    pub ca_bundle: Vec<u8>,
    /// `rules`.
    pub rules: Vec<RuleWithOperations>,
    /// `failurePolicy`.
    pub failure_policy: FailurePolicy,
    /// `matchPolicy`.
    pub match_policy: MatchPolicy,
    /// `namespaceSelector`.
    pub namespace_selector: Option<LabelSelector>,
    /// `objectSelector`.
    pub object_selector: Option<LabelSelector>,
    /// `sideEffects`.
    pub side_effects: SideEffects,
    /// `timeoutSeconds` as a deadline.
    pub timeout: Duration,
    /// Negotiated `AdmissionReview` version.
    pub review_version: ReviewVersion,
    /// `reinvocationPolicy` (mutating only).
    pub reinvocation: ReinvocationPolicy,
    match_conditions: Vec<(String, CompiledExpr)>,
}

/// The fields shared by mutating and validating webhooks.
struct Common<'a> {
    name: &'a str,
    client: &'a WebhookClientConfig,
    rules: &'a [RuleWithOperations],
    failure_policy: Option<&'a str>,
    match_policy: Option<&'a str>,
    namespace_selector: Option<&'a LabelSelector>,
    object_selector: Option<&'a LabelSelector>,
    side_effects: Option<&'a str>,
    timeout_seconds: Option<i32>,
    review_versions: Option<&'a [String]>,
    match_conditions: &'a [MatchCondition],
}

fn review_version(versions: Option<&[String]>) -> Result<ReviewVersion, String> {
    let versions = versions.unwrap_or_default();
    if versions.is_empty() {
        return Err(
            "admissionReviewVersions: Required value: must specify one of v1, v1beta1".to_owned(),
        );
    }
    versions
        .iter()
        .find_map(|v| match v.as_str() {
            "v1" => Some(ReviewVersion::V1),
            "v1beta1" => Some(ReviewVersion::V1beta1),
            _ => None,
        })
        .ok_or_else(|| {
            format!(
                "admissionReviewVersions: Invalid value: {versions:?}: must include at least one of v1, v1beta1"
            )
        })
}

fn timeout(secs: Option<i32>) -> Result<Duration, String> {
    let s = secs.unwrap_or(DEFAULT_TIMEOUT_SECONDS);
    if !(1..=MAX_TIMEOUT_SECONDS).contains(&s) {
        return Err(format!(
            "timeoutSeconds: Invalid value: {s}: the timeout value must be between 1 and 30 seconds"
        ));
    }
    Ok(Duration::from_secs(u64::from(s.unsigned_abs())))
}

fn compile_common(
    c: &Common<'_>,
    configuration: &str,
    kind: WebhookKind,
    reinvocation: ReinvocationPolicy,
) -> Result<CompiledWebhook, String> {
    if c.name.is_empty() {
        return Err("name: Required value".to_owned());
    }
    for sel in [c.namespace_selector, c.object_selector]
        .into_iter()
        .flatten()
    {
        sel.validate()
            .map_err(|e| format!("selector: Invalid value: {e}"))?;
    }
    let mut rule_errs = ErrorList::new();
    let rules_path = FieldPath::new("rules");
    for (i, r) in c.rules.iter().enumerate() {
        validate_rule_with_operations(r, &rules_path.index(i), &mut rule_errs);
    }
    if let Some(first) = rule_errs.iter().next() {
        return Err(first.to_string());
    }
    Ok(CompiledWebhook {
        name: c.name.to_owned(),
        configuration: configuration.to_owned(),
        kind,
        target: parse_target(c.client)?,
        ca_bundle: c.client.ca_bundle.clone().unwrap_or_default(),
        rules: c.rules.to_vec(),
        failure_policy: FailurePolicy::parse(c.failure_policy)?,
        match_policy: MatchPolicy::parse(c.match_policy)?,
        namespace_selector: c.namespace_selector.cloned(),
        object_selector: c.object_selector.cloned(),
        side_effects: SideEffects::parse(c.side_effects)?,
        timeout: timeout(c.timeout_seconds)?,
        review_version: review_version(c.review_versions)?,
        reinvocation,
        match_conditions: compile_match_conditions(c.match_conditions, &[])?,
    })
}

fn check_unique(hooks: &[CompiledWebhook], config: &str) -> Result<(), String> {
    for (i, h) in hooks.iter().enumerate() {
        if hooks.iter().take(i).any(|o| o.name == h.name) {
            return Err(format!(
                "{config}: webhooks[{i}].name: Duplicate value: {:?}",
                h.name
            ));
        }
    }
    Ok(())
}

fn mutating_common(w: &MutatingWebhook) -> Common<'_> {
    Common {
        name: &w.name,
        client: &w.client_config,
        rules: &w.rules,
        failure_policy: w.failure_policy.as_deref(),
        match_policy: w.match_policy.as_deref(),
        namespace_selector: w.namespace_selector.as_deref(),
        object_selector: w.object_selector.as_deref(),
        side_effects: w.side_effects.as_deref(),
        timeout_seconds: w.timeout_seconds,
        review_versions: w.admission_review_versions.as_deref(),
        match_conditions: &w.match_conditions,
    }
}

fn validating_common(w: &ValidatingWebhook) -> Common<'_> {
    Common {
        name: &w.name,
        client: &w.client_config,
        rules: &w.rules,
        failure_policy: w.failure_policy.as_deref(),
        match_policy: w.match_policy.as_deref(),
        namespace_selector: w.namespace_selector.as_deref(),
        object_selector: w.object_selector.as_deref(),
        side_effects: w.side_effects.as_deref(),
        timeout_seconds: w.timeout_seconds,
        review_versions: w.admission_review_versions.as_deref(),
        match_conditions: &w.match_conditions,
    }
}

/// Compiles every webhook of a `MutatingWebhookConfiguration`.
///
/// # Errors
/// The first validation error, prefixed with the configuration and index.
pub fn compile_mutating(
    cfg: &MutatingWebhookConfiguration,
) -> Result<Vec<CompiledWebhook>, String> {
    let config = cfg.metadata.name.as_str();
    let hooks = cfg
        .webhooks
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let reinv = ReinvocationPolicy::parse(w.reinvocation_policy.as_deref())
                .map_err(|e| format!("{config}: webhooks[{i}].{e}"))?;
            compile_common(&mutating_common(w), config, WebhookKind::Mutating, reinv)
                .map_err(|e| format!("{config}: webhooks[{i}].{e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    check_unique(&hooks, config)?;
    Ok(hooks)
}

/// Compiles every webhook of a `ValidatingWebhookConfiguration`.
///
/// # Errors
/// The first validation error, prefixed with the configuration and index.
pub fn compile_validating(
    cfg: &ValidatingWebhookConfiguration,
) -> Result<Vec<CompiledWebhook>, String> {
    let config = cfg.metadata.name.as_str();
    let hooks = cfg
        .webhooks
        .iter()
        .enumerate()
        .map(|(i, w)| {
            compile_common(
                &validating_common(w),
                config,
                WebhookKind::Validating,
                ReinvocationPolicy::Never,
            )
            .map_err(|e| format!("{config}: webhooks[{i}].{e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    check_unique(&hooks, config)?;
    Ok(hooks)
}

/// The decoded webhook verdict.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReviewResponse {
    /// `response.allowed`.
    pub allowed: bool,
    /// `response.status` (rejections).
    pub status: Option<Value>,
    /// The decoded `response.patch` (a JSON patch array).
    pub patch: Option<Value>,
    /// `response.warnings`.
    pub warnings: Vec<String>,
    /// `response.auditAnnotations`.
    pub audit_annotations: BTreeMap<String, String>,
}

fn plugin(kind: WebhookKind) -> &'static str {
    match kind {
        WebhookKind::Mutating => MUTATING_PLUGIN,
        WebhookKind::Validating => VALIDATING_PLUGIN,
    }
}

impl CompiledWebhook {
    /// Rule + selector match (not `matchConditions`).
    ///
    /// # Errors
    /// An invalid selector.
    pub fn matches(&self, inp: &MatchInputs<'_>) -> Result<bool, String> {
        Ok(self.matched_version(inp)?.is_some())
    }

    /// The version the webhook matches the request at (rules + selectors,
    /// not `matchConditions`): the request version, or — `matchPolicy:
    /// Equivalent` — an equivalent **served** version one of its rules
    /// names, to which the objects must be converted before the call.
    ///
    /// # Errors
    /// An invalid selector.
    pub fn matched_version(&self, inp: &MatchInputs<'_>) -> Result<Option<String>, String> {
        let Some(v) = rules_match_version(&self.rules, self.match_policy, inp.req) else {
            return Ok(None);
        };
        Ok(
            (namespace_selector_matches(self.namespace_selector.as_ref(), inp)?
                && object_selector_matches(self.object_selector.as_ref(), inp)?)
            .then_some(v),
        )
    }

    /// Whether this webhook defines any CEL `matchConditions`.
    #[inline]
    #[must_use]
    pub const fn has_match_conditions(&self) -> bool {
        !self.match_conditions.is_empty()
    }

    /// `matchConditions` (`object`, `oldObject`, `request` in scope).
    ///
    /// # Errors
    /// An evaluation error (handled by `failurePolicy`).
    pub fn match_conditions_hold(
        &self,
        inp: &MatchInputs<'_>,
        request: &Value,
        authorizer: Option<&dyn rk_cel::CelAuthorizer>,
    ) -> Result<bool, String> {
        if self.match_conditions.is_empty() {
            return Ok(true);
        }
        let act = Activation::new(inp.object, inp.old_object, request, None, None)?;
        let mut ev = Evaluator::new(&act, &[]).with_authorizer(authorizer);
        eval_match_conditions(&self.match_conditions, &mut ev)
    }

    /// Upstream `NewDryRunUnsupportedErr`: a `dryRun` request matching a
    /// webhook with side effects is rejected (`400`), whatever the
    /// `failurePolicy`.
    ///
    /// # Errors
    /// The rejection.
    pub fn check_dry_run(&self, req: &RequestAttrs) -> Result<(), AdmissionError> {
        if req.dry_run && !self.side_effects.supports_dry_run() {
            return Err(AdmissionError::bad_request(
                plugin(self.kind),
                &format!("admission webhook {:?} does not support dry run", self.name),
            ));
        }
        Ok(())
    }

    /// The `AdmissionReview` request document; the server encodes it with
    /// Go's float spelling (F-347, `rk_crd::gojson`).
    #[must_use]
    pub fn review(&self, request: &Value) -> Value {
        json!({
            "apiVersion": self.review_version.api_version(),
            "kind": "AdmissionReview",
            "request": request,
        })
    }

    /// The `AdmissionReview` request body ([`Self::review`] via `serde_json`).
    #[must_use]
    pub fn review_body(&self, request: &Value) -> Vec<u8> {
        serde_json::to_vec(&self.review(request)).unwrap_or_default()
    }

    /// Decodes and validates a webhook response (upstream
    /// `VerifyAdmissionResponse`): `response.uid` must equal the `uid` of
    /// this very call for `v1` **and** `v1beta1` reviews.
    ///
    /// # Errors
    /// A malformed or inconsistent response (a call error, handled by
    /// `failurePolicy`).
    pub fn parse_response(&self, body: &[u8], uid: &str) -> Result<ReviewResponse, String> {
        let v: Value = serde_json::from_slice(body)
            .map_err(|e| format!("received invalid webhook response: {e}"))?;
        let strict = self.review_version == ReviewVersion::V1;
        let api_version = v.get("apiVersion").and_then(Value::as_str).unwrap_or("");
        let kind = v.get("kind").and_then(Value::as_str).unwrap_or("");
        if strict && (api_version != ReviewVersion::V1.api_version() || kind != "AdmissionReview") {
            return Err(format!(
                "expected webhook response of admission.k8s.io/v1, Kind=AdmissionReview, got {api_version}, Kind={kind}"
            ));
        }
        let r = v
            .get("response")
            .and_then(Value::as_object)
            .ok_or_else(|| "webhook response was absent".to_owned())?;
        let got_uid = r.get("uid").and_then(Value::as_str).unwrap_or("");
        if uid.is_empty() || got_uid != uid {
            return Err(format!("expected response.uid={uid:?}, got {got_uid:?}"));
        }
        let patch = self.decode_patch(r, strict)?;
        Ok(ReviewResponse {
            allowed: r.get("allowed").and_then(Value::as_bool).unwrap_or(false),
            status: r.get("status").filter(|s| s.is_object()).cloned(),
            patch,
            warnings: string_list(r.get("warnings")),
            audit_annotations: string_map(r.get("auditAnnotations")),
        })
    }

    fn decode_patch(&self, r: &Map<String, Value>, strict: bool) -> Result<Option<Value>, String> {
        let raw = r.get("patch").and_then(Value::as_str).unwrap_or("");
        let patch_type = r.get("patchType").and_then(Value::as_str);
        if raw.is_empty() {
            if strict && patch_type.is_some() {
                return Err("webhook returned response.patchType but not response.patch".to_owned());
            }
            return Ok(None);
        }
        if self.kind == WebhookKind::Validating {
            return Err("validating webhook may not return response.patch".to_owned());
        }
        match patch_type {
            Some("JSONPatch") => {}
            None if !strict => {}
            None => {
                return Err("webhook returned response.patch but not response.patchType".to_owned());
            }
            Some(t) => {
                return Err(format!(
                    "webhook returned invalid response.patchType of {t:?}"
                ));
            }
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(raw)
            .map_err(|e| format!("webhook returned an invalid base64 response.patch: {e}"))?;
        let patch: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("webhook returned an invalid JSON patch: {e}"))?;
        Ok(Some(patch))
    }

    /// Upstream `ToStatusErr`: the rejection of an `allowed: false` verdict.
    #[must_use]
    pub fn denial(&self, resp: &ReviewResponse) -> AdmissionError {
        let s = resp.status.as_ref();
        let field = |k: &str| {
            s.and_then(|s| s.get(k))
                .and_then(Value::as_str)
                .unwrap_or("")
        };
        let code = s
            .and_then(|s| s.get("code"))
            .and_then(Value::as_i64)
            .and_then(|c| i32::try_from(c).ok())
            .unwrap_or(0);
        let denied_by = format!("admission webhook {:?} denied the request", self.name);
        let message = match (field("message"), field("reason")) {
            ("", "") => format!("{denied_by} without explanation"),
            ("", reason) => format!("{denied_by}: {reason}"),
            (msg, _) => format!("{denied_by}: {msg}"),
        };
        AdmissionError::from_status(
            plugin(self.kind),
            Status::failure(code, field("reason"), message),
        )
    }

    /// A call failure under `failurePolicy`: `Some(rejection)` for `Fail`,
    /// `None` for `Ignore`.
    #[must_use]
    pub fn call_failure(&self, err: &str) -> Option<AdmissionError> {
        match self.failure_policy {
            FailurePolicy::Ignore => None,
            FailurePolicy::Fail => Some(self.hard_failure(err)),
        }
    }

    /// A failure that is never ignored (`500`): invalid TLS trust
    /// configuration, unusable patches, immutable metadata changes.
    #[must_use]
    pub fn hard_failure(&self, err: &str) -> AdmissionError {
        AdmissionError::internal(
            plugin(self.kind),
            &format!("failed calling webhook {:?}: {err}", self.name),
        )
    }

    /// Warnings of `resp` (empty ones dropped, each bounded).
    #[must_use]
    pub fn warnings(&self, resp: &ReviewResponse) -> Vec<String> {
        resp.warnings
            .iter()
            .filter(|w| !w.trim().is_empty())
            .map(|w| w.chars().take(MAX_WARNING_LEN).collect())
            .collect()
    }

    /// Audit annotations of `resp`, keyed `<webhook name>/<key>`.
    #[must_use]
    pub fn audit_annotations(&self, resp: &ReviewResponse) -> Vec<(String, String)> {
        resp.audit_annotations
            .iter()
            .map(|(k, v)| (format!("{}/{k}", self.name), v.clone()))
            .collect()
    }
}

fn string_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn string_map(v: Option<&Value>) -> BTreeMap<String, String> {
    v.and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                .collect()
        })
        .unwrap_or_default()
}

/// Builds the `AdmissionRequest` (`request` in `AdmissionReview` and the
/// `request` CEL variable). `options` is the operation's decoded
/// `CreateOptions` / `UpdateOptions` / `DeleteOptions`
/// ([`RequestAttrs::options`]).
#[must_use]
pub fn request_json(req: &RequestAttrs, object: Option<&Value>, old: Option<&Value>) -> Value {
    let (kg, kv) = req.kind_group_version();
    let gvk = json!({"group": kg, "version": kv, "kind": req.kind});
    let gvr = json!({"group": req.group, "version": req.version, "resource": req.resource});
    let rc = req.request_coords();
    let request_gvk = json!({"group": rc.kind_group, "version": rc.kind_version, "kind": rc.kind});
    let request_gvr = json!({"group": rc.group, "version": rc.version, "resource": rc.resource});
    let id = &req.identity;
    let mut user = Map::new();
    user.insert("username".to_owned(), Value::from(id.username.as_str()));
    if !id.uid.is_empty() {
        user.insert("uid".to_owned(), Value::from(id.uid.as_str()));
    }
    if !id.groups.is_empty() {
        user.insert("groups".to_owned(), json!(id.groups));
    }
    if !id.extra.is_empty() {
        user.insert("extra".to_owned(), json!(id.extra));
    }
    let options_kind = match req.operation {
        crate::object::AdmissionOperation::Create => "CreateOptions",
        crate::object::AdmissionOperation::Update => "UpdateOptions",
        crate::object::AdmissionOperation::Delete => "DeleteOptions",
        crate::object::AdmissionOperation::Connect => "",
    };
    let mut r = Map::new();
    r.insert("uid".to_owned(), Value::from(req.uid.as_str()));
    r.insert("kind".to_owned(), gvk.clone());
    r.insert("resource".to_owned(), gvr.clone());
    r.insert("requestKind".to_owned(), request_gvk);
    r.insert("requestResource".to_owned(), request_gvr);
    if !req.subresource.is_empty() {
        r.insert(
            "subResource".to_owned(),
            Value::from(req.subresource.as_str()),
        );
    }
    if !rc.subresource.is_empty() {
        r.insert(
            "requestSubResource".to_owned(),
            Value::from(rc.subresource.as_str()),
        );
    }
    if !req.name.is_empty() {
        r.insert("name".to_owned(), Value::from(req.name.as_str()));
    }
    if !req.namespace.is_empty() {
        r.insert("namespace".to_owned(), Value::from(req.namespace.as_str()));
    }
    r.insert("operation".to_owned(), Value::from(req.operation.as_str()));
    r.insert("userInfo".to_owned(), Value::Object(user));
    r.insert("object".to_owned(), object.cloned().unwrap_or(Value::Null));
    r.insert("oldObject".to_owned(), old.cloned().unwrap_or(Value::Null));
    r.insert("dryRun".to_owned(), Value::Bool(req.dry_run));
    if !options_kind.is_empty() {
        r.insert("options".to_owned(), options_json(req, options_kind));
    }
    Value::Object(r)
}

/// `request.options`: the operation's decoded options under
/// `meta.k8s.io/v1` (upstream sets that group version on them before
/// admission, whatever group version a `DeleteOptions` body named).
/// Options of another operation's shape are never mixed in.
fn options_json(req: &RequestAttrs, kind: &'static str) -> Value {
    use crate::object::AdmissionOperation as Op;
    let mut o = Map::new();
    o.insert("apiVersion".to_owned(), Value::from("meta.k8s.io/v1"));
    o.insert("kind".to_owned(), Value::from(kind));
    match (&req.options, req.operation) {
        (OperationOptions::Delete(d), Op::Delete) => {
            if let Some(g) = d.grace_period_seconds {
                o.insert("gracePeriodSeconds".to_owned(), Value::from(g));
            }
            if let Some(p) = d.preconditions.as_deref() {
                let mut pm = Map::new();
                if let Some(uid) = p.uid.as_deref() {
                    pm.insert("uid".to_owned(), Value::from(uid));
                }
                if let Some(rv) = p.resource_version.as_deref() {
                    pm.insert("resourceVersion".to_owned(), Value::from(rv));
                }
                o.insert("preconditions".to_owned(), Value::Object(pm));
            }
            if let Some(od) = d.orphan_dependents {
                o.insert("orphanDependents".to_owned(), Value::Bool(od));
            }
            if let Some(pp) = d.propagation_policy.as_deref() {
                o.insert("propagationPolicy".to_owned(), Value::from(pp));
            }
            if !d.dry_run.is_empty() {
                o.insert("dryRun".to_owned(), json!(d.dry_run));
            }
            if let Some(ig) = d.ignore_store_read_error_with_cluster_breaking_potential {
                o.insert(
                    "ignoreStoreReadErrorWithClusterBreakingPotential".to_owned(),
                    Value::Bool(ig),
                );
            }
        }
        (
            OperationOptions::Write {
                field_manager,
                field_validation,
                dry_run,
            },
            Op::Create | Op::Update,
        ) => {
            if *dry_run > 0 || req.dry_run {
                let n = usize::from((*dry_run).max(1));
                o.insert(
                    "dryRun".to_owned(),
                    Value::Array(vec![Value::from("All"); n]),
                );
            }
            if !field_manager.is_empty() {
                o.insert(
                    "fieldManager".to_owned(),
                    Value::from(field_manager.as_str()),
                );
            }
            if !field_validation.is_empty() {
                o.insert("fieldValidation".to_owned(), Value::from(*field_validation));
            }
        }
        _ => {
            if req.dry_run {
                o.insert("dryRun".to_owned(), json!(["All"]));
            }
        }
    }
    Value::Object(o)
}

fn meta_field<'a>(obj: &'a Value, field: &str) -> &'a Value {
    obj.get("metadata")
        .and_then(|m| m.get(field))
        .unwrap_or(&Value::Null)
}

/// Rejects a mutation that changed identity metadata (`metadata.name` once
/// set, `metadata.namespace`, `metadata.uid`, `metadata.creationTimestamp`,
/// `metadata.resourceVersion`) or `apiVersion` / `kind`, or that is not an
/// object any more.
///
/// # Errors
/// The offending field.
pub fn check_immutable_metadata(before: &Value, after: &Value) -> Result<(), String> {
    if !after.is_object() || !after.get("metadata").is_none_or(Value::is_object) {
        return Err("mutation produced a non-object result".to_owned());
    }
    for top in ["apiVersion", "kind"] {
        if before.get(top) != after.get(top) {
            return Err(format!("mutation must not change {top}"));
        }
    }
    let name_before = meta_field(before, "name");
    let empty = |v: &Value| v.is_null() || v.as_str() == Some("");
    if !empty(name_before) && name_before != meta_field(after, "name") {
        return Err("mutation must not change metadata.name".to_owned());
    }
    for f in ["namespace", "uid", "creationTimestamp", "resourceVersion"] {
        let (b, a) = (meta_field(before, f), meta_field(after, f));
        if b != a && !(empty(b) && empty(a)) {
            return Err(format!("mutation must not change metadata.{f}"));
        }
    }
    Ok(())
}
