//! Rate-limited, sanitized operational logging for completed HTTP `403 Forbidden` responses.

use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// Maximum number of `request_forbidden` operational log lines emitted per window.
pub(super) const FORBIDDEN_LOG_BURST_PER_SEC: u64 = 20;
const WINDOW: Duration = Duration::from_secs(1);
/// Maximum UTF-8 byte length for any single sanitized field in a 403 log line.
const MAX_FIELD_BYTES: usize = 128;

struct ForbiddenLimiter {
    window_start: Instant,
    count: u64,
    suppressed: u64,
}

impl ForbiddenLimiter {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            count: 0,
            suppressed: 0,
        }
    }

    fn check_at(&mut self, now: Instant) -> Option<u64> {
        if now.saturating_duration_since(self.window_start) >= WINDOW {
            self.window_start = now;
            self.count = 0;
        }
        if self.count < FORBIDDEN_LOG_BURST_PER_SEC {
            self.count += 1;
            let suppressed = self.suppressed;
            self.suppressed = 0;
            Some(suppressed)
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
            None
        }
    }
}

fn global_limiter() -> &'static Mutex<ForbiddenLimiter> {
    static LIMITER: OnceLock<Mutex<ForbiddenLimiter>> = OnceLock::new();
    LIMITER.get_or_init(|| Mutex::new(ForbiddenLimiter::new(Instant::now())))
}

/// Replaces ASCII control characters with spaces and truncates to `max_bytes`
/// on a valid UTF-8 boundary.
pub(super) fn sanitize_field(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let mut truncated = false;
    for ch in raw.chars() {
        let safe = if ch.is_ascii_control() { ' ' } else { ch };
        if out.len() + safe.len_utf8() > max_bytes {
            truncated = true;
            break;
        }
        out.push(safe);
    }
    if truncated && max_bytes >= 3 {
        while out.len() + 3 > max_bytes {
            let _ = out.pop();
        }
        out.push_str("...");
    }
    out
}

/// Coarse, non-identifying user class emitted when identity logging is disabled.
pub(super) fn classify_user(username: &str) -> &'static str {
    if username.is_empty() {
        "unknown"
    } else if username == "system:anonymous" {
        "anonymous"
    } else if username.starts_with("system:serviceaccount:") {
        "serviceaccount"
    } else if username.starts_with("system:") {
        "system"
    } else {
        "user"
    }
}

/// Coarse non-resource route class emitted when path logging is disabled.
pub(super) fn classify_route(path: &str) -> &'static str {
    if path.starts_with("/metrics") {
        "/metrics"
    } else if path.starts_with("/healthz") {
        "/healthz"
    } else if path.starts_with("/livez") {
        "/livez"
    } else if path.starts_with("/readyz") {
        "/readyz"
    } else if path.starts_with("/apis") {
        "/apis"
    } else if path.starts_with("/api") {
        "/api"
    } else if path.starts_with("/openapi") {
        "/openapi"
    } else if path.starts_with("/version") {
        "/version"
    } else {
        "/other"
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ForbiddenContext<'a> {
    pub(crate) resource_request: bool,
    pub(crate) username: &'a str,
    pub(crate) verb: &'a str,
    pub(crate) api_group: &'a str,
    pub(crate) resource: &'a str,
    pub(crate) subresource: &'a str,
    pub(crate) namespace: &'a str,
    pub(crate) name: &'a str,
    pub(crate) path: &'a str,
    pub(crate) reason: &'a str,
}

pub(super) fn format_fields(
    ctx: &ForbiddenContext<'_>,
    include_identity: bool,
    suppressed: u64,
) -> String {
    let q = crate::log::quote_value;
    let verb = sanitize_field(ctx.verb, 32);
    if include_identity {
        let user = sanitize_field(ctx.username, MAX_FIELD_BYTES);
        let path = sanitize_field(ctx.path, MAX_FIELD_BYTES);
        let reason = sanitize_field(ctx.reason, MAX_FIELD_BYTES);
        if ctx.resource_request {
            let group = sanitize_field(ctx.api_group, 64);
            let resource = sanitize_field(ctx.resource, 64);
            let subresource = sanitize_field(ctx.subresource, 32);
            let namespace = sanitize_field(ctx.namespace, MAX_FIELD_BYTES);
            let name = sanitize_field(ctx.name, MAX_FIELD_BYTES);
            format!(
                "user={} verb={} group={} resource={} subresource={} namespace={} name={} path={} reason={} suppressed={suppressed}",
                q(&user),
                q(&verb),
                q(&group),
                q(&resource),
                q(&subresource),
                q(&namespace),
                q(&name),
                q(&path),
                q(&reason),
            )
        } else {
            format!(
                "user={} verb={} non_resource=true route_class={} path={} reason={} suppressed={suppressed}",
                q(&user),
                q(&verb),
                q(classify_route(ctx.path)),
                q(&path),
                q(&reason),
            )
        }
    } else if ctx.resource_request {
        let group = sanitize_field(ctx.api_group, 64);
        let resource = sanitize_field(ctx.resource, 64);
        let subresource = sanitize_field(ctx.subresource, 32);
        format!(
            "user_class={} verb={} group={} resource={} subresource={} namespaced={} suppressed={suppressed}",
            q(classify_user(ctx.username)),
            q(&verb),
            q(&group),
            q(&resource),
            q(&subresource),
            !ctx.namespace.is_empty(),
        )
    } else {
        format!(
            "user_class={} verb={} non_resource=true route_class={} suppressed={suppressed}",
            q(classify_user(ctx.username)),
            q(&verb),
            q(classify_route(ctx.path)),
        )
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn format_http_disabled(
    include_identity: bool,
    captured: Option<&super::CapturedAuthz>,
    raw_method: &str,
    target: &str,
    path: &str,
    username: &str,
    outcome_reason: &str,
    suppressed: u64,
) -> String {
    let parsed = rk_apiserver::auth::request_target_from_http_method(raw_method, target);
    if let Some(c) = captured {
        let ns: &str = if c.namespace == "_" {
            &parsed.namespace
        } else {
            &c.namespace
        };
        let name: &str = if c.name == "_" { &parsed.name } else { &c.name };
        let reason = if outcome_reason.is_empty() {
            c.reason.as_str()
        } else {
            outcome_reason
        };
        format_fields(
            &ForbiddenContext {
                resource_request: c.resource_request,
                username,
                verb: &c.verb,
                api_group: &c.api_group,
                resource: &c.resource,
                subresource: &c.subresource,
                namespace: ns,
                name,
                path,
                reason,
            },
            include_identity,
            suppressed,
        )
    } else {
        format_fields(
            &ForbiddenContext {
                resource_request: parsed.resource_request,
                username,
                verb: &parsed.verb,
                api_group: &parsed.api_group,
                resource: &parsed.resource,
                subresource: &parsed.subresource,
                namespace: &parsed.namespace,
                name: &parsed.name,
                path,
                reason: outcome_reason,
            },
            include_identity,
            suppressed,
        )
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_http_disabled(
    include_identity: bool,
    captured: Option<&super::CapturedAuthz>,
    raw_method: &str,
    target: &str,
    path: &str,
    username: &str,
    outcome_reason: &str,
) {
    let suppressed = global_limiter()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .check_at(Instant::now());
    if let Some(suppressed) = suppressed {
        let line = format_http_disabled(
            include_identity,
            captured,
            raw_method,
            target,
            path,
            username,
            outcome_reason,
            suppressed,
        );
        crate::log::warn("apiserver", "request_forbidden", line);
    }
}

#[cold]
#[inline(never)]
pub(super) fn emit_if_allowed(ctx: &ForbiddenContext<'_>, include_identity: bool) {
    let suppressed = global_limiter()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .check_at(Instant::now());
    if let Some(suppressed) = suppressed {
        crate::log::warn(
            "apiserver",
            "request_forbidden",
            format_fields(ctx, include_identity, suppressed),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_enforces_burst_and_rolls_over_monotonically() {
        let t0 = Instant::now();
        let mut lim = ForbiddenLimiter::new(t0);
        for _ in 0..FORBIDDEN_LOG_BURST_PER_SEC {
            assert_eq!(lim.check_at(t0), Some(0));
        }
        assert_eq!(lim.check_at(t0 + Duration::from_millis(100)), None);
        assert_eq!(lim.check_at(t0 + Duration::from_millis(999)), None);
        // After 1 s window rolls over, next call reports the 2 suppressed events.
        assert_eq!(lim.check_at(t0 + Duration::from_secs(1)), Some(2));
        assert_eq!(lim.check_at(t0 + Duration::from_secs(1)), Some(0));
    }

    #[test]
    fn sanitize_strips_control_chars_and_bounds_utf8() {
        assert_eq!(
            sanitize_field("alice\nbob\r\x00carol", 64),
            "alice bob  carol"
        );
        let long = "a".repeat(200);
        let s = sanitize_field(&long, 16);
        assert_eq!(s.len(), 16);
        assert!(s.ends_with("..."));
        // Multi-byte UTF-8 truncation stays valid.
        let utf8 = "é".repeat(10);
        let s = sanitize_field(&utf8, 7);
        assert!(s.len() <= 7);
        assert!(s.ends_with("..."));
    }

    #[test]
    fn redacted_mode_omits_sensitive_identity_and_object_names() {
        let ctx = ForbiddenContext {
            resource_request: true,
            username: "system:serviceaccount:secret-ns:my-sa",
            verb: "get",
            api_group: "",
            resource: "secrets",
            subresource: "",
            namespace: "secret-ns",
            name: "top-secret-key",
            path: "/api/v1/namespaces/secret-ns/secrets/top-secret-key",
            reason: "forbidden for my-sa",
        };
        let redacted = format_fields(&ctx, false, 0);
        assert!(redacted.contains("user_class=\"serviceaccount\""));
        assert!(redacted.contains("resource=\"secrets\""));
        assert!(!redacted.contains("secret-ns"));
        assert!(!redacted.contains("top-secret-key"));
        assert!(!redacted.contains("my-sa"));

        let full = format_fields(&ctx, true, 3);
        assert!(full.contains("user=\"system:serviceaccount:secret-ns:my-sa\""));
        assert!(full.contains("name=\"top-secret-key\""));
        assert!(full.contains("suppressed=3"));
    }

    #[test]
    fn classify_user_distinguishes_missing_from_anonymous_and_system() {
        assert_eq!(classify_user(""), "unknown");
        assert_eq!(classify_user("system:anonymous"), "anonymous");
        assert_eq!(
            classify_user("system:serviceaccount:ns:sa"),
            "serviceaccount"
        );
        assert_eq!(classify_user("system:node:n1"), "system");
        assert_eq!(classify_user("alice"), "user");
    }

    #[test]
    fn captured_disabled_audit_uses_real_identity_and_resolves_placeholders() {
        let id = rk_client_api::Identity::new("system:serviceaccount:app-ns:worker");
        let attrs = rk_apiserver::AuthzAttributes {
            identity: &id,
            verb: "get",
            resource_request: true,
            api_group: "",
            api_version: "v1",
            resource: "secrets",
            subresource: "",
            namespace: "app-ns",
            name: "db-creds",
            path: "/api/v1/namespaces/app-ns/secrets/db-creds",
            field_selector: "",
            label_selector: "",
        };
        // `full = false` drops username/path and writes "_" for namespace/name.
        let captured = super::super::CapturedAuthz::from_attrs(
            &attrs,
            super::super::AuditDecision::Deny,
            String::new(),
            false,
        );
        assert!(captured.username.is_empty());
        assert_eq!(captured.namespace, "_");
        assert_eq!(captured.name, "_");

        // Redacted mode classifies real SA identity (not anonymous/unknown).
        let redacted = format_http_disabled(
            false,
            Some(&captured),
            "GET",
            "/api/v1/namespaces/app-ns/secrets/db-creds",
            "/api/v1/namespaces/app-ns/secrets/db-creds",
            &id.username,
            "forbidden",
            0,
        );
        assert!(
            redacted.contains("user_class=\"serviceaccount\""),
            "{redacted}"
        );
        assert!(redacted.contains("namespaced=true"), "{redacted}");
        assert!(!redacted.contains("app-ns"));

        // Explicit opt-in mode resolves the real namespace and name instead of "_".
        let full = format_http_disabled(
            true,
            Some(&captured),
            "GET",
            "/api/v1/namespaces/app-ns/secrets/db-creds",
            "/api/v1/namespaces/app-ns/secrets/db-creds",
            &id.username,
            "forbidden",
            0,
        );
        assert!(
            full.contains("user=\"system:serviceaccount:app-ns:worker\""),
            "{full}"
        );
        assert!(full.contains("namespace=\"app-ns\""), "{full}");
        assert!(full.contains("name=\"db-creds\""), "{full}");
    }
}
