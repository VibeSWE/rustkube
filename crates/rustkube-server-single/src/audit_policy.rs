//! Upstream Kubernetes `audit.k8s.io/v1` [`AuditPolicy`] evaluation, `Event`
//! JSON formatting, and a zero-dependency YAML/JSON parser for standard
//! Kubernetes configuration files (`Policy`, `EncryptionConfiguration`,
//! `AuthenticationConfiguration`, `AuthorizationConfiguration`, webhook kubeconfigs).

use std::path::Path;

use crate::audit::AuditRecord;
use crate::error::{ServerError, err_config};

/// Maximum config file size accepted for Kubernetes YAML/JSON configs (256 KiB).
const MAX_CONFIG_FILE_BYTES: usize = 256 * 1024;

/// Upstream `audit.k8s.io/v1` audit level.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditLevel {
    /// Do not log events matching this rule.
    None,
    /// Log request metadata (requesting user, timestamp, resource, verb, etc.).
    Metadata,
    /// Log event metadata and request body (where available).
    Request,
    /// Log event metadata, request and response bodies (where available).
    RequestResponse,
}

impl AuditLevel {
    /// Parses an upstream `audit.k8s.io/v1` level name.
    pub fn parse(s: &str) -> Result<Self, ServerError> {
        match s {
            "None" => Ok(Self::None),
            "Metadata" => Ok(Self::Metadata),
            "Request" => Ok(Self::Request),
            "RequestResponse" => Ok(Self::RequestResponse),
            other => Err(err_config(format!(
                "invalid audit policy level {other:?} (expected None, Metadata, Request, or RequestResponse)"
            ))),
        }
    }

    /// Upstream string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Metadata => "Metadata",
            Self::Request => "Request",
            Self::RequestResponse => "RequestResponse",
        }
    }
}

/// Group + resource + resourceName filter inside an [`AuditPolicyRule`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AuditGroupResources {
    /// API group (`""` for core, `"*"` or omitted matches any).
    pub group: Option<String>,
    /// Plural resource names (optionally `"resource/subresource"`, empty = any).
    pub resources: Vec<String>,
    /// Specific object names (empty = any).
    pub resource_names: Vec<String>,
}

/// One rule inside an upstream `audit.k8s.io/v1` [`AuditPolicy`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditPolicyRule {
    /// Level to apply when this rule matches.
    pub level: AuditLevel,
    /// Matching usernames (empty = all users).
    pub users: Vec<String>,
    /// Matching user groups (empty = all groups).
    pub user_groups: Vec<String>,
    /// Matching verbs (empty = all verbs).
    pub verbs: Vec<String>,
    /// Matching resource groups/types (empty = all resources if `non_resource_urls` is also empty).
    pub resources: Vec<AuditGroupResources>,
    /// Matching namespaces (`""` matches cluster-scoped; empty = all namespaces).
    pub namespaces: Vec<String>,
    /// Matching non-resource URL prefixes (supports trailing `*`).
    pub non_resource_urls: Vec<String>,
    /// Stages omitted for requests matching this rule.
    pub omit_stages: Vec<String>,
}

/// Upstream `audit.k8s.io/v1` `Policy`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AuditPolicy {
    /// Policy-wide omitted stages (e.g. `RequestReceived`).
    pub omit_stages: Vec<String>,
    /// Ordered policy rules (first match wins).
    pub rules: Vec<AuditPolicyRule>,
}

impl AuditPolicy {
    /// Reads and parses an `audit.k8s.io/v1` `Policy` from a YAML or JSON file.
    ///
    /// # Errors
    /// [`ServerError`] on read or parse failure.
    pub fn from_file(path: &Path) -> Result<Self, ServerError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| err_config(format!("read --audit-policy-file {}: {e}", path.display())))?;
        if raw.len() > MAX_CONFIG_FILE_BYTES {
            return Err(err_config(format!(
                "--audit-policy-file {} exceeds {MAX_CONFIG_FILE_BYTES} bytes",
                path.display()
            )));
        }
        Self::parse_str(&raw)
    }

    /// Parses an `audit.k8s.io/v1` `Policy` from YAML or JSON text.
    ///
    /// # Errors
    /// [`ServerError`] on malformed policy structure or invalid level.
    pub fn parse_str(raw: &str) -> Result<Self, ServerError> {
        let val = parse_yaml_or_json(raw)?;
        let obj = val
            .as_object()
            .ok_or_else(|| err_config("audit policy must be a YAML/JSON object"))?;
        if let Some(kind) = obj.get("kind").and_then(serde_json::Value::as_str) {
            if kind != "Policy" {
                return Err(err_config(format!(
                    "unexpected audit policy kind {kind:?} (expected \"Policy\")"
                )));
            }
        }
        if let Some(ver) = obj.get("apiVersion").and_then(serde_json::Value::as_str) {
            if ver != "audit.k8s.io/v1" && ver != "audit.k8s.io/v1beta1" {
                return Err(err_config(format!(
                    "unsupported audit policy apiVersion {ver:?}"
                )));
            }
        }
        let omit_stages = json_string_array(obj.get("omitStages"));
        let mut rules = Vec::new();
        if let Some(arr) = obj.get("rules").and_then(serde_json::Value::as_array) {
            for item in arr {
                rules.push(parse_policy_rule(item)?);
            }
        }
        Ok(Self { omit_stages, rules })
    }

    /// Evaluates the policy against `rec` for the `ResponseComplete` stage.
    ///
    /// Returns `None` when the event should not be logged (`AuditLevel::None`,
    /// no rule matched, or `ResponseComplete` is in `omitStages`).
    #[must_use]
    pub fn evaluate(&self, rec: &AuditRecord) -> Option<AuditLevel> {
        if self.omit_stages.iter().any(|s| s == "ResponseComplete") {
            return None;
        }
        for rule in &self.rules {
            if rule_matches(rule, rec) {
                if rule.level == AuditLevel::None
                    || rule.omit_stages.iter().any(|s| s == "ResponseComplete")
                {
                    return None;
                }
                return Some(rule.level);
            }
        }
        None
    }
}

fn parse_policy_rule(val: &serde_json::Value) -> Result<AuditPolicyRule, ServerError> {
    let obj = val
        .as_object()
        .ok_or_else(|| err_config("audit policy rule must be an object"))?;
    let level_str = obj
        .get("level")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| err_config("audit policy rule missing `level`"))?;
    let level = AuditLevel::parse(level_str)?;
    let mut resources = Vec::new();
    if let Some(arr) = obj.get("resources").and_then(serde_json::Value::as_array) {
        for r in arr {
            let ro = r
                .as_object()
                .ok_or_else(|| err_config("audit policy resources[] entry must be an object"))?;
            let group = ro
                .get("group")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            resources.push(AuditGroupResources {
                group,
                resources: json_string_array(ro.get("resources")),
                resource_names: json_string_array(ro.get("resourceNames")),
            });
        }
    }
    Ok(AuditPolicyRule {
        level,
        users: json_string_array(obj.get("users")),
        user_groups: json_string_array(obj.get("userGroups")),
        verbs: json_string_array(obj.get("verbs")),
        resources,
        namespaces: json_string_array(obj.get("namespaces")),
        non_resource_urls: json_string_array(obj.get("nonResourceURLs")),
        omit_stages: json_string_array(obj.get("omitStages")),
    })
}

fn rule_matches(rule: &AuditPolicyRule, rec: &AuditRecord) -> bool {
    if !rule.users.is_empty() && !rule.users.iter().any(|u| u == &rec.username) {
        return false;
    }
    if !rule.user_groups.is_empty()
        && !rule
            .user_groups
            .iter()
            .any(|g| rec.groups.iter().any(|rg| rg == g))
    {
        return false;
    }
    if !rule.verbs.is_empty() && !rule.verbs.iter().any(|v| v == rec.verb.as_ref()) {
        return false;
    }
    if !rule.namespaces.is_empty() {
        if !rec.resource_request || !rule.namespaces.iter().any(|ns| ns == &rec.namespace) {
            return false;
        }
    }
    if !rule.resources.is_empty() || !rule.non_resource_urls.is_empty() {
        if rec.resource_request {
            if rule.resources.is_empty()
                || !rule
                    .resources
                    .iter()
                    .any(|gr| group_resources_matches(gr, rec))
            {
                return false;
            }
        } else if rule.non_resource_urls.is_empty()
            || !rule
                .non_resource_urls
                .iter()
                .any(|pat| non_resource_url_matches(pat, &rec.path))
        {
            return false;
        }
    }
    true
}

fn group_resources_matches(gr: &AuditGroupResources, rec: &AuditRecord) -> bool {
    if let Some(group) = &gr.group {
        if group != "*" && group.as_str() != rec.api_group.as_ref() {
            return false;
        }
    }
    if !gr.resources.is_empty() {
        let matched = gr.resources.iter().any(|r| {
            if r == "*" {
                return true;
            }
            if let Some((res, sub)) = r.split_once('/') {
                (res == "*" || res == rec.resource.as_ref())
                    && (sub == "*" || sub == rec.subresource.as_ref())
            } else {
                r == rec.resource.as_ref() && rec.subresource.is_empty()
            }
        });
        if !matched {
            return false;
        }
    }
    if !gr.resource_names.is_empty() && !gr.resource_names.iter().any(|n| n == &rec.name) {
        return false;
    }
    true
}

fn non_resource_url_matches(pattern: &str, path: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        path.starts_with(prefix)
    } else {
        path == pattern
    }
}

/// Formats an [`AuditRecord`] as an upstream Kubernetes `audit.k8s.io/v1` `Event` JSON line.
#[must_use]
pub fn format_k8s_audit_event(rec: &AuditRecord, level: AuditLevel) -> String {
    let mut user_obj = serde_json::Map::new();
    user_obj.insert(
        "username".to_owned(),
        serde_json::Value::String(rec.username.clone()),
    );
    if !rec.uid.is_empty() {
        user_obj.insert("uid".to_owned(), serde_json::Value::String(rec.uid.clone()));
    }
    user_obj.insert("groups".to_owned(), serde_json::json!(rec.groups));
    if !rec.extra.is_empty() {
        user_obj.insert("extra".to_owned(), serde_json::json!(rec.extra));
    }

    let mut response_status = serde_json::Map::new();
    response_status.insert("metadata".to_owned(), serde_json::json!({}));
    response_status.insert("code".to_owned(), serde_json::json!(rec.status_code));
    if !rec.reason.is_empty() {
        response_status.insert(
            "message".to_owned(),
            serde_json::Value::String(rec.reason.clone()),
        );
    }

    let stage_ts = format_rfc3339_ms(rec.timestamp_unix_ms);
    let recv_ms = rec.timestamp_unix_ms.saturating_sub(rec.duration_us / 1000);
    let recv_ts = format_rfc3339_ms(recv_ms);

    let mut annotations = rec.annotations.clone();
    annotations.insert(
        "authorization.k8s.io/decision".to_owned(),
        rec.decision.as_str().to_owned(),
    );
    if !rec.reason.is_empty() {
        annotations.insert("authorization.k8s.io/reason".to_owned(), rec.reason.clone());
    }

    let mut obj = serde_json::Map::new();
    obj.insert("kind".to_owned(), serde_json::json!("Event"));
    obj.insert(
        "apiVersion".to_owned(),
        serde_json::json!("audit.k8s.io/v1"),
    );
    obj.insert("level".to_owned(), serde_json::json!(level.as_str()));
    obj.insert(
        "auditID".to_owned(),
        serde_json::Value::String(format!("rk-{}-{}", rec.timestamp_unix_ms, rec.seq)),
    );
    obj.insert("stage".to_owned(), serde_json::json!("ResponseComplete"));
    obj.insert(
        "requestURI".to_owned(),
        serde_json::Value::String(rec.path.clone()),
    );
    obj.insert("verb".to_owned(), serde_json::json!(rec.verb));
    obj.insert("user".to_owned(), serde_json::Value::Object(user_obj));
    if let Some(imp) = &rec.impersonated_user {
        let mut iu = serde_json::Map::new();
        iu.insert(
            "username".to_owned(),
            serde_json::Value::String(imp.username.clone()),
        );
        if !imp.uid.is_empty() {
            iu.insert("uid".to_owned(), serde_json::Value::String(imp.uid.clone()));
        }
        if !imp.groups.is_empty() {
            iu.insert("groups".to_owned(), serde_json::json!(imp.groups));
        }
        if !imp.extra.is_empty() {
            iu.insert("extra".to_owned(), serde_json::json!(imp.extra));
        }
        obj.insert("impersonatedUser".to_owned(), serde_json::Value::Object(iu));
    }
    if rec.resource_request {
        let mut oref = serde_json::Map::new();
        if !rec.resource.is_empty() {
            oref.insert("resource".to_owned(), serde_json::json!(rec.resource));
        }
        if !rec.namespace.is_empty() {
            oref.insert(
                "namespace".to_owned(),
                serde_json::Value::String(rec.namespace.clone()),
            );
        }
        if !rec.name.is_empty() {
            oref.insert(
                "name".to_owned(),
                serde_json::Value::String(rec.name.clone()),
            );
        }
        if !rec.api_group.is_empty() {
            oref.insert("apiGroup".to_owned(), serde_json::json!(rec.api_group));
        }
        if !rec.api_version.is_empty() {
            oref.insert("apiVersion".to_owned(), serde_json::json!(rec.api_version));
        }
        if !rec.subresource.is_empty() {
            oref.insert("subresource".to_owned(), serde_json::json!(rec.subresource));
        }
        obj.insert("objectRef".to_owned(), serde_json::Value::Object(oref));
    }
    obj.insert(
        "responseStatus".to_owned(),
        serde_json::Value::Object(response_status),
    );
    obj.insert(
        "requestReceivedTimestamp".to_owned(),
        serde_json::Value::String(recv_ts),
    );
    obj.insert(
        "stageTimestamp".to_owned(),
        serde_json::Value::String(stage_ts),
    );
    obj.insert("annotations".to_owned(), serde_json::json!(annotations));
    serde_json::Value::Object(obj).to_string()
}

fn format_rfc3339_ms(unix_ms: u64) -> String {
    let secs = i64::try_from(unix_ms / 1000).unwrap_or(i64::MAX);
    let ms = unix_ms % 1000;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{ms:03}000Z")
}

/// Howard Hinnant's civil-from-days algorithm (exact UTC calendar date).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

fn json_string_array(v: Option<&serde_json::Value>) -> Vec<String> {
    v.and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

// ============================================================================
// Zero-dependency Kubernetes YAML / JSON subset parser
// ============================================================================

/// Parses either JSON or standard Kubernetes block-style YAML into a
/// [`serde_json::Value`].
///
/// # Errors
/// [`ServerError`] on syntax error.
pub fn parse_yaml_or_json(raw: &str) -> Result<serde_json::Value, ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(serde_json::Value::Object(serde_json::Map::new()));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return serde_json::from_str(trimmed)
            .map_err(|e| err_config(format!("parse JSON config: {e}")));
    }
    let lines = preprocess_yaml_lines(raw);
    if lines.is_empty() {
        return Ok(serde_json::Value::Object(serde_json::Map::new()));
    }
    let mut idx = 0usize;
    let min_indent = lines.first().map_or(0, |l| l.indent);
    parse_yaml_node(&lines, &mut idx, min_indent)
}

#[derive(Debug)]
struct YamlLine<'a> {
    line_no: usize,
    indent: usize,
    text: &'a str,
}

fn preprocess_yaml_lines(raw: &str) -> Vec<YamlLine<'_>> {
    let mut out = Vec::new();
    for (i, line) in raw.lines().enumerate() {
        let stripped = strip_yaml_comment(line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = stripped.bytes().take_while(|&b| b == b' ').count();
        out.push(YamlLine {
            line_no: i + 1,
            indent,
            text: trimmed,
        });
    }
    out
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => {
                let prev = idx
                    .checked_sub(1)
                    .and_then(|p| line.as_bytes().get(p))
                    .copied();
                if idx == 0 || matches!(prev, Some(b' ' | b'\t')) {
                    return line.get(..idx).unwrap_or(line);
                }
            }
            _ => {}
        }
    }
    line
}

fn parse_yaml_node(
    lines: &[YamlLine<'_>],
    idx: &mut usize,
    indent: usize,
) -> Result<serde_json::Value, ServerError> {
    let Some(first) = lines.get(*idx) else {
        return Ok(serde_json::Value::Null);
    };
    if first.text == "-" || first.text.starts_with("- ") {
        parse_yaml_seq(lines, idx, indent)
    } else {
        parse_yaml_map(lines, idx, indent)
    }
}

fn parse_yaml_seq(
    lines: &[YamlLine<'_>],
    idx: &mut usize,
    seq_indent: usize,
) -> Result<serde_json::Value, ServerError> {
    let mut arr = Vec::new();
    while let Some(line) = lines.get(*idx) {
        if line.indent < seq_indent {
            break;
        }
        if line.indent > seq_indent {
            return Err(err_config(format!(
                "YAML line {}: unexpected indentation in sequence",
                line.line_no
            )));
        }
        let rest = if line.text == "-" {
            ""
        } else if let Some(r) = line.text.strip_prefix("- ") {
            r.trim()
        } else {
            break;
        };
        let item_indent = line.indent + 2;
        *idx += 1;
        if rest.is_empty() {
            let next_indent = lines.get(*idx).map_or(0, |l| l.indent);
            if next_indent > seq_indent {
                arr.push(parse_yaml_node(lines, idx, next_indent)?);
            } else {
                arr.push(serde_json::Value::Null);
            }
        } else if let Some((k, v_str)) = split_yaml_kv(rest) {
            let mut map = serde_json::Map::new();
            let val = parse_yaml_field_value(lines, idx, v_str, item_indent)?;
            map.insert(unquote_yaml_key(k), val);
            while let Some(next) = lines.get(*idx) {
                if next.indent < item_indent {
                    break;
                }
                if next.indent > item_indent {
                    return Err(err_config(format!(
                        "YAML line {}: unexpected indentation in sequence map",
                        next.line_no
                    )));
                }
                if next.text == "-" || next.text.starts_with("- ") {
                    break;
                }
                let Some((nk, nv)) = split_yaml_kv(next.text) else {
                    return Err(err_config(format!(
                        "YAML line {}: expected key: value",
                        next.line_no
                    )));
                };
                *idx += 1;
                let val = parse_yaml_field_value(lines, idx, nv, item_indent)?;
                map.insert(unquote_yaml_key(nk), val);
            }
            arr.push(serde_json::Value::Object(map));
        } else {
            arr.push(parse_yaml_scalar_or_flow(rest)?);
        }
    }
    Ok(serde_json::Value::Array(arr))
}

fn parse_yaml_map(
    lines: &[YamlLine<'_>],
    idx: &mut usize,
    map_indent: usize,
) -> Result<serde_json::Value, ServerError> {
    let mut map = serde_json::Map::new();
    while let Some(line) = lines.get(*idx) {
        if line.indent < map_indent {
            break;
        }
        if line.indent > map_indent {
            return Err(err_config(format!(
                "YAML line {}: unexpected indentation in mapping",
                line.line_no
            )));
        }
        if line.text == "-" || line.text.starts_with("- ") {
            break;
        }
        let Some((k, v_str)) = split_yaml_kv(line.text) else {
            return Err(err_config(format!(
                "YAML line {}: expected key: value",
                line.line_no
            )));
        };
        *idx += 1;
        let val = parse_yaml_field_value(lines, idx, v_str, map_indent)?;
        map.insert(unquote_yaml_key(k), val);
    }
    Ok(serde_json::Value::Object(map))
}

fn parse_yaml_field_value(
    lines: &[YamlLine<'_>],
    idx: &mut usize,
    v_str: &str,
    parent_indent: usize,
) -> Result<serde_json::Value, ServerError> {
    if !v_str.is_empty() {
        return parse_yaml_scalar_or_flow(v_str);
    }
    if let Some(next) = lines.get(*idx) {
        if next.indent > parent_indent
            || (next.indent == parent_indent && (next.text == "-" || next.text.starts_with("- ")))
        {
            return parse_yaml_node(lines, idx, next.indent);
        }
    }
    Ok(serde_json::Value::Null)
}

fn split_yaml_kv(text: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in text.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ':' if !in_single && !in_double => {
                let rest = text.get(idx + 1..)?;
                if rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t') {
                    return Some((text.get(..idx)?.trim(), rest.trim()));
                }
            }
            _ => {}
        }
    }
    None
}

fn unquote_yaml_key(k: &str) -> String {
    if let Some(inner) = k
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| k.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
    {
        inner.to_owned()
    } else {
        k.to_owned()
    }
}

fn parse_yaml_scalar_or_flow(raw: &str) -> Result<serde_json::Value, ServerError> {
    let s = raw.trim();
    if s == "{}" {
        return Ok(serde_json::Value::Object(serde_json::Map::new()));
    }
    if s == "[]" {
        return Ok(serde_json::Value::Array(Vec::new()));
    }
    if s.starts_with('[') && s.ends_with(']') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(s) {
            return Ok(v);
        }
        let inner = s.get(1..s.len().saturating_sub(1)).unwrap_or("").trim();
        let mut items = Vec::new();
        if !inner.is_empty() {
            for part in split_flow_items(inner) {
                items.push(parse_yaml_scalar_or_flow(part)?);
            }
        }
        return Ok(serde_json::Value::Array(items));
    }
    if s.starts_with('{') && s.ends_with('}') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(s) {
            return Ok(v);
        }
        let inner = s.get(1..s.len().saturating_sub(1)).unwrap_or("").trim();
        let mut map = serde_json::Map::new();
        if !inner.is_empty() {
            for part in split_flow_items(inner) {
                if let Some((k, v)) = split_yaml_kv(part) {
                    map.insert(unquote_yaml_key(k), parse_yaml_scalar_or_flow(v)?);
                }
            }
        }
        return Ok(serde_json::Value::Object(map));
    }
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        return serde_json::from_str::<String>(s)
            .map(serde_json::Value::String)
            .map_err(|e| err_config(format!("invalid YAML double-quoted string {s}: {e}")));
    }
    if let Some(inner) = s.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')) {
        return Ok(serde_json::Value::String(inner.replace("''", "'")));
    }
    match s {
        "true" | "True" | "TRUE" => Ok(serde_json::Value::Bool(true)),
        "false" | "False" | "FALSE" => Ok(serde_json::Value::Bool(false)),
        "null" | "Null" | "NULL" | "~" => Ok(serde_json::Value::Null),
        _ => {
            if let Ok(n) = s.parse::<i64>() {
                Ok(serde_json::Value::Number(n.into()))
            } else {
                Ok(serde_json::Value::String(s.to_owned()))
            }
        }
    }
}

fn split_flow_items(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '[' | '{' if !in_single && !in_double => depth += 1,
            ']' | '}' if !in_single && !in_double => depth = depth.saturating_sub(1),
            ',' if !in_single && !in_double && depth == 0 => {
                if let Some(seg) = s.get(start..idx) {
                    out.push(seg.trim());
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if let Some(tail) = s.get(start..) {
        let t = tail.trim();
        if !t.is_empty() {
            out.push(t);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditDecision;
    use std::borrow::Cow;
    use std::collections::BTreeMap;

    fn sample_record(
        verb: &'static str,
        group: &'static str,
        res: &'static str,
        ns: &str,
    ) -> AuditRecord {
        AuditRecord {
            seq: 7,
            timestamp_unix_ms: 1_750_000_000_123,
            username: "alice".to_owned(),
            uid: "u-1".to_owned(),
            groups: vec!["devs".to_owned(), "system:authenticated".to_owned()],
            extra: BTreeMap::new(),
            verb: Cow::Borrowed(verb),
            resource_request: !res.is_empty(),
            api_group: Cow::Borrowed(group),
            api_version: Cow::Borrowed("v1"),
            resource: Cow::Borrowed(res),
            subresource: Cow::Borrowed(""),
            namespace: ns.to_owned(),
            name: "my-secret".to_owned(),
            path: if res.is_empty() {
                "/healthz".to_owned()
            } else {
                format!("/api/v1/namespaces/{ns}/{res}/my-secret")
            },
            field_selector: String::new(),
            label_selector: String::new(),
            decision: AuditDecision::Allow,
            status_code: 200,
            duration_us: 1_500,
            reason: String::new(),
            access_review: None,
            annotations: BTreeMap::new(),
            impersonated_user: None,
            impersonation_constraint: Cow::Borrowed(""),
        }
    }

    #[test]
    fn yaml_audit_policy_evaluates_rules_and_formats_k8s_v1_event() {
        let yaml = r#"
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages:
  - "RequestReceived"
rules:
  - level: None
    nonResourceURLs:
      - "/healthz*"
      - "/readyz"
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets", "configmaps"]
  - level: RequestResponse
    namespaces: ["prod"]
    verbs: ["create", "update", "delete"]
  - level: Metadata
"#;
        let policy = AuditPolicy::parse_str(yaml).unwrap();
        assert_eq!(policy.rules.len(), 4);

        let health = sample_record("get", "", "", "");
        assert_eq!(policy.evaluate(&health), None);

        let secret = sample_record("get", "", "secrets", "prod");
        assert_eq!(policy.evaluate(&secret), Some(AuditLevel::Metadata));

        let pod_create = sample_record("create", "", "pods", "prod");
        assert_eq!(
            policy.evaluate(&pod_create),
            Some(AuditLevel::RequestResponse)
        );

        let event_json = format_k8s_audit_event(&secret, AuditLevel::Metadata);
        let v: serde_json::Value = serde_json::from_str(&event_json).unwrap();
        assert_eq!(v["kind"], "Event");
        assert_eq!(v["apiVersion"], "audit.k8s.io/v1");
        assert_eq!(v["level"], "Metadata");
        assert_eq!(v["stage"], "ResponseComplete");
        assert_eq!(v["objectRef"]["resource"], "secrets");
        assert_eq!(v["objectRef"]["namespace"], "prod");
        assert_eq!(v["user"]["username"], "alice");
        assert_eq!(v["responseStatus"]["code"], 200);
        assert_eq!(v["annotations"]["authorization.k8s.io/decision"], "allow");
    }
}
