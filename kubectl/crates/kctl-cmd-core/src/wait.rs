//! `kctl wait` command polling conditions, deletes, and jsonpath assertions with timeouts.

use std::path::PathBuf;
use std::time::Duration;

use kctl_client::{GetOptions, KubeClient, ListOptions};
use kctl_discovery::ApiResource;
use kctl_dyndoc::{DynDoc, ScratchBuf};
use kctl_query::{JsonPath, QueryScratch};
use kctl_wire::MIME_JSON;

use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::{
    collect_source_docs_async, doc_name, doc_namespace, namespace_for, qualified_singular_name,
    require_doc_name, resolve_doc_resource_async, singular_name, split_list_items,
    write_status_line,
};

/// Parsed `--for` wait condition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WaitCondition {
    /// Wait for `status.conditions[type == name].status == value` (default value `True`).
    Condition {
        /// Condition type name (for example `Ready`).
        name: String,
        /// Expected condition status value (for example `True`).
        value: String,
    },
    /// Wait for the object to be deleted (GET returns 404).
    Delete,
    /// Wait for the object to be created (GET returns 2xx).
    Create,
    /// Wait until a Kubernetes jsonpath expression renders `expected`.
    JsonPath {
        /// Compiled-on-demand jsonpath expression.
        expr: String,
        /// Expected rendered value; empty requires a non-empty rendered value.
        expected: String,
    },
}

fn matching_brace_end(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (index, ch) in text.char_indices() {
        if let Some(open) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == open {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '{' => depth = depth.saturating_add(1),
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

/// Splits an unbraced jsonpath condition on its first top-level `=`.
fn split_unbraced_jsonpath(text: &str) -> (&str, &str) {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (index, ch) in text.char_indices() {
        if let Some(open) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == open {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '[' | '(' | '{' => depth = depth.saturating_add(1),
            ']' | ')' | '}' => depth = depth.saturating_sub(1),
            '=' if depth == 0 => {
                let expr = text.get(..index).unwrap_or("");
                let expected = text.get(index + 1..).unwrap_or("");
                return (expr, expected);
            }
            _ => {}
        }
    }
    (text, "")
}

impl WaitCondition {
    /// Parses a `--for=<condition>` specification.
    ///
    /// # Errors
    /// Returns a usage error for malformed conditions.
    pub fn parse(raw: &str) -> Result<Self, CmdError> {
        let text = raw.trim();
        if text == "delete" {
            return Ok(Self::Delete);
        }
        if text == "create" {
            return Ok(Self::Create);
        }
        if let Some(rest) = text.strip_prefix("condition=") {
            let (name, value) = match rest.split_once('=') {
                Some((name, value)) => (name.trim(), value.trim()),
                None => (rest.trim(), "True"),
            };
            if name.is_empty() {
                return Err(err_cold(
                    CmdErrorKind::Usage,
                    "condition wait requires a condition name",
                ));
            }
            return Ok(Self::Condition {
                name: name.to_owned(),
                value: value.to_owned(),
            });
        }
        if let Some(rest) = text.strip_prefix("jsonpath=") {
            let trimmed = rest.trim();
            let (expr, expected): (String, &str) = if trimmed.starts_with('{') {
                let Some(end) = matching_brace_end(trimmed) else {
                    return Err(err_cold(
                        CmdErrorKind::Usage,
                        "jsonpath wait condition has an unclosed expression",
                    ));
                };
                let Some(expr) = trimmed.get(..=end) else {
                    return Err(err_cold(
                        CmdErrorKind::Usage,
                        "jsonpath wait condition has an invalid expression",
                    ));
                };
                let Some(after) = trimmed.get(end + 1..) else {
                    return Err(err_cold(
                        CmdErrorKind::Usage,
                        "jsonpath wait condition has an invalid suffix",
                    ));
                };
                let after = after.trim_start();
                let expected = if after.is_empty() {
                    ""
                } else if let Some(expected) = after.strip_prefix('=') {
                    expected
                } else {
                    return Err(err_cold(
                        CmdErrorKind::Usage,
                        "jsonpath wait condition expected `=<value>` after the expression",
                    ));
                };
                (expr.to_owned(), expected)
            } else {
                let (expr, expected) = split_unbraced_jsonpath(trimmed);
                let expr = expr.trim();
                if expr.is_empty() {
                    return Err(err_cold(
                        CmdErrorKind::Usage,
                        "jsonpath wait condition requires an expression",
                    ));
                }
                let expr = if expr.starts_with('.') || expr.starts_with('$') {
                    expr.to_owned()
                } else {
                    format!(".{expr}")
                };
                (format!("{{{expr}}}"), expected)
            };
            if expr.trim().is_empty() {
                return Err(err_cold(
                    CmdErrorKind::Usage,
                    "jsonpath wait condition requires an expression",
                ));
            }
            return Ok(Self::JsonPath {
                expr,
                expected: expected.to_owned(),
            });
        }
        Err(err_cold(
            CmdErrorKind::Usage,
            format!(
                "invalid --for condition `{raw}`; expected condition=<Name>[=<Value>], create, delete, or jsonpath=<expr>[=<value>]"
            ),
        ))
    }
}

/// Arguments for the `wait` command.
#[derive(Clone, Debug, Default)]
pub struct WaitArgs {
    /// Resource type tokens (comma-separated, `resource/name` syntax supported).
    pub resources: Vec<String>,
    /// Object names to wait on for the requested resource(s).
    pub names: Vec<String>,
    /// Raw `--for` condition specification.
    pub condition: String,
    /// Optional timeout duration.
    pub timeout: Option<Duration>,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Optional polling interval override (defaults to 100 ms).
    pub poll_interval: Option<Duration>,
    /// Wait on all objects of the requested resource type (`--all`).
    pub all: bool,
    /// Label selector restricting listed objects (`-l`/`--selector`).
    pub selector: Option<String>,
    /// List namespaced resources across all namespaces (`-A`/`--all-namespaces`).
    pub all_namespaces: bool,
    /// Manifest file, directory, or `-` for stdin (`-f`).
    pub filename: Option<PathBuf>,
    /// Recursively traverse directories passed to `filename`.
    pub filename_recursive: bool,
}

/// Parses a Go-style duration string such as `5s`, `250ms`, `1m`, or `1h`.
///
/// # Errors
/// Returns a usage error for malformed durations.
pub fn parse_duration(raw: &str) -> Result<Duration, CmdError> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(err_cold(CmdErrorKind::Usage, "duration must not be empty"));
    }
    let (number, multiplier_ms) = if let Some(rest) = text.strip_suffix("ms") {
        (rest, 1u64)
    } else if let Some(rest) = text.strip_suffix('s') {
        (rest, 1_000u64)
    } else if let Some(rest) = text.strip_suffix('m') {
        (rest, 60_000u64)
    } else if let Some(rest) = text.strip_suffix('h') {
        (rest, 3_600_000u64)
    } else {
        (text, 1_000u64)
    };
    let value: u64 = number
        .trim()
        .parse()
        .map_err(|_error| err_cold(CmdErrorKind::Usage, format!("invalid duration `{raw}`")))?;
    let millis = value.checked_mul(multiplier_ms).ok_or_else(|| {
        err_cold(
            CmdErrorKind::Usage,
            format!("duration `{raw}` is out of range"),
        )
    })?;
    Ok(Duration::from_millis(millis))
}

struct WaitTarget {
    resource: ApiResource,
    name: String,
    namespace: Option<String>,
}

async fn parse_targets(ctx: &CommandContext, args: &WaitArgs) -> Result<Vec<WaitTarget>, CmdError> {
    let mut targets = Vec::new();
    if let Some(filename) = args.filename.as_deref() {
        let docs =
            collect_source_docs_async(Some(filename), args.filename_recursive, None, None).await?;
        for doc in &docs {
            let resource = resolve_doc_resource_async(ctx, doc).await?;
            let name = require_doc_name(doc)?;
            let namespace = namespace_for(
                &resource,
                args.namespace.as_deref(),
                args.all_namespaces,
                ctx.default_namespace(),
                doc_namespace(doc),
            );
            targets.push(WaitTarget {
                resource,
                name,
                namespace,
            });
        }
    }
    for raw in &args.resources {
        for part in raw.split(',') {
            let token = part.trim();
            if token.is_empty() {
                continue;
            }
            let (resource_token, inline_name) = match token.split_once('/') {
                Some((resource, name)) if !resource.is_empty() && !name.is_empty() => {
                    (resource, Some(name.to_owned()))
                }
                _ => (token, None),
            };
            let resource = ctx.resolve_resource(resource_token).await?;
            let namespace = if resource.is_namespaced() {
                Some(ctx.effective_namespace(args.namespace.as_deref()))
            } else {
                None
            };
            if let Some(name) = inline_name {
                targets.push(WaitTarget {
                    resource,
                    name,
                    namespace,
                });
                continue;
            }
            if !args.names.is_empty() {
                for name in &args.names {
                    targets.push(WaitTarget {
                        resource: resource.clone(),
                        name: name.clone(),
                        namespace: namespace.clone(),
                    });
                }
                continue;
            }
            if args.all || args.selector.is_some() {
                let list_namespace = if resource.is_namespaced() {
                    if args.all_namespaces {
                        None
                    } else {
                        namespace.clone()
                    }
                } else {
                    None
                };
                let list_options = ListOptions {
                    label_selector: args.selector.clone(),
                    accept: Some(MIME_JSON.to_owned()),
                    ..ListOptions::default()
                };
                let client = ctx.require_client()?;
                let response = client
                    .list(&resource.gvr(), list_namespace.as_deref(), &list_options)
                    .await?;
                let list_doc = response.json_doc()?;
                for item in split_list_items(&list_doc)? {
                    let Some(name) = doc_name(&item) else {
                        continue;
                    };
                    let target_namespace = if resource.is_namespaced() {
                        if args.all_namespaces {
                            doc_namespace(&item).map(str::to_owned)
                        } else {
                            namespace.clone()
                        }
                    } else {
                        None
                    };
                    targets.push(WaitTarget {
                        resource: resource.clone(),
                        name: name.to_owned(),
                        namespace: target_namespace,
                    });
                }
                continue;
            }
            return Err(err_cold(
                CmdErrorKind::Usage,
                "wait requires at least one object name",
            ));
        }
    }
    if targets.is_empty() && args.resources.is_empty() && args.filename.is_none() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "wait requires at least one resource",
        ));
    }
    Ok(targets)
}

/// Executes `wait` until all targets satisfy the condition or the timeout expires.
///
/// # Errors
/// Returns a command error for argument, resolution, API, timeout, or query failures.
pub async fn run_wait(
    ctx: &CommandContext,
    args: &WaitArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let condition = WaitCondition::parse(&args.condition)?;
    let mut targets = parse_targets(ctx, args).await?;
    let wait_for_selector_targets =
        (args.all || args.selector.is_some()) && !matches!(condition, WaitCondition::Delete);
    let compiled_jsonpath = match &condition {
        WaitCondition::JsonPath { expr, .. } => Some(JsonPath::compile(expr)?),
        _ => None,
    };
    let interval = args
        .poll_interval
        .filter(|duration| !duration.is_zero())
        .unwrap_or_else(|| Duration::from_millis(100));
    let timeout = args.timeout.unwrap_or_else(|| Duration::from_secs(30));
    let start = tokio::time::Instant::now();
    loop {
        if targets.is_empty() && wait_for_selector_targets {
            targets = parse_targets(ctx, args).await?;
        }
        let mut all_ready = !(targets.is_empty() && wait_for_selector_targets);
        for target in &targets {
            let ready =
                target_satisfied(client, target, &condition, compiled_jsonpath.as_ref()).await?;
            if !ready {
                all_ready = false;
            }
        }
        if all_ready {
            for target in &targets {
                let resource = qualified_singular_name(&target.resource);
                write_status_line(out, &format!("{resource}/{} condition met", target.name))?;
            }
            return Ok(());
        }
        let elapsed = start.elapsed();
        if elapsed >= timeout {
            let first = targets.first();
            let detail = match first {
                Some(target) => format!(
                    "timed out waiting for the condition on {}/{}",
                    singular_name(&target.resource),
                    target.name
                ),
                None => "timed out waiting for the condition".to_owned(),
            };
            return Err(err_cold(CmdErrorKind::Timeout, detail));
        }
        let remaining = timeout.saturating_sub(elapsed);
        tokio::time::sleep(interval.min(remaining)).await;
    }
}

async fn target_satisfied(
    client: &KubeClient,
    target: &WaitTarget,
    condition: &WaitCondition,
    compiled_jsonpath: Option<&JsonPath>,
) -> Result<bool, CmdError> {
    let options = GetOptions {
        accept: Some(MIME_JSON.to_owned()),
        ..GetOptions::default()
    };
    match client
        .get(
            &target.resource.gvr(),
            target.namespace.as_deref(),
            &target.name,
            &options,
        )
        .await
    {
        Ok(response) => {
            if matches!(condition, WaitCondition::Create) {
                return Ok(true);
            }
            let doc = response.json_doc()?;
            evaluate_condition(&doc, condition, compiled_jsonpath)
        }
        Err(error) if error.kind() == kctl_client::ClientErrorKind::NotFound => {
            Ok(matches!(condition, WaitCondition::Delete))
        }
        Err(error) => Err(CmdError::from(error)),
    }
}

fn evaluate_condition(
    doc: &DynDoc,
    condition: &WaitCondition,
    compiled_jsonpath: Option<&JsonPath>,
) -> Result<bool, CmdError> {
    match condition {
        WaitCondition::Delete | WaitCondition::Create => Ok(false),
        WaitCondition::Condition { name, value } => Ok(condition_matches(doc, name, value)),
        WaitCondition::JsonPath { expected, .. } => {
            let Some(path) = compiled_jsonpath else {
                return Err(err_cold(
                    CmdErrorKind::Transform,
                    "jsonpath condition was not compiled",
                ));
            };
            let mut query_scratch = QueryScratch::new();
            let mut buffer = ScratchBuf::new();
            path.eval(doc, &mut query_scratch, &mut buffer)?;
            if expected.is_empty() {
                Ok(!buffer.as_str().trim().is_empty())
            } else {
                Ok(buffer.as_str() == expected.as_str())
            }
        }
    }
}

fn condition_matches(doc: &DynDoc, name: &str, expected: &str) -> bool {
    let root = doc.root();
    let Some(status) = doc.get_field(root, "status") else {
        return false;
    };
    let Some(conditions) = doc.get_field(status, "conditions") else {
        return false;
    };
    let Some(items) = doc.array(conditions) else {
        return false;
    };
    for &item in items {
        let condition_type = doc.get_field(item, "type").and_then(|id| doc.as_str(id));
        if !condition_type.is_some_and(|value| value.eq_ignore_ascii_case(name)) {
            continue;
        }
        let status_value = doc.get_field(item, "status").and_then(|id| doc.as_str(id));
        return status_value.is_some_and(|value| value.eq_ignore_ascii_case(expected));
    }
    false
}
