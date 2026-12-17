//! Shared internal helpers for target resolution, JSON escaping, and error construction.

use std::fmt::Write as _;

use kctl_client::{GetOptions, Gvr, KubeClient, ListOptions};
use kctl_cmd_core::{CmdError, CommandContext, WaitCondition};
use kctl_dyndoc::{DynDoc, NodeId};
use kctl_wire::MIME_JSON;

/// Builds a [`CmdError`] carrying a descriptive usage message.
///
/// `CmdError`'s constructor is crate-private in `kctl-cmd-core`, so the message
/// is surfaced through the public wait-condition parser, which echoes the
/// supplied text verbatim inside its diagnostic.
pub(crate) fn cmd_error(detail: impl AsRef<str>) -> CmdError {
    let text = detail.as_ref();
    let needs_prefix =
        text == "delete" || text.starts_with("condition=") || text.starts_with("jsonpath=");
    let raw = if needs_prefix {
        format!("\u{1}{text}")
    } else {
        text.to_owned()
    };
    if let Err(error) = WaitCondition::parse(&raw) {
        return error;
    }
    let mut fallback = format!("\u{1}{text}");
    loop {
        if let Err(error) = WaitCondition::parse(&fallback) {
            return error;
        }
        fallback.push('\u{1}');
    }
}

/// Writes raw bytes to a synchronous output sink, mapping I/O failures.
pub(crate) fn write_bytes(out: &mut impl std::io::Write, bytes: &[u8]) -> Result<(), CmdError> {
    out.write_all(bytes)
        .map_err(|error| cmd_error(format!("failed to write output: {error}")))
}

/// Writes UTF-8 text to a synchronous output sink.
pub(crate) fn write_text(out: &mut impl std::io::Write, text: &str) -> Result<(), CmdError> {
    write_bytes(out, text.as_bytes())
}

/// Appends a JSON-escaped string literal (including surrounding quotes).
pub(crate) fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _fmt = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Traverses a field path from the document root and returns a string.
pub(crate) fn path_str<'a>(doc: &'a DynDoc, path: &[&str]) -> Option<&'a str> {
    let mut current = doc.root();
    for key in path {
        current = doc.get_field(current, key)?;
    }
    doc.as_str(current)
}

/// Traverses a field path from the document root and returns the node id.
pub(crate) fn path_node(doc: &DynDoc, path: &[&str]) -> Option<NodeId> {
    let mut current = doc.root();
    for key in path {
        current = doc.get_field(current, key)?;
    }
    Some(current)
}

/// Fetches a live Kubernetes object as a parsed JSON document.
pub(crate) async fn get_json(
    client: &KubeClient,
    gvr: &Gvr,
    namespace: &str,
    name: &str,
) -> Result<DynDoc, CmdError> {
    let options = GetOptions {
        accept: Some(MIME_JSON.to_owned()),
        ..GetOptions::default()
    };
    let response = client.get(gvr, Some(namespace), name, &options).await?;
    Ok(response.json_doc()?)
}

/// Formats a label map node as a comma-separated `key=value` selector.
pub(crate) fn selector_from_map(doc: &DynDoc, node: NodeId) -> Option<String> {
    let entries = doc.object(node)?;
    let mut selector = String::new();
    for entry in entries {
        let key = doc.entry_key(entry);
        let Some(value) = doc.as_str(entry.val) else {
            continue;
        };
        if key.is_empty() {
            continue;
        }
        if !selector.is_empty() {
            selector.push(',');
        }
        selector.push_str(key);
        selector.push('=');
        selector.push_str(value);
    }
    if selector.is_empty() {
        None
    } else {
        Some(selector)
    }
}

/// Lists pod names in a namespace matching an optional label selector.
pub(crate) async fn list_pods(
    client: &KubeClient,
    namespace: &str,
    selector: Option<&str>,
) -> Result<Vec<String>, CmdError> {
    let options = ListOptions {
        label_selector: selector.map(str::to_owned),
        accept: Some(MIME_JSON.to_owned()),
        ..ListOptions::default()
    };
    let docs = client
        .list_all_pages(&Gvr::core("pods"), Some(namespace), &options)
        .await?;
    let mut names = Vec::with_capacity(docs.len());
    for doc in &docs {
        if let Some(name) = path_str(doc, &["metadata", "name"]) {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// Resolves a `resource/name` target or bare pod name into pod names.
pub(crate) async fn resolve_pods(
    ctx: &CommandContext,
    client: &KubeClient,
    namespace: &str,
    target: &str,
    selector: Option<&str>,
) -> Result<Vec<String>, CmdError> {
    if let Some(selector) = selector.filter(|value| !value.is_empty()) {
        return list_pods(client, namespace, Some(selector)).await;
    }
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(cmd_error(
            "a pod name, resource target, or label selector is required",
        ));
    }
    let Some((resource_token, name)) = trimmed.split_once('/') else {
        return Ok(vec![trimmed.to_owned()]);
    };
    if resource_token.is_empty() || name.is_empty() {
        return Err(cmd_error(format!("invalid resource target `{trimmed}`")));
    }
    let resource = ctx
        .mapper()
        .resolve(resource_token)
        .map_err(CmdError::from)?;
    if resource.resource == "pods" {
        return Ok(vec![name.to_owned()]);
    }
    let doc = get_json(client, &resource.gvr(), namespace, name).await?;
    let selector = workload_selector(&doc, &resource.resource, name);
    let Some(selector) = selector else {
        return Err(cmd_error(format!(
            "could not determine pod selector for {resource_token}/{name}"
        )));
    };
    list_pods(client, namespace, Some(selector.as_str())).await
}

fn workload_selector(doc: &DynDoc, resource: &str, name: &str) -> Option<String> {
    if resource == "services" {
        let node = path_node(doc, &["spec", "selector"])?;
        return selector_from_map(doc, node);
    }
    if let Some(node) = path_node(doc, &["spec", "selector", "matchLabels"]) {
        if let Some(selector) = selector_from_map(doc, node) {
            return Some(selector);
        }
    }
    if resource == "jobs" {
        return Some(format!("job-name={name}"));
    }
    None
}

/// Resolves a target that must map to a single pod (port-forward, cp, debug).
pub(crate) async fn resolve_single_pod(
    ctx: &CommandContext,
    client: &KubeClient,
    namespace: &str,
    target: &str,
) -> Result<String, CmdError> {
    let pods = resolve_pods(ctx, client, namespace, target, None).await?;
    let Some(pod) = pods.into_iter().next() else {
        return Err(cmd_error(format!(
            "no pods found for target `{target}` in namespace `{namespace}`"
        )));
    };
    Ok(pod)
}

/// Parses a Go-style duration string into whole seconds for `--since`.
pub(crate) fn parse_since_seconds(raw: &str) -> Result<u64, CmdError> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(cmd_error("--since requires a duration"));
    }
    if let Some(number) = text.strip_suffix("ms") {
        let value: u64 = number
            .parse()
            .map_err(|_error| cmd_error(format!("invalid --since duration `{text}`")))?;
        return Ok(value.saturating_add(999) / 1_000);
    }
    let (number, multiplier) = if let Some(rest) = text.strip_suffix('s') {
        (rest, 1u64)
    } else if let Some(rest) = text.strip_suffix('m') {
        (rest, 60u64)
    } else if let Some(rest) = text.strip_suffix('h') {
        (rest, 3_600u64)
    } else {
        (text, 1u64)
    };
    let value: u64 = number
        .parse()
        .map_err(|_error| cmd_error(format!("invalid --since duration `{text}`")))?;
    value
        .checked_mul(multiplier)
        .ok_or_else(|| cmd_error(format!("--since duration `{text}` overflows")))
}
