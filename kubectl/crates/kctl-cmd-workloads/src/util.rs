//! Shared internal helpers for workload and admin command handlers.

use std::time::{SystemTime, UNIX_EPOCH};

use kctl_client::{GetOptions, Gvr, KubeClient, ListOptions, PatchOptions, PatchType};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_dyndoc::{DocBuilder, DynDoc, NodeId, ScratchBuf, encode_json_pretty};
use kctl_table::format_duration_human;
use kctl_wire::MIME_JSON;
use kctl_yaml::{YamlLimits, encode_yaml, parse_yaml};

/// Lightweight JSON value used to assemble request and patch documents ergonomically.
#[derive(Clone, Debug)]
pub(crate) enum J {
    /// JSON null.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// JSON integer.
    Int(i64),
    /// JSON string.
    Str(String),
    /// JSON array.
    Array(Vec<J>),
    /// JSON object with insertion-independent keys.
    Object(Vec<(String, J)>),
}

impl J {
    /// Creates a JSON string value.
    pub(crate) fn s(value: impl Into<String>) -> Self {
        Self::Str(value.into())
    }

    /// Creates a JSON boolean value.
    pub(crate) fn b(value: bool) -> Self {
        Self::Bool(value)
    }

    /// Creates a JSON array value.
    pub(crate) fn arr(items: Vec<Self>) -> Self {
        Self::Array(items)
    }

    /// Creates a JSON object from static-key pairs.
    pub(crate) fn obj(pairs: Vec<(&str, Self)>) -> Self {
        Self::Object(
            pairs
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }

    /// Creates a JSON object from owned-key pairs.
    pub(crate) fn obj_s(pairs: Vec<(String, Self)>) -> Self {
        Self::Object(pairs)
    }
}

fn build_j(builder: &mut DocBuilder<'_>, value: &J) -> Result<NodeId, kctl_dyndoc::Error> {
    match value {
        J::Null => Ok(builder.push_null()),
        J::Bool(flag) => Ok(builder.push_bool(*flag)),
        J::Int(number) => Ok(builder.push_i64(*number)),
        J::Str(text) => Ok(builder.push_str(text)),
        J::Array(items) => {
            let mut ids = Vec::with_capacity(items.len());
            for item in items {
                ids.push(build_j(builder, item)?);
            }
            Ok(builder.push_array(&ids))
        }
        J::Object(pairs) => {
            let mut entries: Vec<(&str, NodeId)> = Vec::with_capacity(pairs.len());
            let mut built: Vec<(String, NodeId)> = Vec::with_capacity(pairs.len());
            for (key, item) in pairs {
                let id = build_j(builder, item)?;
                built.push((key.clone(), id));
            }
            for (key, id) in &built {
                entries.push((key.as_str(), *id));
            }
            builder.push_object(&entries)
        }
    }
}

/// Converts a [`J`] value into a fresh [`DynDoc`].
pub(crate) fn j_doc(value: &J) -> Result<DynDoc, CmdError> {
    let mut doc = DynDoc::new_null();
    {
        let mut builder = doc.builder();
        let root = build_j(&mut builder, value)?;
        builder.set_root(root);
    }
    Ok(doc)
}

/// Converts a document node into a [`J`] value.
pub(crate) fn node_j(doc: &DynDoc, id: NodeId) -> J {
    match doc.node(id) {
        Some(kctl_dyndoc::DynNode::Null) | None => J::Null,
        Some(kctl_dyndoc::DynNode::Bool(flag)) => J::Bool(*flag),
        Some(kctl_dyndoc::DynNode::Int(number)) => J::Int(*number),
        Some(kctl_dyndoc::DynNode::Float(number)) => J::Str(format_float(*number)),
        Some(kctl_dyndoc::DynNode::Str(span)) => J::Str(doc.str_span(*span).to_owned()),
        Some(kctl_dyndoc::DynNode::Array { .. }) => {
            let items = doc
                .array(id)
                .map(|nodes| nodes.iter().map(|&node| node_j(doc, node)).collect())
                .unwrap_or_default();
            J::Array(items)
        }
        Some(kctl_dyndoc::DynNode::Object { .. }) => {
            let pairs = doc
                .object(id)
                .map(|entries| {
                    entries
                        .iter()
                        .map(|entry| (doc.entry_key(entry).to_owned(), node_j(doc, entry.val)))
                        .collect()
                })
                .unwrap_or_default();
            J::Object(pairs)
        }
    }
}

fn format_float(value: f64) -> String {
    if value.fract().abs() <= f64::EPSILON {
        format!("{}", value as i64)
    } else {
        format!("{value}")
    }
}

/// Copies a node subtree into a fresh document.
pub(crate) fn subtree_doc(src: &DynDoc, id: NodeId) -> Result<DynDoc, CmdError> {
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let root = builder.copy_subtree(src, id);
        builder.set_root(root);
    }
    Ok(out)
}

/// Encodes a node subtree as canonical YAML.
pub(crate) fn node_yaml(doc: &DynDoc, id: NodeId) -> Result<String, CmdError> {
    let copied = subtree_doc(doc, id)?;
    let mut buffer = ScratchBuf::new();
    encode_yaml(&copied, &mut buffer)?;
    Ok(buffer.as_str().to_owned())
}

/// Encodes a node subtree as pretty JSON.
pub(crate) fn node_json_pretty(doc: &DynDoc, id: NodeId) -> Result<String, CmdError> {
    let copied = subtree_doc(doc, id)?;
    let mut buffer = ScratchBuf::new();
    encode_json_pretty(&copied, &mut buffer)?;
    Ok(buffer.as_str().to_owned())
}

/// Looks up a field node.
pub(crate) fn field(doc: &DynDoc, id: NodeId, key: &str) -> Option<NodeId> {
    doc.get_field(id, key)
}

/// Traverses a sequence of object fields from the document root.
pub(crate) fn path_node(doc: &DynDoc, keys: &[&str]) -> Option<NodeId> {
    let mut current = doc.root();
    for key in keys {
        current = doc.get_field(current, key)?;
    }
    Some(current)
}

/// Traverses a sequence of object fields and returns a string value.
pub(crate) fn path_str<'a>(doc: &'a DynDoc, keys: &[&str]) -> Option<&'a str> {
    path_node(doc, keys).and_then(|id| doc.as_str(id))
}

/// Traverses a sequence of object fields and returns an integer value.
pub(crate) fn path_i64(doc: &DynDoc, keys: &[&str]) -> Option<i64> {
    path_node(doc, keys).and_then(|id| doc.as_i64(id))
}

/// Traverses a sequence of object fields and returns a boolean value.
pub(crate) fn path_bool(doc: &DynDoc, keys: &[&str]) -> Option<bool> {
    path_node(doc, keys).and_then(|id| doc.as_bool(id))
}

/// Converts a Kubernetes quantity string to a base-unit floating point number.
pub(crate) fn quantity_number(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    let mut digits = String::new();
    let mut suffix = String::new();
    let mut seen_dot = false;
    for (index, ch) in trimmed.chars().enumerate() {
        if ch.is_ascii_digit() || (ch == '.' && !seen_dot && index > 0) {
            if ch == '.' {
                seen_dot = true;
            }
            digits.push(ch);
        } else {
            suffix.push(ch);
        }
    }
    let base: f64 = if digits.is_empty() {
        return None;
    } else {
        digits.parse().ok()?
    };
    let factor = match suffix.as_str() {
        "n" => 1e-9,
        "u" => 1e-6,
        "m" => 1e-3,
        "k" => 1e3,
        "M" => 1e6,
        "G" => 1e9,
        "T" => 1e12,
        "P" => 1e15,
        "E" => 1e18,
        "Ki" => 1024.0,
        "Mi" => 1024.0 * 1024.0,
        "Gi" => 1024.0 * 1024.0 * 1024.0,
        "Ti" => 1024.0_f64.powi(4),
        "Pi" => 1024.0_f64.powi(5),
        "Ei" => 1024.0_f64.powi(6),
        _ => 1.0,
    };
    Some(base * factor)
}

/// Returns a field's string value.
pub(crate) fn field_str<'a>(doc: &'a DynDoc, id: NodeId, key: &str) -> Option<&'a str> {
    doc.get_field(id, key).and_then(|value| doc.as_str(value))
}

/// Returns a field's integer value.
pub(crate) fn field_i64(doc: &DynDoc, id: NodeId, key: &str) -> Option<i64> {
    doc.get_field(id, key).and_then(|value| doc.as_i64(value))
}

/// Returns a field's boolean value.
pub(crate) fn field_bool(doc: &DynDoc, id: NodeId, key: &str) -> Option<bool> {
    doc.get_field(id, key).and_then(|value| doc.as_bool(value))
}

/// Renders any scalar or compact collection value as human-readable text.
pub(crate) fn compact_value(doc: &DynDoc, id: NodeId) -> String {
    match doc.node(id) {
        Some(kctl_dyndoc::DynNode::Null) | None => String::new(),
        Some(kctl_dyndoc::DynNode::Bool(flag)) => flag.to_string(),
        Some(kctl_dyndoc::DynNode::Int(number)) => number.to_string(),
        Some(kctl_dyndoc::DynNode::Float(number)) => format_float(*number),
        Some(kctl_dyndoc::DynNode::Str(span)) => doc.str_span(*span).to_owned(),
        Some(kctl_dyndoc::DynNode::Array { .. }) => {
            let parts: Vec<String> = doc
                .array(id)
                .map(|items| items.iter().map(|&item| compact_value(doc, item)).collect())
                .unwrap_or_default();
            parts.join(",")
        }
        Some(kctl_dyndoc::DynNode::Object { .. }) => map_pairs(doc, id)
            .into_iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(","),
    }
}

/// Returns the sorted key/value pairs of an object node as strings.
pub(crate) fn map_pairs(doc: &DynDoc, id: NodeId) -> Vec<(String, String)> {
    doc.object(id)
        .map(|entries| {
            entries
                .iter()
                .map(|entry| {
                    (
                        doc.entry_key(entry).to_owned(),
                        compact_value(doc, entry.val),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Returns the array child nodes, or an empty vector when not an array.
pub(crate) fn array_nodes(doc: &DynDoc, id: NodeId) -> Vec<NodeId> {
    doc.array(id).map(<[_]>::to_vec).unwrap_or_default()
}

/// Resolves the namespace for a named object operation.
pub(crate) fn object_namespace(
    ctx: &CommandContext,
    resource: &kctl_discovery::ApiResource,
    explicit: Option<&str>,
) -> Option<String> {
    if resource.is_namespaced() {
        Some(ctx.effective_namespace(explicit))
    } else {
        None
    }
}

/// Returns the singular kind label used in status messages.
pub(crate) fn singular(resource: &kctl_discovery::ApiResource) -> &str {
    if resource.singular_name.is_empty() {
        &resource.resource
    } else {
        &resource.singular_name
    }
}

/// Builds a usage [`CmdError`] with a descriptive detail message.
pub(crate) fn usage_error(detail: impl AsRef<str>) -> CmdError {
    CmdError::usage(detail.as_ref())
}

/// Writes text to an output sink.
pub(crate) fn write_text(out: &mut impl std::io::Write, text: &str) -> Result<(), CmdError> {
    out.write_all(text.as_bytes())
        .map_err(|error| usage_error(format!("failed to write output: {error}")))
}

/// Aggregates per-object errors into one error preserving all messages.
pub(crate) fn aggregate_errors(errors: Vec<CmdError>) -> Option<CmdError> {
    if errors.is_empty() {
        return None;
    }
    if errors.len() == 1 {
        return errors.into_iter().next();
    }
    let detail = errors
        .iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    Some(CmdError::plain(detail))
}

/// Returns the upstream-compatible error for a manifest document without `kind`.
pub(crate) fn missing_kind_error() -> CmdError {
    CmdError::plain("Object 'Kind' is missing")
}

/// Writes a single line terminated by `\n`.
pub(crate) fn write_line(out: &mut impl std::io::Write, line: &str) -> Result<(), CmdError> {
    let mut text = String::with_capacity(line.len() + 1);
    text.push_str(line);
    text.push('\n');
    write_text(out, &text)
}

/// Renders a single document when an output format was requested.
///
/// Returns `Ok(false)` when `output` is absent or blank, so callers can fall back to
/// their default status line.
pub(crate) fn render_doc_output(
    resource: &str,
    doc: &DynDoc,
    output: Option<&str>,
    out: &mut impl std::io::Write,
) -> Result<bool, CmdError> {
    let Some(raw) = output.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(false);
    };
    let format = kctl_cmd_core::output::OutputFormat::parse(raw)?;
    let options = kctl_cmd_core::output::OutputOptions {
        format,
        ..kctl_cmd_core::output::OutputOptions::default()
    };
    kctl_cmd_core::output::render_output(
        std::slice::from_ref(doc),
        None,
        resource,
        false,
        &options,
        out,
    )?;
    Ok(true)
}

/// Writes an aligned table with the given headers and rows.
pub(crate) fn write_table(
    out: &mut impl std::io::Write,
    headers: &[&str],
    rows: &[Vec<String>],
    indent: usize,
) -> Result<(), CmdError> {
    write_table_with_options(out, headers, rows, indent, true)
}

/// Writes an aligned table, optionally suppressing the header row.
pub(crate) fn write_table_with_options(
    out: &mut impl std::io::Write,
    headers: &[&str],
    rows: &[Vec<String>],
    indent: usize,
    show_headers: bool,
) -> Result<(), CmdError> {
    let mut widths: Vec<usize> = if show_headers {
        headers
            .iter()
            .map(|header| header.chars().count())
            .collect()
    } else {
        Vec::new()
    };
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            let width = cell.chars().count();
            if index >= widths.len() {
                widths.resize(index + 1, 0);
            }
            if let Some(slot) = widths.get_mut(index) {
                if width > *slot {
                    *slot = width;
                }
            }
        }
    }
    let prefix = " ".repeat(indent);
    let mut text = String::new();
    if show_headers {
        write_row(&mut text, headers, &widths, &prefix);
    }
    for row in rows {
        write_row(&mut text, row, &widths, &prefix);
    }
    write_text(out, &text)
}

fn write_row(text: &mut String, cells: &[impl AsRef<str>], widths: &[usize], prefix: &str) {
    text.push_str(prefix);
    let last = cells.len().saturating_sub(1);
    for (index, cell) in cells.iter().enumerate() {
        let value = cell.as_ref();
        text.push_str(value);
        if index != last {
            let width = widths.get(index).copied().unwrap_or(0);
            let padding = width
                .saturating_sub(value.chars().count())
                .saturating_add(3);
            for _ in 0..padding {
                text.push(' ');
            }
        }
    }
    while text.ends_with(' ') {
        text.pop();
    }
    text.push('\n');
}

/// Fetches a live object as JSON.
pub(crate) async fn get_json(
    client: &KubeClient,
    gvr: &Gvr,
    namespace: Option<&str>,
    name: &str,
) -> Result<DynDoc, CmdError> {
    get_json_with_subresource(client, gvr, namespace, name, None).await
}

/// Fetches a live object (or subresource) as JSON.
pub(crate) async fn get_json_with_subresource(
    client: &KubeClient,
    gvr: &Gvr,
    namespace: Option<&str>,
    name: &str,
    subresource: Option<&str>,
) -> Result<DynDoc, CmdError> {
    let options = GetOptions {
        subresource: subresource
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        accept: Some(MIME_JSON.to_owned()),
        ..GetOptions::default()
    };
    let response = client.get(gvr, namespace, name, &options).await?;
    Ok(response.json_doc()?)
}

/// Sends a patch request for an object, returning the raw API response.
pub(crate) async fn patch_object(
    client: &KubeClient,
    gvr: &Gvr,
    namespace: Option<&str>,
    name: &str,
    patch: &DynDoc,
    patch_type: PatchType,
    dry_run: Option<&str>,
) -> Result<kctl_client::RawResponse, CmdError> {
    patch_object_with_options(
        client, gvr, namespace, name, patch, patch_type, dry_run, None, None,
    )
    .await
}

/// Sends a patch request with explicit subresource and field-manager options.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn patch_object_with_options(
    client: &KubeClient,
    gvr: &Gvr,
    namespace: Option<&str>,
    name: &str,
    patch: &DynDoc,
    patch_type: PatchType,
    dry_run: Option<&str>,
    subresource: Option<&str>,
    field_manager: Option<&str>,
) -> Result<kctl_client::RawResponse, CmdError> {
    let mut buffer = ScratchBuf::new();
    kctl_dyndoc::encode_json(patch, &mut buffer)?;
    let body = buffer.as_slice().to_vec();
    let options = PatchOptions {
        subresource: subresource
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        patch_type,
        dry_run: dry_run.map(str::to_owned),
        field_manager: field_manager.map(str::to_owned),
        accept: Some(MIME_JSON.to_owned()),
        ..PatchOptions::default()
    };
    Ok(client.patch(gvr, namespace, name, &body, &options).await?)
}

/// Parses a single YAML document.
pub(crate) fn parse_yaml_doc(text: &str) -> Result<DynDoc, CmdError> {
    Ok(parse_yaml(text, YamlLimits::default())?)
}

/// Converts a document into canonical YAML text.
pub(crate) fn doc_yaml(doc: &DynDoc) -> Result<String, CmdError> {
    let mut buffer = ScratchBuf::new();
    encode_yaml(doc, &mut buffer)?;
    Ok(buffer.as_str().to_owned())
}

/// Converts a document into compact JSON bytes.
pub(crate) fn doc_json_bytes(doc: &DynDoc) -> Result<Vec<u8>, CmdError> {
    let mut buffer = ScratchBuf::new();
    kctl_dyndoc::encode_json(doc, &mut buffer)?;
    Ok(buffer.as_slice().to_vec())
}

/// Returns a copy of `doc` with the `kubectl.kubernetes.io/last-applied-configuration`
/// annotation stamped from its canonical JSON representation.
pub(crate) fn stamp_last_applied(doc: &DynDoc, strip_status: bool) -> Result<DynDoc, CmdError> {
    let J::Object(mut pairs) = node_j(doc, doc.root()) else {
        return Err(usage_error(
            "cannot save configuration for a non-object document",
        ));
    };
    if strip_status {
        pairs.retain(|(key, _)| key.as_str() != "status");
    }
    for (key, value) in &mut pairs {
        if key.as_str() != "metadata" {
            continue;
        }
        let J::Object(meta_pairs) = value else {
            continue;
        };
        for (meta_key, meta_value) in meta_pairs.iter_mut() {
            if meta_key.as_str() != "annotations" {
                continue;
            }
            let J::Object(annotation_pairs) = meta_value else {
                continue;
            };
            annotation_pairs.retain(|(annotation_key, _)| {
                annotation_key.as_str() != kctl_patch::LAST_APPLIED_ANNOTATION
            });
        }
    }
    let cleaned = j_doc(&J::Object(pairs))?;
    let last_applied = kctl_cmd_core::manifest::doc_to_json_string(&cleaned)?;
    kctl_cmd_core::manifest::set_annotation(doc, kctl_patch::LAST_APPLIED_ANNOTATION, &last_applied)
}

/// Returns the singular name of a doc's `kind` field.
pub(crate) fn doc_kind(doc: &DynDoc) -> Option<&str> {
    path_str(doc, &["kind"])
}

/// Returns a doc's metadata name.
pub(crate) fn doc_name(doc: &DynDoc) -> Option<&str> {
    path_str(doc, &["metadata", "name"])
}

/// Returns a doc's metadata namespace.
pub(crate) fn doc_namespace(doc: &DynDoc) -> Option<&str> {
    path_str(doc, &["metadata", "namespace"])
}

/// Returns a doc's metadata uid.
pub(crate) fn doc_uid(doc: &DynDoc) -> Option<&str> {
    path_str(doc, &["metadata", "uid"])
}

/// Fetches events associated with an involved object.
pub(crate) async fn fetch_events(
    client: &KubeClient,
    namespace: Option<&str>,
    kind: &str,
    name: &str,
    uid: Option<&str>,
    limit: Option<u32>,
) -> Result<Vec<DynDoc>, CmdError> {
    let mut selector = format!("involvedObject.name={name}");
    if let Some(uid_value) = uid.filter(|value| !value.is_empty()) {
        selector.push_str(",involvedObject.uid=");
        selector.push_str(uid_value);
    }
    let mut options = ListOptions {
        field_selector: Some(selector),
        limit,
        accept: Some(MIME_JSON.to_owned()),
        ..ListOptions::default()
    };
    if !kind.is_empty() {
        // Narrow further when the API server supports the kind selector.
        if let Some(existing) = options.field_selector.as_mut() {
            let prefixed = format!("involvedObject.kind={kind},{}", existing.as_str());
            *existing = prefixed;
        }
    }
    match client
        .list_all_pages(&Gvr::core("events"), namespace, &options)
        .await
    {
        Ok(docs) => Ok(docs),
        Err(error) if matches!(error.status_code(), Some(403 | 404)) => Ok(Vec::new()),
        Err(error) => Err(CmdError::from(error)),
    }
}

/// Prints an upstream-style `Events:` section for an object.
pub(crate) fn print_events_section(
    out: &mut impl std::io::Write,
    events: &[DynDoc],
) -> Result<(), CmdError> {
    if events.is_empty() {
        return Ok(());
    }
    let mut rows = Vec::with_capacity(events.len());
    for event in events {
        let root = event.root();
        let event_type = path_str(event, &["type"]).unwrap_or("Normal").to_owned();
        let reason = path_str(event, &["reason"]).unwrap_or("").to_owned();
        let message = path_str(event, &["message"]).unwrap_or("").to_owned();
        let timestamp = path_str(event, &["lastTimestamp"])
            .or_else(|| path_str(event, &["eventTime"]))
            .or_else(|| path_str(event, &["metadata", "creationTimestamp"]))
            .unwrap_or("");
        let age = format_age(timestamp);
        let source_node = field(event, root, "source")
            .or_else(|| field(event, root, "reportingController"))
            .and_then(|node| {
                if let Some(component) = field_str(event, node, "component") {
                    return Some(component.to_owned());
                }
                event.as_str(node).map(str::to_owned)
            });
        let source = source_node.unwrap_or_else(|| "unknown".to_owned());
        rows.push(vec![event_type, reason, age, source, message]);
    }
    write_line(out, "Events:")?;
    write_table(out, &["Type", "Reason", "Age", "From", "Message"], &rows, 2)
}

/// Formats a timestamp as an age human duration.
pub(crate) fn format_age(timestamp: &str) -> String {
    if timestamp.is_empty() {
        return "<unknown>".to_owned();
    }
    let Ok(parsed) = kctl_kubeconfig::parse_rfc3339(timestamp) else {
        return "<unknown>".to_owned();
    };
    let seconds = SystemTime::now()
        .duration_since(parsed)
        .map_or(0, |duration| duration.as_secs());
    let mut buffer = ScratchBuf::new();
    format_duration_human(seconds, &mut buffer);
    buffer.as_str().to_owned()
}

/// Returns current wall-clock time as an RFC 3339 UTC timestamp.
pub(crate) fn now_rfc3339() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    format_unix_rfc3339(seconds)
}

fn format_unix_rfc3339(seconds: u64) -> String {
    let time = CivilTime::from_unix(i64::try_from(seconds).unwrap_or(0));
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        time.year, time.month, time.day, time.hour, time.minute, time.second
    )
}

/// A Unix time split into calendar and clock fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CivilTime {
    /// Calendar year.
    pub(crate) year: i64,
    /// Month, 1 to 12.
    pub(crate) month: i64,
    /// Day of the month, 1 to 31.
    pub(crate) day: i64,
    /// Days since Sunday, 0 to 6.
    pub(crate) weekday: i64,
    /// Hour, 0 to 23.
    pub(crate) hour: i64,
    /// Minute, 0 to 59.
    pub(crate) minute: i64,
    /// Second, 0 to 59.
    pub(crate) second: i64,
}

impl CivilTime {
    /// Splits seconds since the Unix epoch.
    pub(crate) fn from_unix(seconds: i64) -> Self {
        let days = seconds.div_euclid(86_400);
        let clock = seconds.rem_euclid(86_400);
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        Self {
            year: yoe + era * 400 + i64::from(month <= 2),
            month,
            day: doy - (153 * mp + 2) / 5 + 1,
            weekday: (days + 4).rem_euclid(7),
            hour: clock / 3600,
            minute: clock % 3600 / 60,
            second: clock % 60,
        }
    }
}

/// Converts milliseconds/seconds into a printable age if needed.
pub(crate) fn format_probe(probe: Option<NodeId>, doc: &DynDoc) -> String {
    let Some(node) = probe else {
        return "<none>".to_owned();
    };
    let mut parts = Vec::new();
    if let Some(http_get) = field(doc, node, "httpGet") {
        let scheme = field_str(doc, http_get, "scheme").unwrap_or("HTTP");
        let lower = scheme.to_ascii_lowercase();
        let lower = if lower == "https" { "https" } else { "http" };
        let host = field_str(doc, http_get, "host").unwrap_or("");
        let port = field(doc, http_get, "port")
            .map(|id| compact_value(doc, id))
            .unwrap_or_default();
        let path = field_str(doc, http_get, "path").unwrap_or("/");
        parts.push(format!("http-get {lower}://{host}:{port}{path}"));
    } else if let Some(tcp) = field(doc, node, "tcpSocket") {
        let port = field(doc, tcp, "port")
            .map(|id| compact_value(doc, id))
            .unwrap_or_default();
        parts.push(format!("tcp-socket :{port}"));
    } else if let Some(exec) = field(doc, node, "exec") {
        let command = field(doc, exec, "command")
            .map(|id| compact_value(doc, id))
            .unwrap_or_default();
        parts.push(format!("exec {command}"));
    } else if field(doc, node, "grpc").is_some() {
        parts.push("grpc".to_owned());
    } else {
        parts.push("<unknown>".to_owned());
    }
    let delay = field_i64(doc, node, "initialDelaySeconds").unwrap_or(0);
    let timeout = field_i64(doc, node, "timeoutSeconds").unwrap_or(1);
    let period = field_i64(doc, node, "periodSeconds").unwrap_or(10);
    let success = field_i64(doc, node, "successThreshold").unwrap_or(1);
    let failure = field_i64(doc, node, "failureThreshold").unwrap_or(3);
    format!(
        "{} delay={delay}s timeout={timeout}s period={period}s #success={success} #failure={failure}",
        parts.join(" ")
    )
}

/// Joins a list of labels with `fmt::Write` friendly spacing.
pub(crate) fn join_labels(labels: &[(String, String)]) -> String {
    if labels.is_empty() {
        return "<none>".to_owned();
    }
    let mut out = String::new();
    for (index, (key, value)) in labels.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        let pair = format!("{key}={value}");
        out.push_str(&pair);
    }
    out
}
