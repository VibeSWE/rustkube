//! `top` and `events` observability commands.

use kctl_client::{ClientErrorKind, Gvr, ListOptions, WatchEventType, WatchOptions};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_cmd_core::output::{OutputFormat, OutputOptions, render_output_list};
use kctl_dyndoc::{DynDoc, ScratchBuf};
use kctl_query::sort_list_indices;
use kctl_table::{format_quantity, parse_quantity};
use kctl_wire::MIME_JSON;

use crate::util::{
    array_nodes, doc_name, doc_namespace, field_str, format_age, path_str, subtree_doc,
    usage_error, write_line, write_table_with_options,
};

/// Target of the `top` command.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum TopTarget {
    /// Node resource usage (`top nodes`).
    #[default]
    Nodes,
    /// Pod resource usage (`top pods`).
    Pods,
}

/// Arguments for `top`.
#[derive(Clone, Debug, Default)]
pub struct TopArgs {
    /// Node or pod metric target.
    pub target: TopTarget,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// List pods across all namespaces.
    pub all_namespaces: bool,
    /// Emit per-container pod rows.
    pub containers: bool,
    /// Sort key (`cpu` or `memory`).
    pub sort_by: Option<String>,
    /// Append a final total CPU/memory summary row.
    pub sum: bool,
    /// Suppress the header row.
    pub no_headers: bool,
}

/// Arguments for `events`.
#[derive(Clone, Debug, Default)]
pub struct EventsArgs {
    /// Optional `<kind-or-resource>/<name>` object filter.
    pub for_object: Option<String>,
    /// Event types to include (`Normal`, `Warning`).
    pub types: Vec<String>,
    /// Jsonpath sort expression.
    pub sort_by: Option<String>,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// List events across all namespaces.
    pub all_namespaces: bool,
    /// Stream events after printing the initial list.
    pub watch: bool,
    /// Suppress the default table header row (`--no-headers`).
    pub no_headers: bool,
    /// Optional output format (`json`, `yaml`, ...); defaults to the events table.
    pub output: Option<String>,
}

fn parse_number(raw: &str) -> Option<f64> {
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

fn quantity_number(raw: &str) -> Option<f64> {
    let quantity = parse_quantity(raw.trim()).ok()?;
    let mut buffer = ScratchBuf::new();
    format_quantity(quantity, &mut buffer);
    parse_number(buffer.as_str())
}

fn format_cpu(raw: &str) -> String {
    let millis = parse_number(raw).map(|value| value * 1000.0);
    match millis {
        Some(value) => {
            let rounded = value.round() as i64;
            let candidate = format!("{rounded}m");
            match parse_quantity(&candidate) {
                Ok(quantity) => {
                    let mut buffer = ScratchBuf::new();
                    format_quantity(quantity, &mut buffer);
                    buffer.as_str().to_owned()
                }
                Err(_) => raw.to_owned(),
            }
        }
        None => raw.to_owned(),
    }
}

fn format_memory(raw: &str) -> String {
    let bytes = parse_number(raw);
    match bytes {
        Some(value) => {
            let mebibytes = (value / (1024.0 * 1024.0)).round() as i64;
            let candidate = format!("{mebibytes}Mi");
            match parse_quantity(&candidate) {
                Ok(quantity) => {
                    let mut buffer = ScratchBuf::new();
                    format_quantity(quantity, &mut buffer);
                    buffer.as_str().to_owned()
                }
                Err(_) => raw.to_owned(),
            }
        }
        None => raw.to_owned(),
    }
}

fn usage_pair(doc: &DynDoc, id: kctl_dyndoc::NodeId) -> (String, String, f64, f64) {
    let cpu_raw = field_str(doc, id, "cpu").unwrap_or("0").to_owned();
    let mem_raw = field_str(doc, id, "memory").unwrap_or("0").to_owned();
    let cpu_num = quantity_number(&cpu_raw)
        .or_else(|| parse_number(&cpu_raw))
        .unwrap_or(0.0);
    let mem_num = quantity_number(&mem_raw)
        .or_else(|| parse_number(&mem_raw))
        .unwrap_or(0.0);
    (
        format_cpu(&cpu_raw),
        format_memory(&mem_raw),
        cpu_num,
        mem_num,
    )
}

struct MetricRow {
    cells: Vec<String>,
    cpu: f64,
    memory: f64,
}

fn sort_key(args: &TopArgs) -> Result<Option<&'static str>, CmdError> {
    match args.sort_by.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(value) if value.eq_ignore_ascii_case("cpu") => Ok(Some("cpu")),
        Some(value)
            if value.eq_ignore_ascii_case("memory") || value.eq_ignore_ascii_case("mem") =>
        {
            Ok(Some("memory"))
        }
        Some(other) => Err(usage_error(format!(
            "invalid top sort-by `{other}`; expected cpu or memory"
        ))),
    }
}

/// Executes `top nodes` or `top pods` against `metrics.k8s.io/v1beta1`.
///
/// # Errors
/// Returns a command error for argument, API, decode, or output failures.
pub async fn run_top(
    ctx: &CommandContext,
    args: &TopArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let sort = sort_key(args)?;
    match args.target {
        TopTarget::Nodes => {
            let gvr = Gvr::new("metrics.k8s.io", "v1beta1", "nodes");
            let options = ListOptions {
                accept: Some(MIME_JSON.to_owned()),
                ..ListOptions::default()
            };
            let docs = client.list_all_pages(&gvr, None, &options).await?;
            let mut rows: Vec<MetricRow> = Vec::with_capacity(docs.len());
            for doc in &docs {
                let name = doc_name(doc).unwrap_or("").to_owned();
                let (cpu_text, memory_text, cpu, memory) = match doc.get_field(doc.root(), "usage")
                {
                    Some(usage) => usage_pair(doc, usage),
                    None => ("0".to_owned(), "0".to_owned(), 0.0, 0.0),
                };
                rows.push(MetricRow {
                    cells: vec![name, cpu_text, memory_text],
                    cpu,
                    memory,
                });
            }
            sort_rows(&mut rows, sort);
            render_metrics(out, &["NAME", "CPU(cores)", "MEMORY(bytes)"], rows, args)
        }
        TopTarget::Pods => {
            let gvr = Gvr::new("metrics.k8s.io", "v1beta1", "pods");
            let namespace = if args.all_namespaces {
                None
            } else {
                Some(ctx.effective_namespace(args.namespace.as_deref()))
            };
            let options = ListOptions {
                accept: Some(MIME_JSON.to_owned()),
                ..ListOptions::default()
            };
            let docs = client
                .list_all_pages(&gvr, namespace.as_deref(), &options)
                .await?;
            let mut rows: Vec<MetricRow> = Vec::new();
            for doc in &docs {
                let name = doc_name(doc).unwrap_or("").to_owned();
                let ns = doc_namespace(doc).unwrap_or("default").to_owned();
                let Some(containers) = doc.get_field(doc.root(), "containers") else {
                    continue;
                };
                if args.containers {
                    for container in array_nodes(doc, containers) {
                        let cname = field_str(doc, container, "name").unwrap_or("").to_owned();
                        let (cpu_text, memory_text, cpu, memory) =
                            match doc.get_field(container, "usage") {
                                Some(usage) => usage_pair(doc, usage),
                                None => ("0".to_owned(), "0".to_owned(), 0.0, 0.0),
                            };
                        rows.push(MetricRow {
                            cells: vec![ns.clone(), name.clone(), cname, cpu_text, memory_text],
                            cpu,
                            memory,
                        });
                    }
                } else {
                    let mut total_cpu = 0.0;
                    let mut total_memory = 0.0;
                    for container in array_nodes(doc, containers) {
                        if let Some(usage) = doc.get_field(container, "usage") {
                            let (_, _, cpu, memory) = usage_pair(doc, usage);
                            total_cpu += cpu;
                            total_memory += memory;
                        }
                    }
                    let cpu_text = format_cpu(&format!("{}m", (total_cpu * 1000.0).round() as i64));
                    let mem_text = format_memory(&format!("{total_memory}"));
                    rows.push(MetricRow {
                        cells: vec![ns, name, cpu_text, mem_text],
                        cpu: total_cpu,
                        memory: total_memory,
                    });
                }
            }
            sort_rows(&mut rows, sort);
            if args.containers {
                render_metrics(
                    out,
                    &[
                        "NAMESPACE",
                        "POD",
                        "CONTAINER",
                        "CPU(cores)",
                        "MEMORY(bytes)",
                    ],
                    rows,
                    args,
                )
            } else {
                render_metrics(
                    out,
                    &["NAMESPACE", "NAME", "CPU(cores)", "MEMORY(bytes)"],
                    rows,
                    args,
                )
            }
        }
    }
}

fn render_metrics(
    out: &mut impl std::io::Write,
    headers: &[&str],
    rows: Vec<MetricRow>,
    args: &TopArgs,
) -> Result<(), CmdError> {
    let total_cpu: f64 = rows.iter().map(|row| row.cpu).sum();
    let total_memory: f64 = rows.iter().map(|row| row.memory).sum();
    let mut cell_rows: Vec<Vec<String>> = rows.into_iter().map(|row| row.cells).collect();
    if args.sum {
        cell_rows.push(vec!["________".to_owned(), "________".to_owned()]);
        cell_rows.push(vec![
            format!("{}m", (total_cpu * 1000.0).round() as i64),
            format!("{}Mi", (total_memory / (1024.0 * 1024.0)).round() as i64),
        ]);
    }
    write_table_with_options(out, headers, &cell_rows, 0, !args.no_headers)
}

fn sort_rows(rows: &mut [MetricRow], key: Option<&str>) {
    match key {
        Some("cpu") => rows.sort_by(|left, right| right.cpu.total_cmp(&left.cpu)),
        Some("memory") => rows.sort_by(|left, right| right.memory.total_cmp(&left.memory)),
        _ => {}
    }
}

fn sort_docs(docs: &[DynDoc], expr: &str) -> Result<Vec<DynDoc>, CmdError> {
    let mut list = DynDoc::new_null();
    let root = {
        let mut builder = list.builder();
        let mut items = Vec::with_capacity(docs.len());
        for doc in docs {
            items.push(builder.copy_subtree(doc, doc.root()));
        }
        let items_array = builder.push_array(&items);
        let api = builder.push_str("v1");
        let kind = builder.push_str("List");
        let root =
            builder.push_object(&[("apiVersion", api), ("items", items_array), ("kind", kind)])?;
        builder.set_root(root);
        root
    };
    let order = sort_list_indices(&list, root, expr)?;
    let item_ids = list
        .get_field(root, "items")
        .map(|items| array_nodes(&list, items))
        .unwrap_or_default();
    let mut sorted = Vec::with_capacity(order.len());
    for index in order {
        let Some(item) = item_ids.get(index).copied() else {
            continue;
        };
        let mut out = DynDoc::new_null();
        {
            let mut builder = out.builder();
            let copied = builder.copy_subtree(&list, item);
            builder.set_root(copied);
        }
        sorted.push(out);
    }
    Ok(sorted)
}

fn escape_event_cell(raw: &str) -> String {
    let trimmed = raw.trim();
    let first_line = trimmed.split(['\x0c', '\n', '\r']).next().unwrap_or("");
    if first_line.len() < trimmed.len() {
        format!("{first_line}...")
    } else {
        trimmed.to_owned()
    }
}

fn event_cells(doc: &DynDoc, all_namespaces: bool) -> Vec<String> {
    let timestamp = path_str(doc, &["lastTimestamp"])
        .or_else(|| path_str(doc, &["eventTime"]))
        .or_else(|| path_str(doc, &["metadata", "creationTimestamp"]))
        .unwrap_or("");
    let age = format_age(timestamp);
    let event_type = escape_event_cell(path_str(doc, &["type"]).unwrap_or("Normal"));
    let reason = escape_event_cell(path_str(doc, &["reason"]).unwrap_or(""));
    let object = match (
        path_str(doc, &["involvedObject", "kind"]),
        path_str(doc, &["involvedObject", "name"]),
    ) {
        (Some(kind), Some(name)) => {
            format!("{}/{}", escape_event_cell(kind), escape_event_cell(name))
        }
        (_, Some(name)) => escape_event_cell(name),
        _ => String::new(),
    };
    let message = escape_event_cell(path_str(doc, &["message"]).unwrap_or(""));
    let mut cells = Vec::with_capacity(if all_namespaces { 6 } else { 5 });
    if all_namespaces {
        let namespace = path_str(doc, &["metadata", "namespace"]).unwrap_or("");
        cells.push(escape_event_cell(namespace));
    }
    cells.extend([age, event_type, reason, object, message]);
    cells
}

fn event_type_allowed(doc: &DynDoc, allowed_types: &[String]) -> bool {
    if allowed_types.is_empty() {
        return true;
    }
    let event_type = path_str(doc, &["type"])
        .unwrap_or("Normal")
        .to_ascii_lowercase();
    allowed_types.contains(&event_type)
}

struct EventObjectFilter {
    kind: String,
    name: String,
    api_version: Option<String>,
}

fn event_object_allowed(doc: &DynDoc, object_filter: Option<&EventObjectFilter>) -> bool {
    let Some(filter) = object_filter else {
        return true;
    };
    let kind_ok = path_str(doc, &["involvedObject", "kind"])
        .is_some_and(|kind| kind.eq_ignore_ascii_case(&filter.kind));
    let name_ok = path_str(doc, &["involvedObject", "name"]) == Some(filter.name.as_str());
    let version_ok = match (
        filter.api_version.as_deref(),
        path_str(doc, &["involvedObject", "apiVersion"]),
    ) {
        (Some(expected), Some(actual)) => expected == actual,
        _ => true,
    };
    kind_ok && name_ok && version_ok
}

fn is_version_like(segment: &str) -> bool {
    let mut chars = segment.chars();
    matches!(chars.next(), Some('v')) && matches!(chars.next(), Some(byte) if byte.is_ascii_digit())
}

fn fallback_kind_identity(token: &str) -> (String, Option<String>) {
    let mut segments = token.split('.');
    let kind = segments.next().unwrap_or(token).to_owned();
    let rest: Vec<&str> = segments.collect();
    let (version, group) = match rest.as_slice() {
        [] => (None, None),
        [first, tail @ ..] if is_version_like(first) => {
            let group = tail.join(".");
            (
                Some((*first).to_owned()),
                if group.is_empty() { None } else { Some(group) },
            )
        }
        _ => (None, Some(rest.join("."))),
    };
    let api_version = version.map(|version| match group {
        Some(group) if !group.is_empty() => format!("{group}/{version}"),
        _ => version,
    });
    (kind, api_version)
}

async fn resolve_event_filter(
    ctx: &CommandContext,
    raw: &str,
) -> Result<(Option<String>, EventObjectFilter), CmdError> {
    let mut segments = raw.split('/');
    let Some(kind_token) = segments.next() else {
        return Err(usage_error(
            "--for must be in the form <kind-or-resource>/<name>",
        ));
    };
    let Some(name) = segments.next() else {
        return Err(usage_error(
            "--for must be in the form <kind-or-resource>/<name>",
        ));
    };
    if segments.next().is_some() {
        return Err(usage_error(
            "arguments in resource/name form may not have more than one slash",
        ));
    }
    if kind_token.is_empty() || name.is_empty() {
        return Err(usage_error(
            "--for must be in the form <kind-or-resource>/<name>",
        ));
    }
    let (kind, api_version) = match ctx.resolve_resource(kind_token).await {
        Ok(resource) => {
            let api_version = resource.api_version();
            (resource.kind, Some(api_version))
        }
        Err(_) => fallback_kind_identity(kind_token),
    };
    let field_selector = Some(format!(
        "involvedObject.kind={kind},involvedObject.name={name}"
    ));
    Ok((
        field_selector,
        EventObjectFilter {
            kind,
            name: name.to_owned(),
            api_version,
        },
    ))
}

fn render_events_output(
    docs: &[DynDoc],
    args: &EventsArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    if let Some(raw) = args
        .output
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let format = OutputFormat::parse(raw)?;
        if !matches!(&format, OutputFormat::Default | OutputFormat::Wide) {
            let options = OutputOptions {
                format,
                no_headers: args.no_headers,
                ..OutputOptions::default()
            };
            return render_output_list(
                docs,
                None,
                "events",
                args.all_namespaces,
                true,
                &options,
                out,
            );
        }
    }
    let rows: Vec<Vec<String>> = docs
        .iter()
        .map(|doc| event_cells(doc, args.all_namespaces))
        .collect();
    let headers: &[&str] = if args.all_namespaces {
        &[
            "NAMESPACE",
            "LAST SEEN",
            "TYPE",
            "REASON",
            "OBJECT",
            "MESSAGE",
        ]
    } else {
        &["LAST SEEN", "TYPE", "REASON", "OBJECT", "MESSAGE"]
    };
    write_table_with_options(out, headers, &rows, 0, !args.no_headers)
}

/// Executes `events` with optional object, type, sort, and watch filters.
///
/// # Errors
/// Returns a command error for argument, API, query, decode, or output failures.
#[allow(clippy::too_many_lines)]
pub async fn run_events(
    ctx: &CommandContext,
    args: &EventsArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let events_resource = ctx.resolve_resource("event").await?;
    let (field_selector, object_filter) = match args
        .for_object
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(filter) => {
            let (selector, parsed) = resolve_event_filter(ctx, filter).await?;
            (selector, Some(parsed))
        }
        None => (None, None),
    };
    let namespace = if args.all_namespaces {
        None
    } else {
        Some(ctx.effective_namespace(args.namespace.as_deref()))
    };
    let options = ListOptions {
        field_selector: field_selector.clone(),
        accept: Some(MIME_JSON.to_owned()),
        ..ListOptions::default()
    };
    let (mut docs, initial_resource_version) = if args.watch {
        let response = client
            .list(&events_resource.gvr(), namespace.as_deref(), &options)
            .await?;
        let list_doc = response.json_doc()?;
        let resource_version =
            path_str(&list_doc, &["metadata", "resourceVersion"]).map(str::to_owned);
        let mut items = Vec::new();
        if let Some(array_id) = list_doc.get_field(list_doc.root(), "items") {
            for item in array_nodes(&list_doc, array_id) {
                items.push(subtree_doc(&list_doc, item)?);
            }
        }
        (items, resource_version)
    } else {
        let items = client
            .list_all_pages(&events_resource.gvr(), namespace.as_deref(), &options)
            .await?;
        (items, None)
    };
    let mut allowed_types: Vec<String> = Vec::new();
    for raw in &args.types {
        for part in raw.split(',') {
            let value = part.trim();
            if !value.is_empty() {
                allowed_types.push(value.to_ascii_lowercase());
            }
        }
    }
    docs.retain(|doc| {
        event_type_allowed(doc, &allowed_types) && event_object_allowed(doc, object_filter.as_ref())
    });
    if let Some(expr) = args
        .sort_by
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        docs = sort_docs(&docs, expr)?;
    }
    render_events_output(&docs, args, out)?;
    if !args.watch {
        return Ok(());
    }
    out.flush()
        .map_err(|error| usage_error(format!("failed to flush output: {error}")))?;
    let watch_options = WatchOptions {
        resource_version: initial_resource_version,
        field_selector,
        allow_watch_bookmarks: true,
        accept: Some(MIME_JSON.to_owned()),
        ..WatchOptions::default()
    };
    let deadline = ctx
        .request_timeout_secs()
        .filter(|seconds| *seconds > 0)
        .map(|seconds| tokio::time::Instant::now() + std::time::Duration::from_secs(seconds));
    let mut stream = match client
        .watch(&events_resource.gvr(), namespace.as_deref(), &watch_options)
        .await
    {
        Ok(stream) => stream,
        Err(error) if error.kind() == ClientErrorKind::Timeout => return Ok(()),
        Err(error) => return Err(CmdError::from(error)),
    };
    loop {
        let next = match deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline, stream.next_event()).await {
                Ok(Ok(next)) => next,
                Ok(Err(error)) if error.kind() == ClientErrorKind::Timeout => return Ok(()),
                Ok(Err(error)) => return Err(CmdError::from(error)),
                Err(_elapsed) => return Ok(()),
            },
            None => match stream.next_event().await {
                Ok(next) => next,
                Err(error) if error.kind() == ClientErrorKind::Timeout => return Ok(()),
                Err(error) => return Err(CmdError::from(error)),
            },
        };
        let Some(event) = next else {
            break;
        };
        if event.event_type == WatchEventType::Bookmark {
            continue;
        }
        if event.event_type == WatchEventType::Error {
            let status = event.status()?;
            let message = if status.message.is_empty() {
                "watch stream reported an error event".to_owned()
            } else {
                status.message
            };
            return Err(usage_error(message));
        }
        let doc = event.json_doc()?;
        if !event_type_allowed(&doc, &allowed_types)
            || !event_object_allowed(&doc, object_filter.as_ref())
        {
            continue;
        }
        let cells = event_cells(&doc, args.all_namespaces);
        write_line(out, &cells.join("  "))?;
        out.flush()
            .map_err(|error| usage_error(format!("failed to flush output: {error}")))?;
    }
    Ok(())
}
