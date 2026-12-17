//! `top` and `events` observability commands.

use kctl_client::{Gvr, ListOptions, WatchEventType, WatchOptions};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_cmd_core::manifest::resolve_resource_token;
use kctl_dyndoc::{DynDoc, ScratchBuf};
use kctl_query::sort_list_indices;
use kctl_table::{format_quantity, parse_quantity};
use kctl_wire::MIME_JSON;

use crate::util::{
    array_nodes, doc_name, doc_namespace, field_str, format_age, path_str, subtree_doc,
    usage_error, write_line, write_table, write_table_with_options,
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

fn event_cells(doc: &DynDoc) -> Vec<String> {
    let timestamp = path_str(doc, &["lastTimestamp"])
        .or_else(|| path_str(doc, &["eventTime"]))
        .or_else(|| path_str(doc, &["metadata", "creationTimestamp"]))
        .unwrap_or("");
    let age = format_age(timestamp);
    let event_type = path_str(doc, &["type"]).unwrap_or("Normal").to_owned();
    let reason = path_str(doc, &["reason"]).unwrap_or("").to_owned();
    let object = match (
        path_str(doc, &["involvedObject", "kind"]),
        path_str(doc, &["involvedObject", "name"]),
    ) {
        (Some(kind), Some(name)) => format!("{kind}/{name}"),
        (_, Some(name)) => name.to_owned(),
        _ => String::new(),
    };
    let message = path_str(doc, &["message"]).unwrap_or("").to_owned();
    vec![age, event_type, reason, object, message]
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

fn event_object_allowed(doc: &DynDoc, object_filter: Option<&(String, String)>) -> bool {
    let Some((kind, name)) = object_filter else {
        return true;
    };
    path_str(doc, &["involvedObject", "kind"]) == Some(kind.as_str())
        && path_str(doc, &["involvedObject", "name"]) == Some(name.as_str())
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
    let events_resource = resolve_resource_token(ctx, "event")?;
    let mut field_selector: Option<String> = None;
    let mut object_filter: Option<(String, String)> = None;
    if let Some(filter) = args
        .for_object
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let Some((kind_token, name)) = filter.split_once('/') else {
            return Err(usage_error(
                "--for must be in the form <kind-or-resource>/<name>",
            ));
        };
        if name.is_empty() || kind_token.is_empty() {
            return Err(usage_error(
                "--for must be in the form <kind-or-resource>/<name>",
            ));
        }
        let kind = ctx
            .mapper()
            .resolve(kind_token)
            .map_or_else(|_| kind_token.to_owned(), |resource| resource.kind.clone());
        field_selector = Some(format!(
            "involvedObject.kind={kind},involvedObject.name={name}"
        ));
        object_filter = Some((kind, name.to_owned()));
    }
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
        .filter(|v| !v.is_empty())
    {
        docs = sort_docs(&docs, expr)?;
    }
    let rows: Vec<Vec<String>> = docs.iter().map(event_cells).collect();
    let headers = ["LAST SEEN", "TYPE", "REASON", "OBJECT", "MESSAGE"];
    write_table(out, &headers, &rows, 0)?;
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
    let mut stream = client
        .watch(&events_resource.gvr(), namespace.as_deref(), &watch_options)
        .await?;
    while let Some(event) = stream.next_event().await? {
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
        let cells = event_cells(&doc);
        write_line(out, &cells.join("  "))?;
        out.flush()
            .map_err(|error| usage_error(format!("failed to flush output: {error}")))?;
    }
    Ok(())
}
