//! Unified output format options and rendering across tables, JSON, YAML, queries, and templates.

use std::fs;
use std::path::PathBuf;

use kctl_dyndoc::{
    DocBuilder, DynDoc, NodeId, ParseLimits, ScratchBuf, encode_json, encode_json_kubectl,
    encode_node_json, parse_json,
};
use kctl_gotemplate::{EvalOptions, GoTemplate, TemplateErrorKind};
use kctl_query::{CustomColumns, JsonPath, QueryScratch, sort_list_indices};
use kctl_table::{TableFormatOptions, TableScratch, format_name_list, format_table};
use kctl_wire::{
    PartialObjectMetadata, Table, TableCell, TableColumnDefinition, TableObject, TableRow,
};
use kctl_yaml::encode_yaml;

use crate::error::{CmdError, CmdErrorKind, err_cold};

/// Output format requested by a command.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum OutputFormat {
    /// Human-readable table with default columns.
    #[default]
    Default,
    /// Human-readable table including extended (priority > 0) columns.
    Wide,
    /// Resource names (`resource/name`).
    Name,
    /// Canonical pretty-printed JSON.
    Json,
    /// Canonical YAML.
    Yaml,
    /// Go-style Kubernetes jsonpath template.
    JsonPath(String),
    /// Go-style Kubernetes jsonpath template with matched values emitted as a JSON array.
    JsonPathAsJson(String),
    /// Inline `HEADER:JSONPATH` custom columns specification.
    CustomColumns(String),
    /// File containing a custom columns specification.
    CustomColumnsFile(PathBuf),
    /// Inline Go `text/template` source.
    GoTemplate(String),
    /// File containing Go `text/template` source.
    GoTemplateFile(PathBuf),
}

impl OutputFormat {
    /// Parses an output format flag value (`json`, `yaml`, `jsonpath=<expr>`, ...).
    ///
    /// # Errors
    /// Returns a usage error for unsupported output formats.
    pub fn parse(raw: &str) -> Result<Self, CmdError> {
        let value = raw.trim();
        match value {
            "" | "table" | "default" => Ok(Self::Default),
            "wide" => Ok(Self::Wide),
            "name" => Ok(Self::Name),
            "json" => Ok(Self::Json),
            "yaml" | "yml" => Ok(Self::Yaml),
            other => {
                if let Some(expr) = other.strip_prefix("jsonpath=") {
                    Ok(Self::JsonPath(expr.to_owned()))
                } else if let Some(expr) = other.strip_prefix("jsonpath-as-json=") {
                    Ok(Self::JsonPathAsJson(expr.to_owned()))
                } else if other == "jsonpath-as-json" {
                    Ok(Self::JsonPathAsJson(String::new()))
                } else if let Some(spec) = other.strip_prefix("custom-columns=") {
                    Ok(Self::CustomColumns(spec.to_owned()))
                } else if let Some(path) = other.strip_prefix("custom-columns-file=") {
                    Ok(Self::CustomColumnsFile(PathBuf::from(path)))
                } else if let Some(source) = other
                    .strip_prefix("go-template=")
                    .or_else(|| other.strip_prefix("template="))
                {
                    Ok(Self::GoTemplate(source.to_owned()))
                } else if let Some(path) = other
                    .strip_prefix("go-template-file=")
                    .or_else(|| other.strip_prefix("templatefile="))
                {
                    Ok(Self::GoTemplateFile(PathBuf::from(path)))
                } else {
                    Err(err_cold(
                        CmdErrorKind::Usage,
                        format!(
                            "unsupported output format `{other}`; expected table, wide, name, json, yaml, jsonpath=, jsonpath-as-json=, custom-columns=, go-template=, or a *-file variant"
                        ),
                    ))
                }
            }
        }
    }
}

/// Rendering options shared by commands that produce structured output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutputOptions {
    /// Requested output format.
    pub format: OutputFormat,
    /// Suppress table header rows.
    pub no_headers: bool,
    /// Append a `LABELS` column to table output.
    pub show_labels: bool,
    /// Prefix names with `<kind>/` in table output.
    pub show_kind: bool,
    /// Explicit resource prefix used with `show_kind` (`deployment.apps`, `service`, ...).
    pub kind_prefix: Option<String>,
    /// Jsonpath expression used to sort items before rendering.
    pub sort_by: Option<String>,
    /// Allow missing keys to render as `<no value>` in go-template output.
    pub allow_missing_template_keys: bool,
    /// Keep `metadata.managedFields` in JSON and YAML output.
    pub show_managed_fields: bool,
}

impl Default for OutputOptions {
    fn default() -> Self {
        Self {
            format: OutputFormat::Default,
            no_headers: false,
            show_labels: false,
            show_kind: false,
            kind_prefix: None,
            sort_by: None,
            allow_missing_template_keys: true,
            show_managed_fields: false,
        }
    }
}

impl OutputOptions {
    /// Returns `true` when the requested format renders a table.
    #[must_use]
    pub fn is_table(&self) -> bool {
        matches!(self.format, OutputFormat::Default | OutputFormat::Wide)
    }
}

/// Renders documents using a unified output pipeline.
///
/// `docs` contains one document per result item. A single document renders as itself for
/// JSON/YAML, while multiple documents render as a `List`. Use [`render_output_list`] when the
/// caller explicitly knows whether the request was a collection list.
///
/// # Errors
/// Returns a command error for unsupported formats, query/template failures, or I/O failures.
#[allow(clippy::too_many_arguments)]
pub fn render_output(
    docs: &[DynDoc],
    table: Option<&Table>,
    resource: &str,
    all_namespaces: bool,
    options: &OutputOptions,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let as_list = docs.len() != 1;
    render_output_list(docs, table, resource, all_namespaces, as_list, options, out)
}

/// Renders a single document with an explicit format using default output options.
///
/// # Errors
/// Returns a command error for unsupported formats, query/template failures, or I/O failures.
pub(crate) fn render_doc_output(
    doc: &DynDoc,
    resource: &str,
    format: OutputFormat,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let options = OutputOptions {
        format,
        ..OutputOptions::default()
    };
    render_output(
        std::slice::from_ref(doc),
        None,
        resource,
        false,
        &options,
        out,
    )
}

/// Renders documents with an explicit collection-list flag.
///
/// # Errors
/// Returns a command error for unsupported formats, query/template failures, or I/O failures.
#[allow(clippy::too_many_arguments)]
pub fn render_output_list(
    docs: &[DynDoc],
    table: Option<&Table>,
    resource: &str,
    all_namespaces: bool,
    as_list: bool,
    options: &OutputOptions,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    match &options.format {
        OutputFormat::Default | OutputFormat::Wide => {
            render_table_output(docs, table, all_namespaces, options, out)
        }
        OutputFormat::Name => render_name_output(docs, resource, out),
        OutputFormat::Json => {
            let combined = combined_for(docs, as_list || options.sort_by.is_some(), options)?;
            let mut buffer = ScratchBuf::new();
            encode_json_kubectl(&combined, &mut buffer)?;
            buffer.push_byte(b'\n');
            write_all(out, buffer.as_slice())
        }
        OutputFormat::Yaml => {
            let combined = combined_for(docs, as_list || options.sort_by.is_some(), options)?;
            let mut buffer = ScratchBuf::new();
            encode_yaml(&combined, &mut buffer)?;
            if !buffer.as_slice().ends_with(b"\n") {
                buffer.push_byte(b'\n');
            }
            write_all(out, buffer.as_slice())
        }
        OutputFormat::JsonPath(expr) => {
            let combined = combined_for(docs, as_list || options.sort_by.is_some(), options)?;
            let compiled = compile_jsonpath(expr)?;
            let mut scratch = QueryScratch::new();
            let mut buffer = ScratchBuf::new();
            compiled.eval(&combined, &mut scratch, &mut buffer)?;
            if !options.allow_missing_template_keys && buffer.as_slice().is_empty() {
                let key = jsonpath_last_key(expr).unwrap_or(expr.as_str());
                return Err(err_cold(CmdErrorKind::Plain, format!("{key} is not found")));
            }
            write_all(out, buffer.as_slice())
        }
        OutputFormat::JsonPathAsJson(expr) => {
            let combined = combined_for(docs, as_list || options.sort_by.is_some(), options)?;
            let compiled = compile_jsonpath(expr)?;
            let mut nodes = Vec::new();
            compiled.eval_nodes(&combined, combined.root(), &mut nodes)?;
            let mut buffer = ScratchBuf::new();
            if nodes.is_empty() {
                buffer.push_str("[]\n");
            } else {
                buffer.push_str("[\n");
                let last = nodes.len().saturating_sub(1);
                for (index, &node) in nodes.iter().enumerate() {
                    buffer.push_str("  ");
                    encode_node_json(&combined, node, &mut buffer)?;
                    if index == last {
                        buffer.push_byte(b'\n');
                    } else {
                        buffer.push_str(",\n");
                    }
                }
                buffer.push_str("]\n");
            }
            write_all(out, buffer.as_slice())
        }
        OutputFormat::CustomColumns(spec) => {
            let compiled = CustomColumns::parse(spec)?;
            render_custom_columns(docs, as_list, options, &compiled, out)
        }
        OutputFormat::CustomColumnsFile(path) => {
            let content = fs::read_to_string(path).map_err(|error| {
                err_cold(
                    CmdErrorKind::Io,
                    format!(
                        "failed to read custom-columns file {}: {error}",
                        path.display()
                    ),
                )
            })?;
            let compiled = CustomColumns::parse_file(&content)?;
            render_custom_columns(docs, as_list, options, &compiled, out)
        }
        OutputFormat::GoTemplate(source) => {
            let compiled = GoTemplate::parse(source)?;
            render_go_template(docs, as_list, options, &compiled, out)
        }
        OutputFormat::GoTemplateFile(path) => {
            let content = fs::read_to_string(path).map_err(|error| {
                err_cold(
                    CmdErrorKind::Io,
                    format!(
                        "failed to read go-template file {}: {error}",
                        path.display()
                    ),
                )
            })?;
            let compiled = GoTemplate::parse(&content)?;
            render_go_template(docs, as_list, options, &compiled, out)
        }
    }
}

fn render_custom_columns(
    docs: &[DynDoc],
    as_list: bool,
    options: &OutputOptions,
    compiled: &CustomColumns,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let combined = combined_for(docs, as_list || options.sort_by.is_some(), options)?;
    let mut scratch = QueryScratch::new();
    let mut buffer = ScratchBuf::new();
    compiled.format(&combined, &mut scratch, &mut buffer, options.no_headers)?;
    write_all(out, buffer.as_slice())
}

/// Compiles a jsonpath expression, accepting `\.` escapes inside quoted map keys.
///
/// # Errors
/// Returns a command error when the expression is malformed.
pub(crate) fn compile_jsonpath(expr: &str) -> Result<JsonPath, CmdError> {
    match JsonPath::compile(expr) {
        Ok(compiled) => Ok(compiled),
        Err(first_error) => {
            if expr.contains("\\.") {
                let normalized = expr.replace("\\.", ".");
                if let Ok(compiled) = JsonPath::compile(&normalized) {
                    return Ok(compiled);
                }
            }
            Err(first_error.into())
        }
    }
}

fn jsonpath_last_key(expr: &str) -> Option<&str> {
    let trimmed = expr.trim();
    let trimmed = trimmed.strip_prefix('{').unwrap_or(trimmed);
    let trimmed = trimmed.strip_suffix('}').unwrap_or(trimmed);
    let last = trimmed.rsplit('.').next()?;
    let last = last.split('[').next().unwrap_or(last);
    let key = last.trim_matches(|ch: char| matches!(ch, '\'' | '"' | ' '));
    (!key.is_empty()).then_some(key)
}

fn render_go_template(
    docs: &[DynDoc],
    as_list: bool,
    options: &OutputOptions,
    compiled: &GoTemplate,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let combined = combined_for(docs, as_list || options.sort_by.is_some(), options)?;
    let eval_options = EvalOptions {
        allow_missing_keys: options.allow_missing_template_keys,
        ..EvalOptions::default()
    };
    let mut buffer = ScratchBuf::new();
    if let Err(error) = compiled.render(&combined, eval_options, &mut buffer) {
        if error.kind() == TemplateErrorKind::MissingKey {
            let detail = error.detail();
            let key = detail
                .strip_prefix("missing key `")
                .and_then(|rest| rest.strip_suffix('`'))
                .unwrap_or(detail);
            let message = format!("map has no entry for key \"{key}\"");
            let debug = format!("Error executing template: {message}\n");
            drop(out.write_all(debug.as_bytes()));
            return Err(err_cold(CmdErrorKind::Plain, message));
        }
        return Err(error.into());
    }
    write_all(out, buffer.as_slice())
}

fn render_name_output(
    docs: &[DynDoc],
    resource: &str,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let mut buffer = ScratchBuf::new();
    format_name_list(docs, resource, &mut buffer);
    write_all(out, buffer.as_slice())
}

fn render_table_output(
    docs: &[DynDoc],
    table: Option<&Table>,
    all_namespaces: bool,
    options: &OutputOptions,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let base_table = match table {
        Some(value) => value.clone(),
        None => synthesize_table(docs)?,
    };
    let sorted_table = sort_table_if_needed(&base_table, options.sort_by.as_deref())?;
    let table_options = TableFormatOptions {
        wide: matches!(options.format, OutputFormat::Wide),
        no_headers: options.no_headers,
        show_labels: options.show_labels,
        show_kind: options.show_kind,
        all_namespaces,
        kind_prefix: options.kind_prefix.as_deref(),
    };
    let mut scratch = TableScratch::new();
    let mut buffer = ScratchBuf::new();
    format_table(&sorted_table, table_options, &mut scratch, &mut buffer)?;
    write_all(out, buffer.as_slice())
}

fn combined_for(
    docs: &[DynDoc],
    as_list: bool,
    options: &OutputOptions,
) -> Result<DynDoc, CmdError> {
    // Like upstream, only JSON and YAML hide the field: queries and templates still see it.
    let omit_managed_fields = !options.show_managed_fields
        && matches!(options.format, OutputFormat::Json | OutputFormat::Yaml);
    let combined = build_combined_doc(docs, as_list, omit_managed_fields)?;
    if let Some(expr) = options.sort_by.as_deref() {
        sort_combined_doc(&combined, expr)
    } else {
        Ok(combined)
    }
}

fn build_combined_doc(
    docs: &[DynDoc],
    as_list: bool,
    omit_managed_fields: bool,
) -> Result<DynDoc, CmdError> {
    if !as_list && docs.len() == 1 {
        let Some(doc) = docs.first() else {
            return empty_list_doc();
        };
        let mut out = DynDoc::new_null();
        let mut builder = out.builder();
        let id = copy_object(&mut builder, doc, doc.root(), omit_managed_fields)?;
        builder.set_root(id);
        return Ok(out);
    }
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let mut items = Vec::with_capacity(docs.len());
        for doc in docs {
            items.push(copy_object(
                &mut builder,
                doc,
                doc.root(),
                omit_managed_fields,
            )?);
        }
        let items_array = builder.push_array(&items);
        let api = builder.push_str("v1");
        let kind = builder.push_str("List");
        let metadata = push_list_metadata(&mut builder)?;
        let root = builder.push_object(&[
            ("apiVersion", api),
            ("items", items_array),
            ("kind", kind),
            ("metadata", metadata),
        ])?;
        builder.set_root(root);
    }
    Ok(out)
}

/// The metadata upstream puts on every list it assembles.
fn push_list_metadata(builder: &mut DocBuilder<'_>) -> Result<NodeId, CmdError> {
    let version = builder.push_str("");
    Ok(builder.push_object(&[("resourceVersion", version)])?)
}

/// Copies an API object, leaving out `metadata.managedFields` when asked to.
fn copy_object(
    builder: &mut DocBuilder<'_>,
    doc: &DynDoc,
    object: NodeId,
    omit_managed_fields: bool,
) -> Result<NodeId, CmdError> {
    let Some(entries) = doc.object(object).filter(|_| omit_managed_fields) else {
        return Ok(builder.copy_subtree(doc, object));
    };
    let mut pairs = Vec::with_capacity(entries.len());
    for entry in entries {
        let key = doc.entry_key(entry);
        let value = match (key, doc.object(entry.val), doc.array(entry.val)) {
            ("metadata", Some(fields), _) => {
                let mut kept = Vec::with_capacity(fields.len());
                for field in fields {
                    let name = doc.entry_key(field);
                    if name != "managedFields" {
                        kept.push((name, builder.copy_subtree(doc, field.val)));
                    }
                }
                builder.push_object(&kept)?
            }
            // The object is itself a list.
            ("items", _, Some(items)) => {
                let mut copied = Vec::with_capacity(items.len());
                for &item in items {
                    copied.push(copy_object(builder, doc, item, true)?);
                }
                builder.push_array(&copied)
            }
            _ => builder.copy_subtree(doc, entry.val),
        };
        pairs.push((key, value));
    }
    Ok(builder.push_object(&pairs)?)
}

fn empty_list_doc() -> Result<DynDoc, CmdError> {
    build_combined_doc(&[], true, false)
}

fn sort_combined_doc(doc: &DynDoc, expr: &str) -> Result<DynDoc, CmdError> {
    let root = doc.root();
    let order = sort_list_indices(doc, root, expr)?;
    let source_items: Vec<NodeId> = if let Some(items_id) = doc.get_field(root, "items") {
        doc.array(items_id).map(<[_]>::to_vec).unwrap_or_default()
    } else {
        doc.array(root).map(<[_]>::to_vec).unwrap_or_default()
    };
    let api = doc
        .get_field(root, "apiVersion")
        .and_then(|id| doc.as_str(id))
        .unwrap_or("v1")
        .to_owned();
    let kind = doc
        .get_field(root, "kind")
        .and_then(|id| doc.as_str(id))
        .unwrap_or("List")
        .to_owned();
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let mut new_items = Vec::with_capacity(order.len());
        for index in order {
            if let Some(&node) = source_items.get(index) {
                new_items.push(builder.copy_subtree(doc, node));
            }
        }
        let items_array = builder.push_array(&new_items);
        let api_id = builder.push_str(&api);
        let kind_id = builder.push_str(&kind);
        let metadata = push_list_metadata(&mut builder)?;
        let root_id = builder.push_object(&[
            ("apiVersion", api_id),
            ("items", items_array),
            ("kind", kind_id),
            ("metadata", metadata),
        ])?;
        builder.set_root(root_id);
    }
    Ok(out)
}

fn sort_table_if_needed(table: &Table, sort_by: Option<&str>) -> Result<Table, CmdError> {
    let Some(expr) = sort_by else {
        return Ok(table.clone());
    };
    let mut list_doc = DynDoc::new_null();
    {
        let mut builder = list_doc.builder();
        let mut items = Vec::with_capacity(table.rows.len());
        for row in &table.rows {
            let item_id = match &row.object {
                Some(object) => match parse_json(object.raw.as_bytes(), ParseLimits::default()) {
                    Ok(doc) => builder.copy_subtree(&doc, doc.root()),
                    Err(_) => builder.push_null(),
                },
                None => builder.push_null(),
            };
            items.push(item_id);
        }
        let items_array = builder.push_array(&items);
        let api = builder.push_str("v1");
        let kind = builder.push_str("List");
        let root =
            builder.push_object(&[("apiVersion", api), ("items", items_array), ("kind", kind)])?;
        builder.set_root(root);
    }
    let order = sort_list_indices(&list_doc, list_doc.root(), expr)?;
    let mut sorted = table.clone();
    sorted.rows = order
        .into_iter()
        .filter_map(|index| table.rows.get(index).cloned())
        .collect();
    Ok(sorted)
}

fn synthesize_table(docs: &[DynDoc]) -> Result<Table, CmdError> {
    let mut rows = Vec::with_capacity(docs.len());
    for doc in docs {
        let root = doc.root();
        let name = doc
            .get_field(root, "metadata")
            .and_then(|metadata| doc.get_field(metadata, "name"))
            .and_then(|id| doc.as_str(id))
            .unwrap_or("")
            .to_owned();
        let mut buffer = ScratchBuf::new();
        encode_json(doc, &mut buffer)?;
        let raw = buffer.as_str().to_owned();
        let object = PartialObjectMetadata::from_doc(doc, root)
            .ok()
            .map(|metadata| TableObject { raw, metadata });
        rows.push(TableRow {
            cells: vec![TableCell::Str(name)],
            object,
        });
    }
    Ok(Table {
        api_version: "meta.k8s.io/v1".to_owned(),
        kind: "Table".to_owned(),
        resource_version: String::new(),
        continue_token: None,
        column_definitions: vec![TableColumnDefinition {
            name: "Name".to_owned(),
            type_: "string".to_owned(),
            format: "name".to_owned(),
            description: "Name of the resource".to_owned(),
            priority: 0,
        }],
        rows,
    })
}

fn write_all(out: &mut impl std::io::Write, bytes: &[u8]) -> Result<(), CmdError> {
    out.write_all(bytes)
        .map_err(|error| err_cold(CmdErrorKind::Io, format!("failed to write output: {error}")))
}
