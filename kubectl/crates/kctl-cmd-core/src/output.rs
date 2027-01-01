//! Unified output format options and rendering across tables, JSON, YAML, queries, and templates.

use std::borrow::Cow;
use std::fs;
use std::ops::Deref;
use std::path::{Path, PathBuf};

use kctl_dyndoc::{
    DynDoc, ParseLimits, ParseScratch, ScratchBuf, encode_json, encode_json_kubectl, parse_json_into,
};
use kctl_gotemplate::{EvalOptions, GoTemplate, TemplateErrorKind};
use kctl_query::{CustomColumns, JsonPath, QueryScratch, sort_list_indices};
use kctl_table::{TableFormatOptions, TableScratch, format_name_list, format_table};
use kctl_wire::{
    PartialObjectMetadata, Table, TableCell, TableColumnDefinition, TableObject, TableRow,
    WatchEventType,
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
    /// File containing a Go-style Kubernetes jsonpath template.
    JsonPathFile(PathBuf),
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
                if matches!(
                    other,
                    "jsonpath"
                        | "jsonpath-file"
                        | "jsonpath-as-json"
                        | "go-template"
                        | "template"
                        | "go-template-file"
                        | "templatefile"
                ) {
                    Err(err_cold(
                        CmdErrorKind::Usage,
                        "template format specified but no template given",
                    ))
                } else if let Some(expr) = other.strip_prefix("jsonpath=") {
                    if expr.is_empty() {
                        return Err(err_cold(
                            CmdErrorKind::Usage,
                            "template format specified but no template given",
                        ));
                    }
                    Ok(Self::JsonPath(expr.to_owned()))
                } else if let Some(path) = other.strip_prefix("jsonpath-file=") {
                    if path.is_empty() {
                        return Err(err_cold(
                            CmdErrorKind::Usage,
                            "template format specified but no template given",
                        ));
                    }
                    Ok(Self::JsonPathFile(PathBuf::from(path)))
                } else if let Some(expr) = other.strip_prefix("jsonpath-as-json=") {
                    if expr.is_empty() {
                        return Err(err_cold(
                            CmdErrorKind::Usage,
                            "template format specified but no template given",
                        ));
                    }
                    Ok(Self::JsonPathAsJson(expr.to_owned()))
                } else if let Some(spec) = other.strip_prefix("custom-columns=") {
                    Ok(Self::CustomColumns(spec.to_owned()))
                } else if let Some(path) = other.strip_prefix("custom-columns-file=") {
                    Ok(Self::CustomColumnsFile(PathBuf::from(path)))
                } else if let Some(source) = other
                    .strip_prefix("go-template=")
                    .or_else(|| other.strip_prefix("template="))
                {
                    if source.is_empty() {
                        return Err(err_cold(
                            CmdErrorKind::Usage,
                            "template format specified but no template given",
                        ));
                    }
                    Ok(Self::GoTemplate(source.to_owned()))
                } else if let Some(path) = other
                    .strip_prefix("go-template-file=")
                    .or_else(|| other.strip_prefix("templatefile="))
                {
                    if path.is_empty() {
                        return Err(err_cold(
                            CmdErrorKind::Usage,
                            "template format specified but no template given",
                        ));
                    }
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
    /// Case-sensitive label keys rendered as additional table columns (`-L`/`--label-columns`).
    pub label_columns: Vec<String>,
    /// Prefix names with `<kind>/` in table output.
    pub show_kind: bool,
    /// Explicit resource prefix used with `show_kind` (`deployment.apps`, `service`, ...).
    pub kind_prefix: Option<String>,
    /// Jsonpath expression used to sort items before rendering.
    pub sort_by: Option<String>,
    /// Allow missing keys to render as `<no value>` in go-template output.
    pub allow_missing_template_keys: bool,
}

impl Default for OutputOptions {
    fn default() -> Self {
        Self {
            format: OutputFormat::Default,
            no_headers: false,
            show_labels: false,
            label_columns: Vec::new(),
            show_kind: false,
            kind_prefix: None,
            sort_by: None,
            allow_missing_template_keys: true,
        }
    }
}

impl OutputOptions {
    /// Returns `true` when the requested format renders a table.
    #[must_use]
    pub fn is_table(&self) -> bool {
        matches!(self.format, OutputFormat::Default | OutputFormat::Wide)
    }

    /// Returns `true` when the requested format renders custom columns.
    #[must_use]
    pub(crate) fn is_custom_columns(&self) -> bool {
        matches!(
            self.format,
            OutputFormat::CustomColumns(_) | OutputFormat::CustomColumnsFile(_)
        )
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
        OutputFormat::Name => render_name_output(docs, resource, options, out),
        OutputFormat::Json => {
            let combined = combined_for(docs, as_list, options)?;
            let mut buffer = ScratchBuf::new();
            encode_json_kubectl(&combined, &mut buffer)?;
            buffer.push_byte(b'\n');
            write_all(out, buffer.as_slice())
        }
        OutputFormat::Yaml => {
            let combined = combined_for(docs, as_list, options)?;
            let mut buffer = ScratchBuf::new();
            encode_yaml(&combined, &mut buffer)?;
            if !buffer.as_slice().ends_with(b"\n") {
                buffer.push_byte(b'\n');
            }
            write_all(out, buffer.as_slice())
        }
        OutputFormat::JsonPath(expr) => render_jsonpath(docs, as_list, options, expr, out),
        OutputFormat::JsonPathFile(path) => {
            let content = read_output_template_file(path, "jsonpath")?;
            render_jsonpath(docs, as_list, options, &content, out)
        }
        OutputFormat::JsonPathAsJson(expr) => {
            let combined = combined_for(docs, as_list, options)?;
            let compiled = compile_jsonpath(expr)?;
            let mut nodes = Vec::new();
            compiled.eval_nodes_with_missing_keys(
                &combined,
                combined.root(),
                &mut nodes,
                options.allow_missing_template_keys,
            )?;
            let mut buffer = ScratchBuf::new();
            if nodes.is_empty() {
                buffer.push_str("[]\n");
            } else {
                let mut array_doc = DynDoc::new_null();
                {
                    let mut builder = array_doc.builder();
                    let mut copied = Vec::with_capacity(nodes.len());
                    for &node in &nodes {
                        copied.push(builder.copy_subtree(&combined, node));
                    }
                    let root = builder.push_array(&copied);
                    builder.set_root(root);
                }
                kctl_dyndoc::encode_json_kubectl(&array_doc, &mut buffer)?;
                buffer.push_byte(b'\n');
            }
            write_all(out, buffer.as_slice())
        }
        OutputFormat::CustomColumns(spec) => {
            let compiled = CustomColumns::parse(spec)?;
            render_custom_columns(docs, as_list, options, &compiled, out)
        }
        OutputFormat::CustomColumnsFile(path) => {
            let content = read_output_template_file(path, "custom-columns")?;
            let compiled = CustomColumns::parse_file(&content)?;
            render_custom_columns(docs, as_list, options, &compiled, out)
        }
        OutputFormat::GoTemplate(source) => {
            let compiled = GoTemplate::parse(source)?;
            render_go_template(docs, as_list, options, &compiled, out)
        }
        OutputFormat::GoTemplateFile(path) => {
            let content = read_output_template_file(path, "go-template")?;
            let compiled = GoTemplate::parse(&content)?;
            render_go_template(docs, as_list, options, &compiled, out)
        }
    }
}

fn read_output_template_file(path: &Path, label: &str) -> Result<String, CmdError> {
    fs::read_to_string(path).map_err(|error| {
        err_cold(
            CmdErrorKind::Io,
            format!("failed to read {label} file {}: {error}", path.display()),
        )
    })
}

/// Validates that any template, jsonpath, or custom-columns printer referenced by `format` can be
/// loaded and parsed before opening a watch stream, materializing `jsonpath-file`,
/// `custom-columns-file`, and `go-template-file` in place so the file is read once per watch
/// rather than per event.
///
/// # Errors
/// Returns a command error when a template file cannot be read or its syntax is invalid.
pub(crate) fn prepare_watch_output_format(format: &mut OutputFormat) -> Result<(), CmdError> {
    match format {
        OutputFormat::Default
        | OutputFormat::Wide
        | OutputFormat::Name
        | OutputFormat::Json
        | OutputFormat::Yaml => Ok(()),
        OutputFormat::JsonPath(expr) | OutputFormat::JsonPathAsJson(expr) => {
            let _ = compile_jsonpath(expr)?;
            Ok(())
        }
        OutputFormat::JsonPathFile(path) => {
            let content = read_output_template_file(path, "jsonpath")?;
            let _ = compile_jsonpath(&content)?;
            *format = OutputFormat::JsonPath(content);
            Ok(())
        }
        OutputFormat::CustomColumns(spec) => {
            let _ = CustomColumns::parse(spec)?;
            Ok(())
        }
        OutputFormat::CustomColumnsFile(path) => {
            let content = read_output_template_file(path, "custom-columns")?;
            let spec = CustomColumns::parse_file_to_spec(&content)?;
            *format = OutputFormat::CustomColumns(spec);
            Ok(())
        }
        OutputFormat::GoTemplate(source) => {
            let _ = GoTemplate::parse(source)?;
            Ok(())
        }
        OutputFormat::GoTemplateFile(path) => {
            let content = read_output_template_file(path, "go-template")?;
            let _ = GoTemplate::parse(&content)?;
            *format = OutputFormat::GoTemplate(content);
            Ok(())
        }
    }
}

fn render_jsonpath(
    docs: &[DynDoc],
    as_list: bool,
    options: &OutputOptions,
    expr: &str,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let combined = combined_for(docs, as_list, options)?;
    let compiled = compile_jsonpath(expr)?;
    let mut scratch = QueryScratch::new();
    let mut buffer = ScratchBuf::new();
    compiled.eval_with_missing_keys(
        &combined,
        &mut scratch,
        &mut buffer,
        options.allow_missing_template_keys,
    )?;
    write_all(out, buffer.as_slice())
}

fn render_custom_columns(
    docs: &[DynDoc],
    as_list: bool,
    options: &OutputOptions,
    compiled: &CustomColumns,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let combined = combined_for(docs, as_list, options)?;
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

fn render_go_template(
    docs: &[DynDoc],
    as_list: bool,
    options: &OutputOptions,
    compiled: &GoTemplate,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let combined = combined_for(docs, as_list, options)?;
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
    options: &OutputOptions,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let mut buffer = ScratchBuf::new();
    if let Some(expr) = options.sort_by.as_deref() {
        if docs.len() > 1 {
            let list_doc = build_combined_doc(docs)?;
            let order = sort_list_indices(&list_doc, list_doc.root(), expr)?;
            for index in order {
                if let Some(doc) = docs.get(index) {
                    format_name_list(std::slice::from_ref(doc), resource, &mut buffer);
                }
            }
            return write_all(out, buffer.as_slice());
        }
    }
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
    let sorted_table: Cow<'_, Table> = match (table, options.sort_by.as_deref()) {
        (Some(value), None) => Cow::Borrowed(value),
        (Some(value), Some(expr)) => Cow::Owned(sort_table(value, expr)?),
        (None, None) => Cow::Owned(synthesize_table(docs)),
        (None, Some(expr)) => Cow::Owned(synthesize_sorted_table(docs, expr)?),
    };
    let wide = matches!(options.format, OutputFormat::Wide);
    let table_options = TableFormatOptions {
        wide,
        no_headers: options.no_headers,
        show_labels: options.show_labels,
        show_kind: options.show_kind,
        all_namespaces,
        kind_prefix: options.kind_prefix.as_deref(),
        label_columns: (!options.label_columns.is_empty()).then_some(&options.label_columns),
    };
    let mut scratch = TableScratch::new();
    let mut buffer = ScratchBuf::new();
    format_table(&sorted_table, table_options, &mut scratch, &mut buffer)?;
    write_all(out, buffer.as_slice())
}

enum DocRef<'a> {
    Borrowed(&'a DynDoc),
    Owned(DynDoc),
}

impl Deref for DocRef<'_> {
    type Target = DynDoc;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(doc) => doc,
            Self::Owned(doc) => doc,
        }
    }
}

fn combined_for<'a>(
    docs: &'a [DynDoc],
    as_list: bool,
    options: &OutputOptions,
) -> Result<DocRef<'a>, CmdError> {
    if !as_list {
        if let [doc] = docs {
            return Ok(DocRef::Borrowed(doc));
        }
    }
    let combined = build_combined_doc(docs)?;
    if let Some(expr) = options.sort_by.as_deref() {
        sort_combined_doc(&combined, expr).map(DocRef::Owned)
    } else {
        Ok(DocRef::Owned(combined))
    }
}

fn build_combined_doc(docs: &[DynDoc]) -> Result<DynDoc, CmdError> {
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let mut items = Vec::with_capacity(docs.len());
        for doc in docs {
            items.push(builder.copy_subtree(doc, doc.root()));
        }
        let items_array = builder.push_array(&items);
        let api = builder.push_str("v1");
        let kind = builder.push_str("List");
        let rv = builder.push_str("");
        let metadata = builder.push_object(&[("resourceVersion", rv)])?;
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

fn sort_combined_doc(doc: &DynDoc, expr: &str) -> Result<DynDoc, CmdError> {
    let root = doc.root();
    let order = sort_list_indices(doc, root, expr)?;
    let source_items: Vec<kctl_dyndoc::NodeId> =
        if let Some(items_id) = doc.get_field(root, "items") {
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
        let rv = builder.push_str("");
        let metadata = builder.push_object(&[("resourceVersion", rv)])?;
        let root_id = builder.push_object(&[
            ("metadata", metadata),
            ("apiVersion", api_id),
            ("items", items_array),
            ("kind", kind_id),
        ])?;
        builder.set_root(root_id);
    }
    Ok(out)
}

fn sort_table(table: &Table, expr: &str) -> Result<Table, CmdError> {
    let mut list_doc = DynDoc::new_null();
    let mut row_doc = DynDoc::new_null();
    let mut parse_scratch = ParseScratch::new();
    {
        let mut builder = list_doc.builder();
        let mut items = Vec::with_capacity(table.rows.len());
        for row in &table.rows {
            let item_id = match &row.object {
                Some(object)
                    if parse_json_into(
                        object.raw.as_bytes(),
                        ParseLimits::default(),
                        &mut row_doc,
                        &mut parse_scratch,
                    )
                    .is_ok() =>
                {
                    builder.copy_subtree(&row_doc, row_doc.root())
                }
                _ => builder.push_null(),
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
    let rows = order
        .into_iter()
        .filter_map(|index| table.rows.get(index).cloned())
        .collect();
    Ok(Table {
        api_version: table.api_version.clone(),
        kind: table.kind.clone(),
        resource_version: table.resource_version.clone(),
        continue_token: table.continue_token.clone(),
        column_definitions: table.column_definitions.clone(),
        rows,
    })
}

fn synthesize_sorted_table(docs: &[DynDoc], expr: &str) -> Result<Table, CmdError> {
    let mut table = synthesize_table(docs);
    let list_doc = build_combined_doc(docs)?;
    let order = sort_list_indices(&list_doc, list_doc.root(), expr)?;
    let mut slots: Vec<Option<TableRow>> = table.rows.into_iter().map(Some).collect();
    table.rows = order
        .into_iter()
        .filter_map(|index| slots.get_mut(index).and_then(Option::take))
        .collect();
    Ok(table)
}

fn synthesize_table(docs: &[DynDoc]) -> Table {
    let mut rows = Vec::with_capacity(docs.len());
    for doc in docs {
        let root = doc.root();
        let name = doc
            .get_field(root, "metadata")
            .and_then(|metadata| doc.get_field(metadata, "name"))
            .and_then(|id| doc.as_str(id))
            .unwrap_or("")
            .to_owned();
        let object = PartialObjectMetadata::from_doc(doc, root)
            .ok()
            .map(|metadata| TableObject {
                raw: String::new(),
                metadata,
            });
        rows.push(TableRow {
            cells: vec![TableCell::Str(name)],
            object,
        });
    }
    Table {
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
    }
}

fn write_all(out: &mut impl std::io::Write, bytes: &[u8]) -> Result<(), CmdError> {
    out.write_all(bytes)
        .map_err(|error| err_cold(CmdErrorKind::Io, format!("failed to write output: {error}")))
}

const fn format_watch_event_type(event_type: WatchEventType) -> &'static str {
    match event_type {
        WatchEventType::Added => "ADDED   ",
        WatchEventType::Modified => "MODIFIED",
        WatchEventType::Deleted => "DELETED ",
        WatchEventType::Error => "ERROR   ",
        WatchEventType::Bookmark => "BOOKMARK",
    }
}

fn build_watch_event_doc(event_type: WatchEventType, doc: &DynDoc) -> Result<DynDoc, CmdError> {
    let mut out = DynDoc::new_null();
    {
        let mut builder = out.builder();
        let event_name = builder.push_str(event_type.as_str());
        let object = builder.copy_subtree(doc, doc.root());
        let root = builder.push_object(&[("type", event_name), ("object", object)])?;
        builder.set_root(root);
    }
    Ok(out)
}

fn with_watch_event_columns(
    table: &Table,
    event_type: WatchEventType,
    all_namespaces: bool,
) -> Table {
    let extra = 1 + usize::from(all_namespaces);
    let mut column_definitions = Vec::with_capacity(table.column_definitions.len() + extra);
    column_definitions.push(TableColumnDefinition {
        name: "Event".to_owned(),
        type_: "string".to_owned(),
        format: String::new(),
        description: String::new(),
        priority: 0,
    });
    if all_namespaces {
        column_definitions.push(TableColumnDefinition {
            name: "Namespace".to_owned(),
            type_: "string".to_owned(),
            format: String::new(),
            description: String::new(),
            priority: 0,
        });
    }
    column_definitions.extend(table.column_definitions.iter().cloned());

    let event_label = format_watch_event_type(event_type);
    let mut rows = Vec::with_capacity(table.rows.len());
    for row in &table.rows {
        let mut cells = Vec::with_capacity(row.cells.len() + extra);
        cells.push(TableCell::Str(event_label.to_owned()));
        if all_namespaces {
            let namespace = row
                .object
                .as_ref()
                .map_or("", |object| object.metadata.metadata.namespace.as_str());
            cells.push(TableCell::Str(namespace.to_owned()));
        }
        cells.extend(row.cells.iter().cloned());
        rows.push(TableRow {
            cells,
            object: row.object.clone(),
        });
    }

    Table {
        api_version: table.api_version.clone(),
        kind: table.kind.clone(),
        resource_version: table.resource_version.clone(),
        continue_token: table.continue_token.clone(),
        column_definitions,
        rows,
    }
}

/// Sorts a slice of documents in-place using a `--sort-by` jsonpath expression.
///
/// # Errors
/// Returns a command error when the sort expression is invalid.
pub(crate) fn sort_docs_in_place(docs: &mut Vec<DynDoc>, expr: &str) -> Result<(), CmdError> {
    if docs.len() <= 1 {
        return Ok(());
    }
    let list_doc = build_combined_doc(docs)?;
    let order = sort_list_indices(&list_doc, list_doc.root(), expr)?;
    let mut slots: Vec<Option<DynDoc>> = docs.drain(..).map(Some).collect();
    for index in order {
        if let Some(doc) = slots.get_mut(index).and_then(Option::take) {
            docs.push(doc);
        }
    }
    Ok(())
}

/// Returns `true` when `doc` is a Kubernetes `meta.k8s.io` `Table` document.
pub(crate) fn is_table_doc(doc: &DynDoc) -> bool {
    let root = doc.root();
    if doc.get_field(root, "kind").and_then(|id| doc.as_str(id)) != Some("Table") {
        return false;
    }
    match doc
        .get_field(root, "apiVersion")
        .and_then(|id| doc.as_str(id))
    {
        Some("meta.k8s.io/v1" | "meta.k8s.io/v1beta1") | None => true,
        Some(_) => false,
    }
}

fn decode_table_columns_from_doc(doc: &DynDoc) -> Vec<TableColumnDefinition> {
    let root = doc.root();
    let Some(columns) = doc
        .get_field(root, "columnDefinitions")
        .and_then(|id| doc.array(id))
    else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(columns.len());
    for &column in columns {
        let field_str = |key: &str| {
            doc.get_field(column, key)
                .and_then(|id| doc.as_str(id))
                .unwrap_or("")
                .to_owned()
        };
        let priority = doc
            .get_field(column, "priority")
            .and_then(|id| doc.as_i64(id))
            .and_then(|value| i32::try_from(value).ok())
            .unwrap_or(0);
        out.push(TableColumnDefinition {
            name: field_str("name"),
            type_: field_str("type"),
            format: field_str("format"),
            description: field_str("description"),
            priority,
        });
    }
    out
}

/// Stateful table-printer tracking across an initial GET/LIST and subsequent watch events.
///
/// Matches upstream `cli-runtime/pkg/printers/HumanReadablePrinter`:
/// * retains `last_columns` when watch `Table` events omit `columnDefinitions`
/// * suppresses repeated headers when headers were already printed and columns are omitted or
///   unchanged
/// * re-prints headers if `columnDefinitions` changes to a different non-empty schema
#[derive(Clone, Debug, Default)]
pub(crate) struct TableStreamState {
    last_columns: Vec<TableColumnDefinition>,
    printed_headers: bool,
}

impl TableStreamState {
    /// Records an initial decoded `Table` after it has been rendered (or skipped if empty).
    pub(crate) fn record_initial_table(&mut self, table: &Table) {
        if !table.column_definitions.is_empty() {
            self.last_columns.clone_from(&table.column_definitions);
        }
        if !table.rows.is_empty() {
            self.printed_headers = true;
        }
    }

    /// Records `columnDefinitions` from an initial `Table` whose rows were suppressed
    /// (for example under `--watch-only`), keeping `printed_headers` unset so the first
    /// emitted watch event renders headers with the retained schema.
    pub(crate) fn record_suppressed_table(&mut self, table: &Table) {
        if !table.column_definitions.is_empty() {
            self.last_columns.clone_from(&table.column_definitions);
        }
    }

    /// Records an initial non-Table render (synthesized table fallback).
    pub(crate) fn record_initial_non_table(&mut self, printed_rows: bool) {
        if printed_rows {
            self.printed_headers = true;
        }
    }

    /// Records columns (and header state) directly from a `Table` [`DynDoc`] on the fast path.
    pub(crate) fn record_table_doc(&mut self, doc: &DynDoc, printed_rows: bool) {
        let columns = decode_table_columns_from_doc(doc);
        if !columns.is_empty() {
            self.last_columns = columns;
        }
        if printed_rows {
            self.printed_headers = true;
        }
    }

    /// Captures `columnDefinitions` from a `Table` event when no columns have been seen yet,
    /// ensuring subsequent header-omitting watch frames keep column definitions even if the
    /// first `Table` event was deduplicated.
    pub(crate) fn observe_columns_if_empty(&mut self, doc: &DynDoc) {
        if self.last_columns.is_empty() {
            let columns = decode_table_columns_from_doc(doc);
            if !columns.is_empty() {
                self.last_columns = columns;
            }
        }
    }

    /// Applies upstream `HumanReadablePrinter` column-retention and header-dedup rules to `table`.
    /// Returns the effective `no_headers` flag for rendering this table.
    fn prepare_table(&mut self, table: &mut Table, base_no_headers: bool) -> bool {
        let no_headers = base_no_headers
            || (self.printed_headers
                && (table.column_definitions.is_empty()
                    || table.column_definitions == self.last_columns));
        if table.column_definitions.is_empty() {
            table.column_definitions.clone_from(&self.last_columns);
        } else if table.column_definitions != self.last_columns {
            self.last_columns.clone_from(&table.column_definitions);
            self.printed_headers = false;
        }
        if !table.rows.is_empty() {
            self.printed_headers = true;
        }
        no_headers
    }
}

/// Renders one watch event object for `get --watch` / `--watch-only` in human table formats
/// (without `--output-watch-events`).
///
/// Supports server-side `Table` events (retaining columns when omitted and suppressing duplicate
/// headers) as well as non-Table JSON fallbacks (`--server-print=false`, `406` fallback).
///
/// # Errors
/// Returns a command error for `Table` decode, formatting, or I/O failures.
pub(crate) fn render_watch_table_object(
    doc: &DynDoc,
    all_namespaces: bool,
    options: &OutputOptions,
    table_state: &mut TableStreamState,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let (table, no_headers) = if is_table_doc(doc) {
        let mut decoded = Table::from_doc(doc)?;
        let no_headers = table_state.prepare_table(&mut decoded, options.no_headers);
        if decoded.rows.is_empty() {
            return Ok(());
        }
        (decoded, no_headers)
    } else {
        let synthesized = synthesize_table(std::slice::from_ref(doc));
        let no_headers = options.no_headers || table_state.printed_headers;
        table_state.printed_headers = true;
        (synthesized, no_headers)
    };
    let wide = matches!(options.format, OutputFormat::Wide);
    let table_options = TableFormatOptions {
        wide,
        no_headers,
        show_labels: options.show_labels,
        show_kind: options.show_kind,
        all_namespaces,
        kind_prefix: options.kind_prefix.as_deref(),
        label_columns: (!options.label_columns.is_empty()).then_some(&options.label_columns),
    };
    let mut scratch = TableScratch::new();
    let mut buffer = ScratchBuf::new();
    format_table(&table, table_options, &mut scratch, &mut buffer)?;
    write_all(out, buffer.as_slice())
}

/// Renders one watch event object for `get --watch` / `--watch-only` in `custom-columns*`
/// formats (without `--output-watch-events`), suppressing repeated headers once any object
/// has already been emitted in the stream.
///
/// # Errors
/// Returns a command error for custom-columns compile, evaluation, or I/O failures.
pub(crate) fn render_watch_custom_columns_object(
    doc: &DynDoc,
    resource: &str,
    all_namespaces: bool,
    options: &OutputOptions,
    emitted_any: &mut bool,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let mut event_options = options.clone();
    event_options.sort_by = None;
    event_options.no_headers = options.no_headers || *emitted_any;
    render_output_list(
        std::slice::from_ref(doc),
        None,
        resource,
        all_namespaces,
        false,
        &event_options,
        out,
    )?;
    *emitted_any = true;
    Ok(())
}

/// Renders one watch event object for `get --output-watch-events`.
///
/// Matches upstream `kubectl` printer semantics:
/// * `json`: compact single-line `{"type":"<TYPE>","object":<obj>}\n`
/// * `yaml`: YAML watch-event object separated by `---\n` across events
/// * `jsonpath*`, `go-template*`, `custom-columns*`: evaluated against `{"type":...,"object":...}`
/// * `name`: unwraps the watch event and prints `<resource>/<name>`
/// * `table`/`wide`: prepends `EVENT` (before `NAMESPACE` when `-A`) and prints headers once
///
/// # Errors
/// Returns a command error for decode, query/template, formatting, or I/O failures.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_watch_event(
    event_type: WatchEventType,
    doc: &DynDoc,
    table: Option<&Table>,
    resource: &str,
    all_namespaces: bool,
    options: &OutputOptions,
    emitted_any: &mut bool,
    table_state: &mut TableStreamState,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    match &options.format {
        OutputFormat::Default | OutputFormat::Wide => {
            let (base_table, no_headers) = if let Some(existing) = table {
                let mut owned = existing.clone();
                let no_headers = table_state.prepare_table(&mut owned, options.no_headers);
                if owned.rows.is_empty() {
                    return Ok(());
                }
                let sorted = match options.sort_by.as_deref() {
                    Some(expr) if owned.rows.len() > 1 => sort_table(&owned, expr)?,
                    _ => owned,
                };
                (sorted, no_headers)
            } else if is_table_doc(doc) {
                let mut owned = Table::from_doc(doc)?;
                let no_headers = table_state.prepare_table(&mut owned, options.no_headers);
                if owned.rows.is_empty() {
                    return Ok(());
                }
                (owned, no_headers)
            } else {
                let owned = synthesize_table(std::slice::from_ref(doc));
                if owned.rows.is_empty() {
                    return Ok(());
                }
                let no_headers = options.no_headers || table_state.printed_headers || *emitted_any;
                table_state.printed_headers = true;
                (owned, no_headers)
            };
            let wide = matches!(options.format, OutputFormat::Wide);
            let decorated = with_watch_event_columns(&base_table, event_type, all_namespaces);
            let table_options = TableFormatOptions {
                wide,
                no_headers,
                show_labels: options.show_labels,
                show_kind: options.show_kind,
                all_namespaces: false,
                kind_prefix: options.kind_prefix.as_deref(),
                label_columns: (!options.label_columns.is_empty())
                    .then_some(&options.label_columns),
            };
            let mut scratch = TableScratch::new();
            let mut buffer = ScratchBuf::new();
            format_table(&decorated, table_options, &mut scratch, &mut buffer)?;
            write_all(out, buffer.as_slice())?;
            *emitted_any = true;
            Ok(())
        }
        OutputFormat::Name => {
            let mut event_options = options.clone();
            event_options.sort_by = None;
            render_name_output(std::slice::from_ref(doc), resource, &event_options, out)?;
            *emitted_any = true;
            Ok(())
        }
        OutputFormat::Json => {
            let mut buffer = ScratchBuf::new();
            buffer.push_str(r#"{"type":""#);
            buffer.push_str(event_type.as_str());
            buffer.push_str(r#"","object":"#);
            encode_json(doc, &mut buffer)?;
            buffer.push_str("}\n");
            write_all(out, buffer.as_slice())?;
            *emitted_any = true;
            Ok(())
        }
        OutputFormat::Yaml => {
            let event_doc = build_watch_event_doc(event_type, doc)?;
            let mut buffer = ScratchBuf::new();
            if *emitted_any {
                buffer.push_str("---\n");
            }
            encode_yaml(&event_doc, &mut buffer)?;
            if !buffer.as_slice().ends_with(b"\n") {
                buffer.push_byte(b'\n');
            }
            write_all(out, buffer.as_slice())?;
            *emitted_any = true;
            Ok(())
        }
        OutputFormat::JsonPath(_)
        | OutputFormat::JsonPathFile(_)
        | OutputFormat::JsonPathAsJson(_)
        | OutputFormat::GoTemplate(_)
        | OutputFormat::GoTemplateFile(_)
        | OutputFormat::CustomColumns(_)
        | OutputFormat::CustomColumnsFile(_) => {
            let event_doc = build_watch_event_doc(event_type, doc)?;
            let mut event_options = options.clone();
            event_options.sort_by = None;
            if options.is_custom_columns() {
                event_options.no_headers = options.no_headers || *emitted_any;
            }
            render_output_list(
                std::slice::from_ref(&event_doc),
                None,
                resource,
                all_namespaces,
                false,
                &event_options,
                out,
            )?;
            *emitted_any = true;
            Ok(())
        }
    }
}
