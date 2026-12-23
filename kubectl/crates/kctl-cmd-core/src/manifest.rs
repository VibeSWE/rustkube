//! Manifest loading, kustomize building, source traversal, and document helpers.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use kctl_client::Gvr;
use kctl_discovery::{ApiResource, ResourceScope};
use kctl_dyndoc::{DynDoc, NodeId, ParseLimits, ScratchBuf, encode_json, parse_json};
use kctl_kustomize::{BuildOptions, LoadRestrictions, build};
use kctl_openapi::GvkRef;
use kctl_patch::{SmpSchemaLookup, apply_merge_patch, apply_strategic_merge_patch_outcome};
use kctl_yaml::{YamlLimits, encode_yaml, parse_yaml_stream};

use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, err_cold};

/// Annotation recording the command that caused a change (`--record`).
pub(crate) const CHANGE_CAUSE_ANNOTATION: &str = "kubernetes.io/change-cause";

/// Normalizes a `--validate` value into the API `fieldValidation` query value.
///
/// # Errors
/// Returns a usage error for unrecognized validation modes.
pub(crate) fn normalize_field_validation(raw: Option<&str>) -> Result<Option<String>, CmdError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let normalized = match value.trim().to_ascii_lowercase().as_str() {
        "false" | "ignore" => "Ignore",
        "warn" => "Warn",
        "true" | "strict" => "Strict",
        _ => {
            return Err(err_cold(
                CmdErrorKind::Usage,
                format!("invalid - validate option \"{}\"", value.trim()),
            ));
        }
    };
    Ok(Some(normalized.to_owned()))
}

/// Dry-run execution mode (`--dry-run=none|client|server`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum DryRunMode {
    /// Perform the operation normally.
    #[default]
    None,
    /// Compute the result locally without contacting the API server for writes.
    Client,
    /// Ask the API server to validate the request without persisting it.
    Server,
}

impl DryRunMode {
    /// Parses a textual dry-run mode.
    ///
    /// # Errors
    /// Returns a usage error for unknown values.
    pub fn parse(raw: &str) -> Result<Self, CmdError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "false" => Ok(Self::None),
            "client" | "true" => Ok(Self::Client),
            "server" => Ok(Self::Server),
            other => Err(err_cold(
                CmdErrorKind::Usage,
                format!("invalid dry-run mode `{other}`; expected none, client, or server"),
            )),
        }
    }

    /// Parses an optional dry-run override.
    ///
    /// # Errors
    /// Returns a usage error when a provided value is invalid.
    pub fn parse_optional(raw: Option<&str>) -> Result<Self, CmdError> {
        match raw {
            Some(value) => Self::parse(value),
            None => Ok(Self::None),
        }
    }

    /// Returns the API-server `dryRun` query value, when applicable.
    #[must_use]
    pub const fn api_value(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Client => Some("client"),
            Self::Server => Some("All"),
        }
    }

    /// Returns the status-line suffix for this dry-run mode.
    #[must_use]
    pub const fn status_suffix(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Client => " (dry run)",
            Self::Server => " (server dry run)",
        }
    }
}

/// Parses a `--load-restrictor` value into [`LoadRestrictions`].
///
/// # Errors
/// Returns a usage error for unknown values.
pub fn parse_load_restrictor(value: Option<&str>) -> Result<LoadRestrictions, CmdError> {
    match value.map(str::trim) {
        None | Some("") => Ok(LoadRestrictions::RootOnly),
        Some(text) => match text {
            "RootOnly" | "LoadRestrictionsRootOnly" | "root-only" => Ok(LoadRestrictions::RootOnly),
            "None" | "LoadRestrictionsNone" | "none" => Ok(LoadRestrictions::None),
            other => Err(err_cold(
                CmdErrorKind::Usage,
                format!("invalid load restrictor `{other}`; expected RootOnly or None"),
            )),
        },
    }
}

/// Builds a Kustomize directory into parsed dynamic documents.
///
/// # Errors
/// Returns a command error for build, YAML, or argument failures.
pub fn build_kustomize_docs(
    dir: &Path,
    load_restrictor: Option<&str>,
) -> Result<Vec<DynDoc>, CmdError> {
    let restrictions = parse_load_restrictor(load_restrictor)?;
    let options = BuildOptions {
        load_restrictions: restrictions,
        ..BuildOptions::default()
    };
    let docs = build(dir, options)?;
    Ok(docs)
}

fn source_url(path: &Path) -> Option<&str> {
    path.to_str()
        .map(str::trim)
        .filter(|value| value.starts_with("http://") || value.starts_with("https://"))
}

fn parse_docs_bytes(bytes: &[u8], source: &str) -> Result<Vec<DynDoc>, CmdError> {
    let text = std::str::from_utf8(bytes).map_err(|error| {
        err_cold(
            CmdErrorKind::Decode,
            format!("{source} is not valid UTF-8: {error}"),
        )
    })?;
    parse_docs_text(text)
}

/// Loads manifest documents from a file, directory, URL, or `-` (stdin).
///
/// # Errors
/// Returns a command error when reading, fetching, traversing, or parsing fails.
pub fn load_path_docs(path: &Path, recursive: bool) -> Result<Vec<DynDoc>, CmdError> {
    if let Some(url) = source_url(path) {
        let bytes = kctl_client::fetch_url_bytes_blocking(url).map_err(CmdError::from)?;
        return parse_docs_bytes(&bytes, url);
    }
    if path.as_os_str() == "-" {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|error| io_error("read stdin", &error))?;
        return parse_docs_text(&text);
    }
    let metadata = fs::metadata(path).map_err(|error| {
        let kind = if error.kind() == std::io::ErrorKind::NotFound {
            CmdErrorKind::NotFound
        } else {
            CmdErrorKind::Io
        };
        err_cold(kind, format!("cannot access {}: {error}", path.display()))
    })?;
    if metadata.is_dir() {
        let mut files = Vec::new();
        collect_manifest_files(path, recursive, &mut files)?;
        let mut docs = Vec::new();
        for file in files {
            let mut file_docs = parse_docs_file(&file)?;
            docs.append(&mut file_docs);
        }
        Ok(docs)
    } else {
        let text = fs::read_to_string(path).map_err(|error| {
            err_cold(
                CmdErrorKind::Io,
                format!("failed to read {}: {error}", path.display()),
            )
        })?;
        parse_docs_text(&text)
    }
}

/// Loads manifest documents from a file, directory, URL, or `-` (stdin) asynchronously.
///
/// # Errors
/// Returns a command error when reading, fetching, traversing, or parsing fails.
pub async fn load_path_docs_async(path: &Path, recursive: bool) -> Result<Vec<DynDoc>, CmdError> {
    if let Some(url) = source_url(path) {
        let bytes = kctl_client::fetch_url_bytes(url)
            .await
            .map_err(CmdError::from)?;
        return parse_docs_bytes(&bytes, url);
    }
    load_path_docs(path, recursive)
}

/// Collects manifest documents from `-f` and/or `-k` sources in order.
///
/// # Errors
/// Returns a usage error when neither source is provided, or an error from loading a source.
pub fn collect_source_docs(
    filename: Option<&Path>,
    recursive: bool,
    kustomize: Option<&Path>,
    load_restrictor: Option<&str>,
) -> Result<Vec<DynDoc>, CmdError> {
    if filename.is_none() && kustomize.is_none() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "must specify one of -f/--filename or -k/--kustomize",
        ));
    }
    let mut docs = Vec::new();
    if let Some(path) = filename {
        let mut loaded = load_path_docs(path, recursive)?;
        docs.append(&mut loaded);
    }
    if let Some(dir) = kustomize {
        let mut built = build_kustomize_docs(dir, load_restrictor)?;
        docs.append(&mut built);
    }
    Ok(docs)
}

/// Collects manifest documents from `-f` and/or `-k` sources asynchronously.
///
/// # Errors
/// Returns a usage error when neither source is provided, or an error from loading a source.
pub async fn collect_source_docs_async(
    filename: Option<&Path>,
    recursive: bool,
    kustomize: Option<&Path>,
    load_restrictor: Option<&str>,
) -> Result<Vec<DynDoc>, CmdError> {
    if filename.is_none() && kustomize.is_none() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "must specify one of -f/--filename or -k/--kustomize",
        ));
    }
    let mut docs = Vec::new();
    if let Some(path) = filename {
        let mut loaded = load_path_docs_async(path, recursive).await?;
        docs.append(&mut loaded);
    }
    if let Some(dir) = kustomize {
        let mut built = build_kustomize_docs(dir, load_restrictor)?;
        docs.append(&mut built);
    }
    Ok(docs)
}

/// Collects manifest documents from all `-f` sources plus `-k`, in order.
///
/// # Errors
/// Returns a usage error when neither a filename, extra filenames, nor kustomize source is
/// provided, or an error from loading a source.
pub fn collect_all_source_docs(
    filename: Option<&Path>,
    extra: &[PathBuf],
    recursive: bool,
    kustomize: Option<&Path>,
    load_restrictor: Option<&str>,
) -> Result<Vec<DynDoc>, CmdError> {
    if filename.is_none() && extra.is_empty() && kustomize.is_none() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "must specify one of -f/--filename or -k/--kustomize",
        ));
    }
    let mut docs = Vec::new();
    if let Some(path) = filename {
        let mut loaded = load_path_docs(path, recursive)?;
        docs.append(&mut loaded);
    }
    for path in extra {
        let mut loaded = load_path_docs(path, recursive)?;
        docs.append(&mut loaded);
    }
    if let Some(dir) = kustomize {
        let mut built = build_kustomize_docs(dir, load_restrictor)?;
        docs.append(&mut built);
    }
    Ok(docs)
}

/// Collects manifest documents from all `-f` sources plus `-k`, in order, asynchronously.
///
/// # Errors
/// Returns a usage error when neither a filename, extra filenames, nor kustomize source is
/// provided, or an error from loading a source.
pub async fn collect_all_source_docs_async(
    filename: Option<&Path>,
    extra: &[PathBuf],
    recursive: bool,
    kustomize: Option<&Path>,
    load_restrictor: Option<&str>,
) -> Result<Vec<DynDoc>, CmdError> {
    if filename.is_none() && extra.is_empty() && kustomize.is_none() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "must specify one of -f/--filename or -k/--kustomize",
        ));
    }
    let mut docs = Vec::new();
    if let Some(path) = filename {
        let mut loaded = load_path_docs_async(path, recursive).await?;
        docs.append(&mut loaded);
    }
    for path in extra {
        let mut loaded = load_path_docs_async(path, recursive).await?;
        docs.append(&mut loaded);
    }
    if let Some(dir) = kustomize {
        let mut built = build_kustomize_docs(dir, load_restrictor)?;
        docs.append(&mut built);
    }
    Ok(docs)
}

/// Whether the sources come to exactly one file, which upstream treats as a single item however
/// many objects it holds. A directory counts by the files in it, and stdin is never one file.
pub(crate) fn is_one_source_file(
    filename: Option<&Path>,
    extra: &[PathBuf],
    recursive: bool,
    kustomize: Option<&Path>,
) -> bool {
    let path = match (filename, extra, kustomize) {
        (None, [], Some(_)) => return true,
        (Some(path), [], None) => path,
        (None, [path], None) => path.as_path(),
        _ => return false,
    };
    if path.as_os_str() == "-" {
        return false;
    }
    let mut files = Vec::new();
    !path.is_dir()
        || (collect_manifest_files(path, recursive, &mut files).is_ok() && files.len() == 1)
}

fn collect_manifest_files(
    dir: &Path,
    recursive: bool,
    out: &mut Vec<PathBuf>,
) -> Result<(), CmdError> {
    let entries = fs::read_dir(dir).map_err(|error| {
        err_cold(
            CmdErrorKind::Io,
            format!("failed to read directory {}: {error}", dir.display()),
        )
    })?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            err_cold(
                CmdErrorKind::Io,
                format!("failed to read directory {}: {error}", dir.display()),
            )
        })?;
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        let metadata = fs::metadata(&path).map_err(|error| {
            err_cold(
                CmdErrorKind::Io,
                format!("cannot stat {}: {error}", path.display()),
            )
        })?;
        if metadata.is_dir() {
            if recursive {
                collect_manifest_files(&path, true, out)?;
            }
            continue;
        }
        if is_manifest_extension(&path) {
            out.push(path);
        }
    }
    Ok(())
}

fn is_manifest_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("yaml")
                || ext.eq_ignore_ascii_case("yml")
                || ext.eq_ignore_ascii_case("json")
        })
}

fn parse_docs_file(path: &Path) -> Result<Vec<DynDoc>, CmdError> {
    let text = fs::read_to_string(path).map_err(|error| {
        err_cold(
            CmdErrorKind::Io,
            format!("failed to read {}: {error}", path.display()),
        )
    })?;
    parse_docs_text(&text)
}

/// Parses a multi-document YAML/JSON stream and flattens List documents.
///
/// # Errors
/// Returns a decode error when YAML parsing fails.
pub fn parse_docs_text(text: &str) -> Result<Vec<DynDoc>, CmdError> {
    let parsed = parse_yaml_stream(text, YamlLimits::default())?;
    flatten_docs(parsed)
}

fn flatten_docs(docs: Vec<DynDoc>) -> Result<Vec<DynDoc>, CmdError> {
    let mut out = Vec::new();
    for doc in docs {
        let root = doc.root();
        if doc.node(root).is_none() || doc.is_null(root) {
            continue;
        }
        if let Some(kind) = doc_kind(&doc) {
            if kind.ends_with("List") {
                if let Some(items_id) = doc.get_field(root, "items") {
                    if let Some(items) = doc.array(items_id) {
                        for &item in items {
                            let mut child = DynDoc::new_null();
                            let id = {
                                let mut builder = child.builder();
                                let id = builder.copy_subtree(&doc, item);
                                builder.set_root(id);
                                id
                            };
                            let _ = id;
                            out.push(child);
                        }
                        continue;
                    }
                }
            }
        }
        out.push(doc);
    }
    Ok(out)
}

/// Copies each element of a `List` document's `items` array into its own document.
///
/// # Errors
/// Currently infallible; returns a command error for future-proofing.
pub fn split_list_items(doc: &DynDoc) -> Result<Vec<DynDoc>, CmdError> {
    let root = doc.root();
    let Some(items_id) = doc.get_field(root, "items") else {
        return Ok(Vec::new());
    };
    let Some(items) = doc.array(items_id) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(items.len());
    for &item in items {
        let mut child = DynDoc::new_null();
        let id = {
            let mut builder = child.builder();
            let id = builder.copy_subtree(doc, item);
            builder.set_root(id);
            id
        };
        let _ = id;
        out.push(child);
    }
    Ok(out)
}

/// Splits a manifest `apiVersion` into `(group, version)`.
#[must_use]
pub fn split_api_version(api_version: &str) -> (&str, &str) {
    match api_version.split_once('/') {
        Some((group, version)) => (group, version),
        None => ("", api_version),
    }
}

/// Reads a top-level string field from a document root.
#[must_use]
pub fn root_str<'a>(doc: &'a DynDoc, key: &str) -> Option<&'a str> {
    let root = doc.root();
    doc.get_field(root, key).and_then(|id| doc.as_str(id))
}

/// Returns the document `apiVersion`.
#[must_use]
pub fn doc_api_version(doc: &DynDoc) -> Option<&str> {
    root_str(doc, "apiVersion")
}

/// Returns the document `kind`.
#[must_use]
pub fn doc_kind(doc: &DynDoc) -> Option<&str> {
    root_str(doc, "kind")
}

/// Returns the object metadata `name`.
#[must_use]
pub fn doc_name(doc: &DynDoc) -> Option<&str> {
    let root = doc.root();
    let metadata = doc.get_field(root, "metadata")?;
    let name = doc
        .get_field(metadata, "name")
        .and_then(|id| doc.as_str(id))?;
    (!name.is_empty()).then_some(name)
}

/// Returns the object metadata `namespace`, when set.
#[must_use]
pub fn doc_namespace(doc: &DynDoc) -> Option<&str> {
    let root = doc.root();
    let metadata = doc.get_field(root, "metadata")?;
    let ns = doc
        .get_field(metadata, "namespace")
        .and_then(|id| doc.as_str(id))?;
    (!ns.is_empty()).then_some(ns)
}

/// Returns the object metadata `labels` map.
#[must_use]
pub fn doc_labels<'a>(doc: &'a DynDoc, key: &str) -> Option<&'a str> {
    let root = doc.root();
    let metadata = doc.get_field(root, "metadata")?;
    let labels = doc.get_field(metadata, "labels")?;
    doc.get_field(labels, key).and_then(|id| doc.as_str(id))
}

/// Returns a metadata annotation value by key.
#[must_use]
pub fn doc_annotation<'a>(doc: &'a DynDoc, key: &str) -> Option<&'a str> {
    let root = doc.root();
    let metadata = doc.get_field(root, "metadata")?;
    let annotations = doc.get_field(metadata, "annotations")?;
    doc.get_field(annotations, key)
        .and_then(|id| doc.as_str(id))
}

/// Returns the object metadata `resourceVersion`, when set.
#[must_use]
pub fn doc_resource_version(doc: &DynDoc) -> Option<&str> {
    let root = doc.root();
    let metadata = doc.get_field(root, "metadata")?;
    doc.get_field(metadata, "resourceVersion")
        .and_then(|id| doc.as_str(id))
}

/// Requires a non-empty object metadata `name`.
///
/// # Errors
/// Returns a decode error when the manifest lacks `metadata.name`.
pub fn require_doc_name(doc: &DynDoc) -> Result<String, CmdError> {
    doc_name(doc).map(str::to_owned).ok_or_else(|| {
        err_cold(
            CmdErrorKind::Decode,
            "resource manifest is missing metadata.name",
        )
    })
}

/// Resolves a manifest document's GVK through the context REST mapper.
///
/// # Errors
/// Returns a usage error when `apiVersion`/`kind` is missing or unknown.
pub fn resolve_doc_resource(ctx: &CommandContext, doc: &DynDoc) -> Result<ApiResource, CmdError> {
    let api_version = doc_api_version(doc).ok_or_else(|| {
        err_cold(
            CmdErrorKind::Decode,
            "resource manifest is missing apiVersion",
        )
    })?;
    let kind = doc_kind(doc)
        .ok_or_else(|| err_cold(CmdErrorKind::Decode, "resource manifest is missing kind"))?;
    let (group, version) = split_api_version(api_version);
    ctx.mapper()
        .resolve_gvk(GvkRef::new(group, version, kind))
        .cloned()
        .ok_or_else(|| {
            err_cold(
                CmdErrorKind::NotFound,
                format!("no matches for kind \"{kind}\" in version \"{api_version}\""),
            )
        })
}

/// Resolves a manifest document's GVK, refreshing discovery once on a miss.
///
/// # Errors
/// Returns a usage error when `apiVersion`/`kind` is missing or unknown.
pub async fn resolve_doc_resource_async(
    ctx: &CommandContext,
    doc: &DynDoc,
) -> Result<ApiResource, CmdError> {
    let api_version = doc_api_version(doc).ok_or_else(|| {
        err_cold(
            CmdErrorKind::Decode,
            "resource manifest is missing apiVersion",
        )
    })?;
    let kind = doc_kind(doc)
        .ok_or_else(|| err_cold(CmdErrorKind::Decode, "resource manifest is missing kind"))?;
    let (group, version) = split_api_version(api_version);
    ctx.resolve_gvk(group, version, kind).await
}

/// Resolves a kubectl resource token through the context REST mapper.
///
/// # Errors
/// Returns a not-found error when the resource token is unknown.
pub fn resolve_resource_token(ctx: &CommandContext, token: &str) -> Result<ApiResource, CmdError> {
    ctx.mapper().resolve(token).cloned().map_err(CmdError::from)
}

/// Returns `true` when `resource` denotes a CustomResourceDefinition.
#[must_use]
pub fn is_crd_resource(resource: &ApiResource) -> bool {
    resource
        .kind
        .eq_ignore_ascii_case("CustomResourceDefinition")
        || resource
            .resource
            .eq_ignore_ascii_case("customresourcedefinitions")
}

/// Computes the namespace for an object operation.
///
/// Cluster-scoped resources and `all_namespaces` requests return `None`.
#[must_use]
pub fn namespace_for(
    resource: &ApiResource,
    explicit: Option<&str>,
    all_namespaces: bool,
    default_namespace: &str,
    object_namespace: Option<&str>,
) -> Option<String> {
    if resource.scope == ResourceScope::Cluster || all_namespaces {
        return None;
    }
    explicit
        .filter(|value| !value.is_empty())
        .or_else(|| object_namespace.filter(|value| !value.is_empty()))
        .map_or_else(
            || Some(default_namespace.to_owned()),
            |value| Some(value.to_owned()),
        )
}

/// Returns the singular resource name used in status lines.
#[must_use]
pub fn singular_name(resource: &ApiResource) -> &str {
    if resource.singular_name.is_empty() {
        resource.resource.as_str()
    } else {
        resource.singular_name.as_str()
    }
}

/// Returns the group-qualified resource name used by `-o name` and status lines.
///
/// Kubectl derives the prefix from the lowercase Kind when available (for example
/// `kind.mygroup.example.com` for a CRD with `kind: Kind`, `singularName: resource`),
/// falling back to the singular or plural resource name when Kind is empty.
#[must_use]
pub fn qualified_singular_name(resource: &ApiResource) -> String {
    let base = if resource.kind.is_empty() {
        singular_name(resource).to_owned()
    } else {
        resource.kind.to_ascii_lowercase()
    };
    if resource.group.is_empty() {
        base
    } else {
        format!("{base}.{}", resource.group)
    }
}

/// Extracts the REST [`Gvr`] for a resource.
#[must_use]
pub fn resource_gvr(resource: &ApiResource) -> Gvr {
    resource.gvr()
}

/// Serializes a document into compact canonical JSON bytes.
///
/// # Errors
/// Returns a transform error when JSON encoding fails.
pub fn doc_to_json_bytes(doc: &DynDoc) -> Result<Vec<u8>, CmdError> {
    let mut buffer = ScratchBuf::new();
    encode_json(doc, &mut buffer)?;
    Ok(buffer.as_slice().to_vec())
}

/// Serializes a document into compact canonical JSON text.
///
/// # Errors
/// Returns a transform error when JSON encoding fails.
pub fn doc_to_json_string(doc: &DynDoc) -> Result<String, CmdError> {
    let mut buffer = ScratchBuf::new();
    encode_json(doc, &mut buffer)?;
    Ok(buffer.as_str().to_owned())
}

/// Serializes a document into canonical YAML text.
///
/// # Errors
/// Returns a transform error when YAML encoding fails.
pub fn doc_to_yaml_string(doc: &DynDoc) -> Result<String, CmdError> {
    let mut buffer = ScratchBuf::new();
    encode_yaml(doc, &mut buffer)?;
    Ok(buffer.as_str().to_owned())
}

/// Parses JSON bytes into a fresh document.
///
/// # Errors
/// Returns a decode error when JSON parsing fails.
pub fn doc_from_json_bytes(bytes: &[u8]) -> Result<DynDoc, CmdError> {
    parse_json(bytes, ParseLimits::default())
        .map_err(|error| err_cold(CmdErrorKind::Decode, format!("invalid JSON: {error}")))
}

/// Sets `metadata.<field>` to a string value via a JSON merge patch.
///
/// # Errors
/// Returns a transform error when the merge patch cannot be applied.
pub fn set_metadata_string(doc: &DynDoc, field: &str, value: &str) -> Result<DynDoc, CmdError> {
    let mut patch = DynDoc::new_null();
    {
        let mut builder = patch.builder();
        let value_id = builder.push_str(value);
        let metadata = builder.push_object(&[(field, value_id)])?;
        let root = builder.push_object(&[("metadata", metadata)])?;
        builder.set_root(root);
    }
    Ok(apply_merge_patch(doc, &patch)?)
}

/// Removes the named fields from `metadata` via a JSON merge patch.
///
/// # Errors
/// Returns a transform error when the merge patch cannot be applied.
pub fn strip_metadata_fields(doc: &DynDoc, fields: &[&str]) -> Result<DynDoc, CmdError> {
    if fields.is_empty() {
        return copy_doc(doc);
    }
    let mut patch = DynDoc::new_null();
    {
        let mut builder = patch.builder();
        let mut entries: Vec<(&str, NodeId)> = Vec::with_capacity(fields.len());
        for field in fields {
            entries.push((*field, builder.push_null()));
        }
        let metadata = builder.push_object(&entries)?;
        let root = builder.push_object(&[("metadata", metadata)])?;
        builder.set_root(root);
    }
    Ok(apply_merge_patch(doc, &patch)?)
}

/// Removes a top-level field via a JSON merge patch.
///
/// # Errors
/// Returns a transform error when the merge patch cannot be applied.
pub fn remove_root_field(doc: &DynDoc, field: &str) -> Result<DynDoc, CmdError> {
    let mut patch = DynDoc::new_null();
    {
        let mut builder = patch.builder();
        let value = builder.push_null();
        let root = builder.push_object(&[(field, value)])?;
        builder.set_root(root);
    }
    Ok(apply_merge_patch(doc, &patch)?)
}

/// Sets a metadata `labels` or `annotations` entry via a JSON merge patch.
///
/// # Errors
/// Returns a transform error when the merge patch cannot be applied.
pub fn set_metadata_map_value(
    doc: &DynDoc,
    map_field: &str,
    key: &str,
    value: Option<&str>,
) -> Result<DynDoc, CmdError> {
    let mut patch = DynDoc::new_null();
    {
        let mut builder = patch.builder();
        let entry_val = match value {
            Some(text) => builder.push_str(text),
            None => builder.push_null(),
        };
        let map = builder.push_object(&[(key, entry_val)])?;
        let metadata = builder.push_object(&[(map_field, map)])?;
        let root = builder.push_object(&[("metadata", metadata)])?;
        builder.set_root(root);
    }
    Ok(apply_merge_patch(doc, &patch)?)
}

/// Sets an object metadata annotation to a string value.
///
/// # Errors
/// Returns a transform error when the merge patch cannot be applied.
pub fn set_annotation(doc: &DynDoc, key: &str, value: &str) -> Result<DynDoc, CmdError> {
    set_metadata_map_value(doc, "annotations", key, Some(value))
}

/// Applies a Kubernetes strategic merge patch to a document using built-in rules.
///
/// # Errors
/// Returns a transform error when the patch is malformed.
pub fn strategic_merge_docs(target: &DynDoc, patch: &DynDoc) -> Result<DynDoc, CmdError> {
    Ok(kctl_patch::apply_strategic_merge_patch(
        target,
        patch,
        &SmpSchemaLookup::new(),
    )?)
}

/// Applies a Kubernetes strategic merge patch and reports root deletion as `None`.
///
/// # Errors
/// Returns a transform error when the patch is malformed.
pub fn strategic_merge_docs_outcome(
    target: &DynDoc,
    patch: &DynDoc,
) -> Result<Option<DynDoc>, CmdError> {
    match apply_strategic_merge_patch_outcome(target, patch, &SmpSchemaLookup::new())? {
        kctl_patch::SmpOutcome::Merged(doc) => Ok(Some(doc)),
        kctl_patch::SmpOutcome::Deleted => Ok(None),
    }
}

/// Builds a simple empty object document.
#[must_use]
pub fn empty_object_doc() -> DynDoc {
    let mut doc = DynDoc::new_null();
    {
        let mut builder = doc.builder();
        if let Ok(root) = builder.push_object(&[]) {
            builder.set_root(root);
        }
    }
    doc
}

/// Returns `true` when a document is an object with no entries.
#[must_use]
pub fn is_empty_object(doc: &DynDoc) -> bool {
    let root = doc.root();
    doc.object(root).is_some_and(<[_]>::is_empty)
}

/// Copies a document root into a fresh document.
///
/// # Errors
/// Currently infallible; returns a command error for future-proofing.
pub fn copy_doc(src: &DynDoc) -> Result<DynDoc, CmdError> {
    let mut out = DynDoc::new_null();
    let id = {
        let mut builder = out.builder();
        let id = builder.copy_subtree(src, src.root());
        builder.set_root(id);
        id
    };
    let _ = id;
    Ok(out)
}

/// Writes a single status line to `out`.
///
/// # Errors
/// Returns an I/O error when writing fails.
pub fn write_status_line(out: &mut impl std::io::Write, line: &str) -> Result<(), CmdError> {
    out.write_all(line.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .map_err(|error| io_error("write output", &error))
}

pub(crate) fn io_error(action: &str, error: &std::io::Error) -> CmdError {
    err_cold(CmdErrorKind::Io, format!("failed to {action}: {error}"))
}
