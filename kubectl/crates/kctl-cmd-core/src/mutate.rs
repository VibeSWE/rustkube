//! `kctl create` and `kctl replace` commands with built-in ConfigMap/Secret generators.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use kctl_client::{CreateOptions, DeleteOptions, GetOptions, KubeClient, UpdateOptions};
use kctl_discovery::ApiResource;
use kctl_dyndoc::{DynDoc, NodeId};
use kctl_kubeconfig::encode_base64;
use kctl_wire::MIME_JSON;

use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::{
    DryRunMode, collect_source_docs, doc_namespace, load_path_docs, namespace_for,
    require_doc_name, resolve_doc_resource, set_metadata_string, singular_name, write_status_line,
};

/// Arguments for the `create` command.
#[derive(Clone, Debug, Default)]
pub struct CreateArgs {
    /// Manifest file, directory, or `-` for stdin.
    pub filename: Option<PathBuf>,
    /// Recursively traverse directories passed to `filename`.
    pub filename_recursive: bool,
    /// Generator resource kind (`namespace`, `configmap`, or `secret`).
    pub generator: Option<String>,
    /// Generated object name.
    pub name: Option<String>,
    /// `--from-literal` entries (`key=value`).
    pub literals: Vec<String>,
    /// `--from-file` entries (`path` or `key=path`).
    pub from_files: Vec<String>,
    /// `--from-env-file` paths.
    pub from_env_files: Vec<String>,
    /// Secret type (defaults to `Opaque`).
    pub secret_type: Option<String>,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
}

/// Arguments for the `replace` command.
#[derive(Clone, Debug, Default)]
pub struct ReplaceArgs {
    /// Manifest file, directory, or `-` for stdin.
    pub filename: Option<PathBuf>,
    /// Recursively traverse directories passed to `filename`.
    pub filename_recursive: bool,
    /// Delete and recreate the object instead of issuing `PUT`.
    pub force: bool,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Explicit namespace override.
    pub namespace: Option<String>,
}

fn parse_literal(raw: &str) -> Result<(String, String), CmdError> {
    let Some((key, value)) = raw.split_once('=') else {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("literal `{raw}` must be in key=value form"),
        ));
    };
    if key.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            format!("literal `{raw}` has an empty key"),
        ));
    }
    Ok((key.to_owned(), value.to_owned()))
}

fn parse_file_spec(raw: &str) -> Result<(String, PathBuf), CmdError> {
    let (key, path) = match raw.split_once('=') {
        Some((key, path)) if !key.is_empty() => (key.to_owned(), PathBuf::from(path)),
        _ => {
            let path = PathBuf::from(raw);
            let key = path
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| !name.is_empty())
                .unwrap_or(raw)
                .to_owned();
            (key, path)
        }
    };
    Ok((key, path))
}

fn read_text_file(path: &Path) -> Result<String, CmdError> {
    fs::read_to_string(path).map_err(|error| {
        err_cold(
            CmdErrorKind::Io,
            format!("failed to read {}: {error}", path.display()),
        )
    })
}

fn read_bytes_file(path: &Path) -> Result<Vec<u8>, CmdError> {
    fs::read(path).map_err(|error| {
        err_cold(
            CmdErrorKind::Io,
            format!("failed to read {}: {error}", path.display()),
        )
    })
}

fn parse_env_file(content: &str) -> Result<Vec<(String, String)>, CmdError> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            return Err(err_cold(
                CmdErrorKind::Decode,
                format!("env file line `{trimmed}` is missing `=`"),
            ));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(err_cold(
                CmdErrorKind::Decode,
                "env file contains an empty key",
            ));
        }
        entries.push((key.to_owned(), value.trim().to_owned()));
    }
    Ok(entries)
}

fn build_generated_doc(
    api_version: &str,
    kind: &str,
    name: &str,
    namespace: Option<&str>,
    type_field: Option<(&str, &str)>,
    data: &BTreeMap<String, String>,
) -> Result<DynDoc, CmdError> {
    let mut doc = DynDoc::new_null();
    {
        let mut builder = doc.builder();
        let mut metadata_entries: Vec<(&str, NodeId)> = Vec::new();
        metadata_entries.push(("name", builder.push_str(name)));
        if let Some(ns) = namespace {
            metadata_entries.push(("namespace", builder.push_str(ns)));
        }
        let metadata = builder.push_object(&metadata_entries)?;
        let mut data_ids: Vec<(String, NodeId)> = Vec::with_capacity(data.len());
        for (key, value) in data {
            data_ids.push((key.clone(), builder.push_str(value)));
        }
        let data_refs: Vec<(&str, NodeId)> = data_ids
            .iter()
            .map(|(key, id)| (key.as_str(), *id))
            .collect();
        let data_id = builder.push_object(&data_refs)?;
        let mut root_entries: Vec<(&str, NodeId)> = Vec::new();
        root_entries.push(("apiVersion", builder.push_str(api_version)));
        root_entries.push(("kind", builder.push_str(kind)));
        root_entries.push(("metadata", metadata));
        if let Some((field, value)) = type_field {
            root_entries.push((field, builder.push_str(value)));
        }
        root_entries.push(("data", data_id));
        let root = builder.push_object(&root_entries)?;
        builder.set_root(root);
    }
    Ok(doc)
}

async fn create_doc(
    client: &KubeClient,
    resource: &ApiResource,
    namespace: Option<&str>,
    name: &str,
    doc: &DynDoc,
    args: &CreateArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let suffix = args.dry_run.status_suffix();
    if args.dry_run != DryRunMode::Client {
        let body = crate::manifest::doc_to_json_bytes(doc)?;
        let options = CreateOptions {
            dry_run: args.dry_run.api_value().map(str::to_owned),
            accept: Some(MIME_JSON.to_owned()),
            ..CreateOptions::default()
        };
        let _response = client
            .create(&resource.gvr(), namespace, &body, &options)
            .await?;
    }
    let line = format!("{}/{name} created{suffix}", singular_name(resource));
    write_status_line(out, &line)
}

/// Executes `create` from manifests or a built-in generator.
///
/// # Errors
/// Returns a command error for argument, manifest, generator, API, or I/O failures.
#[allow(clippy::too_many_lines)]
pub async fn run_create(
    ctx: &CommandContext,
    args: &CreateArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    if let Some(filename) = &args.filename {
        let docs = load_path_docs(filename, args.filename_recursive)?;
        for doc in docs {
            let resource = resolve_doc_resource(ctx, &doc)?;
            let name = require_doc_name(&doc)?;
            let namespace = namespace_for(
                &resource,
                args.namespace.as_deref(),
                false,
                ctx.default_namespace(),
                doc_namespace(&doc),
            );
            let mut desired = doc;
            if let Some(ns) = namespace.as_deref() {
                if doc_namespace(&desired) != Some(ns) {
                    desired = set_metadata_string(&desired, "namespace", ns)?;
                }
            }
            create_doc(
                client,
                &resource,
                namespace.as_deref(),
                &name,
                &desired,
                args,
                out,
            )
            .await?;
        }
        return Ok(());
    }
    let generator = args
        .generator
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            err_cold(
                CmdErrorKind::Usage,
                "create requires -f/--filename or a generator resource (namespace, configmap, secret)",
            )
        })?;
    let name = args
        .name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| err_cold(CmdErrorKind::Usage, "generator requires a name"))?;
    let lowered = generator.to_ascii_lowercase();
    match lowered.as_str() {
        "namespace" | "namespaces" | "ns" => {
            let resource = crate::manifest::resolve_resource_token(ctx, "namespace")?;
            let doc = build_generated_doc("v1", "Namespace", name, None, None, &BTreeMap::new())?;
            create_doc(client, &resource, None, name, &doc, args, out).await
        }
        "configmap" | "configmaps" | "cm" => {
            let resource = crate::manifest::resolve_resource_token(ctx, "configmap")?;
            let namespace = Some(ctx.effective_namespace(args.namespace.as_deref()));
            let mut data = BTreeMap::new();
            for literal in &args.literals {
                let (key, value) = parse_literal(literal)?;
                data.insert(key, value);
            }
            for spec in &args.from_files {
                let (key, path) = parse_file_spec(spec)?;
                data.insert(key, read_text_file(&path)?);
            }
            for env_path in &args.from_env_files {
                let content = read_text_file(Path::new(env_path))?;
                for (key, value) in parse_env_file(&content)? {
                    data.insert(key, value);
                }
            }
            let doc =
                build_generated_doc("v1", "ConfigMap", name, namespace.as_deref(), None, &data)?;
            create_doc(
                client,
                &resource,
                namespace.as_deref(),
                name,
                &doc,
                args,
                out,
            )
            .await
        }
        "secret" => {
            let resource = crate::manifest::resolve_resource_token(ctx, "secret")?;
            let namespace = Some(ctx.effective_namespace(args.namespace.as_deref()));
            let mut data = BTreeMap::new();
            for literal in &args.literals {
                let (key, value) = parse_literal(literal)?;
                data.insert(key, encode_base64(value.as_bytes()));
            }
            for spec in &args.from_files {
                let (key, path) = parse_file_spec(spec)?;
                let bytes = read_bytes_file(&path)?;
                data.insert(key, encode_base64(&bytes));
            }
            for env_path in &args.from_env_files {
                let content = read_text_file(Path::new(env_path))?;
                for (key, value) in parse_env_file(&content)? {
                    data.insert(key, encode_base64(value.as_bytes()));
                }
            }
            let secret_type = args
                .secret_type
                .clone()
                .unwrap_or_else(|| "Opaque".to_owned());
            let doc = build_generated_doc(
                "v1",
                "Secret",
                name,
                namespace.as_deref(),
                Some(("type", secret_type.as_str())),
                &data,
            )?;
            create_doc(
                client,
                &resource,
                namespace.as_deref(),
                name,
                &doc,
                args,
                out,
            )
            .await
        }
        other => Err(err_cold(
            CmdErrorKind::Usage,
            format!("unsupported create generator `{other}`"),
        )),
    }
}

/// Executes `replace` using `PUT` updates or `--force` delete-and-recreate.
///
/// # Errors
/// Returns a command error for argument, manifest, API, or I/O failures.
#[allow(clippy::too_many_lines)]
pub async fn run_replace(
    ctx: &CommandContext,
    args: &ReplaceArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let docs = collect_source_docs(
        args.filename.as_deref(),
        args.filename_recursive,
        None,
        None,
    )?;
    let suffix = args.dry_run.status_suffix();
    for doc in docs {
        let resource = resolve_doc_resource(ctx, &doc)?;
        let name = require_doc_name(&doc)?;
        let namespace = namespace_for(
            &resource,
            args.namespace.as_deref(),
            false,
            ctx.default_namespace(),
            doc_namespace(&doc),
        );
        let mut desired = doc;
        if let Some(ns) = namespace.as_deref() {
            if doc_namespace(&desired) != Some(ns) {
                desired = set_metadata_string(&desired, "namespace", ns)?;
            }
        }
        if args.force {
            if args.dry_run != DryRunMode::Client {
                let delete_options = DeleteOptions {
                    dry_run: args.dry_run.api_value().map(str::to_owned),
                    accept: Some(MIME_JSON.to_owned()),
                    ..DeleteOptions::default()
                };
                match client
                    .delete(
                        &resource.gvr(),
                        namespace.as_deref(),
                        &name,
                        &delete_options,
                    )
                    .await
                {
                    Ok(_response) => {}
                    Err(error) if error.kind() == kctl_client::ClientErrorKind::NotFound => {}
                    Err(error) => return Err(CmdError::from(error)),
                }
                let body = crate::manifest::doc_to_json_bytes(&desired)?;
                let create_options = CreateOptions {
                    dry_run: args.dry_run.api_value().map(str::to_owned),
                    accept: Some(MIME_JSON.to_owned()),
                    ..CreateOptions::default()
                };
                let _response = client
                    .create(
                        &resource.gvr(),
                        namespace.as_deref(),
                        &body,
                        &create_options,
                    )
                    .await?;
            }
        } else if args.dry_run != DryRunMode::Client {
            let get_options = GetOptions {
                accept: Some(MIME_JSON.to_owned()),
                ..GetOptions::default()
            };
            let response = client
                .get(&resource.gvr(), namespace.as_deref(), &name, &get_options)
                .await?;
            let live = response.json_doc()?;
            let desired = match crate::manifest::doc_resource_version(&live) {
                Some(version) if crate::manifest::doc_resource_version(&desired).is_none() => {
                    set_metadata_string(&desired, "resourceVersion", version)?
                }
                _ => desired,
            };
            let body = crate::manifest::doc_to_json_bytes(&desired)?;
            let update_options = UpdateOptions {
                dry_run: args.dry_run.api_value().map(str::to_owned),
                accept: Some(MIME_JSON.to_owned()),
                ..UpdateOptions::default()
            };
            let _response = client
                .update(
                    &resource.gvr(),
                    namespace.as_deref(),
                    &name,
                    &body,
                    &update_options,
                )
                .await?;
        }
        let line = format!("{}/{name} replaced{suffix}", singular_name(&resource));
        write_status_line(out, &line)?;
    }
    Ok(())
}
