//! `kctl delete` command for named resources, selectors, `--all`, and manifest sources.

use std::path::PathBuf;

use kctl_client::{DeleteOptions, KubeClient, ListOptions};
use kctl_discovery::ApiResource;

use crate::context::CommandContext;
use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::{
    DryRunMode, collect_source_docs, doc_name, doc_namespace, namespace_for, require_doc_name,
    resolve_doc_resource, singular_name, write_status_line,
};

/// Arguments for the `delete` command.
#[derive(Clone, Debug, Default)]
pub struct DeleteArgs {
    /// Resource type tokens (comma-separated, `resource/name` syntax supported).
    pub resources: Vec<String>,
    /// Object names to delete for the requested resource(s).
    pub names: Vec<String>,
    /// Manifest file, directory, or `-` for stdin.
    pub filename: Option<PathBuf>,
    /// Recursively traverse directories passed to `filename`.
    pub filename_recursive: bool,
    /// Kustomize directory to build and delete (`-k`).
    pub kustomize: Option<PathBuf>,
    /// Optional `--load-restrictor` value for `-k`.
    pub load_restrictor: Option<String>,
    /// Label selector expression.
    pub selector: Option<String>,
    /// Delete every resource matching the selector (or all objects of the type).
    pub all: bool,
    /// Ignore objects that are already absent.
    pub ignore_not_found: bool,
    /// Grace period in seconds.
    pub grace_period: Option<i64>,
    /// Force immediate deletion (grace period 0).
    pub force: bool,
    /// Cascade policy (`background`, `foreground`, or `orphan`).
    pub cascade: Option<String>,
    /// Dry-run execution mode.
    pub dry_run: DryRunMode,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// When `true`, delete across all namespaces.
    pub all_namespaces: bool,
}

fn parse_cascade(value: Option<&str>) -> Result<Option<String>, CmdError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) => match text.to_ascii_lowercase().as_str() {
            "background" => Ok(Some("Background".to_owned())),
            "foreground" => Ok(Some("Foreground".to_owned())),
            "orphan" => Ok(Some("Orphan".to_owned())),
            other => Err(err_cold(
                CmdErrorKind::Usage,
                format!(
                    "invalid cascade policy `{other}`; expected background, foreground, or orphan"
                ),
            )),
        },
    }
}

/// Executes `delete` and writes one deletion status line per object to `out`.
///
/// # Errors
/// Returns a command error for argument, resolution, API, decode, or I/O failures.
#[allow(clippy::too_many_lines)]
pub async fn run_delete(
    ctx: &CommandContext,
    args: &DeleteArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    let delete_options = DeleteOptions {
        dry_run: args.dry_run.api_value().map(str::to_owned),
        grace_period_seconds: args.grace_period.or_else(|| args.force.then_some(0)),
        propagation_policy: parse_cascade(args.cascade.as_deref())?,
        ..DeleteOptions::default()
    };
    if args.filename.is_some() || args.kustomize.is_some() {
        let docs = collect_source_docs(
            args.filename.as_deref(),
            args.filename_recursive,
            args.kustomize.as_deref(),
            args.load_restrictor.as_deref(),
        )?;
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
            delete_one(
                client,
                &resource,
                namespace.as_deref(),
                &name,
                &delete_options,
                args,
                out,
            )
            .await?;
        }
        return Ok(());
    }
    if args.resources.is_empty() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "you must specify the type of resource to delete",
        ));
    }
    let any_names = !args.names.is_empty();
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
            match ctx.mapper().resolve(resource_token) {
                Ok(resource) => {
                    let resource = resource.clone();
                    delete_resource(
                        ctx,
                        client,
                        &resource,
                        inline_name,
                        any_names,
                        args,
                        &delete_options,
                        out,
                    )
                    .await?;
                }
                Err(resolve_err) => {
                    let expanded = ctx.mapper().expand_category(resource_token);
                    if expanded.is_empty() {
                        return Err(CmdError::from(resolve_err));
                    }
                    for resource in expanded {
                        let resource = resource.clone();
                        delete_resource(
                            ctx,
                            client,
                            &resource,
                            inline_name.clone(),
                            any_names,
                            args,
                            &delete_options,
                            out,
                        )
                        .await?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn delete_resource(
    ctx: &CommandContext,
    client: &KubeClient,
    resource: &ApiResource,
    inline_name: Option<String>,
    any_names: bool,
    args: &DeleteArgs,
    delete_options: &DeleteOptions,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let namespace = if resource.is_namespaced() {
        if args.all_namespaces {
            None
        } else {
            Some(ctx.effective_namespace(args.namespace.as_deref()))
        }
    } else {
        None
    };
    if let Some(name) = inline_name {
        return delete_one(
            client,
            resource,
            namespace.as_deref(),
            &name,
            delete_options,
            args,
            out,
        )
        .await;
    }
    if any_names {
        for name in &args.names {
            delete_one(
                client,
                resource,
                namespace.as_deref(),
                name,
                delete_options,
                args,
                out,
            )
            .await?;
        }
        return Ok(());
    }
    if args.selector.is_none() && !args.all {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "resource(s) were provided, but no name, --all, or -l selector was specified",
        ));
    }
    let list_options = ListOptions {
        label_selector: args.selector.clone(),
        ..ListOptions::default()
    };
    let docs = client
        .list_all_pages(&resource.gvr(), namespace.as_deref(), &list_options)
        .await?;
    for doc in docs {
        let Some(name) = doc_name(&doc) else {
            continue;
        };
        delete_one(
            client,
            resource,
            namespace.as_deref(),
            name,
            delete_options,
            args,
            out,
        )
        .await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn delete_one(
    client: &KubeClient,
    resource: &ApiResource,
    namespace: Option<&str>,
    name: &str,
    delete_options: &DeleteOptions,
    args: &DeleteArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let suffix = args.dry_run.status_suffix();
    if args.dry_run != DryRunMode::Client {
        match client
            .delete(&resource.gvr(), namespace, name, delete_options)
            .await
        {
            Ok(_response) => {}
            Err(error)
                if args.ignore_not_found
                    && error.kind() == kctl_client::ClientErrorKind::NotFound =>
            {
                return Ok(());
            }
            Err(error) => return Err(CmdError::from(error)),
        }
    }
    let line = format!("{} \"{name}\" deleted{suffix}", singular_name(resource));
    write_status_line(out, &line)
}
