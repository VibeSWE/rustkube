//! Positional resource arguments, read the way upstream kubectl reads them.
//!
//! Mirrors `Builder.ResourceTypeOrNameArgs` in cli-runtime's `pkg/resource/builder.go`: nothing is
//! trimmed or skipped, so a command upstream refuses is refused here before any request is sent.

use kctl_discovery::ApiResource;

use crate::context::CommandContext;
use crate::error::CmdError;

/// Positional arguments of a command that takes `TYPE[,TYPE] [NAME...]` or `TYPE/NAME...`.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ResourceArgs {
    /// `TYPE/NAME` pairs, including `TYPE,TYPE NAME...` expanded to one pair per type and name.
    Pairs(Vec<(String, String)>),
    /// Distinct types with the names that follow them (at most one type when there are names).
    Types {
        /// Resource types, short names, kinds, or categories.
        types: Vec<String>,
        /// Object names; empty when the objects are chosen by a selector or `--all`.
        names: Vec<String>,
    },
}

/// Splits on commas and drops repeats, keeping empty and padded parts as they are.
fn split_types(arg: &str) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for part in arg.split(',') {
        if !out.contains(&part) {
            out.push(part);
        }
    }
    out
}

fn split_pair(arg: &str) -> Result<(String, String), CmdError> {
    let (resource, name) = arg.split_once('/').unwrap_or((arg, ""));
    if name.contains('/') {
        return Err(CmdError::plain(
            "arguments in resource/name form may not have more than one slash",
        ));
    }
    if resource.is_empty() || name.is_empty() || split_types(resource).len() != 1 {
        return Err(CmdError::plain(
            "arguments in resource/name form must have a single resource and name",
        ));
    }
    Ok((resource.to_owned(), name.to_owned()))
}

/// Parses all positional arguments, in command-line order.
///
/// # Errors
/// Returns upstream's message when `TYPE/NAME` is malformed or mixed with separate arguments.
pub(crate) fn parse_resource_args(args: &[&str]) -> Result<ResourceArgs, CmdError> {
    let Some((first, names)) = args.split_first() else {
        return Ok(ResourceArgs::Types {
            types: Vec::new(),
            names: Vec::new(),
        });
    };
    let types = split_types(first);
    if types.len() > 1 && !names.is_empty() {
        let mut pairs = Vec::new();
        for resource in types {
            for name in names {
                pairs.push(split_pair(&format!("{resource}/{name}"))?);
            }
        }
        return Ok(ResourceArgs::Pairs(pairs));
    }
    let with_slash = args.iter().filter(|arg| arg.contains('/')).count();
    if with_slash == args.len() {
        let pairs = args.iter().map(|arg| split_pair(arg));
        return pairs.collect::<Result<_, _>>().map(ResourceArgs::Pairs);
    }
    if with_slash > 0 {
        // The unclosed parenthesis is upstream's.
        return Err(CmdError::plain(
            "there is no need to specify a resource type as a separate argument when passing \
             arguments in resource/name form (e.g. 'kubectl get resource/<resource_name>' instead \
             of 'kubectl get resource resource/<resource_name>'",
        ));
    }
    Ok(ResourceArgs::Types {
        types: types.into_iter().map(str::to_owned).collect(),
        names: names.iter().map(|name| (*name).to_owned()).collect(),
    })
}

/// Resolves one type token exactly as written; the mapper alone would ignore padding.
pub(crate) async fn resolve_type(
    ctx: &CommandContext,
    token: &str,
) -> Result<ApiResource, CmdError> {
    if token.is_empty() || token.trim() != token {
        return Err(CmdError::plain(format!(
            "the server doesn't have a resource type {token:?}"
        )));
    }
    ctx.resolve_resource(token).await
}

/// Resolves type tokens, expanding categories such as `all`, to distinct resources.
pub(crate) async fn resolve_types(
    ctx: &CommandContext,
    tokens: &[String],
) -> Result<Vec<ApiResource>, CmdError> {
    let expand = |token: &String| -> Vec<ApiResource> {
        // The mapper ignores case in category names; upstream does not.
        ctx.mapper()
            .expand_category(token)
            .into_iter()
            .filter(|resource| resource.categories.contains(token))
            .cloned()
            .collect()
    };
    let mut out: Vec<ApiResource> = Vec::new();
    for token in tokens {
        let mut resolved = expand(token);
        if resolved.is_empty() {
            match resolve_type(ctx, token).await {
                Ok(resource) => resolved.push(resource),
                Err(error) => {
                    // The failed lookup may have refreshed discovery.
                    resolved = expand(token);
                    if resolved.is_empty() {
                        return Err(error);
                    }
                }
            }
        }
        for resource in resolved {
            if !out.iter().any(|seen| seen.gvr() == resource.gvr()) {
                out.push(resource);
            }
        }
    }
    Ok(out)
}
