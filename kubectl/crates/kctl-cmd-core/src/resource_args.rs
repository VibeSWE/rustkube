//! Positional resource arguments, read the way upstream kubectl reads them.
//!
//! Mirrors `Builder.ResourceTypeOrNameArgs` in cli-runtime's `pkg/resource/builder.go`: nothing is
//! trimmed or skipped, so a command upstream refuses is refused here before any request is sent.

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

/// Why `value` cannot be one URL path segment, in client-go's words (`IsValidPathSegmentName`).
fn path_segment_problem(value: &str) -> Option<String> {
    if matches!(value, "." | "..") {
        return Some(format!("may not be '{value}'"));
    }
    let problems: Vec<String> = ['/', '%']
        .into_iter()
        .filter(|&ch| value.contains(ch))
        .map(|ch| format!("may not contain '{ch}'"))
        .collect();
    (!problems.is_empty()).then(|| problems.join(" "))
}

/// Rejects names that cannot be one URL path segment, as client-go does.
///
/// An empty name matters most: it would address the whole collection.
///
/// # Errors
/// Returns client-go's message for an empty name, `.`, `..`, or a name containing `/` or `%`.
pub(crate) fn validate_name(name: &str) -> Result<(), CmdError> {
    if name.is_empty() {
        return Err(CmdError::plain("resource name may not be empty"));
    }
    match path_segment_problem(name) {
        Some(problem) => Err(CmdError::plain(format!(
            "invalid resource name {name:?}: [{problem}]"
        ))),
        None => Ok(()),
    }
}

/// Rejects namespaces that cannot be one URL path segment, as client-go does.
///
/// Only for namespaced resources: the namespace is not part of a cluster-scoped object's path.
///
/// # Errors
/// Returns client-go's message for `.`, `..`, or a namespace containing `/` or `%`.
pub(crate) fn validate_namespace(namespace: &str) -> Result<(), CmdError> {
    match path_segment_problem(namespace) {
        Some(problem) => Err(CmdError::plain(format!(
            "invalid namespace {namespace:?}: [{problem}]"
        ))),
        None => Ok(()),
    }
}
