//! Full static argv parser mapping flags into `kctl-cmd-core` argument structs.

use std::path::PathBuf;

use kctl_cmd_core::output::OutputFormat;
use kctl_cmd_core::{
    ApiResourcesArgs, ApiResourcesFormat, ApplyArgs, ApplySubcommand, ConfigAction, ConfigArgs,
    CreateArgs, DeleteArgs, DiffArgs, DryRunMode, GetArgs, GlobalFlags, KustomizeArgs, MetaArgs,
    PatchArgs, PatchKind, ReplaceArgs, VersionArgs, WaitArgs, parse_duration,
    parse_load_restrictor,
};
use kctl_cmd_stream::{
    AttachArgs, CpArgs, DebugArgs, ExecArgs, LogsArgs, PortForwardArgs, ProxyArgs,
};
use kctl_cmd_workloads::{
    AuthCanIArgs, AuthReconcileArgs, AuthWhoamiArgs, AutoscaleArgs, CertificateArgs,
    CertificateDecision, CordonArgs, DescribeArgs, DrainArgs, EditArgs, EventsArgs, ExplainArgs,
    ExposeArgs, RolloutAction, RolloutArgs, RunArgs, ScaleArgs, SetAction, SetArgs, TaintArgs,
    TopArgs, TopTarget, UncordonArgs,
};

use crate::completion::CompletionShell;
use crate::{Command, Invocation, KctlError, err_cold};

/// Parsed full command dispatched outside the zero-allocation fast path.
#[derive(Debug)]
pub(crate) enum InvocationKind {
    Get {
        flags: GlobalFlags,
        args: GetArgs,
    },
    Apply {
        flags: GlobalFlags,
        args: ApplyArgs,
    },
    Kustomize(KustomizeArgs),
    Delete {
        flags: GlobalFlags,
        args: DeleteArgs,
    },
    Patch {
        flags: GlobalFlags,
        args: PatchArgs,
    },
    Create {
        flags: GlobalFlags,
        args: Box<CreateArgs>,
    },
    Replace {
        flags: GlobalFlags,
        args: ReplaceArgs,
    },
    Diff {
        flags: GlobalFlags,
        args: DiffArgs,
    },
    Wait {
        flags: GlobalFlags,
        args: WaitArgs,
    },
    Label {
        flags: GlobalFlags,
        args: MetaArgs,
    },
    Annotate {
        flags: GlobalFlags,
        args: MetaArgs,
    },
    Config(ConfigArgs),
    ApiResources {
        flags: GlobalFlags,
        args: ApiResourcesArgs,
    },
    ApiVersions {
        flags: GlobalFlags,
    },
    Version {
        flags: GlobalFlags,
        args: VersionArgs,
        output: Option<String>,
    },
    Describe {
        flags: GlobalFlags,
        args: DescribeArgs,
    },
    Explain {
        flags: GlobalFlags,
        args: ExplainArgs,
    },
    Rollout {
        flags: GlobalFlags,
        args: RolloutArgs,
    },
    Scale {
        flags: GlobalFlags,
        args: ScaleArgs,
    },
    Autoscale {
        flags: GlobalFlags,
        args: AutoscaleArgs,
    },
    Set {
        flags: GlobalFlags,
        args: SetArgs,
    },
    Expose {
        flags: GlobalFlags,
        args: ExposeArgs,
    },
    Run {
        flags: GlobalFlags,
        args: RunArgs,
    },
    Top {
        flags: GlobalFlags,
        args: TopArgs,
    },
    Events {
        flags: GlobalFlags,
        args: EventsArgs,
    },
    AuthCanI {
        flags: GlobalFlags,
        args: AuthCanIArgs,
    },
    AuthWhoami {
        flags: GlobalFlags,
        args: AuthWhoamiArgs,
    },
    AuthReconcile {
        flags: GlobalFlags,
        args: AuthReconcileArgs,
    },
    Certificate {
        flags: GlobalFlags,
        args: CertificateArgs,
    },
    Cordon {
        flags: GlobalFlags,
        args: CordonArgs,
    },
    Uncordon {
        flags: GlobalFlags,
        args: UncordonArgs,
    },
    Drain {
        flags: GlobalFlags,
        args: DrainArgs,
    },
    Taint {
        flags: GlobalFlags,
        args: TaintArgs,
    },
    ClusterInfo {
        flags: GlobalFlags,
    },
    Edit {
        flags: GlobalFlags,
        args: EditArgs,
    },
    Logs {
        flags: GlobalFlags,
        args: LogsArgs,
    },
    Exec {
        flags: GlobalFlags,
        args: ExecArgs,
    },
    Attach {
        flags: GlobalFlags,
        args: AttachArgs,
    },
    PortForward {
        flags: GlobalFlags,
        args: PortForwardArgs,
    },
    Cp {
        flags: GlobalFlags,
        args: CpArgs,
    },
    Debug {
        flags: GlobalFlags,
        args: DebugArgs,
    },
    Proxy {
        flags: GlobalFlags,
        args: ProxyArgs,
    },
    Kuberc(crate::kuberc::KubercInvocation),
    PluginList {
        name_only: bool,
    },
    Plugin {
        program: PathBuf,
        args: Vec<String>,
    },
    Complete {
        argv: Vec<String>,
        no_desc: bool,
    },
}

impl InvocationKind {}

struct ParsedGlobals<'a> {
    flags: GlobalFlags,
    insecure_skip_tls_verify_set: bool,
    rest: Vec<&'a str>,
    help: bool,
}

fn match_long<'a>(arg: &'a str, long: &str) -> Option<Option<&'a str>> {
    if arg == long {
        return Some(None);
    }
    arg.strip_prefix(long)
        .and_then(|rest| rest.strip_prefix('='))
        .map(Some)
}

fn match_short_value<'a>(arg: &'a str, short: &str) -> Option<Option<&'a str>> {
    if arg == short {
        return Some(None);
    }
    let rest = arg.strip_prefix(short)?;
    if let Some(value) = rest.strip_prefix('=') {
        return Some(Some(value));
    }
    if !rest.is_empty() && !rest.starts_with('-') {
        return Some(Some(rest));
    }
    None
}

fn match_short_bool<'a>(arg: &'a str, short: &str) -> Option<Option<&'a str>> {
    if arg == short {
        return Some(None);
    }
    arg.strip_prefix(short)
        .and_then(|rest| rest.strip_prefix('='))
        .map(Some)
}

fn short_bool_flag_token(ch: char) -> Option<&'static str> {
    match ch {
        'i' => Some("-i"),
        't' => Some("-t"),
        'w' => Some("-w"),
        'A' => Some("-A"),
        'R' => Some("-R"),
        'q' => Some("-q"),
        'h' => Some("-h"),
        _ => None,
    }
}

fn expand_short_bool_clusters<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut expanded = Vec::with_capacity(args.len());
    let mut after_double_dash = false;
    for &arg in args {
        if after_double_dash {
            expanded.push(arg);
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            expanded.push(arg);
            continue;
        }
        let Some(rest) = arg.strip_prefix('-') else {
            expanded.push(arg);
            continue;
        };
        if rest.is_empty()
            || rest.starts_with('-')
            || rest.len() < 2
            || rest.contains('=')
            || !rest.chars().all(|ch| short_bool_flag_token(ch).is_some())
        {
            expanded.push(arg);
            continue;
        }
        for ch in rest.chars() {
            if let Some(token) = short_bool_flag_token(ch) {
                expanded.push(token);
            }
        }
    }
    expanded
}

fn take_value<'a>(
    args: &'a [&'a str],
    idx: &mut usize,
    inline: Option<&'a str>,
    flag: &str,
) -> Result<&'a str, KctlError> {
    if let Some(value) = inline {
        *idx += 1;
        return Ok(value);
    }
    let Some(&value) = args.get(*idx + 1) else {
        return Err(err_cold(2, format!("flag `{flag}` requires a value")));
    };
    *idx += 2;
    Ok(value)
}

fn parse_bool_text(raw: &str, flag: &str) -> Result<bool, KctlError> {
    if raw.eq_ignore_ascii_case("true")
        || raw.eq_ignore_ascii_case("1")
        || raw.eq_ignore_ascii_case("t")
        || raw.eq_ignore_ascii_case("yes")
    {
        Ok(true)
    } else if raw.eq_ignore_ascii_case("false")
        || raw.eq_ignore_ascii_case("0")
        || raw.eq_ignore_ascii_case("f")
        || raw.eq_ignore_ascii_case("no")
    {
        Ok(false)
    } else {
        Err(err_cold(2, format!("invalid boolean `{raw}` for `{flag}`")))
    }
}

fn take_bool(idx: &mut usize, inline: Option<&str>, flag: &str) -> Result<bool, KctlError> {
    if let Some(raw) = inline {
        *idx += 1;
        parse_bool_text(raw, flag)
    } else {
        *idx += 1;
        Ok(true)
    }
}

fn apply_template_flag(output: &mut Option<String>, value: &str) {
    if value.is_empty() {
        return;
    }
    match output.as_deref().map(str::trim) {
        None | Some("") => {
            *output = Some(format!("go-template={value}"));
        }
        Some(
            fmt @ ("jsonpath"
            | "jsonpath-file"
            | "jsonpath-as-json"
            | "go-template"
            | "template"
            | "go-template-file"
            | "templatefile"
            | "custom-columns"
            | "custom-columns-file"),
        ) => {
            *output = Some(format!("{fmt}={value}"));
        }
        Some(_) => {}
    }
}

pub(crate) fn contains_global_flag(tokens: &[&str]) -> bool {
    tokens.iter().any(|token| is_global_flag_token(token))
}

/// Result of scanning argv for a help request before any `--` terminator.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum HelpRequest {
    Root,
    Topic(&'static str),
}

fn help_flag_index(args: &[&str]) -> Option<usize> {
    for (index, &arg) in args.iter().enumerate() {
        if arg == "--" {
            return None;
        }
        if let Some(inline) = match_long(arg, "--help").or_else(|| match_short_bool(arg, "-h")) {
            let enabled = match inline {
                None => true,
                Some(raw) => parse_bool_text(raw, "--help").unwrap_or(false),
            };
            if enabled {
                return Some(index);
            }
        }
    }
    None
}

pub(crate) fn global_flag_takes_value(token: &str) -> bool {
    if token.contains('=') {
        return false;
    }
    matches!(
        token,
        "--kubeconfig"
            | "--context"
            | "--user"
            | "--cluster"
            | "-n"
            | "--namespace"
            | "-s"
            | "--server"
            | "--token"
            | "--username"
            | "--password"
            | "--client-certificate"
            | "--client-key"
            | "--request-timeout"
            | "--cache-dir"
            | "--as"
            | "--as-group"
            | "--as-uid"
            | "--as-user-extra"
            | "-v"
            | "--v"
            | "-f"
            | "--filename"
            | "-o"
            | "--output"
            | "-l"
            | "--selector"
            | "-L"
            | "--label-columns"
            | "-k"
            | "--kustomize"
            | "--template"
            | "-c"
            | "--container"
            | "--from"
            | "--keys"
            | "--prefix"
            | "--field-manager"
            | "--subresource"
            | "--reason"
            | "--type"
            | "--for"
            | "--types"
            | "--sort-by"
            | "--editor"
    )
}

fn help_topic_from_tokens(tokens: &[&str]) -> Option<&'static str> {
    let mut first: Option<&str> = None;
    let mut second: Option<&str> = None;
    let mut idx = 0usize;
    while let Some(&token) = tokens.get(idx) {
        if token.starts_with('-') {
            idx += if global_flag_takes_value(token) { 2 } else { 1 };
            continue;
        }
        if first.is_none() {
            first = Some(token);
        } else if second.is_none() {
            second = Some(token);
            break;
        }
        idx += 1;
    }
    let first = first?;
    let canonical = TOP_LEVEL_COMMANDS
        .iter()
        .copied()
        .find(|candidate| *candidate == first)?;
    if canonical == "create" {
        match second {
            Some("secret") => return Some("create secret"),
            Some("service") => return Some("create service"),
            _ => {}
        }
    }
    Some(canonical)
}

/// Returns the requested help scope when `--help`/`-h` appears before `--`.
pub(crate) fn help_request(args: &[&str]) -> Option<HelpRequest> {
    let index = help_flag_index(args)?;
    let tokens = args.get(..index).unwrap_or(&[]);
    Some(match help_topic_from_tokens(tokens) {
        Some(topic) => HelpRequest::Topic(topic),
        None => HelpRequest::Root,
    })
}

const TOP_LEVEL_COMMANDS: &[&str] = &[
    "get",
    "apply",
    "kustomize",
    "delete",
    "patch",
    "create",
    "replace",
    "diff",
    "wait",
    "label",
    "annotate",
    "config",
    "kuberc",
    "api-resources",
    "api-versions",
    "version",
    "plugin",
    "completion",
    "describe",
    "explain",
    "rollout",
    "scale",
    "autoscale",
    "set",
    "expose",
    "run",
    "top",
    "events",
    "auth",
    "certificate",
    "cordon",
    "uncordon",
    "drain",
    "taint",
    "cluster-info",
    "edit",
    "logs",
    "exec",
    "attach",
    "port-forward",
    "cp",
    "debug",
    "proxy",
];

pub(crate) fn is_builtin_command(command: &str) -> bool {
    TOP_LEVEL_COMMANDS.contains(&command)
        || matches!(
            command,
            "help" | "-h" | "--help" | "__complete" | "__completeNoDesc"
        )
}

fn levenshtein(left: &str, right: &str) -> usize {
    let left_chars: Vec<char> = left.chars().collect();
    let right_chars: Vec<char> = right.chars().collect();
    let mut previous: Vec<usize> = (0..=right_chars.len()).collect();
    let mut current = vec![0usize; right_chars.len().saturating_add(1)];
    for (row, &left_char) in left_chars.iter().enumerate() {
        if let Some(slot) = current.get_mut(0) {
            *slot = row.saturating_add(1);
        }
        for (column, &right_char) in right_chars.iter().enumerate() {
            let cost = usize::from(left_char != right_char);
            let deletion = previous
                .get(column.saturating_add(1))
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            let insertion = current
                .get(column)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            let substitution = previous
                .get(column)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(cost);
            if let Some(slot) = current.get_mut(column.saturating_add(1)) {
                *slot = deletion.min(insertion).min(substitution);
            }
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous.get(right_chars.len()).copied().unwrap_or(0)
}

fn command_suggestions(input: &str) -> Vec<&'static str> {
    let mut suggestions = Vec::new();
    if let Some(alias) = match input {
        "list" | "ls" | "ps" => Some("get"),
        "rm" => Some("delete"),
        "update" => Some("apply"),
        _ => None,
    } {
        suggestions.push(alias);
    }
    for &candidate in TOP_LEVEL_COMMANDS {
        if candidate != input
            && !suggestions.contains(&candidate)
            && levenshtein(input, candidate) <= 2
        {
            suggestions.push(candidate);
        }
    }
    suggestions
}

fn unknown_command_error(other: &str) -> KctlError {
    let mut detail = format!("unknown command \"{other}\" for \"kubectl\"");
    let suggestions = command_suggestions(other);
    if !suggestions.is_empty() {
        let prompt = if suggestions.len() == 1 {
            "Did you mean this?"
        } else {
            "Did you mean one of these?"
        };
        detail.push_str("\n\n");
        detail.push_str(prompt);
        detail.push_str("\n\t");
        detail.push_str(&suggestions.join("\n\t"));
    }
    err_cold(1, detail)
}

fn is_global_flag_token(token: &str) -> bool {
    if matches!(token, "--") {
        return false;
    }
    let name = token.split_once('=').map_or(token, |(name, _)| name);
    matches!(
        name,
        "-h" | "--help"
            | "--kubeconfig"
            | "--context"
            | "--user"
            | "--cluster"
            | "--disable-compression"
            | "-n"
            | "--namespace"
            | "-A"
            | "--all-namespaces"
            | "-s"
            | "--server"
            | "--token"
            | "--username"
            | "--password"
            | "--client-certificate"
            | "--client-key"
            | "--insecure-skip-tls-verify"
            | "--request-timeout"
            | "--cache-dir"
            | "--as"
            | "--as-group"
            | "--as-uid"
            | "--as-user-extra"
            | "--warnings-as-errors"
            | "--kuberc"
            | "-v"
            | "--v"
    ) || token
        .strip_prefix("-v")
        .is_some_and(|rest| rest.starts_with(|ch: char| ch.is_ascii_digit()))
        || (token.starts_with("-n")
            && !token.starts_with("--")
            && token.len() > 2
            && token.as_bytes().get(2).is_some_and(|byte| *byte != b'-'))
}

fn parse_request_timeout(raw: &str) -> Result<Option<u64>, KctlError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "0" || trimmed.eq_ignore_ascii_case("0s") {
        return Ok(None);
    }
    let duration = parse_duration(trimmed)
        .map_err(|_error| err_cold(2, format!("Invalid timeout value: {raw}")))?;
    let millis = duration.as_millis();
    if millis == 0 {
        Ok(None)
    } else {
        let whole_secs = duration.as_secs();
        Ok(Some(whole_secs.max(1)))
    }
}

fn subcommand_owns_user(rest: &[&str]) -> bool {
    let first_cmd = rest.first().copied();
    let second_cmd = rest.get(1).copied();
    matches!(first_cmd, Some("config"))
        || (first_cmd == Some("set") && second_cmd == Some("subject"))
        || (first_cmd == Some("create")
            && matches!(second_cmd, Some("rolebinding" | "clusterrolebinding")))
}

fn subcommand_owns_credentials(rest: &[&str]) -> bool {
    rest.first().copied() == Some("config") && rest.get(1).copied() == Some("set-credentials")
}

fn try_parse_auth_global(
    arg: &str,
    args: &[&str],
    idx: &mut usize,
    flags: &mut GlobalFlags,
    seen: &[&str],
) -> Result<bool, KctlError> {
    if subcommand_owns_credentials(seen) {
        return Ok(false);
    }
    if let Some(inline) = match_long(arg, "--username") {
        let value = take_value(args, idx, inline, "--username")?;
        flags.username = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--password") {
        let value = take_value(args, idx, inline, "--password")?;
        flags.password = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--client-certificate") {
        let value = take_value(args, idx, inline, "--client-certificate")?;
        flags.client_certificate = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--client-key") {
        let value = take_value(args, idx, inline, "--client-key")?;
        flags.client_key = Some(value.to_owned());
        return Ok(true);
    }
    Ok(false)
}

fn try_parse_connection_global(
    arg: &str,
    args: &[&str],
    idx: &mut usize,
    flags: &mut GlobalFlags,
    insecure_skip_tls_verify_set: &mut bool,
    seen: &[&str],
) -> Result<bool, KctlError> {
    if let Some(inline) = match_long(arg, "--kubeconfig") {
        let value = take_value(args, idx, inline, "--kubeconfig")?;
        flags.kubeconfig = Some(PathBuf::from(value));
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--context") {
        let value = take_value(args, idx, inline, "--context")?;
        flags.context = Some(value.to_owned());
        return Ok(true);
    }
    if !subcommand_owns_user(seen) {
        if let Some(inline) = match_long(arg, "--user") {
            let value = take_value(args, idx, inline, "--user")?;
            flags.user = Some(value.to_owned());
            return Ok(true);
        }
    }
    if seen.first().copied() != Some("config") {
        if let Some(inline) = match_long(arg, "--cluster") {
            let value = take_value(args, idx, inline, "--cluster")?;
            flags.cluster = Some(value.to_owned());
            return Ok(true);
        }
    }
    if let Some(inline) = match_long(arg, "--disable-compression") {
        flags.disable_compression = take_bool(idx, inline, "--disable-compression")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--warnings-as-errors") {
        flags.warnings_as_errors = take_bool(idx, inline, "--warnings-as-errors")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--namespace").or_else(|| match_short_value(arg, "-n")) {
        let value = take_value(args, idx, inline, "--namespace")?;
        flags.namespace = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) =
        match_long(arg, "--all-namespaces").or_else(|| match_short_bool(arg, "-A"))
    {
        flags.all_namespaces = take_bool(idx, inline, "--all-namespaces")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--server").or_else(|| match_short_value(arg, "-s")) {
        let value = take_value(args, idx, inline, "--server")?;
        flags.server = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--token") {
        let value = take_value(args, idx, inline, "--token")?;
        flags.token = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--insecure-skip-tls-verify") {
        flags.insecure_skip_tls_verify = take_bool(idx, inline, "--insecure-skip-tls-verify")?;
        *insecure_skip_tls_verify_set = true;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--request-timeout") {
        let value = take_value(args, idx, inline, "--request-timeout")?;
        flags.request_timeout_secs = parse_request_timeout(value)?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--cache-dir") {
        let value = take_value(args, idx, inline, "--cache-dir")?;
        flags.cache_dir = Some(PathBuf::from(value));
        return Ok(true);
    }
    Ok(false)
}

fn try_parse_impersonation_global(
    arg: &str,
    args: &[&str],
    idx: &mut usize,
    flags: &mut GlobalFlags,
) -> Result<bool, KctlError> {
    if let Some(inline) = match_long(arg, "--as") {
        let value = take_value(args, idx, inline, "--as")?;
        flags.as_user = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--as-group") {
        let value = take_value(args, idx, inline, "--as-group")?;
        flags.as_groups.push(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--as-uid") {
        let value = take_value(args, idx, inline, "--as-uid")?;
        flags.as_uid = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--as-user-extra") {
        let value = take_value(args, idx, inline, "--as-user-extra")?;
        let Some((key, val)) = value.split_once('=') else {
            return Err(err_cold(
                2,
                format!("invalid --as-user-extra `{value}`: expected key=value"),
            ));
        };
        if key.is_empty() {
            return Err(err_cold(
                2,
                format!("invalid --as-user-extra `{value}`: key must not be empty"),
            ));
        }
        flags.as_user_extra.push((key.to_owned(), val.to_owned()));
        return Ok(true);
    }
    Ok(false)
}

#[allow(clippy::too_many_lines)]
fn parse_globals<'a>(args: &'a [&'a str]) -> Result<ParsedGlobals<'a>, KctlError> {
    let mut flags = GlobalFlags::default();
    let mut insecure_skip_tls_verify_set = false;
    let mut rest = Vec::new();
    let mut help = false;
    let mut idx = 0usize;
    let mut after_double_dash = false;
    while let Some(&arg) = args.get(idx) {
        if after_double_dash {
            rest.push(arg);
            idx += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            rest.push(arg);
            idx += 1;
            continue;
        }
        if let Some(inline) = match_long(arg, "--help").or_else(|| match_short_bool(arg, "-h")) {
            if take_bool(&mut idx, inline, "--help")? {
                help = true;
            }
            continue;
        }
        if try_parse_connection_global(
            arg,
            args,
            &mut idx,
            &mut flags,
            &mut insecure_skip_tls_verify_set,
            &rest,
        )? {
            continue;
        }
        if try_parse_auth_global(arg, args, &mut idx, &mut flags, &rest)? {
            continue;
        }
        if try_parse_impersonation_global(arg, args, &mut idx, &mut flags)? {
            continue;
        }
        if let Some(inline) = match_long(arg, "--v").or_else(|| match_short_value(arg, "-v")) {
            let value = take_value(args, &mut idx, inline, "-v")?;
            let parsed = parse_u64_flag(value, "-v")?;
            flags.verbosity = u8::try_from(parsed).unwrap_or(u8::MAX);
            continue;
        }
        rest.push(arg);
        idx += 1;
    }
    Ok(ParsedGlobals {
        flags,
        insecure_skip_tls_verify_set,
        rest,
        help,
    })
}

fn find_complete_marker(args: &[&str]) -> Option<(usize, bool)> {
    for (index, &token) in args.iter().enumerate() {
        if token == "__complete" {
            return Some((index, false));
        }
        if token == "__completeNoDesc" {
            return Some((index, true));
        }
    }
    None
}

fn subcommand_plugin_fallback(
    parent: &str,
    rest: &[&str],
    cmd_rest: &[&str],
) -> Option<InvocationKind> {
    if !matches!(
        parent,
        "create"
            | "config"
            | "auth"
            | "rollout"
            | "set"
            | "top"
            | "certificate"
            | "plugin"
            | "completion"
    ) {
        return None;
    }
    let token = cmd_rest.first().copied()?;
    if token.starts_with('-') || crate::plugin::is_builtin_subcommand(parent, token) {
        return None;
    }
    let (program, remaining) = crate::plugin::resolve_plugin(rest)?;
    let args = remaining.iter().map(|token| (*token).to_owned()).collect();
    Some(InvocationKind::Plugin { program, args })
}

const STDIN_UNAVAILABLE_REASON: &str = "used by stdin resource manifest reader";

fn filename_flag_uses_stdin(tokens: &[&str]) -> bool {
    let mut idx = 0usize;
    while let Some(&token) = tokens.get(idx) {
        if token == "--" {
            break;
        }
        if token == "-f" || token == "--filename" {
            if tokens.get(idx + 1).copied() == Some("-") {
                return true;
            }
            idx += 2;
            continue;
        }
        if token == "--filename=-" || token == "-f=-" {
            return true;
        }
        idx += 1;
    }
    false
}

fn stdin_bool_flag_requested(tokens: &[&str]) -> bool {
    let mut enabled = false;
    for &token in tokens {
        if token == "--" {
            break;
        }
        if token == "-i" || token == "--stdin" {
            enabled = true;
        } else if let Some(raw) = token
            .strip_prefix("--stdin=")
            .or_else(|| token.strip_prefix("-i="))
        {
            enabled = parse_bool_text(raw, "--stdin").unwrap_or(false);
        }
    }
    enabled
}

fn set_env_reads_stdin(tokens: &[&str]) -> bool {
    if tokens.first().copied() != Some("env") {
        return false;
    }
    tokens.iter().skip(1).any(|&token| token == "-")
}

fn command_uses_stdin(command: &str, rest: &[&str]) -> bool {
    match command {
        "apply" | "create" | "replace" | "delete" | "patch" | "get" | "edit" | "describe"
        | "label" | "annotate" | "diff" | "autoscale" | "expose" | "scale" | "rollout" => {
            filename_flag_uses_stdin(rest)
        }
        "exec" | "debug" => filename_flag_uses_stdin(rest) || stdin_bool_flag_requested(rest),
        "set" => filename_flag_uses_stdin(rest) || set_env_reads_stdin(rest),
        _ => false,
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_full<'a>(bin: &'a str, args: &[&str]) -> Result<Command<'a>, KctlError> {
    parse_full_with_kuberc(bin, args, None, &[])
}

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_full_with_kuberc<'a>(
    bin: &'a str,
    args: &[&str],
    credential_plugin_policy: Option<&str>,
    credential_plugin_allowlist: &[String],
) -> Result<Command<'a>, KctlError> {
    let raw_args = args;
    let expanded = expand_short_bool_clusters(args);
    let args = expanded.as_slice();
    if let Some((marker_index, no_desc)) = find_complete_marker(args) {
        if let Some(prefix) = args.get(..marker_index) {
            if parse_globals(prefix).is_ok_and(|parsed| parsed.rest.is_empty() && !parsed.help) {
                let argv: Vec<String> = args
                    .iter()
                    .enumerate()
                    .filter(|&(index, _)| index != marker_index)
                    .map(|(_, token)| (*token).to_owned())
                    .collect();
                return Ok(Command::Invoke(Invocation::new(InvocationKind::Complete {
                    argv,
                    no_desc,
                })));
            }
        }
    }

    let parsed = parse_globals(args)?;
    if parsed.help {
        return Ok(match help_request(raw_args) {
            Some(HelpRequest::Topic(topic)) => Command::HelpFor(topic),
            _ => Command::Help,
        });
    }
    let mut globals = parsed.flags;
    if let Some(policy) = credential_plugin_policy {
        globals.credential_plugin_policy = Some(policy.to_owned());
    }
    if !credential_plugin_allowlist.is_empty() {
        globals.credential_plugin_allowlist = credential_plugin_allowlist.to_vec();
    }
    let insecure_set = parsed.insecure_skip_tls_verify_set;
    let rest = parsed.rest;
    let Some(&command) = rest.first() else {
        return Ok(Command::Help);
    };
    let cmd_rest = rest.get(1..).unwrap_or(&[]);
    if command_uses_stdin(command, cmd_rest) {
        globals.stdin_unavailable_reason = Some(STDIN_UNAVAILABLE_REASON.to_owned());
    }
    let kind_result = match command {
        "get" => parse_get(cmd_rest, globals),
        "apply" => parse_apply(cmd_rest, globals),
        "kustomize" => parse_kustomize_command(cmd_rest),
        "delete" => parse_delete(cmd_rest, globals),
        "patch" => parse_patch(cmd_rest, globals),
        "create" => parse_create(cmd_rest, globals),
        "replace" => parse_replace(cmd_rest, globals),
        "diff" => parse_diff(cmd_rest, globals),
        "wait" => parse_wait(cmd_rest, globals),
        "label" => parse_meta(cmd_rest, globals, false),
        "annotate" => parse_meta(cmd_rest, globals, true),
        "config" => parse_config(cmd_rest, &globals, insecure_set),
        "api-resources" => parse_api_resources(cmd_rest, globals),
        "api-versions" => parse_api_versions(cmd_rest, globals),
        "version" => parse_version(cmd_rest, globals),
        "describe" => parse_describe(cmd_rest, globals),
        "explain" => parse_explain(cmd_rest, globals),
        "rollout" => parse_rollout(cmd_rest, globals),
        "scale" => parse_scale(cmd_rest, globals),
        "autoscale" => parse_autoscale(cmd_rest, globals),
        "set" => parse_set(cmd_rest, globals),
        "expose" => parse_expose(cmd_rest, globals),
        "run" => parse_run(cmd_rest, globals),
        "top" => parse_top(cmd_rest, globals),
        "events" => parse_events(cmd_rest, globals),
        "auth" => parse_auth(cmd_rest, globals),
        "certificate" => parse_certificate(cmd_rest, globals),
        "cordon" => parse_cordon(cmd_rest, globals),
        "uncordon" => parse_uncordon(cmd_rest, globals),
        "drain" => parse_drain(cmd_rest, globals),
        "taint" => parse_taint(cmd_rest, globals),
        "cluster-info" => parse_cluster_info(cmd_rest, globals),
        "edit" => parse_edit(cmd_rest, globals),
        "logs" => parse_logs(cmd_rest, globals),
        "exec" => parse_exec(cmd_rest, globals),
        "attach" => parse_attach(cmd_rest, globals),
        "port-forward" => parse_port_forward(cmd_rest, globals),
        "cp" => parse_cp(cmd_rest, globals),
        "debug" => parse_debug(cmd_rest, globals),
        "proxy" => parse_proxy(cmd_rest, globals),
        "plugin" => parse_plugin(cmd_rest),
        "kuberc" => crate::kuberc::parse_invocation(cmd_rest).map(InvocationKind::Kuberc),
        "completion" => {
            return match parse_completion_command(cmd_rest, bin) {
                Ok(parsed_command) => Ok(parsed_command),
                Err(error) => match subcommand_plugin_fallback(command, &rest, cmd_rest) {
                    Some(kind) => Ok(Command::Invoke(Invocation::new(kind))),
                    None => Err(error),
                },
            };
        }
        other => {
            if let Some((program, remaining)) = crate::plugin::find_command(&rest) {
                let owned_args = remaining.iter().map(|token| (*token).to_owned()).collect();
                return Ok(Command::Invoke(Invocation::new(InvocationKind::Plugin {
                    program,
                    args: owned_args,
                })));
            }
            return Err(unknown_command_error(other));
        }
    };
    match kind_result {
        Ok(mut kind) => {
            attach_record_command(&mut kind, bin, raw_args);
            Ok(Command::Invoke(Invocation::new(kind)))
        }
        Err(error) => match subcommand_plugin_fallback(command, &rest, cmd_rest) {
            Some(kind) => Ok(Command::Invoke(Invocation::new(kind))),
            None => Err(error),
        },
    }
}

fn attach_record_command(kind: &mut InvocationKind, bin: &str, raw_args: &[&str]) {
    let slot = match kind {
        InvocationKind::Apply { args, .. } if args.record => &mut args.record_command,
        InvocationKind::Patch { args, .. } if args.record => &mut args.record_command,
        InvocationKind::Create { args, .. } if args.record => &mut args.record_command,
        InvocationKind::Replace { args, .. } if args.record => &mut args.record_command,
        InvocationKind::Label { args, .. } | InvocationKind::Annotate { args, .. }
            if args.record =>
        {
            &mut args.record_command
        }
        _ => return,
    };
    *slot = Some(format_record_command(bin, raw_args));
}

fn format_record_command(bin: &str, raw_args: &[&str]) -> String {
    if raw_args.is_empty() {
        return bin.to_owned();
    }
    let mut out = String::from(bin);
    for &arg in raw_args {
        out.push(' ');
        out.push_str(arg);
    }
    out
}

fn parse_completion_command<'a>(rest: &[&str], bin: &'a str) -> Result<Command<'a>, KctlError> {
    let Some(&shell_raw) = rest.first() else {
        return Err(err_cold(
            2,
            "completion requires a shell argument (bash, zsh, fish, or powershell)",
        ));
    };
    if rest.len() > 1 {
        return Err(err_cold(
            2,
            format!(
                "unexpected extra arguments for `completion`: {}",
                rest.join(" ")
            ),
        ));
    }
    let shell = CompletionShell::parse(shell_raw)?;
    Ok(Command::Completion { shell, bin })
}

fn parse_kustomize_command(rest: &[&str]) -> Result<InvocationKind, KctlError> {
    let mut dir: Option<PathBuf> = None;
    let mut load_restrictor: Option<String> = None;
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if let Some(inline) = match_long(arg, "--load-restrictor") {
            let value = take_value(rest, &mut idx, inline, "--load-restrictor")?;
            let parsed = parse_load_restrictor(Some(value)).map_err(KctlError::from)?;
            load_restrictor = Some(match parsed {
                kctl_kustomize::LoadRestrictions::RootOnly => "RootOnly".to_owned(),
                kctl_kustomize::LoadRestrictions::None => "None".to_owned(),
            });
        } else if arg == "--" {
            for &value in rest.get(idx + 1..).unwrap_or(&[]) {
                if dir.is_none() {
                    dir = Some(PathBuf::from(value));
                } else {
                    return Err(err_cold(
                        2,
                        format!("unexpected extra argument `{value}` for `kustomize`"),
                    ));
                }
            }
            break;
        } else if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `kustomize`")));
        } else if dir.is_none() {
            dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(err_cold(
                2,
                format!("unexpected extra argument `{arg}` for `kustomize`"),
            ));
        }
    }
    Ok(InvocationKind::Kustomize(KustomizeArgs {
        dir,
        load_restrictor,
    }))
}

fn parse_output_format(raw: &str) -> Result<OutputFormat, KctlError> {
    let value = raw.trim();
    match value {
        "" | "table" | "default" => Ok(OutputFormat::Default),
        "wide" => Ok(OutputFormat::Wide),
        "name" => Ok(OutputFormat::Name),
        "json" => Ok(OutputFormat::Json),
        "yaml" | "yml" => Ok(OutputFormat::Yaml),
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
                    2,
                    "template format specified but no template given",
                ))
            } else if let Some(expr) = other.strip_prefix("jsonpath=") {
                if expr.is_empty() {
                    return Err(err_cold(
                        2,
                        "template format specified but no template given",
                    ));
                }
                Ok(OutputFormat::JsonPath(expr.to_owned()))
            } else if let Some(path) = other.strip_prefix("jsonpath-file=") {
                if path.is_empty() {
                    return Err(err_cold(
                        2,
                        "template format specified but no template given",
                    ));
                }
                Ok(OutputFormat::JsonPathFile(PathBuf::from(path)))
            } else if let Some(expr) = other.strip_prefix("jsonpath-as-json=") {
                if expr.is_empty() {
                    return Err(err_cold(
                        2,
                        "template format specified but no template given",
                    ));
                }
                Ok(OutputFormat::JsonPathAsJson(expr.to_owned()))
            } else if let Some(spec) = other.strip_prefix("custom-columns=") {
                Ok(OutputFormat::CustomColumns(spec.to_owned()))
            } else if let Some(path) = other.strip_prefix("custom-columns-file=") {
                Ok(OutputFormat::CustomColumnsFile(PathBuf::from(path)))
            } else if let Some(source) = other
                .strip_prefix("go-template=")
                .or_else(|| other.strip_prefix("template="))
            {
                if source.is_empty() {
                    return Err(err_cold(
                        2,
                        "template format specified but no template given",
                    ));
                }
                Ok(OutputFormat::GoTemplate(source.to_owned()))
            } else if let Some(path) = other
                .strip_prefix("go-template-file=")
                .or_else(|| other.strip_prefix("templatefile="))
            {
                if path.is_empty() {
                    return Err(err_cold(
                        2,
                        "template format specified but no template given",
                    ));
                }
                Ok(OutputFormat::GoTemplateFile(PathBuf::from(path)))
            } else {
                Err(err_cold(
                    2,
                    format!(
                        "unsupported output format `{other}`; expected table, wide, name, json, yaml, jsonpath=, jsonpath-as-json=, custom-columns=, go-template=, or a *-file variant"
                    ),
                ))
            }
        }
    }
}

fn is_dry_run_word(word: &str) -> bool {
    word.eq_ignore_ascii_case("none")
        || word.eq_ignore_ascii_case("client")
        || word.eq_ignore_ascii_case("server")
        || word.eq_ignore_ascii_case("true")
        || word.eq_ignore_ascii_case("false")
}

fn take_dry_run(
    args: &[&str],
    idx: &mut usize,
    inline: Option<&str>,
) -> Result<DryRunMode, KctlError> {
    if let Some(value) = inline {
        *idx += 1;
        return DryRunMode::parse(value).map_err(KctlError::from);
    }
    if let Some(&next) = args.get(*idx + 1) {
        if is_dry_run_word(next) {
            *idx += 2;
            return DryRunMode::parse(next).map_err(KctlError::from);
        }
    }
    *idx += 1;
    Ok(DryRunMode::Client)
}

fn split_positionals<'a>(positionals: &'a [&'a str]) -> (Vec<String>, Vec<String>) {
    let mut resources = Vec::new();
    let mut names = Vec::new();
    if !positionals.is_empty() && positionals.iter().all(|token| token.contains('/')) {
        for token in positionals {
            resources.push((*token).to_owned());
        }
        return (resources, names);
    }
    if let Some((first, rest)) = positionals.split_first() {
        resources.push((*first).to_owned());
        for name in rest {
            names.push((*name).to_owned());
        }
    }
    (resources, names)
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn parse_get(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = GetArgs {
        namespace: globals.namespace.clone(),
        all_namespaces: globals.all_namespaces,
        ..GetArgs::default()
    };
    let mut raw_output: Option<String> = None;
    let mut template: Option<String> = None;
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            raw_output = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--template") {
            let value = take_value(rest, &mut idx, inline, "--template")?;
            template = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--watch").or_else(|| match_short_bool(arg, "-w")) {
            args.watch = take_bool(&mut idx, inline, "--watch")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--watch-only") {
            args.watch_only = take_bool(&mut idx, inline, "--watch-only")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--output-watch-events") {
            args.output_watch_events = take_bool(&mut idx, inline, "--output-watch-events")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--server-print") {
            args.server_print = take_bool(&mut idx, inline, "--server-print")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--selector").or_else(|| match_short_value(arg, "-l"))
        {
            let value = take_value(rest, &mut idx, inline, "--selector")?;
            args.selector = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--field-selector") {
            let value = take_value(rest, &mut idx, inline, "--field-selector")?;
            args.field_selector = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--sort-by") {
            let value = take_value(rest, &mut idx, inline, "--sort-by")?;
            args.sort_by = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--raw") {
            let value = take_value(rest, &mut idx, inline, "--raw")?;
            args.raw = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--subresource") {
            let value = take_value(rest, &mut idx, inline, "--subresource")?;
            args.subresource = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--no-headers") {
            args.output.no_headers = take_bool(&mut idx, inline, "--no-headers")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--show-labels") {
            args.output.show_labels = take_bool(&mut idx, inline, "--show-labels")?;
            continue;
        }
        if let Some(inline) =
            match_long(arg, "--label-columns").or_else(|| match_short_value(arg, "-L"))
        {
            let value = take_value(rest, &mut idx, inline, "--label-columns")?;
            push_comma_values(&mut args.output.label_columns, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--show-kind") {
            args.output.show_kind = take_bool(&mut idx, inline, "--show-kind")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--chunk-size") {
            let value = take_value(rest, &mut idx, inline, "--chunk-size")?;
            let parsed = value.parse::<u32>().map_err(|_error| {
                err_cold(2, format!("invalid --chunk-size `{value}`: expected u32"))
            })?;
            args.chunk_size = Some(parsed);
            continue;
        }
        if let Some(inline) = match_long(arg, "--allow-missing-template-keys") {
            args.output.allow_missing_template_keys =
                take_bool(&mut idx, inline, "--allow-missing-template-keys")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--ignore-not-found") {
            args.ignore_not_found = take_bool(&mut idx, inline, "--ignore-not-found")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
        {
            let value = take_value(rest, &mut idx, inline, "--filename")?;
            push_filename(&mut args.filename, &mut args.extra_filenames, value);
            continue;
        }
        if let Some(inline) =
            match_long(arg, "--kustomize").or_else(|| match_short_value(arg, "-k"))
        {
            let value = take_value(rest, &mut idx, inline, "--kustomize")?;
            args.kustomize = Some(PathBuf::from(value));
            continue;
        }
        if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
        {
            args.filename_recursive = take_bool(&mut idx, inline, "--recursive")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--load-restrictor") {
            let value = take_value(rest, &mut idx, inline, "--load-restrictor")?;
            args.load_restrictor = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--show-managed-fields") {
            args.show_managed_fields = take_bool(&mut idx, inline, "--show-managed-fields")?;
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `get`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    if let Some(tmpl) = template {
        apply_template_flag(&mut raw_output, &tmpl);
    }
    if let Some(raw) = raw_output.as_deref() {
        args.output.format = parse_output_format(raw)?;
    }
    let (resources, names) = split_positionals(&positionals);
    args.resources = resources;
    args.names = names;
    Ok(InvocationKind::Get {
        flags: globals,
        args,
    })
}

fn push_filename(primary: &mut Option<PathBuf>, extra: &mut Vec<PathBuf>, value: &str) {
    let path = PathBuf::from(value);
    if primary.is_none() {
        *primary = Some(path);
    } else {
        extra.push(path);
    }
}

fn try_parse_apply_source_flag(
    arg: &str,
    rest: &[&str],
    idx: &mut usize,
    args: &mut ApplyArgs,
) -> Result<bool, KctlError> {
    if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f")) {
        let value = take_value(rest, idx, inline, "--filename")?;
        push_filename(&mut args.filename, &mut args.extra_filenames, value);
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--kustomize").or_else(|| match_short_value(arg, "-k")) {
        let value = take_value(rest, idx, inline, "--kustomize")?;
        args.kustomize = Some(PathBuf::from(value));
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R")) {
        args.filename_recursive = take_bool(idx, inline, "--recursive")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--server-side") {
        args.server_side = take_bool(idx, inline, "--server-side")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--force-conflicts") {
        args.force_conflicts = take_bool(idx, inline, "--force-conflicts")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--field-manager") {
        let value = take_value(rest, idx, inline, "--field-manager")?;
        args.field_manager = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--dry-run") {
        args.dry_run = take_dry_run(rest, idx, inline)?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--selector").or_else(|| match_short_value(arg, "-l")) {
        let value = take_value(rest, idx, inline, "--selector")?;
        args.selector = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--prune") {
        args.prune = take_bool(idx, inline, "--prune")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--prune-allowlist") {
        let value = take_value(rest, idx, inline, "--prune-allowlist")?;
        args.prune_allowlist.push(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--all") {
        args.all = take_bool(idx, inline, "--all")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--load-restrictor") {
        let value = take_value(rest, idx, inline, "--load-restrictor")?;
        args.load_restrictor = Some(value.to_owned());
        return Ok(true);
    }
    Ok(false)
}

fn try_parse_apply_output_flag(
    arg: &str,
    rest: &[&str],
    idx: &mut usize,
    args: &mut ApplyArgs,
) -> Result<bool, KctlError> {
    if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
        let value = take_value(rest, idx, inline, "--output")?;
        args.output = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--template") {
        let value = take_value(rest, idx, inline, "--template")?;
        apply_template_flag(&mut args.output, value);
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--subresource") {
        let value = take_value(rest, idx, inline, "--subresource")?;
        args.subresource = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--create-annotation") {
        args.create_annotation = take_bool(idx, inline, "--create-annotation")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--overwrite") {
        args.overwrite = take_bool(idx, inline, "--overwrite")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--force") {
        args.force = take_bool(idx, inline, "--force")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--grace-period") {
        let value = take_value(rest, idx, inline, "--grace-period")?;
        args.grace_period = Some(parse_i64_flag(value, "--grace-period")?);
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--validate") {
        let value = inline.unwrap_or("strict");
        *idx += 1;
        args.field_validation = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--record") {
        args.record = take_bool(idx, inline, "--record")?;
        return Ok(true);
    }
    Ok(false)
}

fn parse_apply(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = ApplyArgs {
        namespace: globals.namespace.clone(),
        ..ApplyArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    if let Some(&first) = rest.first() {
        match first {
            "set-last-applied" => {
                args.subcommand = Some(ApplySubcommand::SetLastApplied);
                idx = 1;
            }
            "view-last-applied" => {
                args.subcommand = Some(ApplySubcommand::ViewLastApplied);
                idx = 1;
            }
            _ => {}
        }
    }
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if try_parse_apply_source_flag(arg, rest, &mut idx, &mut args)? {
            continue;
        }
        if try_parse_apply_output_flag(arg, rest, &mut idx, &mut args)? {
            continue;
        }
        if !arg.starts_with('-') {
            positionals.push(arg);
            idx += 1;
            continue;
        }
        return Err(err_cold(2, format!("unknown argument `{arg}` for `apply`")));
    }
    if !positionals.is_empty() {
        if args.subcommand.is_none() {
            let other = positionals.first().copied().unwrap_or_default();
            return Err(err_cold(
                2,
                format!("unknown argument `{other}` for `apply`"),
            ));
        }
        let (resources, names) = split_positionals(&positionals);
        args.resources = resources;
        args.names = names;
    }
    Ok(InvocationKind::Apply {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_delete(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = DeleteArgs {
        namespace: globals.namespace.clone(),
        all_namespaces: globals.all_namespaces,
        ..DeleteArgs::default()
    };
    let mut ignore_not_found: Option<bool> = None;
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
        {
            let value = take_value(rest, &mut idx, inline, "--filename")?;
            push_filename(&mut args.filename, &mut args.extra_filenames, value);
            continue;
        }
        if let Some(inline) =
            match_long(arg, "--kustomize").or_else(|| match_short_value(arg, "-k"))
        {
            let value = take_value(rest, &mut idx, inline, "--kustomize")?;
            args.kustomize = Some(PathBuf::from(value));
            continue;
        }
        if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
        {
            args.filename_recursive = take_bool(&mut idx, inline, "--recursive")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--load-restrictor") {
            let value = take_value(rest, &mut idx, inline, "--load-restrictor")?;
            args.load_restrictor = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--selector").or_else(|| match_short_value(arg, "-l"))
        {
            let value = take_value(rest, &mut idx, inline, "--selector")?;
            args.selector = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--all") {
            args.all = take_bool(&mut idx, inline, "--all")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--ignore-not-found") {
            ignore_not_found = Some(take_bool(&mut idx, inline, "--ignore-not-found")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--grace-period") {
            let value = take_value(rest, &mut idx, inline, "--grace-period")?;
            let parsed = value.parse::<i64>().map_err(|_error| {
                err_cold(
                    2,
                    format!("invalid --grace-period `{value}`: expected integer"),
                )
            })?;
            args.grace_period = Some(parsed);
            continue;
        }
        if let Some(inline) = match_long(arg, "--force") {
            args.force = take_bool(&mut idx, inline, "--force")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--interactive") {
            args.interactive = take_bool(&mut idx, inline, "--interactive")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--timeout") {
            let value = take_value(rest, &mut idx, inline, "--timeout")?;
            args.timeout = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--wait") {
            args.wait = take_bool(&mut idx, inline, "--wait")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--now") {
            args.now = take_bool(&mut idx, inline, "--now")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--cascade") {
            let value = match inline {
                Some(raw) => {
                    idx += 1;
                    if raw.is_empty() { "background" } else { raw }
                }
                None => match rest.get(idx + 1).copied() {
                    Some(next)
                        if matches!(
                            next,
                            "background" | "foreground" | "orphan" | "true" | "false"
                        ) =>
                    {
                        idx += 2;
                        next
                    }
                    _ => {
                        idx += 1;
                        "background"
                    }
                },
            };
            args.cascade = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--dry-run") {
            args.dry_run = take_dry_run(rest, &mut idx, inline)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            args.output = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--raw") {
            let value = take_value(rest, &mut idx, inline, "--raw")?;
            args.raw = Some(value.to_owned());
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `delete`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let (resources, names) = split_positionals(&positionals);
    args.resources = resources;
    args.names = names;
    // Like upstream, objects chosen by a selector may already be gone.
    args.ignore_not_found = ignore_not_found.unwrap_or_else(|| {
        args.selector
            .as_deref()
            .is_some_and(|selector| !selector.trim().is_empty())
    });
    Ok(InvocationKind::Delete {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_patch(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = PatchArgs {
        namespace: globals.namespace.clone(),
        ..PatchArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--type") {
            let value = take_value(rest, &mut idx, inline, "--type")?;
            args.patch_type = PatchKind::parse(value)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--patch").or_else(|| match_short_value(arg, "-p")) {
            let value = take_value(rest, &mut idx, inline, "--patch")?;
            args.patch = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--patch-file") {
            let value = take_value(rest, &mut idx, inline, "--patch-file")?;
            args.patch_file = Some(PathBuf::from(value));
            continue;
        }
        if let Some(inline) = match_long(arg, "--subresource") {
            let value = take_value(rest, &mut idx, inline, "--subresource")?;
            args.subresource = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--dry-run") {
            args.dry_run = take_dry_run(rest, &mut idx, inline)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            args.output = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--validate") {
            let value = inline.unwrap_or("strict");
            idx += 1;
            args.field_validation = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--record") {
            args.record = take_bool(&mut idx, inline, "--record")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--template") {
            let value = take_value(rest, &mut idx, inline, "--template")?;
            apply_template_flag(&mut args.output, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
        {
            let value = take_value(rest, &mut idx, inline, "--filename")?;
            push_filename(&mut args.filename, &mut args.extra_filenames, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
        {
            args.filename_recursive = take_bool(&mut idx, inline, "--recursive")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--local") {
            args.local = take_bool(&mut idx, inline, "--local")?;
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `patch`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    if let Some(&resource) = positionals.first() {
        let matched = match resource.split_once('/') {
            Some((resource_type, name))
                if !resource_type.is_empty() && !name.is_empty() && positionals.len() == 1 =>
            {
                resource_type.clone_into(&mut args.resource);
                name.clone_into(&mut args.name);
                true
            }
            _ => false,
        };
        if !matched {
            resource.clone_into(&mut args.resource);
        }
    }
    if positionals.len() == 2 {
        if let Some(&name) = positionals.get(1) {
            name.clone_into(&mut args.name);
        }
    }
    if positionals.len() > 2 {
        return Err(err_cold(
            2,
            "patch accepts only a resource type and object name",
        ));
    }
    Ok(InvocationKind::Patch {
        flags: globals,
        args,
    })
}

fn push_comma_values(values: &mut Vec<String>, raw: &str) {
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            values.push(trimmed.to_owned());
        }
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn parse_create(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = CreateArgs {
        namespace: globals.namespace.clone(),
        ..CreateArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut command_args: Vec<String> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            for &token in rest.get(idx + 1..).unwrap_or(&[]) {
                command_args.push(token.to_owned());
            }
            break;
        }
        if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
        {
            let value = take_value(rest, &mut idx, inline, "--filename")?;
            push_filename(&mut args.filename, &mut args.extra_filenames, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
        {
            args.filename_recursive = take_bool(&mut idx, inline, "--recursive")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--save-config") {
            args.save_config = take_bool(&mut idx, inline, "--save-config")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--from-literal") {
            let value = take_value(rest, &mut idx, inline, "--from-literal")?;
            args.literals.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--from-file") {
            let value = take_value(rest, &mut idx, inline, "--from-file")?;
            args.from_files.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--from-env-file") {
            let value = take_value(rest, &mut idx, inline, "--from-env-file")?;
            args.from_env_files.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--type") {
            let value = take_value(rest, &mut idx, inline, "--type")?;
            args.secret_type = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--image") {
            let value = take_value(rest, &mut idx, inline, "--image")?;
            push_comma_values(&mut args.image, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--replicas") {
            let value = take_value(rest, &mut idx, inline, "--replicas")?;
            args.replicas = Some(parse_i32_flag(value, "--replicas")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--port") {
            let value = take_value(rest, &mut idx, inline, "--port")?;
            args.port = Some(parse_i32_flag(value, "--port")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--tcp") {
            let value = take_value(rest, &mut idx, inline, "--tcp")?;
            push_comma_values(&mut args.tcp, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--clusterip") {
            let value = take_value(rest, &mut idx, inline, "--clusterip")?;
            args.cluster_ip = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--node-port") {
            let value = take_value(rest, &mut idx, inline, "--node-port")?;
            args.node_port = Some(parse_i32_flag(value, "--node-port")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--external-name") {
            let value = take_value(rest, &mut idx, inline, "--external-name")?;
            args.external_name = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--from") {
            let value = take_value(rest, &mut idx, inline, "--from")?;
            args.from = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--schedule") {
            let value = take_value(rest, &mut idx, inline, "--schedule")?;
            args.schedule = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--restart") {
            let value = take_value(rest, &mut idx, inline, "--restart")?;
            args.restart = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--class") {
            let value = take_value(rest, &mut idx, inline, "--class")?;
            args.class_name = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--rule") {
            let value = take_value(rest, &mut idx, inline, "--rule")?;
            args.rules.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--default-backend") {
            let value = take_value(rest, &mut idx, inline, "--default-backend")?;
            args.default_backend = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--verb") {
            let value = take_value(rest, &mut idx, inline, "--verb")?;
            push_comma_values(&mut args.verbs, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--resource") {
            let value = take_value(rest, &mut idx, inline, "--resource")?;
            push_comma_values(&mut args.resources, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--resource-name") {
            let value = take_value(rest, &mut idx, inline, "--resource-name")?;
            args.resource_names.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--role") {
            let value = take_value(rest, &mut idx, inline, "--role")?;
            args.role = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--clusterrole") {
            let value = take_value(rest, &mut idx, inline, "--clusterrole")?;
            args.cluster_role = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--serviceaccount") {
            let value = take_value(rest, &mut idx, inline, "--serviceaccount")?;
            args.service_accounts.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--user") {
            let value = take_value(rest, &mut idx, inline, "--user")?;
            args.users.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--group") {
            let value = take_value(rest, &mut idx, inline, "--group")?;
            args.groups.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--dry-run") {
            args.dry_run = take_dry_run(rest, &mut idx, inline)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            args.output = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--selector").or_else(|| match_short_value(arg, "-l"))
        {
            let value = take_value(rest, &mut idx, inline, "--selector")?;
            args.selector = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--validate") {
            let value = inline.unwrap_or("strict");
            idx += 1;
            args.field_validation = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--record") {
            args.record = take_bool(&mut idx, inline, "--record")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--raw") {
            let value = take_value(rest, &mut idx, inline, "--raw")?;
            args.raw = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--non-resource-url") {
            let value = take_value(rest, &mut idx, inline, "--non-resource-url")?;
            args.non_resource_urls.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--aggregation-rule") {
            let value = take_value(rest, &mut idx, inline, "--aggregation-rule")?;
            args.aggregation_rule.push(value.to_owned());
            continue;
        }
        if let Some(inline) =
            match_long(arg, "--kustomize").or_else(|| match_short_value(arg, "-k"))
        {
            let value = take_value(rest, &mut idx, inline, "--kustomize")?;
            args.kustomize = Some(PathBuf::from(value));
            continue;
        }
        if let Some(inline) = match_long(arg, "--load-restrictor") {
            let value = take_value(rest, &mut idx, inline, "--load-restrictor")?;
            args.load_restrictor = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--edit") {
            args.edit = take_bool(&mut idx, inline, "--edit")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--template") {
            let value = take_value(rest, &mut idx, inline, "--template")?;
            apply_template_flag(&mut args.output, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--hard") {
            let value = take_value(rest, &mut idx, inline, "--hard")?;
            args.hard.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--scopes") {
            let value = take_value(rest, &mut idx, inline, "--scopes")?;
            args.scopes.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--value") {
            let value = take_value(rest, &mut idx, inline, "--value")?;
            let parsed = parse_i64_flag(value, "--value")?;
            args.value = i32::try_from(parsed)
                .map_err(|_error| err_cold(2, format!("invalid --value `{value}`")))?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--global-default") {
            args.global_default = take_bool(&mut idx, inline, "--global-default")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--description") {
            let value = take_value(rest, &mut idx, inline, "--description")?;
            args.description = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--preemption-policy") {
            let value = take_value(rest, &mut idx, inline, "--preemption-policy")?;
            args.preemption_policy = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--min-available") {
            let value = take_value(rest, &mut idx, inline, "--min-available")?;
            args.min_available = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--max-unavailable") {
            let value = take_value(rest, &mut idx, inline, "--max-unavailable")?;
            args.max_unavailable = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--docker-server") {
            let value = take_value(rest, &mut idx, inline, "--docker-server")?;
            args.docker_server = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--docker-username") {
            let value = take_value(rest, &mut idx, inline, "--docker-username")?;
            args.docker_username = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--docker-password") {
            let value = take_value(rest, &mut idx, inline, "--docker-password")?;
            args.docker_password = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--docker-email") {
            let value = take_value(rest, &mut idx, inline, "--docker-email")?;
            args.docker_email = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--cert") {
            let value = take_value(rest, &mut idx, inline, "--cert")?;
            args.cert = Some(PathBuf::from(value));
            continue;
        }
        if let Some(inline) = match_long(arg, "--key") {
            let value = take_value(rest, &mut idx, inline, "--key")?;
            args.key = Some(PathBuf::from(value));
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `create`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    if args.filename.is_none() && args.raw.is_none() && args.kustomize.is_none() {
        if let Some(&generator_raw) = positionals.first() {
            let lowered = generator_raw.to_ascii_lowercase();
            if !crate::plugin::is_builtin_subcommand("create", &lowered) {
                return Err(err_cold(
                    2,
                    format!("unknown create subcommand `{generator_raw}`"),
                ));
            }
            let canonical = match lowered.as_str() {
                "deploy" | "deployment" | "deployments" => "deployment",
                "svc" | "service" | "services" => "service",
                "job" | "jobs" => "job",
                "cj" | "cronjob" | "cronjobs" => "cronjob",
                "sa" | "serviceaccount" | "serviceaccounts" => "serviceaccount",
                "ing" | "ingress" | "ingresses" => "ingress",
                "role" | "roles" => "role",
                "clusterrole" | "clusterroles" => "clusterrole",
                "rolebinding" | "rolebindings" => "rolebinding",
                "clusterrolebinding" | "clusterrolebindings" => "clusterrolebinding",
                "quota" | "resourcequota" | "resourcequotas" => "quota",
                "pc" | "priorityclass" | "priorityclasses" => "priorityclass",
                "pdb" | "poddisruptionbudget" | "poddisruptionbudgets" => "poddisruptionbudget",
                _ => lowered.as_str(),
            };
            args.generator = Some(canonical.to_owned());
            let mut cursor = 1usize;
            if args.generator.as_deref() == Some("secret") {
                if let Some(&sub_token) = positionals.get(cursor) {
                    let sub_lower = sub_token.to_ascii_lowercase();
                    if matches!(sub_lower.as_str(), "generic" | "docker-registry" | "tls") {
                        args.secret_subtype = Some(sub_lower);
                        cursor += 1;
                    }
                }
            } else if args.generator.as_deref() == Some("service") {
                if let Some(&kind_token) = positionals.get(cursor) {
                    let kind_lower = kind_token.to_ascii_lowercase();
                    let service_type = match kind_lower.as_str() {
                        "clusterip" => Some("ClusterIP"),
                        "nodeport" => Some("NodePort"),
                        "loadbalancer" => Some("LoadBalancer"),
                        "externalname" => Some("ExternalName"),
                        _ => None,
                    };
                    if let Some(service_type) = service_type {
                        args.service_type = Some(service_type.to_owned());
                        cursor += 1;
                    }
                }
            }
            if let Some(&name) = positionals.get(cursor) {
                args.name = Some(name.to_owned());
                cursor += 1;
            }
            if let Some(&extra) = positionals.get(cursor) {
                return Err(err_cold(
                    2,
                    format!("unexpected extra argument `{extra}` for `create`"),
                ));
            }
        }
    }
    args.command = command_args;
    Ok(InvocationKind::Create {
        flags: globals,
        args: Box::new(args),
    })
}

#[allow(clippy::too_many_lines)]
fn parse_replace(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = ReplaceArgs {
        namespace: globals.namespace.clone(),
        ..ReplaceArgs::default()
    };
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
        {
            let value = take_value(rest, &mut idx, inline, "--filename")?;
            push_filename(&mut args.filename, &mut args.extra_filenames, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
        {
            args.filename_recursive = take_bool(&mut idx, inline, "--recursive")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--save-config") {
            args.save_config = take_bool(&mut idx, inline, "--save-config")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--force") {
            args.force = take_bool(&mut idx, inline, "--force")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--subresource") {
            let value = take_value(rest, &mut idx, inline, "--subresource")?;
            args.subresource = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--dry-run") {
            args.dry_run = take_dry_run(rest, &mut idx, inline)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            args.output = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--validate") {
            let value = inline.unwrap_or("strict");
            idx += 1;
            args.field_validation = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--record") {
            args.record = take_bool(&mut idx, inline, "--record")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--raw") {
            let value = take_value(rest, &mut idx, inline, "--raw")?;
            args.raw = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--cascade") {
            let value = match inline {
                Some(raw) => {
                    idx += 1;
                    if raw.is_empty() { "background" } else { raw }
                }
                None => match rest.get(idx + 1).copied() {
                    Some(next)
                        if matches!(
                            next,
                            "background" | "foreground" | "orphan" | "true" | "false"
                        ) =>
                    {
                        idx += 2;
                        next
                    }
                    _ => {
                        idx += 1;
                        "background"
                    }
                },
            };
            args.cascade = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--grace-period") {
            let value = take_value(rest, &mut idx, inline, "--grace-period")?;
            args.grace_period = Some(parse_i64_flag(value, "--grace-period")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--timeout") {
            let value = take_value(rest, &mut idx, inline, "--timeout")?;
            args.timeout = Some(value.to_owned());
            continue;
        }
        return Err(err_cold(
            2,
            format!("unknown argument `{arg}` for `replace`"),
        ));
    }
    Ok(InvocationKind::Replace {
        flags: globals,
        args,
    })
}

fn try_parse_diff_flag(
    arg: &str,
    rest: &[&str],
    idx: &mut usize,
    args: &mut DiffArgs,
) -> Result<bool, KctlError> {
    if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f")) {
        let value = take_value(rest, idx, inline, "--filename")?;
        args.filename = Some(PathBuf::from(value));
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--kustomize").or_else(|| match_short_value(arg, "-k")) {
        let value = take_value(rest, idx, inline, "--kustomize")?;
        args.kustomize = Some(PathBuf::from(value));
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R")) {
        args.filename_recursive = take_bool(idx, inline, "--recursive")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--load-restrictor") {
        let value = take_value(rest, idx, inline, "--load-restrictor")?;
        args.load_restrictor = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--selector").or_else(|| match_short_value(arg, "-l")) {
        let value = take_value(rest, idx, inline, "--selector")?;
        args.selector = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--prune") {
        args.prune = take_bool(idx, inline, "--prune")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--prune-allowlist") {
        let value = take_value(rest, idx, inline, "--prune-allowlist")?;
        args.prune_allowlist.push(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--server-side") {
        args.server_side = take_bool(idx, inline, "--server-side")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--force-conflicts") {
        args.force_conflicts = take_bool(idx, inline, "--force-conflicts")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--field-manager") {
        let value = take_value(rest, idx, inline, "--field-manager")?;
        args.field_manager = Some(value.to_owned());
        return Ok(true);
    }
    Ok(false)
}

fn parse_diff(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = DiffArgs {
        namespace: globals.namespace.clone(),
        ..DiffArgs::default()
    };
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if try_parse_diff_flag(arg, rest, &mut idx, &mut args)? {
            continue;
        }
        return Err(err_cold(2, format!("unknown argument `{arg}` for `diff`")));
    }
    Ok(InvocationKind::Diff {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_wait(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = WaitArgs {
        namespace: globals.namespace.clone(),
        all_namespaces: globals.all_namespaces,
        ..WaitArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--for") {
            let value = take_value(rest, &mut idx, inline, "--for")?;
            value.clone_into(&mut args.condition);
            continue;
        }
        if let Some(inline) = match_long(arg, "--timeout") {
            let value = take_value(rest, &mut idx, inline, "--timeout")?;
            args.timeout = Some(parse_duration(value)?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--selector").or_else(|| match_short_value(arg, "-l"))
        {
            let value = take_value(rest, &mut idx, inline, "--selector")?;
            args.selector = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--all") {
            args.all = take_bool(&mut idx, inline, "--all")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
        {
            let value = take_value(rest, &mut idx, inline, "--filename")?;
            args.filename = Some(PathBuf::from(value));
            continue;
        }
        if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
        {
            args.filename_recursive = take_bool(&mut idx, inline, "--recursive")?;
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `wait`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let (resources, names) = split_positionals(&positionals);
    args.resources = resources;
    args.names = names;
    Ok(InvocationKind::Wait {
        flags: globals,
        args,
    })
}

fn try_parse_meta_flag(
    arg: &str,
    rest: &[&str],
    idx: &mut usize,
    args: &mut MetaArgs,
) -> Result<bool, KctlError> {
    if let Some(inline) = match_long(arg, "--overwrite") {
        args.overwrite = take_bool(idx, inline, "--overwrite")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--dry-run") {
        args.dry_run = take_dry_run(rest, idx, inline)?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
        let value = take_value(rest, idx, inline, "--output")?;
        args.output = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--template") {
        let value = take_value(rest, idx, inline, "--template")?;
        apply_template_flag(&mut args.output, value);
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--record") {
        args.record = take_bool(idx, inline, "--record")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f")) {
        let value = take_value(rest, idx, inline, "--filename")?;
        push_filename(&mut args.filename, &mut args.extra_filenames, value);
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R")) {
        args.filename_recursive = take_bool(idx, inline, "--recursive")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--local") {
        args.local = take_bool(idx, inline, "--local")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--all") {
        args.all = take_bool(idx, inline, "--all")?;
        return Ok(true);
    }
    if let Some(inline) =
        match_long(arg, "--all-namespaces").or_else(|| match_short_bool(arg, "-A"))
    {
        args.all_namespaces = take_bool(idx, inline, "--all-namespaces")?;
        return Ok(true);
    }
    Ok(false)
}

fn parse_meta(
    rest: &[&str],
    globals: GlobalFlags,
    annotate: bool,
) -> Result<InvocationKind, KctlError> {
    let mut args = MetaArgs {
        namespace: globals.namespace.clone(),
        all_namespaces: globals.all_namespaces,
        ..MetaArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if try_parse_meta_flag(arg, rest, &mut idx, &mut args)? {
            continue;
        }
        if arg.starts_with('-') {
            let command = if annotate { "annotate" } else { "label" };
            return Err(err_cold(2, format!("unknown flag `{arg}` for `{command}`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let has_files = args.filename.is_some() || !args.extra_filenames.is_empty();
    if has_files {
        for &token in &positionals {
            if token.contains('=') || token.ends_with('-') {
                args.updates.push(token.to_owned());
            } else {
                args.names.push(token.to_owned());
            }
        }
    } else if let Some((resource, tail)) = positionals.split_first() {
        let matched = match resource.split_once('/') {
            Some((resource_type, name)) if !resource_type.is_empty() && !name.is_empty() => {
                resource_type.clone_into(&mut args.resource);
                args.names.push(name.to_owned());
                true
            }
            _ => false,
        };
        if !matched {
            (*resource).clone_into(&mut args.resource);
        }
        for &token in tail {
            if token.contains('=') || token.ends_with('-') {
                args.updates.push(token.to_owned());
            } else {
                args.names.push(token.to_owned());
            }
        }
    }
    if annotate {
        Ok(InvocationKind::Annotate {
            flags: globals,
            args,
        })
    } else {
        Ok(InvocationKind::Label {
            flags: globals,
            args,
        })
    }
}

#[derive(Default)]
struct ConfigExecFlags {
    api_version: Option<String>,
    command: Option<String>,
    args: Vec<String>,
    env: Vec<String>,
    interactive_mode: Option<String>,
}

fn try_parse_config_exec_flag(
    arg: &str,
    rest: &[&str],
    idx: &mut usize,
    exec: &mut ConfigExecFlags,
) -> Result<bool, KctlError> {
    if let Some(inline) = match_long(arg, "--exec-api-version") {
        let value = take_value(rest, idx, inline, "--exec-api-version")?;
        exec.api_version = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--exec-command") {
        let value = take_value(rest, idx, inline, "--exec-command")?;
        exec.command = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--exec-arg") {
        let value = take_value(rest, idx, inline, "--exec-arg")?;
        exec.args.push(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--exec-env") {
        let value = take_value(rest, idx, inline, "--exec-env")?;
        exec.env.push(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--exec-interactive-mode") {
        let value = take_value(rest, idx, inline, "--exec-interactive-mode")?;
        exec.interactive_mode = Some(value.to_owned());
        return Ok(true);
    }
    Ok(false)
}

#[allow(clippy::too_many_lines)]
fn parse_config(
    rest: &[&str],
    globals: &GlobalFlags,
    insecure_skip_tls_verify_set: bool,
) -> Result<InvocationKind, KctlError> {
    let base_kubeconfig = globals.kubeconfig.clone();
    let Some(&action) = rest.first() else {
        return Err(err_cold(
            2,
            "config requires a subcommand (get-contexts, current-context, use-context, view, set-context, set-cluster, set-credentials, delete-context, delete-cluster, delete-user, rename-context, set, unset)",
        ));
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut minify = false;
    let mut raw = false;
    let mut current = false;
    let mut output: Option<String> = None;
    let mut set_raw_bytes = false;
    let mut embed_certs = false;
    let mut cluster: Option<String> = None;
    let mut user: Option<String> = None;
    let mut certificate_authority: Option<String> = None;
    let mut username: Option<String> = None;
    let mut password: Option<String> = None;
    let mut client_certificate: Option<String> = None;
    let mut client_key: Option<String> = None;
    let mut exec = ConfigExecFlags::default();
    let mut idx = 1usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if try_parse_config_exec_flag(arg, rest, &mut idx, &mut exec)? {
            continue;
        }
        if let Some(inline) = match_long(arg, "--minify") {
            minify = take_bool(&mut idx, inline, "--minify")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--raw") {
            raw = take_bool(&mut idx, inline, "--raw")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--set-raw-bytes") {
            set_raw_bytes = take_bool(&mut idx, inline, "--set-raw-bytes")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--embed-certs") {
            embed_certs = take_bool(&mut idx, inline, "--embed-certs")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--template") {
            let value = take_value(rest, &mut idx, inline, "--template")?;
            apply_template_flag(&mut output, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            output = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--current") {
            current = take_bool(&mut idx, inline, "--current")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--flatten") {
            let _ = take_bool(&mut idx, inline, "--flatten")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--cluster") {
            let value = take_value(rest, &mut idx, inline, "--cluster")?;
            cluster = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--user") {
            let value = take_value(rest, &mut idx, inline, "--user")?;
            user = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--certificate-authority") {
            let value = take_value(rest, &mut idx, inline, "--certificate-authority")?;
            certificate_authority = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--username") {
            let value = take_value(rest, &mut idx, inline, "--username")?;
            username = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--password") {
            let value = take_value(rest, &mut idx, inline, "--password")?;
            password = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--client-certificate") {
            let value = take_value(rest, &mut idx, inline, "--client-certificate")?;
            client_certificate = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--client-key") {
            let value = take_value(rest, &mut idx, inline, "--client-key")?;
            client_key = Some(value.to_owned());
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `config`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let action = match action {
        "get-contexts" => ConfigAction::GetContexts,
        "current-context" => ConfigAction::CurrentContext,
        "use-context" => {
            let Some(&name) = positionals.first() else {
                return Err(err_cold(2, "config use-context requires a context name"));
            };
            ConfigAction::UseContext {
                name: name.to_owned(),
            }
        }
        "view" => ConfigAction::View { minify, raw },
        "set-context" => {
            if current {
                if let Some(&name) = positionals.first() {
                    return Err(err_cold(
                        2,
                        format!(
                            "config set-context does not accept context name `{name}` with --current"
                        ),
                    ));
                }
                ConfigAction::SetContextCurrent {
                    cluster,
                    user,
                    namespace: globals.namespace.clone(),
                }
            } else {
                let Some(&name) = positionals.first() else {
                    return Err(err_cold(
                        2,
                        "config set-context requires a context name or --current",
                    ));
                };
                ConfigAction::SetContext {
                    name: name.to_owned(),
                    cluster,
                    user,
                    namespace: globals.namespace.clone(),
                }
            }
        }
        "delete-context" => {
            let Some(&name) = positionals.first() else {
                return Err(err_cold(2, "config delete-context requires a context name"));
            };
            ConfigAction::DeleteContext {
                name: name.to_owned(),
            }
        }
        "delete-cluster" => {
            let Some(&name) = positionals.first() else {
                return Err(err_cold(2, "config delete-cluster requires a cluster name"));
            };
            ConfigAction::DeleteCluster {
                name: name.to_owned(),
            }
        }
        "delete-user" => {
            let Some(&name) = positionals.first() else {
                return Err(err_cold(2, "config delete-user requires a user name"));
            };
            ConfigAction::DeleteUser {
                name: name.to_owned(),
            }
        }
        "rename-context" => {
            let Some(&old_name) = positionals.first() else {
                return Err(err_cold(
                    2,
                    "config rename-context requires an old and a new context name",
                ));
            };
            let Some(&new_name) = positionals.get(1) else {
                return Err(err_cold(
                    2,
                    "config rename-context requires an old and a new context name",
                ));
            };
            if let Some(&extra) = positionals.get(2) {
                return Err(err_cold(
                    2,
                    format!("unexpected extra argument `{extra}` for `config rename-context`"),
                ));
            }
            ConfigAction::RenameContext {
                old_name: old_name.to_owned(),
                new_name: new_name.to_owned(),
            }
        }
        "set" => {
            let Some(&property) = positionals.first() else {
                return Err(err_cold(
                    2,
                    "config set requires a property path and a value",
                ));
            };
            let Some(&value) = positionals.get(1) else {
                return Err(err_cold(
                    2,
                    "config set requires a property path and a value",
                ));
            };
            if let Some(&extra) = positionals.get(2) {
                return Err(err_cold(
                    2,
                    format!("unexpected extra argument `{extra}` for `config set`"),
                ));
            }
            ConfigAction::Set {
                property: property.to_owned(),
                value: value.to_owned(),
            }
        }
        "unset" => {
            let Some(&property) = positionals.first() else {
                return Err(err_cold(2, "config unset requires a property path"));
            };
            if let Some(&extra) = positionals.get(1) {
                return Err(err_cold(
                    2,
                    format!("unexpected extra argument `{extra}` for `config unset`"),
                ));
            }
            ConfigAction::Unset {
                property: property.to_owned(),
            }
        }
        "set-cluster" => {
            let Some(&name) = positionals.first() else {
                return Err(err_cold(2, "config set-cluster requires a cluster name"));
            };
            ConfigAction::SetCluster {
                name: name.to_owned(),
                server: globals.server.clone(),
                certificate_authority,
                insecure_skip_tls_verify: insecure_skip_tls_verify_set
                    .then_some(globals.insecure_skip_tls_verify),
            }
        }
        "set-credentials" => {
            let Some(&name) = positionals.first() else {
                return Err(err_cold(2, "config set-credentials requires a user name"));
            };
            ConfigAction::SetCredentials {
                name: name.to_owned(),
                token: globals.token.clone(),
                username: username.or_else(|| globals.username.clone()),
                password: password.or_else(|| globals.password.clone()),
                client_certificate: client_certificate
                    .or_else(|| globals.client_certificate.clone()),
                client_key: client_key.or_else(|| globals.client_key.clone()),
            }
        }
        other => {
            return Err(err_cold(2, format!("unknown config subcommand `{other}`")));
        }
    };
    Ok(InvocationKind::Config(ConfigArgs {
        kubeconfig: base_kubeconfig,
        action,
        output,
        set_raw_bytes,
        embed_certs,
        exec_api_version: exec.api_version,
        exec_command: exec.command,
        exec_args: exec.args,
        exec_env: exec.env,
        exec_interactive_mode: exec.interactive_mode,
    }))
}

fn parse_api_resources(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = ApiResourcesArgs::default();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if let Some(inline) = match_long(arg, "--namespaced") {
            args.namespaced = Some(take_bool(&mut idx, inline, "--namespaced")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--api-group") {
            let value = take_value(rest, &mut idx, inline, "--api-group")?;
            args.api_group = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--verbs") {
            let value = take_value(rest, &mut idx, inline, "--verbs")?;
            push_comma_values(&mut args.verbs, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--categories") {
            let value = take_value(rest, &mut idx, inline, "--categories")?;
            push_comma_values(&mut args.categories, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--sort-by") {
            let value = take_value(rest, &mut idx, inline, "--sort-by")?;
            args.sort_by = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--no-headers") {
            args.no_headers = take_bool(&mut idx, inline, "--no-headers")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--cached") {
            args.cached = take_bool(&mut idx, inline, "--cached")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            args.output = ApiResourcesFormat::parse(value).map_err(KctlError::from)?;
            continue;
        }
        return Err(err_cold(
            2,
            format!("unknown argument `{arg}` for `api-resources`"),
        ));
    }
    Ok(InvocationKind::ApiResources {
        flags: globals,
        args,
    })
}

fn parse_api_versions(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    if let Some(&arg) = rest.first() {
        return Err(err_cold(
            2,
            format!("unknown argument `{arg}` for `api-versions`"),
        ));
    }
    Ok(InvocationKind::ApiVersions { flags: globals })
}

fn parse_version(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = VersionArgs::default();
    let mut output: Option<String> = None;
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if let Some(inline) = match_long(arg, "--client") {
            args.client_only = take_bool(&mut idx, inline, "--client")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            output = Some(value.to_owned());
            continue;
        }
        return Err(err_cold(
            2,
            format!("unknown argument `{arg}` for `version`"),
        ));
    }
    Ok(InvocationKind::Version {
        flags: globals,
        args,
        output,
    })
}

fn parse_plugin(rest: &[&str]) -> Result<InvocationKind, KctlError> {
    let Some(&subcommand) = rest.first() else {
        return Err(err_cold(2, "plugin requires a subcommand (list)"));
    };
    if subcommand != "list" {
        return Err(err_cold(
            2,
            format!("unknown plugin subcommand `{subcommand}`"),
        ));
    }
    let mut name_only = false;
    let mut idx = 1usize;
    while let Some(&arg) = rest.get(idx) {
        if let Some(inline) = match_long(arg, "--name-only") {
            name_only = take_bool(&mut idx, inline, "--name-only")?;
            continue;
        }
        return Err(err_cold(
            2,
            format!("unknown argument `{arg}` for `plugin list`"),
        ));
    }
    Ok(InvocationKind::PluginList { name_only })
}

fn parse_i64_flag(value: &str, flag: &str) -> Result<i64, KctlError> {
    value
        .trim()
        .parse::<i64>()
        .map_err(|_error| err_cold(2, format!("invalid {flag} `{value}`: expected integer")))
}

fn parse_i32_flag(value: &str, flag: &str) -> Result<i32, KctlError> {
    value
        .trim()
        .parse::<i32>()
        .map_err(|_error| err_cold(2, format!("invalid {flag} `{value}`: expected integer")))
}

fn parse_u64_flag(value: &str, flag: &str) -> Result<u64, KctlError> {
    value.trim().parse::<u64>().map_err(|_error| {
        err_cold(
            2,
            format!("invalid {flag} `{value}`: expected unsigned integer"),
        )
    })
}

fn parse_usize_flag(value: &str, flag: &str) -> Result<usize, KctlError> {
    value.trim().parse::<usize>().map_err(|_error| {
        err_cold(
            2,
            format!("invalid {flag} `{value}`: expected unsigned integer"),
        )
    })
}

fn parse_u16_flag(value: &str, flag: &str) -> Result<u16, KctlError> {
    value
        .trim()
        .parse::<u16>()
        .map_err(|_error| err_cold(2, format!("invalid {flag} `{value}`: expected port number")))
}

fn parse_type_name(positionals: &[&str], command: &str) -> Result<(String, String), KctlError> {
    let Some(&first) = positionals.first() else {
        return Err(err_cold(
            2,
            format!("{command} requires a resource type and object name"),
        ));
    };
    if positionals.len() == 1 {
        if let Some((resource, name)) = first.split_once('/') {
            if !resource.is_empty() && !name.is_empty() {
                return Ok((resource.to_owned(), name.to_owned()));
            }
        }
        return Err(err_cold(
            2,
            format!("{command} requires a resource type and object name"),
        ));
    }
    let Some(&name) = positionals.get(1) else {
        return Err(err_cold(
            2,
            format!("{command} requires a resource type and object name"),
        ));
    };
    if let Some(&extra) = positionals.get(2) {
        return Err(err_cold(
            2,
            format!("unexpected extra argument `{extra}` for `{command}`"),
        ));
    }
    if first.contains('/') {
        return Err(err_cold(
            2,
            format!("unexpected argument `{name}` after `{first}` for `{command}`"),
        ));
    }
    Ok((first.to_owned(), name.to_owned()))
}

fn parse_type_name_prefix(
    positionals: &[&str],
    command: &str,
) -> Result<(String, String, Vec<String>), KctlError> {
    let Some(&first) = positionals.first() else {
        return Err(err_cold(
            2,
            format!("{command} requires a resource type and object name"),
        ));
    };
    if let Some((resource, name)) = first.split_once('/') {
        if !resource.is_empty() && !name.is_empty() {
            let tail = positionals
                .iter()
                .skip(1)
                .map(|token| (*token).to_owned())
                .collect();
            return Ok((resource.to_owned(), name.to_owned(), tail));
        }
    }
    let Some(&name) = positionals.get(1) else {
        return Err(err_cold(
            2,
            format!("{command} requires a resource type and object name"),
        ));
    };
    if first.contains('/') {
        return Err(err_cold(
            2,
            format!("invalid resource target `{first}` for `{command}`"),
        ));
    }
    let tail = positionals
        .iter()
        .skip(2)
        .map(|token| (*token).to_owned())
        .collect();
    Ok((first.to_owned(), name.to_owned(), tail))
}

#[allow(clippy::too_many_lines)]
fn parse_describe(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = DescribeArgs {
        namespace: globals.namespace.clone(),
        all_namespaces: globals.all_namespaces,
        ..DescribeArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) =
            match_long(arg, "--all-namespaces").or_else(|| match_short_bool(arg, "-A"))
        {
            args.all_namespaces = take_bool(&mut idx, inline, "--all-namespaces")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--selector").or_else(|| match_short_value(arg, "-l"))
        {
            let _ = take_value(rest, &mut idx, inline, "--selector")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--chunk-size") {
            let value = take_value(rest, &mut idx, inline, "--chunk-size")?;
            let parsed = parse_u64_flag(value, "--chunk-size")?;
            args.chunk_size = Some(u32::try_from(parsed).map_err(|_error| {
                err_cold(2, format!("--chunk-size `{value}` is out of range"))
            })?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--show-events") {
            args.show_events = take_bool(&mut idx, inline, "--show-events")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
        {
            let value = take_value(rest, &mut idx, inline, "--filename")?;
            push_filename(&mut args.filename, &mut args.extra_filenames, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
        {
            args.filename_recursive = take_bool(&mut idx, inline, "--recursive")?;
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `describe`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let (resources, names) = split_positionals(&positionals);
    args.resources = resources;
    args.names = names;
    Ok(InvocationKind::Describe {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_explain(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = ExplainArgs::default();
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--api-version") {
            let value = take_value(rest, &mut idx, inline, "--api-version")?;
            args.api_version = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
        {
            args.recursive = take_bool(&mut idx, inline, "--recursive")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--max-depth") {
            let value = take_value(rest, &mut idx, inline, "--max-depth")?;
            let parsed = parse_i64_flag(value, "--max-depth")?;
            args.max_depth = if parsed <= 0 {
                None
            } else {
                usize::try_from(parsed).ok()
            };
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            args.output = Some(value.to_owned());
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `explain`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let Some(&resource) = positionals.first() else {
        return Err(err_cold(
            2,
            "explain requires a resource and optional field path",
        ));
    };
    if let Some(&extra) = positionals.get(1) {
        return Err(err_cold(
            2,
            format!("unexpected extra argument `{extra}` for `explain`"),
        ));
    }
    resource.clone_into(&mut args.resource);
    Ok(InvocationKind::Explain {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_rollout(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let Some(&action_word) = rest.first() else {
        return Err(err_cold(
            2,
            "rollout requires a subcommand (status, restart, pause, resume, history, undo)",
        ));
    };
    let action = match action_word {
        "status" => RolloutAction::Status,
        "restart" => RolloutAction::Restart,
        "pause" => RolloutAction::Pause,
        "resume" => RolloutAction::Resume,
        "history" => RolloutAction::History,
        "undo" => RolloutAction::Undo,
        other => {
            return Err(err_cold(2, format!("unknown rollout subcommand `{other}`")));
        }
    };
    let mut args = RolloutArgs {
        action,
        namespace: globals.namespace.clone(),
        ..RolloutArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 1usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
        {
            let value = take_value(rest, &mut idx, inline, "--filename")?;
            push_filename(&mut args.filename, &mut args.extra_filenames, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
        {
            args.filename_recursive = take_bool(&mut idx, inline, "--recursive")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--timeout") {
            let value = take_value(rest, &mut idx, inline, "--timeout")?;
            args.timeout = Some(parse_duration(value)?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--to-revision") {
            let value = take_value(rest, &mut idx, inline, "--to-revision")?;
            args.to_revision = Some(parse_i64_flag(value, "--to-revision")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--revision") {
            let value = take_value(rest, &mut idx, inline, "--revision")?;
            args.revision = Some(parse_u64_flag(value, "--revision")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--dry-run") {
            args.dry_run = take_dry_run(rest, &mut idx, inline)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            args.output = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--template") {
            let value = take_value(rest, &mut idx, inline, "--template")?;
            apply_template_flag(&mut args.output, value);
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `rollout`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let has_files = args.filename.is_some() || !args.extra_filenames.is_empty();
    if has_files && positionals.is_empty() {
        // Manifest-driven rollout targets are resolved from the loaded documents.
    } else if positionals.len() == 1 && !positionals.first().is_some_and(|p| p.contains('/')) {
        if let Some(&resource) = positionals.first() {
            resource.clone_into(&mut args.resource);
            args.name.clear();
        }
    } else {
        let (resource, name) = parse_type_name(&positionals, "rollout")?;
        args.resource = resource;
        args.name = name;
    }
    Ok(InvocationKind::Rollout {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_scale(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = ScaleArgs {
        namespace: globals.namespace.clone(),
        ..ScaleArgs::default()
    };
    let mut replicas: Option<i64> = None;
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--replicas") {
            let value = take_value(rest, &mut idx, inline, "--replicas")?;
            replicas = Some(parse_i64_flag(value, "--replicas")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--current-replicas") {
            let value = take_value(rest, &mut idx, inline, "--current-replicas")?;
            args.current_replicas = Some(parse_i64_flag(value, "--current-replicas")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--resource-version") {
            let value = take_value(rest, &mut idx, inline, "--resource-version")?;
            args.resource_version = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--dry-run") {
            args.dry_run = take_dry_run(rest, &mut idx, inline)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            args.output = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
        {
            let value = take_value(rest, &mut idx, inline, "--filename")?;
            push_filename(&mut args.filename, &mut args.extra_filenames, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
        {
            args.filename_recursive = take_bool(&mut idx, inline, "--recursive")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--template") {
            let value = take_value(rest, &mut idx, inline, "--template")?;
            apply_template_flag(&mut args.output, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--all") {
            args.all = take_bool(&mut idx, inline, "--all")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--selector").or_else(|| match_short_value(arg, "-l"))
        {
            let value = take_value(rest, &mut idx, inline, "--selector")?;
            args.selector = Some(value.to_owned());
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `scale`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let Some(replicas) = replicas else {
        return Err(err_cold(2, "scale requires --replicas"));
    };
    if args.filename.is_none() || !positionals.is_empty() {
        if (args.all || args.selector.is_some())
            && positionals.len() == 1
            && !positionals.first().is_some_and(|p| p.contains('/'))
        {
            positionals
                .first()
                .copied()
                .unwrap_or_default()
                .clone_into(&mut args.resource);
        } else {
            let (resource, name, tail) = parse_type_name_prefix(&positionals, "scale")?;
            args.resource = resource;
            args.name = name;
            args.extra_targets = tail;
        }
    }
    args.replicas = replicas;
    Ok(InvocationKind::Scale {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_autoscale(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = AutoscaleArgs {
        namespace: globals.namespace.clone(),
        min: 1,
        ..AutoscaleArgs::default()
    };
    let mut max: Option<i64> = None;
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--min") {
            let value = take_value(rest, &mut idx, inline, "--min")?;
            args.min = parse_i64_flag(value, "--min")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--max") {
            let value = take_value(rest, &mut idx, inline, "--max")?;
            max = Some(parse_i64_flag(value, "--max")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--cpu-percent") {
            let value = take_value(rest, &mut idx, inline, "--cpu-percent")?;
            args.cpu_percent = Some(parse_i64_flag(value, "--cpu-percent")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--name") {
            let value = take_value(rest, &mut idx, inline, "--name")?;
            args.hpa_name = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
        {
            let value = take_value(rest, &mut idx, inline, "--filename")?;
            push_filename(&mut args.filename, &mut args.extra_filenames, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
        {
            args.filename_recursive = take_bool(&mut idx, inline, "--recursive")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--save-config") {
            args.save_config = take_bool(&mut idx, inline, "--save-config")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--dry-run") {
            args.dry_run = take_dry_run(rest, &mut idx, inline)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            args.output = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--template") {
            let value = take_value(rest, &mut idx, inline, "--template")?;
            apply_template_flag(&mut args.output, value);
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `autoscale`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let Some(max) = max else {
        return Err(err_cold(2, "autoscale requires --max"));
    };
    if args.filename.is_none() || !positionals.is_empty() {
        let (resource, name) = parse_type_name(&positionals, "autoscale")?;
        args.resource = resource;
        args.name = name;
    }
    args.max = max;
    Ok(InvocationKind::Autoscale {
        flags: globals,
        args,
    })
}

fn try_parse_set_env_flag(
    arg: &str,
    rest: &[&str],
    idx: &mut usize,
    args: &mut SetArgs,
) -> Result<bool, KctlError> {
    if let Some(inline) = match_long(arg, "--env").or_else(|| match_short_value(arg, "-e")) {
        let value = take_value(rest, idx, inline, "--env")?;
        args.env.push(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--from") {
        let value = take_value(rest, idx, inline, "--from")?;
        args.from = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--keys") {
        let value = take_value(rest, idx, inline, "--keys")?;
        push_comma_values(&mut args.keys, value);
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--prefix") {
        let value = take_value(rest, idx, inline, "--prefix")?;
        args.prefix = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--list") {
        args.list = take_bool(idx, inline, "--list")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--overwrite") {
        args.overwrite = take_bool(idx, inline, "--overwrite")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--resolve") {
        args.resolve = take_bool(idx, inline, "--resolve")?;
        return Ok(true);
    }
    Ok(false)
}

fn try_parse_set_filter_flag(
    arg: &str,
    rest: &[&str],
    idx: &mut usize,
    args: &mut SetArgs,
    limits: &mut Vec<String>,
    requests: &mut Vec<String>,
    subjects: &mut Vec<String>,
) -> Result<bool, KctlError> {
    if let Some(inline) = match_long(arg, "--containers").or_else(|| match_short_value(arg, "-c")) {
        let value = take_value(rest, idx, inline, "--containers")?;
        for part in value.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                args.containers.push(trimmed.to_owned());
            }
        }
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--limits") {
        let value = take_value(rest, idx, inline, "--limits")?;
        limits.push(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--requests") {
        let value = take_value(rest, idx, inline, "--requests")?;
        requests.push(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--subjects") {
        let value = take_value(rest, idx, inline, "--subjects")?;
        for part in value.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                subjects.push(trimmed.to_owned());
            }
        }
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--user") {
        let value = take_value(rest, idx, inline, "--user")?;
        subjects.push(format!("user={value}"));
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--group") {
        let value = take_value(rest, idx, inline, "--group")?;
        subjects.push(format!("group={value}"));
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--serviceaccount") {
        let value = take_value(rest, idx, inline, "--serviceaccount")?;
        subjects.push(format!("serviceaccount={value}"));
        return Ok(true);
    }
    Ok(false)
}

fn try_parse_set_common_flag(
    arg: &str,
    rest: &[&str],
    idx: &mut usize,
    args: &mut SetArgs,
) -> Result<bool, KctlError> {
    if let Some(inline) = match_long(arg, "--dry-run") {
        args.dry_run = take_dry_run(rest, idx, inline)?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--all") {
        args.all = take_bool(idx, inline, "--all")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--local") {
        args.local = take_bool(idx, inline, "--local")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f")) {
        let value = take_value(rest, idx, inline, "--filename")?;
        push_filename(&mut args.filename, &mut args.extra_filenames, value);
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R")) {
        args.filename_recursive = take_bool(idx, inline, "--recursive")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
        let value = take_value(rest, idx, inline, "--output")?;
        args.output = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--template") {
        let value = take_value(rest, idx, inline, "--template")?;
        apply_template_flag(&mut args.output, value);
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--resource-version") {
        let value = take_value(rest, idx, inline, "--resource-version")?;
        args.resource_version = Some(value.to_owned());
        return Ok(true);
    }
    Ok(false)
}

fn build_set_action(
    action: &str,
    tail: Vec<String>,
    limits: Vec<String>,
    requests: Vec<String>,
    mut subjects: Vec<String>,
) -> Result<SetAction, KctlError> {
    match action {
        "image" => Ok(SetAction::Image { updates: tail }),
        "env" => Ok(SetAction::Env { entries: tail }),
        "resources" => Ok(SetAction::Resources { limits, requests }),
        "selector" => {
            if tail.is_empty() {
                return Err(err_cold(2, "set selector requires a selector expression"));
            }
            let mut selector = tail.join(",");
            if selector.trim().is_empty() {
                return Err(err_cold(2, "set selector requires a selector expression"));
            }
            selector = selector.trim().to_owned();
            Ok(SetAction::Selector { selector })
        }
        "serviceaccount" => {
            let Some(service_account) = tail.first() else {
                return Err(err_cold(
                    2,
                    "set serviceaccount requires a service account name",
                ));
            };
            if tail.len() > 1 {
                return Err(err_cold(
                    2,
                    "set serviceaccount accepts one service account",
                ));
            }
            Ok(SetAction::ServiceAccount {
                service_account: service_account.clone(),
            })
        }
        "subject" => {
            for item in tail {
                for part in item.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        subjects.push(trimmed.to_owned());
                    }
                }
            }
            Ok(SetAction::Subject { subjects })
        }
        _ => Err(err_cold(2, format!("unknown set subcommand `{action}`"))),
    }
}

fn parse_set(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let Some(&action) = rest.first() else {
        return Err(err_cold(
            2,
            "set requires a subcommand (image, env, resources, selector, serviceaccount, subject)",
        ));
    };
    if !matches!(
        action,
        "image" | "env" | "resources" | "selector" | "serviceaccount" | "subject"
    ) {
        return Err(err_cold(2, format!("unknown set subcommand `{action}`")));
    }
    let mut args = SetArgs {
        namespace: globals.namespace.clone(),
        ..SetArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut limits: Vec<String> = Vec::new();
    let mut requests: Vec<String> = Vec::new();
    let mut subjects: Vec<String> = Vec::new();
    let mut idx = 1usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if try_parse_set_env_flag(arg, rest, &mut idx, &mut args)? {
            continue;
        }
        if try_parse_set_filter_flag(
            arg,
            rest,
            &mut idx,
            &mut args,
            &mut limits,
            &mut requests,
            &mut subjects,
        )? {
            continue;
        }
        if try_parse_set_common_flag(arg, rest, &mut idx, &mut args)? {
            continue;
        }
        if arg == "-" {
            positionals.push(arg);
            idx += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(
                2,
                format!("unknown flag `{arg}` for `set {action}`"),
            ));
        }
        positionals.push(arg);
        idx += 1;
    }
    let (resource, name, tail) = if args.filename.is_some() {
        (
            String::new(),
            String::new(),
            positionals.into_iter().map(str::to_owned).collect(),
        )
    } else if args.all
        && !positionals.is_empty()
        && !positionals.first().is_some_and(|p| p.contains('/'))
    {
        let resource = positionals.first().copied().unwrap_or_default().to_owned();
        let rest_tokens = positionals.into_iter().skip(1).map(str::to_owned).collect();
        (resource, String::new(), rest_tokens)
    } else {
        parse_type_name_prefix(&positionals, "set")?
    };
    args.resource = resource;
    args.name = name;
    args.action = Some(build_set_action(action, tail, limits, requests, subjects)?);
    Ok(InvocationKind::Set {
        flags: globals,
        args,
    })
}

fn parse_expose_ports(args: &mut ExposeArgs, value: &str) -> Result<(), KctlError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.contains(',') {
        let mut ports = Vec::new();
        for part in trimmed.split(',') {
            let item = part.trim();
            if item.is_empty() {
                continue;
            }
            ports.push(parse_i64_flag(item, "--port")?);
        }
        args.ports = ports;
    } else {
        args.port = parse_i64_flag(trimmed, "--port")?;
    }
    Ok(())
}

fn looks_like_port_list(token: &str) -> bool {
    !token.is_empty()
        && token
            .chars()
            .all(|ch| ch.is_ascii_digit() || ch == ',' || ch == ' ')
}

fn try_parse_expose_flag(
    arg: &str,
    rest: &[&str],
    idx: &mut usize,
    args: &mut ExposeArgs,
) -> Result<bool, KctlError> {
    if let Some(inline) = match_long(arg, "--port") {
        if let Some(raw) = inline {
            *idx += 1;
            parse_expose_ports(args, raw)?;
            return Ok(true);
        }
        if let Some(&next) = rest.get(*idx + 1) {
            if looks_like_port_list(next) {
                *idx += 2;
                parse_expose_ports(args, next)?;
                return Ok(true);
            }
        }
        *idx += 1;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--target-port") {
        let value = take_value(rest, idx, inline, "--target-port")?;
        args.target_port = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--name").or_else(|| match_long(arg, "--service-name")) {
        let value = take_value(rest, idx, inline, "--name")?;
        args.service_name = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--protocol") {
        let value = take_value(rest, idx, inline, "--protocol")?;
        args.protocol = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--type") {
        let value = take_value(rest, idx, inline, "--type")?;
        args.service_type = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--selector") {
        let value = take_value(rest, idx, inline, "--selector")?;
        args.selector = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--labels").or_else(|| match_short_value(arg, "-l")) {
        let value = take_value(rest, idx, inline, "--labels")?;
        args.labels.push(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--external-ip") {
        let value = take_value(rest, idx, inline, "--external-ip")?;
        args.external_ip = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--load-balancer-ip") {
        let value = take_value(rest, idx, inline, "--load-balancer-ip")?;
        args.load_balancer_ip = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--session-affinity") {
        let value = take_value(rest, idx, inline, "--session-affinity")?;
        args.session_affinity = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--cluster-ip") {
        let value = take_value(rest, idx, inline, "--cluster-ip")?;
        args.cluster_ip = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--save-config") {
        args.save_config = take_bool(idx, inline, "--save-config")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--dry-run") {
        args.dry_run = take_dry_run(rest, idx, inline)?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
        let value = take_value(rest, idx, inline, "--output")?;
        args.output = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--template") {
        let value = take_value(rest, idx, inline, "--template")?;
        apply_template_flag(&mut args.output, value);
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f")) {
        let value = take_value(rest, idx, inline, "--filename")?;
        push_filename(&mut args.filename, &mut args.extra_filenames, value);
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R")) {
        args.filename_recursive = take_bool(idx, inline, "--recursive")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--overrides") {
        let value = take_value(rest, idx, inline, "--overrides")?;
        args.overrides = Some(value.to_owned());
        return Ok(true);
    }
    Ok(false)
}

fn parse_expose(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = ExposeArgs {
        namespace: globals.namespace.clone(),
        ..ExposeArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if try_parse_expose_flag(arg, rest, &mut idx, &mut args)? {
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `expose`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let has_files = args.filename.is_some() || !args.extra_filenames.is_empty();
    if !has_files || !positionals.is_empty() {
        let (resource, name) = parse_type_name(&positionals, "expose")?;
        args.resource = resource;
        args.name = name;
    }
    Ok(InvocationKind::Expose {
        flags: globals,
        args,
    })
}

fn try_parse_run_interactive_flag(
    rest: &[&str],
    idx: &mut usize,
    arg: &str,
    args: &mut RunArgs,
) -> Result<bool, KctlError> {
    if let Some(cluster) = short_bool_cluster(arg) {
        for ch in cluster.chars() {
            match ch {
                'i' => args.stdin = true,
                't' => args.tty = true,
                'q' => args.quiet = true,
                _ => {}
            }
        }
        *idx += 1;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--stdin").or_else(|| match_short_bool(arg, "-i")) {
        args.stdin = take_bool(idx, inline, "--stdin")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--tty").or_else(|| match_short_bool(arg, "-t")) {
        args.tty = take_bool(idx, inline, "--tty")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--attach") {
        args.attach = Some(take_bool(idx, inline, "--attach")?);
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--rm") {
        args.rm = take_bool(idx, inline, "--rm")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--leave-stdin-open") {
        args.leave_stdin_open = take_bool(idx, inline, "--leave-stdin-open")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--quiet").or_else(|| match_short_bool(arg, "-q")) {
        args.quiet = take_bool(idx, inline, "--quiet")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--pod-running-timeout") {
        let value = take_value(rest, idx, inline, "--pod-running-timeout")?;
        args.pod_running_timeout_secs = parse_request_timeout(value)?;
        return Ok(true);
    }
    Ok(false)
}

#[allow(clippy::too_many_lines)]
fn parse_run(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = RunArgs {
        namespace: globals.namespace.clone(),
        ..RunArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut command_args: Vec<String> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            for &token in rest.get(idx + 1..).unwrap_or(&[]) {
                command_args.push(token.to_owned());
            }
            break;
        }
        if try_parse_run_interactive_flag(rest, &mut idx, arg, &mut args)? {
            continue;
        }
        if let Some(inline) = match_long(arg, "--image") {
            let value = take_value(rest, &mut idx, inline, "--image")?;
            value.clone_into(&mut args.image);
            continue;
        }
        if let Some(inline) = match_long(arg, "--port") {
            let value = take_value(rest, &mut idx, inline, "--port")?;
            args.port = Some(parse_i64_flag(value, "--port")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--env").or_else(|| match_short_value(arg, "-e")) {
            let value = take_value(rest, &mut idx, inline, "--env")?;
            args.env.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--labels").or_else(|| match_short_value(arg, "-l")) {
            let value = take_value(rest, &mut idx, inline, "--labels")?;
            args.labels.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--restart") {
            let value = take_value(rest, &mut idx, inline, "--restart")?;
            args.restart = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--dry-run") {
            args.dry_run = take_dry_run(rest, &mut idx, inline)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--save-config") {
            args.save_config = take_bool(&mut idx, inline, "--save-config")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            args.output = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--template") {
            let value = take_value(rest, &mut idx, inline, "--template")?;
            apply_template_flag(&mut args.output, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--expose") {
            args.expose = take_bool(&mut idx, inline, "--expose")?;
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `run`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let Some(&name) = positionals.first() else {
        return Err(err_cold(2, "run requires a name and an image"));
    };
    name.clone_into(&mut args.name);
    for &extra in positionals.iter().skip(1) {
        command_args.push(extra.to_owned());
    }
    args.command_args = command_args;
    Ok(InvocationKind::Run {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_top(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = TopArgs {
        namespace: globals.namespace.clone(),
        all_namespaces: globals.all_namespaces,
        ..TopArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--containers") {
            args.containers = take_bool(&mut idx, inline, "--containers")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--sort-by") {
            let value = take_value(rest, &mut idx, inline, "--sort-by")?;
            args.sort_by = Some(value.to_owned());
            continue;
        }
        if let Some(inline) =
            match_long(arg, "--all-namespaces").or_else(|| match_short_bool(arg, "-A"))
        {
            args.all_namespaces = take_bool(&mut idx, inline, "--all-namespaces")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--sum") {
            args.sum = take_bool(&mut idx, inline, "--sum")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--no-headers") {
            args.no_headers = take_bool(&mut idx, inline, "--no-headers")?;
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `top`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let Some(&target) = positionals.first() else {
        return Err(err_cold(2, "top requires a target (nodes or pods)"));
    };
    if let Some(&extra) = positionals.get(1) {
        return Err(err_cold(
            2,
            format!("unexpected extra argument `{extra}` for `top`"),
        ));
    }
    args.target = match target {
        "nodes" | "node" => TopTarget::Nodes,
        "pods" | "pod" => TopTarget::Pods,
        other => {
            return Err(err_cold(
                2,
                format!("unknown top target `{other}`; expected nodes or pods"),
            ));
        }
    };
    Ok(InvocationKind::Top {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_events(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = EventsArgs {
        namespace: globals.namespace.clone(),
        all_namespaces: globals.all_namespaces,
        ..EventsArgs::default()
    };
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if let Some(inline) = match_long(arg, "--for") {
            let value = take_value(rest, &mut idx, inline, "--for")?;
            args.for_object = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--types") {
            let value = take_value(rest, &mut idx, inline, "--types")?;
            args.types.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--sort-by") {
            let value = take_value(rest, &mut idx, inline, "--sort-by")?;
            args.sort_by = Some(value.to_owned());
            continue;
        }
        if let Some(inline) =
            match_long(arg, "--all-namespaces").or_else(|| match_short_bool(arg, "-A"))
        {
            args.all_namespaces = take_bool(&mut idx, inline, "--all-namespaces")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--watch").or_else(|| match_short_bool(arg, "-w")) {
            args.watch = take_bool(&mut idx, inline, "--watch")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--no-headers") {
            args.no_headers = take_bool(&mut idx, inline, "--no-headers")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            args.output = Some(value.to_owned());
            continue;
        }
        return Err(err_cold(
            2,
            format!("unknown argument `{arg}` for `events`"),
        ));
    }
    Ok(InvocationKind::Events {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_auth(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let Some(&subcommand) = rest.first() else {
        return Err(err_cold(
            2,
            "auth requires a subcommand (can-i, whoami, or reconcile)",
        ));
    };
    match subcommand {
        "can-i" => {
            let mut globals = globals;
            let mut args = AuthCanIArgs {
                namespace: globals.namespace.clone(),
                as_user: globals.as_user.take(),
                ..AuthCanIArgs::default()
            };
            let mut positionals: Vec<&str> = Vec::new();
            let mut idx = 1usize;
            while let Some(&arg) = rest.get(idx) {
                if arg == "--" {
                    positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
                    break;
                }
                if let Some(inline) = match_long(arg, "--as") {
                    let value = take_value(rest, &mut idx, inline, "--as")?;
                    args.as_user = Some(value.to_owned());
                    continue;
                }
                if let Some(inline) = match_long(arg, "--list") {
                    args.list = take_bool(&mut idx, inline, "--list")?;
                    continue;
                }
                if arg.starts_with('-') {
                    return Err(err_cold(
                        2,
                        format!("unknown flag `{arg}` for `auth can-i`"),
                    ));
                }
                positionals.push(arg);
                idx += 1;
            }
            if args.list && positionals.is_empty() {
                "list".clone_into(&mut args.verb);
                "*".clone_into(&mut args.resource);
            } else {
                let Some(&verb) = positionals.first() else {
                    return Err(err_cold(2, "auth can-i requires a verb and a resource"));
                };
                let Some(&resource) = positionals.get(1) else {
                    return Err(err_cold(2, "auth can-i requires a verb and a resource"));
                };
                if let Some(&extra) = positionals.get(2) {
                    return Err(err_cold(
                        2,
                        format!("unexpected extra argument `{extra}` for `auth can-i`"),
                    ));
                }
                verb.clone_into(&mut args.verb);
                resource.clone_into(&mut args.resource);
            }
            Ok(InvocationKind::AuthCanI {
                flags: globals,
                args,
            })
        }
        "whoami" => {
            let mut args = AuthWhoamiArgs {
                as_user: globals.as_user.clone(),
                ..AuthWhoamiArgs::default()
            };
            let mut idx = 1usize;
            while let Some(&arg) = rest.get(idx) {
                if let Some(inline) =
                    match_long(arg, "--output").or_else(|| match_short_value(arg, "-o"))
                {
                    let value = take_value(rest, &mut idx, inline, "--output")?;
                    args.output = Some(value.to_owned());
                    continue;
                }
                if let Some(inline) = match_long(arg, "--as") {
                    let value = take_value(rest, &mut idx, inline, "--as")?;
                    args.as_user = Some(value.to_owned());
                    continue;
                }
                return Err(err_cold(
                    2,
                    format!("unknown argument `{arg}` for `auth whoami`"),
                ));
            }
            Ok(InvocationKind::AuthWhoami {
                flags: globals,
                args,
            })
        }
        "reconcile" => {
            let mut args = AuthReconcileArgs {
                namespace: globals.namespace.clone(),
                ..AuthReconcileArgs::default()
            };
            let mut idx = 1usize;
            while let Some(&arg) = rest.get(idx) {
                if arg == "--" {
                    idx += 1;
                    continue;
                }
                if let Some(inline) =
                    match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
                {
                    let value = take_value(rest, &mut idx, inline, "--filename")?;
                    args.filename = Some(PathBuf::from(value));
                    continue;
                }
                if let Some(inline) =
                    match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
                {
                    args.filename_recursive = take_bool(&mut idx, inline, "--recursive")?;
                    continue;
                }
                if let Some(inline) =
                    match_long(arg, "--kustomize").or_else(|| match_short_value(arg, "-k"))
                {
                    let value = take_value(rest, &mut idx, inline, "--kustomize")?;
                    args.kustomize = Some(PathBuf::from(value));
                    continue;
                }
                if let Some(inline) = match_long(arg, "--remove-extra-permissions") {
                    args.remove_extra_permissions =
                        take_bool(&mut idx, inline, "--remove-extra-permissions")?;
                    continue;
                }
                if let Some(inline) = match_long(arg, "--remove-extra-subjects") {
                    args.remove_extra_subjects =
                        take_bool(&mut idx, inline, "--remove-extra-subjects")?;
                    continue;
                }
                if let Some(inline) = match_long(arg, "--dry-run") {
                    args.dry_run = take_dry_run(rest, &mut idx, inline)?;
                    continue;
                }
                if let Some(inline) =
                    match_long(arg, "--output").or_else(|| match_short_value(arg, "-o"))
                {
                    let value = take_value(rest, &mut idx, inline, "--output")?;
                    args.output = Some(value.to_owned());
                    continue;
                }
                if let Some(inline) = match_long(arg, "--template") {
                    let value = take_value(rest, &mut idx, inline, "--template")?;
                    apply_template_flag(&mut args.output, value);
                    continue;
                }
                return Err(err_cold(
                    2,
                    format!("unknown argument `{arg}` for `auth reconcile`"),
                ));
            }
            Ok(InvocationKind::AuthReconcile {
                flags: globals,
                args,
            })
        }
        other => Err(err_cold(2, format!("unknown auth subcommand `{other}`"))),
    }
}

#[allow(clippy::too_many_lines)]
fn parse_certificate(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let Some(&subcommand) = rest.first() else {
        return Err(err_cold(
            2,
            "certificate requires a subcommand (approve or deny)",
        ));
    };
    let decision = match subcommand {
        "approve" => CertificateDecision::Approve,
        "deny" => CertificateDecision::Deny,
        other => {
            return Err(err_cold(
                2,
                format!("unknown certificate subcommand `{other}`"),
            ));
        }
    };
    let mut args = CertificateArgs {
        decision: Some(decision),
        ..CertificateArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 1usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--reason") {
            let value = take_value(rest, &mut idx, inline, "--reason")?;
            args.reason = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--dry-run") {
            args.dry_run = take_dry_run(rest, &mut idx, inline)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
        {
            let value = take_value(rest, &mut idx, inline, "--filename")?;
            push_filename(&mut args.filename, &mut args.extra_filenames, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
        {
            args.filename_recursive = take_bool(&mut idx, inline, "--recursive")?;
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(
                2,
                format!("unknown flag `{arg}` for `certificate {subcommand}`"),
            ));
        }
        positionals.push(arg);
        idx += 1;
    }
    if let Some(&csr_name) = positionals.first() {
        if let Some(&extra) = positionals.get(1) {
            return Err(err_cold(
                2,
                format!("unexpected extra argument `{extra}` for `certificate`"),
            ));
        }
        csr_name.clone_into(&mut args.csr_name);
    } else if args.filename.is_none() {
        return Err(err_cold(
            2,
            "certificate requires a CertificateSigningRequest name",
        ));
    }
    Ok(InvocationKind::Certificate {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_cordon(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = CordonArgs::default();
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--dry-run") {
            args.dry_run = take_dry_run(rest, &mut idx, inline)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--selector").or_else(|| match_short_value(arg, "-l"))
        {
            let value = take_value(rest, &mut idx, inline, "--selector")?;
            args.selector = Some(value.to_owned());
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `cordon`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    if let Some(&node) = positionals.first() {
        if let Some(&extra) = positionals.get(1) {
            return Err(err_cold(
                2,
                format!("unexpected extra argument `{extra}` for `cordon`"),
            ));
        }
        node.clone_into(&mut args.node);
    } else if args.selector.is_none() {
        return Err(err_cold(2, "USAGE: cordon NODE"));
    } else if args
        .selector
        .as_deref()
        .is_some_and(|s| s.trim().is_empty())
    {
        return Err(err_cold(2, "must provide one or more resources"));
    }
    Ok(InvocationKind::Cordon {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_uncordon(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = UncordonArgs::default();
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--dry-run") {
            args.dry_run = take_dry_run(rest, &mut idx, inline)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--selector").or_else(|| match_short_value(arg, "-l"))
        {
            let value = take_value(rest, &mut idx, inline, "--selector")?;
            args.selector = Some(value.to_owned());
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `uncordon`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    if let Some(&node) = positionals.first() {
        if let Some(&extra) = positionals.get(1) {
            return Err(err_cold(
                2,
                format!("unexpected extra argument `{extra}` for `uncordon`"),
            ));
        }
        node.clone_into(&mut args.node);
    } else if args.selector.is_none() {
        return Err(err_cold(2, "USAGE: uncordon NODE"));
    }
    Ok(InvocationKind::Uncordon {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_drain(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = DrainArgs::default();
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--ignore-daemonsets") {
            args.ignore_daemonsets = take_bool(&mut idx, inline, "--ignore-daemonsets")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--delete-emptydir-data")
            .or_else(|| match_long(arg, "--delete-local-data"))
        {
            args.delete_emptydir_data = take_bool(&mut idx, inline, "--delete-emptydir-data")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--force") {
            args.force = take_bool(&mut idx, inline, "--force")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--grace-period") {
            let value = take_value(rest, &mut idx, inline, "--grace-period")?;
            args.grace_period = Some(parse_i64_flag(value, "--grace-period")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--dry-run") {
            args.dry_run = take_dry_run(rest, &mut idx, inline)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--disable-eviction") {
            args.disable_eviction = take_bool(&mut idx, inline, "--disable-eviction")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--pod-selector") {
            let value = take_value(rest, &mut idx, inline, "--pod-selector")?;
            args.pod_selector = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--skip-wait-for-delete-timeout") {
            let value = take_value(rest, &mut idx, inline, "--skip-wait-for-delete-timeout")?;
            args.skip_wait_for_delete_timeout_secs =
                parse_u64_flag(value, "--skip-wait-for-delete-timeout")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--selector").or_else(|| match_short_value(arg, "-l"))
        {
            let value = take_value(rest, &mut idx, inline, "--selector")?;
            args.selector = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--chunk-size") {
            let value = take_value(rest, &mut idx, inline, "--chunk-size")?;
            let parsed = parse_u64_flag(value, "--chunk-size")?;
            args.chunk_size = Some(u32::try_from(parsed).unwrap_or(u32::MAX));
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `drain`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    if let Some(&node) = positionals.first() {
        if let Some(&extra) = positionals.get(1) {
            return Err(err_cold(
                2,
                format!("unexpected extra argument `{extra}` for `drain`"),
            ));
        }
        node.clone_into(&mut args.node);
    } else if args.selector.is_none() {
        return Err(err_cold(2, "drain requires a node name"));
    }
    Ok(InvocationKind::Drain {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_taint(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = TaintArgs::default();
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--overwrite") {
            args.overwrite = take_bool(&mut idx, inline, "--overwrite")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--dry-run") {
            args.dry_run = take_dry_run(rest, &mut idx, inline)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            args.output = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--template") {
            let value = take_value(rest, &mut idx, inline, "--template")?;
            apply_template_flag(&mut args.output, value);
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `taint`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let mut cursor = 0usize;
    if let Some(&first) = positionals.first() {
        if matches!(first, "node" | "nodes") {
            cursor = 1;
        }
    }
    let Some(&node) = positionals.get(cursor) else {
        return Err(err_cold(2, "taint requires a node name"));
    };
    node.clone_into(&mut args.node);
    for &taint in positionals.get(cursor + 1..).unwrap_or(&[]) {
        args.taints.push(taint.to_owned());
    }
    Ok(InvocationKind::Taint {
        flags: globals,
        args,
    })
}

fn parse_cluster_info(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    if let Some(&arg) = rest.first() {
        return Err(err_cold(
            2,
            format!("unknown argument `{arg}` for `cluster-info`"),
        ));
    }
    Ok(InvocationKind::ClusterInfo { flags: globals })
}

fn try_parse_edit_flag(
    arg: &str,
    rest: &[&str],
    idx: &mut usize,
    args: &mut EditArgs,
) -> Result<bool, KctlError> {
    if let Some(inline) = match_long(arg, "--subresource") {
        let value = take_value(rest, idx, inline, "--subresource")?;
        args.subresource = Some(value.to_owned());
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--editor") {
        let value = take_value(rest, idx, inline, "--editor")?;
        args.editor = Some(vec![value.to_owned()]);
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--save-config") {
        args.save_config = take_bool(idx, inline, "--save-config")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f")) {
        let value = take_value(rest, idx, inline, "--filename")?;
        push_filename(&mut args.filename, &mut args.extra_filenames, value);
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R")) {
        args.filename_recursive = take_bool(idx, inline, "--recursive")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--windows-line-endings") {
        args.windows_line_endings = take_bool(idx, inline, "--windows-line-endings")?;
        return Ok(true);
    }
    if let Some(inline) = match_long(arg, "--output-patch") {
        args.output_patch = take_bool(idx, inline, "--output-patch")?;
        return Ok(true);
    }
    Ok(false)
}

fn parse_edit_targets(
    positionals: &[&str],
    has_files: bool,
    args: &mut EditArgs,
) -> Result<(), KctlError> {
    if positionals.is_empty() {
        if has_files {
            return Ok(());
        }
        return Err(err_cold(2, "edit requires a resource type"));
    }
    if positionals.len() == 1 {
        let Some(&token) = positionals.first() else {
            return Ok(());
        };
        if let Some((resource, name)) = token.split_once('/') {
            if resource.is_empty() || name.is_empty() {
                return Err(err_cold(2, "edit requires a resource type and object name"));
            }
            resource.clone_into(&mut args.resource);
            name.clone_into(&mut args.name);
            return Ok(());
        }
        token.clone_into(&mut args.resource);
        args.name.clear();
        return Ok(());
    }
    let Some(&resource) = positionals.first() else {
        return Ok(());
    };
    let Some(&name) = positionals.get(1) else {
        return Ok(());
    };
    if let Some(&extra) = positionals.get(2) {
        return Err(err_cold(
            2,
            format!("unexpected extra argument `{extra}` for `edit`"),
        ));
    }
    if resource.contains('/') {
        return Err(err_cold(
            2,
            format!("unexpected argument `{name}` after `{resource}` for `edit`"),
        ));
    }
    resource.clone_into(&mut args.resource);
    name.clone_into(&mut args.name);
    Ok(())
}

fn parse_edit(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = EditArgs {
        namespace: globals.namespace.clone(),
        ..EditArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if try_parse_edit_flag(arg, rest, &mut idx, &mut args)? {
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `edit`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let has_files = args.filename.is_some() || !args.extra_filenames.is_empty();
    parse_edit_targets(&positionals, has_files, &mut args)?;
    Ok(InvocationKind::Edit {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_logs(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = LogsArgs {
        namespace: globals.namespace.clone(),
        ..LogsArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) =
            match_long(arg, "--container").or_else(|| match_short_value(arg, "-c"))
        {
            let value = take_value(rest, &mut idx, inline, "--container")?;
            args.container = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--all-containers") {
            args.all_containers = take_bool(&mut idx, inline, "--all-containers")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--follow").or_else(|| match_short_bool(arg, "-f")) {
            args.follow = take_bool(&mut idx, inline, "--follow")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--previous").or_else(|| match_short_bool(arg, "-p"))
        {
            args.previous = take_bool(&mut idx, inline, "--previous")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--tail") {
            let value = take_value(rest, &mut idx, inline, "--tail")?;
            args.tail = Some(parse_i64_flag(value, "--tail")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--since") {
            let value = take_value(rest, &mut idx, inline, "--since")?;
            args.since = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--since-time") {
            let value = take_value(rest, &mut idx, inline, "--since-time")?;
            args.since_time = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--timestamps") {
            args.timestamps = take_bool(&mut idx, inline, "--timestamps")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--prefix") {
            args.prefix = take_bool(&mut idx, inline, "--prefix")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--selector").or_else(|| match_short_value(arg, "-l"))
        {
            let value = take_value(rest, &mut idx, inline, "--selector")?;
            args.selector = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--limit-bytes") {
            let value = take_value(rest, &mut idx, inline, "--limit-bytes")?;
            args.limit_bytes = Some(parse_u64_flag(value, "--limit-bytes")?);
            continue;
        }
        if let Some(inline) = match_long(arg, "--ignore-errors") {
            args.ignore_errors = take_bool(&mut idx, inline, "--ignore-errors")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--max-log-requests") {
            let value = take_value(rest, &mut idx, inline, "--max-log-requests")?;
            args.max_log_requests = Some(parse_usize_flag(value, "--max-log-requests")?);
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `logs`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let Some(&target) = positionals.first() else {
        if args.selector.is_none() {
            return Err(err_cold(2, "logs requires a pod or resource target"));
        }
        return Ok(InvocationKind::Logs {
            flags: globals,
            args,
        });
    };
    if let Some(&extra) = positionals.get(1) {
        return Err(err_cold(
            2,
            format!("unexpected extra argument `{extra}` for `logs`"),
        ));
    }
    target.clone_into(&mut args.target);
    Ok(InvocationKind::Logs {
        flags: globals,
        args,
    })
}

fn short_bool_cluster(arg: &str) -> Option<&str> {
    let rest = arg.strip_prefix('-')?;
    if rest.is_empty() || rest.starts_with('-') || rest.contains('=') {
        return None;
    }
    let mut saw = false;
    for ch in rest.chars() {
        if matches!(ch, 'i' | 't' | 'q') {
            saw = true;
        } else {
            return None;
        }
    }
    saw.then_some(rest)
}

#[allow(clippy::too_many_lines)]
fn parse_exec(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = ExecArgs {
        namespace: globals.namespace.clone(),
        stdout: true,
        stderr: true,
        ..ExecArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut command_args: Vec<String> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            for &token in rest.get(idx + 1..).unwrap_or(&[]) {
                command_args.push(token.to_owned());
            }
            break;
        }
        if let Some(cluster) = short_bool_cluster(arg) {
            for ch in cluster.chars() {
                match ch {
                    'i' => args.stdin = true,
                    't' => args.tty = true,
                    'q' => args.quiet = true,
                    _ => {}
                }
            }
            idx += 1;
            continue;
        }
        if let Some(inline) =
            match_long(arg, "--container").or_else(|| match_short_value(arg, "-c"))
        {
            let value = take_value(rest, &mut idx, inline, "--container")?;
            args.container = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--stdin").or_else(|| match_short_bool(arg, "-i")) {
            args.stdin = take_bool(&mut idx, inline, "--stdin")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--stdout") {
            args.stdout = take_bool(&mut idx, inline, "--stdout")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--stderr") {
            args.stderr = take_bool(&mut idx, inline, "--stderr")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--tty").or_else(|| match_short_bool(arg, "-t")) {
            args.tty = take_bool(&mut idx, inline, "--tty")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--quiet").or_else(|| match_short_bool(arg, "-q")) {
            args.quiet = take_bool(&mut idx, inline, "--quiet")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--pod-running-timeout") {
            let value = take_value(rest, &mut idx, inline, "--pod-running-timeout")?;
            args.pod_running_timeout_secs = parse_request_timeout(value)?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
        {
            let value = take_value(rest, &mut idx, inline, "--filename")?;
            push_filename(&mut args.filename, &mut args.extra_filenames, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--recursive").or_else(|| match_short_bool(arg, "-R"))
        {
            args.filename_recursive = take_bool(&mut idx, inline, "--recursive")?;
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `exec`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    if args.filename.is_some() {
        for &extra in &positionals {
            command_args.push(extra.to_owned());
        }
    } else {
        let Some(&pod) = positionals.first() else {
            return Err(err_cold(2, "exec requires a pod name and a command"));
        };
        pod.clone_into(&mut args.pod);
        for &extra in positionals.iter().skip(1) {
            command_args.push(extra.to_owned());
        }
    }
    args.command = command_args;
    if args.command.is_empty() {
        return Err(err_cold(2, "exec requires a command to run after `--`"));
    }
    Ok(InvocationKind::Exec {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_attach(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = AttachArgs {
        namespace: globals.namespace.clone(),
        stdout: true,
        stderr: true,
        ..AttachArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(cluster) = short_bool_cluster(arg) {
            for ch in cluster.chars() {
                match ch {
                    'i' => args.stdin = true,
                    't' => args.tty = true,
                    'q' => args.quiet = true,
                    _ => {}
                }
            }
            idx += 1;
            continue;
        }
        if let Some(inline) =
            match_long(arg, "--container").or_else(|| match_short_value(arg, "-c"))
        {
            let value = take_value(rest, &mut idx, inline, "--container")?;
            args.container = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--stdin").or_else(|| match_short_bool(arg, "-i")) {
            args.stdin = take_bool(&mut idx, inline, "--stdin")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--stdout") {
            args.stdout = take_bool(&mut idx, inline, "--stdout")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--stderr") {
            args.stderr = take_bool(&mut idx, inline, "--stderr")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--tty").or_else(|| match_short_bool(arg, "-t")) {
            args.tty = take_bool(&mut idx, inline, "--tty")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--quiet").or_else(|| match_short_bool(arg, "-q")) {
            args.quiet = take_bool(&mut idx, inline, "--quiet")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--pod-running-timeout") {
            let value = take_value(rest, &mut idx, inline, "--pod-running-timeout")?;
            args.pod_running_timeout_secs = parse_request_timeout(value)?;
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `attach`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let Some(&pod) = positionals.first() else {
        return Err(err_cold(2, "attach requires a pod name"));
    };
    if let Some(&extra) = positionals.get(1) {
        return Err(err_cold(
            2,
            format!("unexpected extra argument `{extra}` for `attach`"),
        ));
    }
    pod.clone_into(&mut args.pod);
    Ok(InvocationKind::Attach {
        flags: globals,
        args,
    })
}

fn is_resource_kind_token(token: &str) -> bool {
    matches!(
        token,
        "pod"
            | "pods"
            | "svc"
            | "service"
            | "services"
            | "deploy"
            | "deployment"
            | "deployments"
            | "sts"
            | "statefulset"
            | "statefulsets"
            | "ds"
            | "daemonset"
            | "daemonsets"
            | "job"
            | "jobs"
    )
}

fn looks_like_port_spec(token: &str) -> bool {
    token.contains(':') || token.trim().parse::<u16>().is_ok()
}

#[allow(clippy::too_many_lines)]
fn parse_port_forward(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = PortForwardArgs {
        namespace: globals.namespace.clone(),
        ..PortForwardArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) = match_long(arg, "--address") {
            let value = take_value(rest, &mut idx, inline, "--address")?;
            value.clone_into(&mut args.address);
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(
                2,
                format!("unknown flag `{arg}` for `port-forward`"),
            ));
        }
        positionals.push(arg);
        idx += 1;
    }
    let Some(&first) = positionals.first() else {
        return Err(err_cold(
            2,
            "port-forward requires a target and at least one port mapping",
        ));
    };
    let mut start = 1usize;
    if first.contains('/') {
        first.clone_into(&mut args.target);
    } else if is_resource_kind_token(first)
        && positionals
            .get(1)
            .is_some_and(|token| !looks_like_port_spec(token))
    {
        let Some(&name) = positionals.get(1) else {
            return Err(err_cold(
                2,
                "port-forward requires a target and at least one port mapping",
            ));
        };
        args.target = format!("{first}/{name}");
        start = 2;
    } else {
        first.clone_into(&mut args.target);
    }
    for &spec in positionals.get(start..).unwrap_or(&[]) {
        args.ports.push(spec.to_owned());
    }
    Ok(InvocationKind::PortForward {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_cp(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = CpArgs {
        namespace: globals.namespace.clone(),
        ..CpArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            positionals.extend_from_slice(rest.get(idx + 1..).unwrap_or(&[]));
            break;
        }
        if let Some(inline) =
            match_long(arg, "--container").or_else(|| match_short_value(arg, "-c"))
        {
            let value = take_value(rest, &mut idx, inline, "--container")?;
            args.container = Some(value.to_owned());
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `cp`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    let Some(&src) = positionals.first() else {
        return Err(err_cold(2, "cp requires a source and a destination"));
    };
    let Some(&dest) = positionals.get(1) else {
        return Err(err_cold(2, "cp requires a source and a destination"));
    };
    if let Some(&extra) = positionals.get(2) {
        return Err(err_cold(
            2,
            format!("unexpected extra argument `{extra}` for `cp`"),
        ));
    }
    src.clone_into(&mut args.src);
    dest.clone_into(&mut args.dest);
    Ok(InvocationKind::Cp {
        flags: globals,
        args,
    })
}

fn try_parse_debug_keep_flag(
    arg: &str,
    idx: &mut usize,
    args: &mut DebugArgs,
) -> Result<bool, KctlError> {
    if let Some(inline) = match_long(arg, "--keep-labels") {
        args.keep_labels = take_bool(idx, inline, "--keep-labels")?;
    } else if let Some(inline) = match_long(arg, "--keep-annotations") {
        args.keep_annotations = take_bool(idx, inline, "--keep-annotations")?;
    } else if let Some(inline) = match_long(arg, "--keep-liveness") {
        args.keep_liveness = take_bool(idx, inline, "--keep-liveness")?;
    } else if let Some(inline) = match_long(arg, "--keep-readiness") {
        args.keep_readiness = take_bool(idx, inline, "--keep-readiness")?;
    } else if let Some(inline) = match_long(arg, "--keep-startup") {
        args.keep_startup = take_bool(idx, inline, "--keep-startup")?;
    } else if let Some(inline) = match_long(arg, "--keep-init-containers") {
        args.keep_init_containers = take_bool(idx, inline, "--keep-init-containers")?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

#[allow(clippy::too_many_lines)]
fn parse_debug(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = DebugArgs {
        namespace: globals.namespace.clone(),
        ..DebugArgs::default()
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut command_args: Vec<String> = Vec::new();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            for &token in rest.get(idx + 1..).unwrap_or(&[]) {
                command_args.push(token.to_owned());
            }
            break;
        }
        if let Some(inline) = match_long(arg, "--image") {
            let value = take_value(rest, &mut idx, inline, "--image")?;
            args.image = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--target") {
            let value = take_value(rest, &mut idx, inline, "--target")?;
            args.target_container = Some(value.to_owned());
            continue;
        }
        if let Some(inline) =
            match_long(arg, "--container").or_else(|| match_short_value(arg, "-c"))
        {
            let value = take_value(rest, &mut idx, inline, "--container")?;
            args.container = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--env").or_else(|| match_short_value(arg, "-e")) {
            let value = take_value(rest, &mut idx, inline, "--env")?;
            args.env.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--command") {
            let value = take_value(rest, &mut idx, inline, "--command")?;
            for part in value.split_whitespace() {
                command_args.push(part.to_owned());
            }
            continue;
        }
        if let Some(inline) = match_long(arg, "--profile") {
            let value = take_value(rest, &mut idx, inline, "--profile")?;
            args.profile = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--copy-to") {
            let value = take_value(rest, &mut idx, inline, "--copy-to")?;
            args.copy_to = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--same-node") {
            args.same_node = take_bool(&mut idx, inline, "--same-node")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--share-processes") {
            args.share_processes = take_bool(&mut idx, inline, "--share-processes")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--stdin").or_else(|| match_short_bool(arg, "-i")) {
            args.stdin = take_bool(&mut idx, inline, "--stdin")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--tty").or_else(|| match_short_bool(arg, "-t")) {
            args.tty = take_bool(&mut idx, inline, "--tty")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--attach") {
            args.attach = take_bool(&mut idx, inline, "--attach")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--quiet").or_else(|| match_short_bool(arg, "-q")) {
            args.quiet = take_bool(&mut idx, inline, "--quiet")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--custom") {
            let value = take_value(rest, &mut idx, inline, "--custom")?;
            args.custom_profile = Some(PathBuf::from(value));
            continue;
        }
        if let Some(inline) = match_long(arg, "--set-image") {
            let value = take_value(rest, &mut idx, inline, "--set-image")?;
            push_comma_values(&mut args.set_image, value);
            continue;
        }
        if let Some(inline) = match_long(arg, "--replace") {
            args.replace = take_bool(&mut idx, inline, "--replace")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--filename").or_else(|| match_short_value(arg, "-f"))
        {
            let value = take_value(rest, &mut idx, inline, "--filename")?;
            args.filename = Some(PathBuf::from(value));
            continue;
        }
        if try_parse_debug_keep_flag(arg, &mut idx, &mut args)? {
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `debug`")));
        }
        positionals.push(arg);
        idx += 1;
    }
    if let Some(&target) = positionals.first() {
        target.clone_into(&mut args.target);
        for &extra in positionals.iter().skip(1) {
            command_args.push(extra.to_owned());
        }
    } else if args.filename.is_none() {
        return Err(err_cold(2, "debug requires a pod or node target"));
    }
    args.command = command_args;
    Ok(InvocationKind::Debug {
        flags: globals,
        args,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_proxy(rest: &[&str], globals: GlobalFlags) -> Result<InvocationKind, KctlError> {
    let mut args = ProxyArgs::default();
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if let Some(inline) = match_long(arg, "--address") {
            let value = take_value(rest, &mut idx, inline, "--address")?;
            value.clone_into(&mut args.address);
            continue;
        }
        if let Some(inline) = match_long(arg, "--port") {
            let value = take_value(rest, &mut idx, inline, "--port")?;
            args.port = parse_u16_flag(value, "--port")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--api-prefix") {
            let value = take_value(rest, &mut idx, inline, "--api-prefix")?;
            args.api_prefix = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--www") {
            let value = take_value(rest, &mut idx, inline, "--www")?;
            args.www = Some(PathBuf::from(value));
            continue;
        }
        if let Some(inline) = match_long(arg, "--www-prefix") {
            let value = take_value(rest, &mut idx, inline, "--www-prefix")?;
            args.www_prefix = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--disable-filter") {
            args.disable_filter = take_bool(&mut idx, inline, "--disable-filter")?;
            continue;
        }
        return Err(err_cold(2, format!("unknown argument `{arg}` for `proxy`")));
    }
    Ok(InvocationKind::Proxy {
        flags: globals,
        args,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_combined_short_boolean_flags_before_double_dash() {
        let expanded =
            expand_short_bool_clusters(&["-it", "-ti", "-iw", "-Rh", "-la", "-nfoo", "--", "-it"]);
        assert_eq!(
            expanded,
            [
                "-i", "-t", "-t", "-i", "-i", "-w", "-R", "-h", "-la", "-nfoo", "--", "-it"
            ]
        );

        let parsed =
            parse_full("kctl", &["exec", "pod", "-it", "--", "ls", "-la"]).expect("exec parse");
        let Command::Invoke(invocation) = parsed else {
            panic!("expected invocation");
        };
        let InvocationKind::Exec { args, .. } = invocation.kind() else {
            panic!("expected exec");
        };
        assert!(args.stdin);
        assert!(args.tty);
        assert_eq!(args.command.join(" "), "ls -la");

        let parsed = parse_full(
            "kctl",
            &["run", "demo", "--image=nginx", "-it", "--dry-run=client"],
        )
        .expect("run parse");
        let Command::Invoke(invocation) = parsed else {
            panic!("expected invocation");
        };
        let InvocationKind::Run { args, .. } = invocation.kind() else {
            panic!("expected run");
        };
        assert_eq!(args.name, "demo");
        assert_eq!(args.image, "nginx");
    }

    #[test]
    fn delete_passes_positional_arguments_through_unmodified() {
        for positionals in [
            &["pod/a,pod/b"][..],
            &["pod/a", "svc/b"],
            &["pod", "a", "pod/b"],
            &["pod/a", "b"],
            &["pod,pod", "a"],
            &[" pod ", "a"],
            &["pod", ""],
        ] {
            let mut line = vec!["delete", "--wait=false"];
            line.extend_from_slice(positionals);
            let Command::Invoke(invocation) = parse_full("kubectl", &line).expect("delete parse")
            else {
                panic!("expected invocation");
            };
            let InvocationKind::Delete { args, .. } = invocation.kind() else {
                panic!("expected delete");
            };
            assert_eq!([&args.resources[..], &args.names].concat(), positionals);
        }
    }

    #[test]
    fn populates_record_command_only_when_record_enabled() {
        let apply = parse_full(
            "kubectl",
            &["apply", "-f", "rollingupdate-daemonset.yaml", "--record"],
        )
        .expect("apply parse");
        let Command::Invoke(invocation) = apply else {
            panic!("expected invocation");
        };
        let InvocationKind::Apply { args, .. } = invocation.kind() else {
            panic!("expected apply");
        };
        assert_eq!(
            args.record_command.as_deref(),
            Some("kubectl apply -f rollingupdate-daemonset.yaml --record")
        );

        let no_record =
            parse_full("kubectl", &["apply", "-f", "demo.yaml", "--record=false"]).expect("parse");
        let Command::Invoke(invocation) = no_record else {
            panic!("expected invocation");
        };
        let InvocationKind::Apply { args, .. } = invocation.kind() else {
            panic!("expected apply");
        };
        assert!(args.record_command.is_none());

        for argv in [
            &["create", "-f", "demo.yaml", "--record"][..],
            &["replace", "-f", "demo.yaml", "--record"][..],
            &["patch", "cm/demo", "-p", "{}", "--record"][..],
        ] {
            let parsed = parse_full("kubectl", argv).expect("parse");
            let Command::Invoke(invocation) = parsed else {
                panic!("expected invocation");
            };
            let recorded = match invocation.kind() {
                InvocationKind::Create { args, .. } => args.record_command.as_deref(),
                InvocationKind::Replace { args, .. } => args.record_command.as_deref(),
                InvocationKind::Patch { args, .. } => args.record_command.as_deref(),
                other => panic!("unexpected kind: {other:?}"),
            };
            assert_eq!(
                recorded,
                Some(format!("kubectl {}", argv.join(" "))).as_deref()
            );
        }
    }
    fn parse_invocation(args: &[&str]) -> Invocation {
        match parse_full("kubectl", args) {
            Ok(Command::Invoke(invocation)) => invocation,
            Ok(other) => panic!("expected invocation, got {other:?}"),
            Err(error) => panic!("parse failed: {error}"),
        }
    }

    #[test]
    fn delete_ignores_missing_objects_by_default_with_a_selector() {
        for (flags, expected) in [
            (&["-f", "a.yaml"][..], false),
            (&["-f", "a.yaml", "-l", " "], false),
            (&["-f", "a.yaml", "-l", "app=web"], true),
            (&["-l", "app=web", "--ignore-not-found=false"], false),
            (&["--ignore-not-found"], true),
        ] {
            let line = [&["delete"], flags].concat();
            let Command::Invoke(invocation) = parse_full("kubectl", &line).expect("delete parse")
            else {
                panic!("expected invocation");
            };
            let InvocationKind::Delete { args, .. } = invocation.kind() else {
                panic!("expected delete");
            };
            assert_eq!(args.ignore_not_found, expected, "{flags:?}");
        }
    }

    #[test]
    fn parses_global_api_resources_and_delete_flags() {
        for argv in [
            &["get", "pod", "--warnings-as-errors"][..],
            &["--warnings-as-errors", "get", "pod"][..],
        ] {
            let invocation = parse_invocation(argv);
            let InvocationKind::Get { flags, .. } = invocation.kind() else {
                panic!("expected get");
            };
            assert!(flags.warnings_as_errors);
        }
        let invocation = parse_invocation(&["--warnings-as-errors=false", "get", "pod"]);
        let InvocationKind::Get { flags, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert!(!flags.warnings_as_errors);

        let invocation = parse_invocation(&["api-resources", "--cached"]);
        let InvocationKind::ApiResources { args, .. } = invocation.kind() else {
            panic!("expected api-resources");
        };
        assert!(args.cached);
        let invocation = parse_invocation(&["api-resources", "--cached=false"]);
        let InvocationKind::ApiResources { args, .. } = invocation.kind() else {
            panic!("expected api-resources");
        };
        assert!(!args.cached);
        assert_eq!(args.namespaced, None);
        assert_eq!(args.api_group, None);

        let invocation = parse_invocation(&["api-resources", "--namespaced"]);
        let InvocationKind::ApiResources { args, .. } = invocation.kind() else {
            panic!("expected api-resources");
        };
        assert_eq!(args.namespaced, Some(true));

        let invocation = parse_invocation(&["api-resources", "--namespaced=false", "--api-group="]);
        let InvocationKind::ApiResources { args, .. } = invocation.kind() else {
            panic!("expected api-resources");
        };
        assert_eq!(args.namespaced, Some(false));
        assert_eq!(args.api_group.as_deref(), Some(""));

        let invocation = parse_invocation(&[
            "api-resources",
            "--namespaced=true",
            "--namespaced=false",
            "--api-group",
            "",
        ]);
        let InvocationKind::ApiResources { args, .. } = invocation.kind() else {
            panic!("expected api-resources");
        };
        assert_eq!(args.namespaced, Some(false));
        assert_eq!(args.api_group.as_deref(), Some(""));

        let invocation = parse_invocation(&[
            "api-resources",
            "--verbs=get,list",
            "--verbs",
            "watch",
            "--categories=all",
            "--sort-by=kind",
        ]);
        let InvocationKind::ApiResources { args, .. } = invocation.kind() else {
            panic!("expected api-resources");
        };
        assert_eq!(args.verbs, vec!["get", "list", "watch"]);
        assert_eq!(args.categories, vec!["all"]);
        assert_eq!(args.sort_by.as_deref(), Some("kind"));

        let invocation = parse_invocation(&[
            "get",
            "pods",
            "-L",
            "app,tier",
            "--label-columns=env",
            "-o",
            "jsonpath-file",
            "--template",
            "/tmp/q.txt",
        ]);
        let InvocationKind::Get { args, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert_eq!(args.output.label_columns, vec!["app", "tier", "env"]);
        assert_eq!(
            args.output.format,
            OutputFormat::JsonPathFile(PathBuf::from("/tmp/q.txt"))
        );

        let invocation = parse_invocation(&[
            "get",
            "pods",
            "-o",
            "go-template-file",
            "--template=/tmp/t.tmpl",
        ]);
        let InvocationKind::Get { args, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert_eq!(
            args.output.format,
            OutputFormat::GoTemplateFile(PathBuf::from("/tmp/t.tmpl"))
        );

        let invocation = parse_invocation(&["delete", "pod/x", "--interactive"]);
        let InvocationKind::Delete { args, .. } = invocation.kind() else {
            panic!("expected delete");
        };
        assert!(args.interactive);
        let invocation = parse_invocation(&["delete", "pod/x", "--interactive=false"]);
        let InvocationKind::Delete { args, .. } = invocation.kind() else {
            panic!("expected delete");
        };
        assert!(!args.interactive);
    }

    #[test]
    fn parses_get_template_flag_combinations_and_rejects_empty_templates() {
        let invocation =
            parse_invocation(&["get", "pods", "-o", "json", "--template={{.metadata.name}}"]);
        let InvocationKind::Get { args, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert_eq!(args.output.format, OutputFormat::Json);

        let invocation = parse_invocation(&[
            "get",
            "pods",
            "-o",
            "custom-columns",
            "--template=NAME:.metadata.name",
        ]);
        let InvocationKind::Get { args, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert_eq!(
            args.output.format,
            OutputFormat::CustomColumns("NAME:.metadata.name".to_owned())
        );

        for missing_tmpl in [
            &["get", "pods", "-o", "jsonpath"][..],
            &["get", "pods", "-o", "jsonpath="][..],
            &["get", "pods", "-o", "jsonpath-file"][..],
            &["get", "pods", "-o", "jsonpath-as-json"][..],
            &["get", "pods", "-o", "jsonpath", "--template="][..],
        ] {
            let err = parse_full("kctl", missing_tmpl).expect_err("missing template must fail");
            assert!(
                err.to_string()
                    .contains("template format specified but no template given"),
                "{missing_tmpl:?}: {err}"
            );
        }
    }

    #[test]
    fn parses_get_chunk_size_and_rejects_invalid_pagination_flags() {
        let invocation = parse_invocation(&["get", "pods", "--chunk-size=0"]);
        let InvocationKind::Get { args, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert_eq!(args.chunk_size, Some(0));

        let invocation = parse_invocation(&["get", "pods", "--chunk-size", "25"]);
        let InvocationKind::Get { args, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert_eq!(args.chunk_size, Some(25));

        let invocation = parse_invocation(&["get", "pods", "--chunk-size=+5", "--chunk-size=2"]);
        let InvocationKind::Get { args, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert_eq!(args.chunk_size, Some(2));

        for invalid in [
            &["get", "pods", "--chunk-size=-1"][..],
            &["get", "pods", "--chunk-size", "-1"][..],
            &["get", "pods", "--chunk-size=abc"][..],
            &["get", "pods", "--chunk-size="][..],
            &["get", "pods", "--chunk-size=4294967296"][..],
            &["get", "pods", "--chunk-size"][..],
            &["get", "pods", "--limit=2"][..],
            &["get", "pods", "--limit", "2"][..],
        ] {
            let err = parse_full("kctl", invalid).expect_err("invalid pagination flag must fail");
            assert_eq!(err.exit_code(), 2, "{invalid:?}: {err}");
        }
    }

    #[test]
    fn parses_label_and_annotate_file_flags() {
        let invocation = parse_invocation(&[
            "label", "-f", "a.yaml", "-f", "b.yaml", "-R", "--local", "app=web",
        ]);
        let InvocationKind::Label { args, .. } = invocation.kind() else {
            panic!("expected label");
        };
        assert_eq!(
            args.filename.as_deref(),
            Some(std::path::Path::new("a.yaml"))
        );
        assert_eq!(
            args.extra_filenames,
            vec![std::path::PathBuf::from("b.yaml")]
        );
        assert!(args.filename_recursive);
        assert!(args.local);
        assert!(args.resource.is_empty());
        assert!(args.names.is_empty());
        assert_eq!(args.updates, vec!["app=web"]);

        let invocation = parse_invocation(&[
            "annotate",
            "-f",
            "pod.yaml",
            "--recursive=true",
            "note=hello",
        ]);
        let InvocationKind::Annotate { args, .. } = invocation.kind() else {
            panic!("expected annotate");
        };
        assert_eq!(
            args.filename.as_deref(),
            Some(std::path::Path::new("pod.yaml"))
        );
        assert!(args.filename_recursive);
        assert!(args.resource.is_empty());
        assert_eq!(args.updates, vec!["note=hello"]);
    }

    #[test]
    fn parses_apply_last_applied_positionals() {
        let invocation =
            parse_invocation(&["apply", "view-last-applied", "pod/test-pod", "-o", "json"]);
        let InvocationKind::Apply { args, .. } = invocation.kind() else {
            panic!("expected apply");
        };
        assert_eq!(args.subcommand, Some(ApplySubcommand::ViewLastApplied));
        assert_eq!(args.resources, vec!["pod/test-pod"]);
        assert!(args.names.is_empty());
        assert_eq!(args.output.as_deref(), Some("json"));

        let invocation = parse_invocation(&["apply", "view-last-applied", "pod", "test-pod"]);
        let InvocationKind::Apply { args, .. } = invocation.kind() else {
            panic!("expected apply");
        };
        assert_eq!(args.resources, vec!["pod"]);
        assert_eq!(args.names, vec!["test-pod"]);

        let invocation = parse_invocation(&["apply", "set-last-applied", "deploy/nginx"]);
        let InvocationKind::Apply { args, .. } = invocation.kind() else {
            panic!("expected apply");
        };
        assert_eq!(args.subcommand, Some(ApplySubcommand::SetLastApplied));
        assert_eq!(args.resources, vec!["deploy/nginx"]);
    }

    #[test]
    fn parses_diff_flags() {
        let invocation = parse_invocation(&[
            "diff",
            "-l",
            "app=demo",
            "--prune",
            "--prune-allowlist=core/v1/ConfigMap",
            "--prune-allowlist",
            "apps/v1/Deployment",
            "--server-side",
            "--force-conflicts",
            "--field-manager=kctl",
            "-f",
            "pod.yaml",
        ]);
        let InvocationKind::Diff { args, .. } = invocation.kind() else {
            panic!("expected diff");
        };
        assert_eq!(args.selector.as_deref(), Some("app=demo"));
        assert!(args.prune);
        assert_eq!(
            args.prune_allowlist,
            vec!["core/v1/ConfigMap", "apps/v1/Deployment"]
        );
        assert!(args.server_side);
        assert!(args.force_conflicts);
        assert_eq!(args.field_manager.as_deref(), Some("kctl"));
    }

    #[test]
    fn parses_set_env_flags_and_bare_dash() {
        let invocation = parse_invocation(&[
            "set",
            "env",
            "deployment/foo",
            "-e",
            "A=1",
            "--env",
            "B=2",
            "--from=configmap/src",
            "--keys=k1,k2",
            "--keys",
            "k3",
            "--prefix=P_",
            "--list",
            "--overwrite=false",
            "--resolve",
        ]);
        let InvocationKind::Set { args, .. } = invocation.kind() else {
            panic!("expected set");
        };
        assert_eq!(args.resource, "deployment");
        assert_eq!(args.name, "foo");
        assert_eq!(args.env, vec!["A=1", "B=2"]);
        assert_eq!(args.from.as_deref(), Some("configmap/src"));
        assert_eq!(args.keys, vec!["k1", "k2", "k3"]);
        assert_eq!(args.prefix.as_deref(), Some("P_"));
        assert!(args.list);
        assert!(!args.overwrite);
        assert!(args.resolve);

        let invocation = parse_invocation(&["set", "env", "deployment/foo", "-"]);
        let InvocationKind::Set { args, .. } = invocation.kind() else {
            panic!("expected set");
        };
        let Some(SetAction::Env { entries }) = args.action.as_ref() else {
            panic!("expected env action");
        };
        assert_eq!(entries, &vec!["-".to_owned()]);

        let invocation = parse_invocation(&["set", "env", "-f", "-", "-"]);
        let InvocationKind::Set { args, .. } = invocation.kind() else {
            panic!("expected set");
        };
        assert_eq!(args.filename.as_deref(), Some(std::path::Path::new("-")));
        let Some(SetAction::Env { entries }) = args.action.as_ref() else {
            panic!("expected env action");
        };
        assert_eq!(entries, &vec!["-".to_owned()]);
    }

    #[test]
    fn parses_expose_ports_and_service_flags() {
        let invocation = parse_invocation(&[
            "expose",
            "pod",
            "demo",
            "--port=80,443",
            "--selector=app=demo",
            "-l",
            "a=b",
            "--labels",
            "c=d",
            "--external-ip=1.2.3.4",
            "--load-balancer-ip=5.6.7.8",
            "--session-affinity=ClientIP",
            "--cluster-ip=None",
            "--type=LoadBalancer",
        ]);
        let InvocationKind::Expose { args, .. } = invocation.kind() else {
            panic!("expected expose");
        };
        assert_eq!(args.port, 0);
        assert_eq!(args.ports, vec![80, 443]);
        assert_eq!(args.selector.as_deref(), Some("app=demo"));
        assert_eq!(args.labels, vec!["a=b", "c=d"]);
        assert_eq!(args.external_ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(args.load_balancer_ip.as_deref(), Some("5.6.7.8"));
        assert_eq!(args.session_affinity.as_deref(), Some("ClientIP"));
        assert_eq!(args.cluster_ip.as_deref(), Some("None"));

        let invocation = parse_invocation(&["expose", "pod", "demo", "--port=80"]);
        let InvocationKind::Expose { args, .. } = invocation.kind() else {
            panic!("expected expose");
        };
        assert_eq!(args.port, 80);
        assert!(args.ports.is_empty());

        let invocation = parse_invocation(&["expose", "pod", "demo", "--port="]);
        let InvocationKind::Expose { args, .. } = invocation.kind() else {
            panic!("expected expose");
        };
        assert_eq!(args.port, 0);
        assert!(args.ports.is_empty());
    }

    #[test]
    fn parses_edit_and_events_flags() {
        let invocation = parse_invocation(&[
            "edit",
            "-f",
            "a.yaml",
            "-f",
            "b.yaml",
            "-R",
            "--windows-line-endings",
            "--output-patch",
        ]);
        let InvocationKind::Edit { args, .. } = invocation.kind() else {
            panic!("expected edit");
        };
        assert_eq!(
            args.filename.as_deref(),
            Some(std::path::Path::new("a.yaml"))
        );
        assert_eq!(
            args.extra_filenames,
            vec![std::path::PathBuf::from("b.yaml")]
        );
        assert!(args.filename_recursive);
        assert!(args.windows_line_endings);
        assert!(args.output_patch);
        assert!(args.resource.is_empty());

        let invocation = parse_invocation(&["edit", "ns"]);
        let InvocationKind::Edit { args, .. } = invocation.kind() else {
            panic!("expected edit");
        };
        assert_eq!(args.resource, "ns");
        assert!(args.name.is_empty());

        let invocation = parse_invocation(&[
            "edit",
            "pods/valid-pod",
            "--windows-line-endings=false",
            "--output-patch=true",
        ]);
        let InvocationKind::Edit { args, .. } = invocation.kind() else {
            panic!("expected edit");
        };
        assert_eq!(args.resource, "pods");
        assert_eq!(args.name, "valid-pod");
        assert!(!args.windows_line_endings);
        assert!(args.output_patch);

        let invocation = parse_invocation(&["events", "--no-headers", "-o", "json"]);
        let InvocationKind::Events { args, .. } = invocation.kind() else {
            panic!("expected events");
        };
        assert!(args.no_headers);
        assert_eq!(args.output.as_deref(), Some("json"));
    }

    #[test]
    fn parses_patch_replace_describe_and_apply_wave24_flags() {
        let invocation = parse_invocation(&[
            "patch",
            "--local",
            "-f",
            "crd.json",
            "-f",
            "more.json",
            "-R",
            "-p",
            "{}",
        ]);
        let InvocationKind::Patch { args, .. } = invocation.kind() else {
            panic!("expected patch");
        };
        assert!(args.local);
        assert!(args.filename_recursive);
        assert_eq!(
            args.filename.as_deref(),
            Some(std::path::Path::new("crd.json"))
        );
        assert_eq!(
            args.extra_filenames,
            vec![std::path::PathBuf::from("more.json")]
        );
        assert!(args.resource.is_empty());
        assert!(args.name.is_empty());

        let invocation = parse_invocation(&["replace", "-f", "pod.yaml", "--cascade=orphan"]);
        let InvocationKind::Replace { args, .. } = invocation.kind() else {
            panic!("expected replace");
        };
        assert_eq!(args.cascade.as_deref(), Some("orphan"));

        let invocation =
            parse_invocation(&["replace", "-f", "pod.yaml", "--cascade", "background"]);
        let InvocationKind::Replace { args, .. } = invocation.kind() else {
            panic!("expected replace");
        };
        assert_eq!(args.cascade.as_deref(), Some("background"));

        let invocation = parse_invocation(&["describe", "-f", "dir", "-R"]);
        let InvocationKind::Describe { args, .. } = invocation.kind() else {
            panic!("expected describe");
        };
        assert_eq!(args.filename.as_deref(), Some(std::path::Path::new("dir")));
        assert!(args.filename_recursive);
        assert!(args.resources.is_empty());

        let invocation = parse_invocation(&["apply", "-f", "pod.yaml", "--server-side=false"]);
        let InvocationKind::Apply { args, .. } = invocation.kind() else {
            panic!("expected apply");
        };
        assert!(!args.server_side);

        let invocation = parse_invocation(&["apply", "-f", "pod.yaml", "--server-side=true"]);
        let InvocationKind::Apply { args, .. } = invocation.kind() else {
            panic!("expected apply");
        };
        assert!(args.server_side);
    }

    #[test]
    fn parses_global_auth_and_kuberc_credential_plugin_flags() {
        let invocation = parse_invocation(&[
            "--username",
            "alice",
            "--password=secret",
            "--client-certificate",
            "/tmp/cert.pem",
            "--client-key=/tmp/key.pem",
            "get",
            "pods",
        ]);
        let InvocationKind::Get { flags, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert_eq!(flags.username.as_deref(), Some("alice"));
        assert_eq!(flags.password.as_deref(), Some("secret"));
        assert_eq!(flags.client_certificate.as_deref(), Some("/tmp/cert.pem"));
        assert_eq!(flags.client_key.as_deref(), Some("/tmp/key.pem"));

        let parsed = parse_full_with_kuberc(
            "kubectl",
            &["get", "pods"],
            Some("Allowlist"),
            &["echo".to_owned()],
        )
        .expect("parse with kuberc");
        let Command::Invoke(invocation) = parsed else {
            panic!("expected invocation");
        };
        let InvocationKind::Get { flags, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert_eq!(flags.credential_plugin_policy.as_deref(), Some("Allowlist"));
        assert_eq!(flags.credential_plugin_allowlist, vec!["echo".to_owned()]);
    }

    #[test]
    fn parses_config_set_credentials_exec_flags_without_global_swallowing() {
        let invocation = parse_invocation(&[
            "config",
            "set-credentials",
            "testuser",
            "--client-certificate=/tmp/cert.pem",
            "--client-key=/tmp/key.pem",
            "--username=user",
            "--password=pass",
            "--exec-api-version=client.authentication.k8s.io/v1beta1",
            "--exec-command=/tmp/plugin.sh",
            "--exec-arg=--flag",
            "--exec-arg=value",
            "--exec-env=A=B",
            "--exec-env=C-",
            "--exec-interactive-mode=Always",
        ]);
        let InvocationKind::Config(args) = invocation.kind() else {
            panic!("expected config");
        };
        let ConfigAction::SetCredentials {
            name,
            username,
            password,
            client_certificate,
            client_key,
            ..
        } = &args.action
        else {
            panic!("expected set-credentials");
        };
        assert_eq!(name, "testuser");
        assert_eq!(username.as_deref(), Some("user"));
        assert_eq!(password.as_deref(), Some("pass"));
        assert_eq!(client_certificate.as_deref(), Some("/tmp/cert.pem"));
        assert_eq!(client_key.as_deref(), Some("/tmp/key.pem"));
        assert_eq!(
            args.exec_api_version.as_deref(),
            Some("client.authentication.k8s.io/v1beta1")
        );
        assert_eq!(args.exec_command.as_deref(), Some("/tmp/plugin.sh"));
        assert_eq!(args.exec_args, vec!["--flag", "value"]);
        assert_eq!(args.exec_env, vec!["A=B", "C-"]);
        assert_eq!(args.exec_interactive_mode.as_deref(), Some("Always"));
    }

    #[test]
    fn parses_replace_grace_period_timeout_and_label_all_flags() {
        let invocation = parse_invocation(&[
            "replace",
            "-f",
            "pod.yaml",
            "--force",
            "--grace-period=0",
            "--timeout",
            "30s",
        ]);
        let InvocationKind::Replace { args, .. } = invocation.kind() else {
            panic!("expected replace");
        };
        assert_eq!(args.grace_period, Some(0));
        assert_eq!(args.timeout.as_deref(), Some("30s"));

        for argv in [
            &["label", "foos", "--all", "listlabel=true"][..],
            &[
                "label",
                "--all",
                "--all-namespaces",
                "foo",
                "allnsLabel=true",
            ][..],
            &["label", "--all", "-A", "foo", "allnsLabel=true"][..],
        ] {
            let invocation = parse_invocation(argv);
            let InvocationKind::Label { args, .. } = invocation.kind() else {
                panic!("expected label");
            };
            assert!(args.all);
            assert!(args.names.is_empty());
            assert_eq!(args.updates.len(), 1);
        }
        let invocation = parse_invocation(&["label", "--all", "-A", "foo", "x=y"]);
        let InvocationKind::Label { args, .. } = invocation.kind() else {
            panic!("expected label");
        };
        assert!(args.all_namespaces);
        assert_eq!(args.resource, "foo");
    }

    #[test]
    fn parses_rollout_manifest_flags_without_positional_target() {
        let invocation = parse_invocation(&[
            "rollout",
            "undo",
            "-f",
            "dir",
            "-f",
            "more",
            "-R",
            "--to-revision=1",
        ]);
        let InvocationKind::Rollout { args, .. } = invocation.kind() else {
            panic!("expected rollout");
        };
        assert_eq!(args.filename.as_deref(), Some(std::path::Path::new("dir")));
        assert_eq!(args.extra_filenames, vec![std::path::PathBuf::from("more")]);
        assert!(args.filename_recursive);
        assert!(args.resource.is_empty());
        assert!(args.name.is_empty());
    }

    #[test]
    fn sets_stdin_unavailable_reason_only_when_command_reads_stdin() {
        let reason = Some("used by stdin resource manifest reader");

        let apply = parse_invocation(&["apply", "-f", "-"]);
        let InvocationKind::Apply { flags, .. } = apply.kind() else {
            panic!("expected apply");
        };
        assert_eq!(flags.stdin_unavailable_reason.as_deref(), reason);

        let apply_eq = parse_invocation(&["apply", "--filename=-"]);
        let InvocationKind::Apply { flags, .. } = apply_eq.kind() else {
            panic!("expected apply");
        };
        assert_eq!(flags.stdin_unavailable_reason.as_deref(), reason);

        let set = parse_invocation(&["set", "env", "deployment/some-deployment", "-"]);
        let InvocationKind::Set { flags, .. } = set.kind() else {
            panic!("expected set");
        };
        assert_eq!(flags.stdin_unavailable_reason.as_deref(), reason);

        let replace = parse_invocation(&["replace", "-f", "-", "--force"]);
        let InvocationKind::Replace { flags, .. } = replace.kind() else {
            panic!("expected replace");
        };
        assert_eq!(flags.stdin_unavailable_reason.as_deref(), reason);

        let get = parse_invocation(&["get", "pods"]);
        let InvocationKind::Get { flags, .. } = get.kind() else {
            panic!("expected get");
        };
        assert!(flags.stdin_unavailable_reason.is_none());

        let apply_file = parse_invocation(&["apply", "-f", "manifest.yaml"]);
        let InvocationKind::Apply { flags, .. } = apply_file.kind() else {
            panic!("expected apply");
        };
        assert!(flags.stdin_unavailable_reason.is_none());
    }

    #[test]
    fn unknown_command_reports_kubectl_and_suggests_get() {
        let error = parse_full("kubelet", &["list"]).expect_err("unknown command");
        assert_eq!(
            error.to_string(),
            "unknown command \"list\" for \"kubectl\"\n\nDid you mean this?\n\tget"
        );
    }

    #[test]
    fn parses_run_interactive_flags() {
        let invocation = parse_invocation(&[
            "run",
            "demo",
            "--image=busybox",
            "-it",
            "--rm",
            "--attach",
            "--leave-stdin-open",
            "-q",
            "--pod-running-timeout=30s",
            "--",
            "sh",
        ]);
        let InvocationKind::Run { flags, args } = invocation.kind() else {
            panic!("expected run");
        };
        assert!(flags.stdin_unavailable_reason.is_none());
        assert_eq!(args.name, "demo");
        assert_eq!(args.image, "busybox");
        assert!(args.stdin);
        assert!(args.tty);
        assert!(args.rm);
        assert_eq!(args.attach, Some(true));
        assert!(args.leave_stdin_open);
        assert!(args.quiet);
        assert_eq!(args.pod_running_timeout_secs, Some(30));
        assert_eq!(args.command_args, vec!["sh"]);
    }

    #[test]
    fn parses_run_explicit_false_interactive_flags() {
        let invocation = parse_invocation(&[
            "run",
            "demo",
            "--image=busybox",
            "-i",
            "--attach=false",
            "--rm=false",
            "--leave-stdin-open=false",
        ]);
        let InvocationKind::Run { args, .. } = invocation.kind() else {
            panic!("expected run");
        };
        assert!(args.stdin);
        assert!(!args.tty);
        assert_eq!(args.attach, Some(false));
        assert!(!args.rm);
        assert!(!args.leave_stdin_open);
        assert!(!args.quiet);
        assert_eq!(args.pod_running_timeout_secs, None);
    }

    #[test]
    fn parses_get_output_watch_events_flag() {
        let invocation = parse_invocation(&["get", "pods", "-w", "--output-watch-events"]);
        let InvocationKind::Get { args, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert!(args.watch);
        assert!(!args.watch_only);
        assert!(args.output_watch_events);

        let invocation =
            parse_invocation(&["get", "pods", "--watch-only", "--output-watch-events=true"]);
        let InvocationKind::Get { args, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert!(!args.watch);
        assert!(args.watch_only);
        assert!(args.output_watch_events);

        let invocation =
            parse_invocation(&["get", "pods", "--watch", "--output-watch-events=false"]);
        let InvocationKind::Get { args, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert!(args.watch);
        assert!(!args.output_watch_events);

        let invocation = parse_invocation(&["get", "pods", "--output-watch-events"]);
        let InvocationKind::Get { args, .. } = invocation.kind() else {
            panic!("expected get");
        };
        assert!(!args.watch);
        assert!(!args.watch_only);
        assert!(args.output_watch_events);
    }
}
