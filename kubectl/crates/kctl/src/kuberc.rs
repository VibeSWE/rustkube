//! `kubectl kuberc` management and client-side preference (aliases/defaults) expansion.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use kctl_cmd_core::manifest::{doc_to_yaml_string, parse_docs_text};
use kctl_dyndoc::{DocBuilder, DynDoc, NodeId, ScratchBuf, encode_json_pretty};

use crate::{KctlError, err_cold};

const DEFAULT_API_VERSION: &str = "kubectl.config.k8s.io/v1";
const DEFAULT_KIND: &str = "Preference";
const DISABLED_MESSAGE: &str = "KUBERC is disabled via KUBERC=off environment variable";

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct OptionPair {
    name: String,
    default: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct AliasRule {
    name: String,
    command: String,
    prepend_args: Vec<String>,
    append_args: Vec<String>,
    options: Vec<OptionPair>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct DefaultRule {
    command: String,
    options: Vec<OptionPair>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct AllowlistEntry {
    fields: Vec<(String, String)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Preference {
    api_version: String,
    kind: String,
    aliases: Vec<AliasRule>,
    defaults: Vec<DefaultRule>,
    credential_plugin_policy: Option<String>,
    credential_plugin_allowlist: Vec<AllowlistEntry>,
}

impl Default for Preference {
    fn default() -> Self {
        Self {
            api_version: DEFAULT_API_VERSION.to_owned(),
            kind: DEFAULT_KIND.to_owned(),
            aliases: Vec::new(),
            defaults: Vec::new(),
            credential_plugin_policy: None,
            credential_plugin_allowlist: Vec::new(),
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum KubercAction {
    View,
    Set,
}

/// Parsed `kubectl kuberc` invocation.
#[derive(Clone, Debug)]
pub(crate) struct KubercInvocation {
    action: KubercAction,
    kuberc: Option<PathBuf>,
    output: Option<String>,
    section: Option<String>,
    command: Option<String>,
    options: Vec<String>,
    overwrite: bool,
    name: Option<String>,
    prepend_args: Vec<String>,
    append_args: Vec<String>,
    policy: Option<String>,
    allowlist_entries: Vec<String>,
}

impl KubercInvocation {
    fn new(action: KubercAction) -> Self {
        Self {
            action,
            kuberc: None,
            output: None,
            section: None,
            command: None,
            options: Vec::new(),
            overwrite: false,
            name: None,
            prepend_args: Vec::new(),
            append_args: Vec::new(),
            policy: None,
            allowlist_entries: Vec::new(),
        }
    }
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

fn parse_bool(raw: &str, flag: &str) -> Result<bool, KctlError> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "t" | "yes" => Ok(true),
        "false" | "0" | "f" | "no" => Ok(false),
        _ => Err(err_cold(2, format!("invalid boolean `{raw}` for `{flag}`"))),
    }
}

fn take_bool(idx: &mut usize, inline: Option<&str>, flag: &str) -> Result<bool, KctlError> {
    if let Some(raw) = inline {
        *idx += 1;
        parse_bool(raw, flag)
    } else {
        *idx += 1;
        Ok(true)
    }
}

/// Parses the arguments following `kubectl kuberc`.
///
/// # Errors
/// Returns a cold usage error for missing subcommands or invalid flags.
pub(crate) fn parse_invocation(rest: &[&str]) -> Result<KubercInvocation, KctlError> {
    let mut action: Option<KubercAction> = None;
    let mut inv = KubercInvocation::new(KubercAction::View);
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "--" {
            return Err(err_cold(2, "unexpected arguments after `--` for `kuberc`"));
        }
        if let Some(inline) =
            match_long(arg, "--kuberc").or_else(|| match_short_value(arg, "--kuberc"))
        {
            let value = take_value(rest, &mut idx, inline, "--kuberc")?;
            inv.kuberc = Some(PathBuf::from(value));
            continue;
        }
        if let Some(inline) = match_long(arg, "--output").or_else(|| match_short_value(arg, "-o")) {
            let value = take_value(rest, &mut idx, inline, "--output")?;
            inv.output = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--section") {
            let value = take_value(rest, &mut idx, inline, "--section")?;
            inv.section = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--command") {
            let value = take_value(rest, &mut idx, inline, "--command")?;
            inv.command = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--option") {
            let value = take_value(rest, &mut idx, inline, "--option")?;
            inv.options.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--overwrite") {
            inv.overwrite = take_bool(&mut idx, inline, "--overwrite")?;
            continue;
        }
        if let Some(inline) = match_long(arg, "--name") {
            let value = take_value(rest, &mut idx, inline, "--name")?;
            inv.name = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--prependarg") {
            let value = take_value(rest, &mut idx, inline, "--prependarg")?;
            inv.prepend_args.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--appendarg") {
            let value = take_value(rest, &mut idx, inline, "--appendarg")?;
            inv.append_args.push(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--policy") {
            let value = take_value(rest, &mut idx, inline, "--policy")?;
            inv.policy = Some(value.to_owned());
            continue;
        }
        if let Some(inline) = match_long(arg, "--allowlist-entry") {
            let value = take_value(rest, &mut idx, inline, "--allowlist-entry")?;
            inv.allowlist_entries.push(value.to_owned());
            continue;
        }
        if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `kuberc`")));
        }
        match arg {
            "view" if action.is_none() => action = Some(KubercAction::View),
            "set" if action.is_none() => action = Some(KubercAction::Set),
            other => {
                return Err(err_cold(
                    2,
                    format!("unexpected argument `{other}` for `kuberc`"),
                ));
            }
        }
        idx += 1;
    }
    let Some(action) = action else {
        return Err(err_cold(2, "kuberc requires a subcommand (view or set)"));
    };
    inv.action = action;
    Ok(inv)
}

fn env_kuberc_off() -> bool {
    std::env::var("KUBERC").is_ok_and(|value| value.trim() == "off")
}

fn default_kuberc_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|value| !value.is_empty())?;
    let mut path = PathBuf::from(home);
    path.push(".kube");
    path.push("kuberc");
    Some(path)
}

fn resolve_kuberc_path(explicit: Option<&Path>) -> Result<PathBuf, KctlError> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    if let Some(raw) = std::env::var_os("KUBERC") {
        if !raw.is_empty() && raw.to_string_lossy().trim() != "off" {
            return Ok(PathBuf::from(raw));
        }
    }
    default_kuberc_path().ok_or_else(|| {
        err_cold(
            1,
            "unable to resolve kuberc path: HOME is not set and --kuberc was not provided",
        )
    })
}

fn emit_stderr_line(line: &str) {
    let mut stderr = std::io::stderr().lock();
    drop(writeln!(stderr, "{line}"));
}

fn dyndoc_err(error: &kctl_dyndoc::Error) -> KctlError {
    err_cold(1, format!("failed to encode kuberc: {error}"))
}

fn node_string(doc: &DynDoc, id: NodeId) -> Option<String> {
    if let Some(value) = doc.as_str(id) {
        return Some(value.to_owned());
    }
    if let Some(value) = doc.as_bool(id) {
        return Some(if value { "true" } else { "false" }.to_owned());
    }
    if let Some(value) = doc.as_i64(id) {
        return Some(value.to_string());
    }
    if let Some(value) = doc.as_f64(id) {
        return Some(value.to_string());
    }
    None
}

fn field_string(doc: &DynDoc, obj: NodeId, key: &str) -> Option<String> {
    let id = doc.get_field(obj, key)?;
    node_string(doc, id)
}

fn field_string_list(doc: &DynDoc, obj: NodeId, key: &str) -> Vec<String> {
    let Some(id) = doc.get_field(obj, key) else {
        return Vec::new();
    };
    let Some(items) = doc.array(id) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|&item| node_string(doc, item))
        .collect()
}

fn parse_options_field(doc: &DynDoc, obj: NodeId, key: &str) -> Vec<OptionPair> {
    let Some(id) = doc.get_field(obj, key) else {
        return Vec::new();
    };
    let Some(items) = doc.array(id) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &item in items {
        let Some(name) = field_string(doc, item, "name") else {
            continue;
        };
        let Some(default) = field_string(doc, item, "default") else {
            continue;
        };
        out.push(OptionPair { name, default });
    }
    out
}

fn parse_aliases(doc: &DynDoc, id: NodeId) -> Vec<AliasRule> {
    let Some(items) = doc.array(id) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &item in items {
        let Some(name) = field_string(doc, item, "name") else {
            continue;
        };
        let command = field_string(doc, item, "command").unwrap_or_default();
        out.push(AliasRule {
            name,
            command,
            prepend_args: field_string_list(doc, item, "prependArgs"),
            append_args: field_string_list(doc, item, "appendArgs"),
            options: parse_options_field(doc, item, "options"),
        });
    }
    out
}

fn parse_defaults(doc: &DynDoc, id: NodeId) -> Vec<DefaultRule> {
    let Some(items) = doc.array(id) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &item in items {
        let Some(command) = field_string(doc, item, "command") else {
            continue;
        };
        let mut options = parse_options_field(doc, item, "options");
        if options.is_empty() {
            options = parse_options_field(doc, item, "flags");
        }
        out.push(DefaultRule { command, options });
    }
    out
}

fn parse_allowlist(doc: &DynDoc, id: NodeId) -> Vec<AllowlistEntry> {
    let Some(items) = doc.array(id) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &item in items {
        let Some(entries) = doc.object(item) else {
            continue;
        };
        let mut fields = Vec::new();
        for entry in entries {
            let key = doc.entry_key(entry).to_owned();
            if let Some(value) = node_string(doc, entry.val) {
                fields.push((key, value));
            }
        }
        out.push(AllowlistEntry { fields });
    }
    out
}

fn api_rank(api_version: &str) -> Option<u8> {
    match api_version {
        "kubectl.config.k8s.io/v1" => Some(3),
        "kubectl.config.k8s.io/v1beta1" => Some(2),
        "kubectl.config.k8s.io/v1alpha1" => Some(1),
        _ => None,
    }
}

fn allowed_top_level_keys(api_version: &str) -> &'static [&'static str] {
    match api_rank(api_version) {
        Some(3 | 2) => &[
            "apiVersion",
            "kind",
            "aliases",
            "defaults",
            "credentialPluginPolicy",
            "credentialPluginAllowlist",
        ],
        Some(1) => &["apiVersion", "kind", "aliases", "overrides", "defaults"],
        _ => &[],
    }
}

fn collect_unknown_field_warnings(
    doc: &DynDoc,
    root: NodeId,
    api_version: &str,
    warnings: &mut Vec<String>,
) {
    let allowed = allowed_top_level_keys(api_version);
    let Some(entries) = doc.object(root) else {
        return;
    };
    for entry in entries {
        let key = doc.entry_key(entry);
        if !allowed.contains(&key) {
            warnings.push(format!("strict decoding error: unknown field \"{key}\""));
        }
    }
}

fn preference_from_doc(doc: &DynDoc, api_version: String, kind: String) -> Preference {
    let mut pref = Preference {
        api_version,
        kind,
        ..Preference::default()
    };
    let root = doc.root();
    if let Some(id) = doc.get_field(root, "aliases") {
        pref.aliases = parse_aliases(doc, id);
    }
    if let Some(id) = doc
        .get_field(root, "defaults")
        .or_else(|| doc.get_field(root, "overrides"))
    {
        pref.defaults = parse_defaults(doc, id);
    }
    pref.credential_plugin_policy = field_string(doc, root, "credentialPluginPolicy");
    if let Some(id) = doc.get_field(root, "credentialPluginAllowlist") {
        pref.credential_plugin_allowlist = parse_allowlist(doc, id);
    }
    pref
}

struct LoadedPreferences {
    preference: Option<Preference>,
    warnings: Vec<String>,
}

fn load_preferences(text: &str) -> Result<LoadedPreferences, KctlError> {
    let docs = parse_docs_text(text)?;
    let mut best: Option<(u8, Preference)> = None;
    let mut warnings = Vec::new();
    for doc in &docs {
        let root = doc.root();
        if doc.object(root).is_none() {
            continue;
        }
        let api = field_string(doc, root, "apiVersion");
        let kind = field_string(doc, root, "kind");
        if kind.as_deref() != Some(DEFAULT_KIND) {
            continue;
        }
        let Some(api) = api else {
            warnings.push("strict decoding error: missing apiVersion".to_owned());
            continue;
        };
        let Some(rank) = api_rank(&api) else {
            warnings.push(format!(
                "strict decoding error: unknown apiVersion \"{api}\""
            ));
            continue;
        };
        collect_unknown_field_warnings(doc, root, &api, &mut warnings);
        let pref = preference_from_doc(doc, api, kind.unwrap_or_else(|| DEFAULT_KIND.to_owned()));
        if best.as_ref().is_none_or(|(best_rank, _)| rank > *best_rank) {
            best = Some((rank, pref));
        }
    }
    Ok(LoadedPreferences {
        preference: best.map(|(_, pref)| pref),
        warnings,
    })
}

fn build_string_array(b: &mut DocBuilder<'_>, values: &[String]) -> NodeId {
    let ids: Vec<NodeId> = values.iter().map(|value| b.push_str(value)).collect();
    b.push_array(&ids)
}

fn build_options_array(
    b: &mut DocBuilder<'_>,
    options: &[OptionPair],
) -> Result<NodeId, KctlError> {
    let mut ids = Vec::with_capacity(options.len());
    for option in options {
        let name = b.push_str(&option.name);
        let default = b.push_str(&option.default);
        let obj = b
            .push_object(&[("name", name), ("default", default)])
            .map_err(|error| dyndoc_err(&error))?;
        ids.push(obj);
    }
    Ok(b.push_array(&ids))
}

fn build_alias_array(b: &mut DocBuilder<'_>, aliases: &[AliasRule]) -> Result<NodeId, KctlError> {
    let mut ids = Vec::with_capacity(aliases.len());
    for alias in aliases {
        let name = b.push_str(&alias.name);
        let command = b.push_str(&alias.command);
        let mut entries: Vec<(&str, NodeId)> = vec![("name", name), ("command", command)];
        if !alias.prepend_args.is_empty() {
            entries.push(("prependArgs", build_string_array(b, &alias.prepend_args)));
        }
        if !alias.append_args.is_empty() {
            entries.push(("appendArgs", build_string_array(b, &alias.append_args)));
        }
        if !alias.options.is_empty() {
            entries.push(("options", build_options_array(b, &alias.options)?));
        }
        let obj = b
            .push_object(&entries)
            .map_err(|error| dyndoc_err(&error))?;
        ids.push(obj);
    }
    Ok(b.push_array(&ids))
}

fn build_default_array(
    b: &mut DocBuilder<'_>,
    defaults: &[DefaultRule],
    alpha1: bool,
) -> Result<NodeId, KctlError> {
    let mut ids = Vec::with_capacity(defaults.len());
    for rule in defaults {
        let command = b.push_str(&rule.command);
        let options = build_options_array(b, &rule.options)?;
        let key = if alpha1 { "flags" } else { "options" };
        let obj = b
            .push_object(&[("command", command), (key, options)])
            .map_err(|error| dyndoc_err(&error))?;
        ids.push(obj);
    }
    Ok(b.push_array(&ids))
}

fn build_allowlist_array(
    b: &mut DocBuilder<'_>,
    allowlist: &[AllowlistEntry],
) -> Result<NodeId, KctlError> {
    let mut ids = Vec::with_capacity(allowlist.len());
    for entry in allowlist {
        let mut pairs: Vec<(&str, NodeId)> = Vec::with_capacity(entry.fields.len());
        let mut values = Vec::with_capacity(entry.fields.len());
        for (key, value) in &entry.fields {
            values.push((key.as_str(), b.push_str(value)));
        }
        for (key, value) in values {
            pairs.push((key, value));
        }
        let obj = b.push_object(&pairs).map_err(|error| dyndoc_err(&error))?;
        ids.push(obj);
    }
    Ok(b.push_array(&ids))
}

fn build_preference_doc(pref: &Preference) -> Result<DynDoc, KctlError> {
    let mut doc = DynDoc::new_null();
    {
        let mut b = doc.builder();
        let api = b.push_str(&pref.api_version);
        let kind = b.push_str(&pref.kind);
        let aliases = if pref.aliases.is_empty() {
            None
        } else {
            Some(build_alias_array(&mut b, &pref.aliases)?)
        };
        let alpha1 = pref.api_version.ends_with("/v1alpha1");
        let defaults = if pref.defaults.is_empty() {
            None
        } else {
            Some(build_default_array(&mut b, &pref.defaults, alpha1)?)
        };
        let policy = pref
            .credential_plugin_policy
            .as_ref()
            .map(|value| b.push_str(value));
        let allowlist = if pref.credential_plugin_allowlist.is_empty() {
            None
        } else {
            Some(build_allowlist_array(
                &mut b,
                &pref.credential_plugin_allowlist,
            )?)
        };
        let mut entries: Vec<(&str, NodeId)> = vec![("apiVersion", api), ("kind", kind)];
        if let Some(id) = aliases {
            entries.push(("aliases", id));
        }
        if let Some(id) = defaults {
            entries.push((if alpha1 { "overrides" } else { "defaults" }, id));
        }
        if let Some(id) = policy {
            entries.push(("credentialPluginPolicy", id));
        }
        if let Some(id) = allowlist {
            entries.push(("credentialPluginAllowlist", id));
        }
        let root = b
            .push_object(&entries)
            .map_err(|error| dyndoc_err(&error))?;
        b.set_root(root);
    }
    Ok(doc)
}

fn parse_option_pairs(raw_options: &[String]) -> Result<Vec<OptionPair>, KctlError> {
    let mut out = Vec::with_capacity(raw_options.len());
    for raw in raw_options {
        let Some((name, default)) = raw.split_once('=') else {
            return Err(err_cold(
                1,
                format!("invalid --option `{raw}`: expected name=value"),
            ));
        };
        if name.is_empty() {
            return Err(err_cold(
                1,
                format!("invalid --option `{raw}`: option name must not be empty"),
            ));
        }
        out.push(OptionPair {
            name: name.to_owned(),
            default: default.to_owned(),
        });
    }
    Ok(out)
}

fn apply_defaults_section(pref: &mut Preference, inv: &KubercInvocation) -> Result<(), KctlError> {
    let Some(command) = inv.command.as_deref() else {
        return Err(err_cold(
            1,
            "--command is required when --section=aliases or --section=defaults",
        ));
    };
    let options = parse_option_pairs(&inv.options)?;
    if let Some(existing) = pref
        .defaults
        .iter_mut()
        .find(|rule| rule.command == command)
    {
        if !inv.overwrite {
            return Err(err_cold(
                1,
                format!(
                    "defaults for command \"{command}\" already exist, use --overwrite to replace"
                ),
            ));
        }
        for option in options {
            if let Some(slot) = existing
                .options
                .iter_mut()
                .find(|current| current.name == option.name)
            {
                *slot = option;
            } else {
                existing.options.push(option);
            }
        }
        return Ok(());
    }
    pref.defaults.push(DefaultRule {
        command: command.to_owned(),
        options,
    });
    Ok(())
}

fn apply_aliases_section(pref: &mut Preference, inv: &KubercInvocation) -> Result<(), KctlError> {
    let Some(command) = inv.command.as_deref() else {
        return Err(err_cold(
            1,
            "--command is required when --section=aliases or --section=defaults",
        ));
    };
    let Some(name) = inv.name.as_deref() else {
        return Err(err_cold(1, "--name is required when --section=aliases"));
    };
    let options = parse_option_pairs(&inv.options)?;
    let rule = AliasRule {
        name: name.to_owned(),
        command: command.to_owned(),
        prepend_args: inv.prepend_args.clone(),
        append_args: inv.append_args.clone(),
        options,
    };
    if let Some(existing) = pref.aliases.iter_mut().find(|alias| alias.name == name) {
        if !inv.overwrite {
            return Err(err_cold(
                1,
                format!("alias \"{name}\" already exists, use --overwrite to replace"),
            ));
        }
        *existing = rule;
        return Ok(());
    }
    pref.aliases.push(rule);
    Ok(())
}

fn validate_allowlist_entries(raw_entries: &[String]) -> Result<Vec<AllowlistEntry>, KctlError> {
    let mut out = Vec::with_capacity(raw_entries.len());
    for raw in raw_entries {
        let Some((field, value)) = raw.split_once('=') else {
            return Err(err_cold(
                1,
                format!("improperly formatted allowlist entry: \"{raw}\""),
            ));
        };
        match field {
            "command" => {
                if value.is_empty() {
                    return Err(err_cold(
                        1,
                        "empty value in allowlist entry for field \"command\"",
                    ));
                }
                out.push(AllowlistEntry {
                    fields: vec![("command".to_owned(), value.to_owned())],
                });
            }
            "name" => {
                return Err(err_cold(
                    1,
                    "allowlist entry field \"name\" is deprecated, use \"command\" instead",
                ));
            }
            other => {
                return Err(err_cold(
                    1,
                    format!("unrecognized allowlist entry field: \"{other}\""),
                ));
            }
        }
    }
    Ok(out)
}

fn apply_credential_plugin_section(
    pref: &mut Preference,
    inv: &KubercInvocation,
) -> Result<(), KctlError> {
    let Some(policy) = inv.policy.as_deref() else {
        return Err(err_cold(
            1,
            "--policy is required when --section=credentialplugin",
        ));
    };
    if !matches!(policy, "AllowAll" | "DenyAll" | "Allowlist") {
        return Err(err_cold(
            1,
            format!("--policy must be  \"AllowAll\", \"DenyAll\", or \"Allowlist\", got: {policy}"),
        ));
    }
    if policy == "Allowlist" {
        if inv.allowlist_entries.is_empty() {
            return Err(err_cold(
                1,
                "--allowlist-entry is required when --section=credentialplugin and --policy=Allowlist",
            ));
        }
        let entries = validate_allowlist_entries(&inv.allowlist_entries)?;
        pref.credential_plugin_policy = Some(policy.to_owned());
        pref.credential_plugin_allowlist = entries;
        return Ok(());
    }
    if !inv.allowlist_entries.is_empty() {
        return Err(err_cold(
            1,
            "--allowlist-entry may only be used when --section=credentialplugin and --policy=Allowlist",
        ));
    }
    pref.credential_plugin_policy = Some(policy.to_owned());
    pref.credential_plugin_allowlist.clear();
    Ok(())
}

fn apply_set(mut pref: Preference, inv: &KubercInvocation) -> Result<Preference, KctlError> {
    let Some(section) = inv.section.as_deref() else {
        return Err(err_cold(1, "required flag(s) \"section\" not set"));
    };
    match section {
        "defaults" => apply_defaults_section(&mut pref, inv)?,
        "aliases" => apply_aliases_section(&mut pref, inv)?,
        "credentialplugin" => apply_credential_plugin_section(&mut pref, inv)?,
        other => {
            return Err(err_cold(
                1,
                format!(
                    "unknown --section `{other}`; expected defaults, aliases, or credentialplugin"
                ),
            ));
        }
    }
    Ok(pref)
}

fn run_view(
    inv: &KubercInvocation,
    path: &Path,
    out: &mut impl std::io::Write,
) -> Result<(), KctlError> {
    let text = fs::read_to_string(path).map_err(|error| {
        err_cold(
            1,
            format!("failed to read kuberc file {}: {error}", path.display()),
        )
    })?;
    let loaded = load_preferences(&text)?;
    for warning in &loaded.warnings {
        emit_stderr_line(&format!("warning: {warning}"));
    }
    let Some(pref) = loaded.preference else {
        return Err(err_cold(
            1,
            format!("no preferences found in {}", path.display()),
        ));
    };
    let doc = build_preference_doc(&pref)?;
    match inv.output.as_deref().unwrap_or("yaml") {
        "yaml" => {
            let mut yaml = doc_to_yaml_string(&doc)?;
            if !yaml.ends_with('\n') {
                yaml.push('\n');
            }
            out.write_all(yaml.as_bytes())
                .map_err(|error| err_cold(1, format!("write failed: {error}")))
        }
        "json" => {
            let mut buffer = ScratchBuf::new();
            encode_json_pretty(&doc, &mut buffer).map_err(|error| dyndoc_err(&error))?;
            out.write_all(buffer.as_slice())
                .map_err(|error| err_cold(1, format!("write failed: {error}")))?;
            out.write_all(b"\n")
                .map_err(|error| err_cold(1, format!("write failed: {error}")))
        }
        other => Err(err_cold(
            1,
            format!("invalid output format `{other}` for `kuberc view`"),
        )),
    }
}

fn run_set(inv: &KubercInvocation, path: &Path) -> Result<(), KctlError> {
    let current = if path.exists() {
        let text = fs::read_to_string(path).map_err(|error| {
            err_cold(
                1,
                format!("failed to read kuberc file {}: {error}", path.display()),
            )
        })?;
        load_preferences(&text)?.preference.unwrap_or_default()
    } else {
        Preference::default()
    };
    let updated = apply_set(current, inv)?;
    let doc = build_preference_doc(&updated)?;
    let yaml = doc_to_yaml_string(&doc)?;
    fs::write(path, yaml).map_err(|error| {
        err_cold(
            1,
            format!("failed to write kuberc file {}: {error}", path.display()),
        )
    })
}

/// Executes a parsed `kubectl kuberc` invocation.
///
/// # Errors
/// Returns an error when kuberc is disabled, the file cannot be read or written, or validation
/// fails.
pub(crate) fn run_invocation(
    inv: &KubercInvocation,
    out: &mut impl std::io::Write,
) -> Result<(), KctlError> {
    if env_kuberc_off() {
        return Err(err_cold(1, DISABLED_MESSAGE));
    }
    let path = resolve_kuberc_path(inv.kuberc.as_deref())?;
    match inv.action {
        KubercAction::View => run_view(inv, &path, out),
        KubercAction::Set => run_set(inv, &path),
    }
}

fn has_kuberc_flag(args: &[&str]) -> bool {
    let mut after_double_dash = false;
    for &token in args {
        if after_double_dash {
            continue;
        }
        if token == "--" {
            after_double_dash = true;
            continue;
        }
        if token == "--kuberc" || token.starts_with("--kuberc=") {
            return true;
        }
    }
    false
}

fn command_index(args: &[&str]) -> Option<usize> {
    let mut idx = 0usize;
    while let Some(&token) = args.get(idx) {
        if token == "--" {
            return None;
        }
        if token.starts_with('-') {
            idx += if crate::parser::global_flag_takes_value(token) {
                2
            } else {
                1
            };
            continue;
        }
        return Some(idx);
    }
    None
}

fn is_kuberc_command(args: &[&str]) -> bool {
    command_index(args).and_then(|idx| args.get(idx).copied()) == Some("kuberc")
}

fn should_preprocess(args: &[&str]) -> bool {
    if std::env::var_os("KUBERC").is_some() {
        return true;
    }
    if has_kuberc_flag(args) {
        return true;
    }
    default_kuberc_path().is_some_and(|path| path.is_file())
}

fn strip_kuberc_flags(args: &[&str]) -> Result<(Vec<String>, Option<PathBuf>), KctlError> {
    let mut tokens = Vec::with_capacity(args.len());
    let mut explicit: Option<PathBuf> = None;
    let mut idx = 0usize;
    let mut after_double_dash = false;
    while let Some(&token) = args.get(idx) {
        if after_double_dash {
            tokens.push(token.to_owned());
            idx += 1;
            continue;
        }
        if token == "--" {
            after_double_dash = true;
            tokens.push(token.to_owned());
            idx += 1;
            continue;
        }
        if let Some(value) = token.strip_prefix("--kuberc=") {
            explicit = Some(PathBuf::from(value));
            idx += 1;
            continue;
        }
        if token == "--kuberc" {
            let Some(&value) = args.get(idx + 1) else {
                return Err(err_cold(2, "flag `--kuberc` requires a value"));
            };
            explicit = Some(PathBuf::from(value));
            idx += 2;
            continue;
        }
        tokens.push(token.to_owned());
        idx += 1;
    }
    Ok((tokens, explicit))
}

fn detect_verbosity(args: &[&str]) -> u8 {
    let mut max = 0u8;
    let mut idx = 0usize;
    while let Some(&token) = args.get(idx) {
        if token == "--" {
            break;
        }
        let raw_value = if let Some(rest) = token
            .strip_prefix("--v=")
            .or_else(|| token.strip_prefix("-v="))
        {
            idx += 1;
            Some(rest)
        } else if token == "--v" || token == "-v" {
            let value = args.get(idx + 1).copied();
            idx += 2;
            value
        } else if let Some(rest) = token.strip_prefix("-v") {
            if rest.starts_with(|ch: char| ch.is_ascii_digit()) {
                idx += 1;
                Some(rest)
            } else {
                idx += 1;
                None
            }
        } else {
            idx += 1;
            None
        };
        if let Some(raw) = raw_value {
            if let Ok(parsed) = raw.parse::<u64>() {
                max = max.max(u8::try_from(parsed).unwrap_or(u8::MAX));
            }
        }
    }
    max
}

fn short_flag_for(long: &str) -> Option<char> {
    match long {
        "output" => Some('o'),
        "namespace" => Some('n'),
        "filename" => Some('f'),
        "selector" => Some('l'),
        "interactive" => Some('i'),
        "container" => Some('c'),
        "all-namespaces" => Some('A'),
        "recursive" => Some('R'),
        "kustomize" => Some('k'),
        _ => None,
    }
}

fn short_token_matches(token: &str, ch: char) -> bool {
    let Some(rest) = token.strip_prefix('-') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('-') {
        return false;
    }
    rest.starts_with(ch)
}

fn option_explicit(tokens: &[String], long: &str) -> bool {
    let long_flag = format!("--{long}");
    let long_eq = format!("--{long}=");
    let short = short_flag_for(long);
    for token in tokens {
        if token == "--" {
            break;
        }
        if token.starts_with("--") {
            if token == &long_flag || token.starts_with(&long_eq) {
                return true;
            }
        } else if let Some(ch) = short {
            if short_token_matches(token, ch) {
                return true;
            }
        }
    }
    false
}

fn find_command_index(tokens: &[String]) -> Option<usize> {
    let mut idx = 0usize;
    while let Some(token) = tokens.get(idx) {
        if token == "--" {
            return None;
        }
        if token.starts_with('-') {
            idx += if crate::parser::global_flag_takes_value(token) {
                2
            } else {
                1
            };
            continue;
        }
        return Some(idx);
    }
    None
}

fn expand_alias_tokens(tokens: &[String], pref: &Preference) -> Option<Vec<String>> {
    let cmd_idx = find_command_index(tokens)?;
    let command = tokens.get(cmd_idx)?;
    let alias = pref.aliases.iter().find(|rule| rule.name == *command)?;
    let mut expanded = Vec::with_capacity(tokens.len() + 8);
    if let Some(prefix) = tokens.get(..cmd_idx) {
        expanded.extend_from_slice(prefix);
    }
    for word in alias.command.split_whitespace() {
        expanded.push(word.to_owned());
    }
    expanded.extend(alias.prepend_args.iter().cloned());
    for option in &alias.options {
        if !option_explicit(tokens, &option.name) {
            expanded.push(format!("--{}={}", option.name, option.default));
        }
    }
    if let Some(tail) = tokens.get(cmd_idx + 1..) {
        expanded.extend_from_slice(tail);
    }
    expanded.extend(alias.append_args.iter().cloned());
    Some(expanded)
}

fn command_parts_match(command_tokens: &[String], parts: &[&str]) -> bool {
    if parts.is_empty() {
        return false;
    }
    let Some(candidate) = command_tokens.get(..parts.len()) else {
        return false;
    };
    candidate
        .iter()
        .zip(parts)
        .all(|(token, part)| token == part)
}

fn apply_default_tokens(tokens: &mut Vec<String>, pref: &Preference) {
    let Some(cmd_idx) = find_command_index(tokens) else {
        return;
    };
    let command_tokens = tokens.get(cmd_idx..).unwrap_or(&[]);
    let matched_options: Vec<OptionPair> = pref
        .defaults
        .iter()
        .filter(|rule| {
            let parts: Vec<&str> = rule.command.split_whitespace().collect();
            command_parts_match(command_tokens, &parts)
        })
        .flat_map(|rule| rule.options.iter().cloned())
        .collect();
    let mut insert_at = tokens
        .iter()
        .position(|token| token == "--")
        .unwrap_or(tokens.len());
    for option in matched_options {
        if option_explicit(tokens, &option.name) {
            continue;
        }
        let token = format!("--{}={}", option.name, option.default);
        if insert_at <= tokens.len() {
            tokens.insert(insert_at, token);
            insert_at += 1;
        }
    }
}

fn expand_tokens(tokens: Vec<String>, pref: &Preference) -> Vec<String> {
    let mut tokens = expand_alias_tokens(&tokens, pref).unwrap_or(tokens);
    apply_default_tokens(&mut tokens, pref);
    tokens
}

/// Expanded argv plus credential-plugin policy loaded from kuberc.
pub(crate) struct KubercPreprocess {
    pub(crate) args: Vec<String>,
    pub(crate) credential_plugin_policy: Option<String>,
    pub(crate) credential_plugin_allowlist: Vec<String>,
}

fn allowlist_commands(entries: &[AllowlistEntry]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|entry| {
            entry
                .fields
                .iter()
                .find(|(key, _)| key == "command" || key == "name")
                .or_else(|| entry.fields.first())
                .map(|(_, value)| value.clone())
        })
        .collect()
}

/// Pre-parses kuberc preferences, strips `--kuberc`, and expands aliases/defaults when active.
///
/// Returns `None` when no kuberc preprocessing is needed and the original argv should be parsed
/// unchanged.
///
/// # Errors
/// Returns an error when `KUBERC=off` conflicts with `--kuberc` or the kuberc file is invalid.
pub(crate) fn preprocess(args: &[&str]) -> Result<Option<KubercPreprocess>, KctlError> {
    if !should_preprocess(args) {
        return Ok(None);
    }
    let disabled = env_kuberc_off();
    let has_flag = has_kuberc_flag(args);
    if disabled && has_flag {
        return Err(err_cold(
            1,
            "KUBERC=off and passing kuberc flag are mutually exclusive",
        ));
    }
    if is_kuberc_command(args) {
        if disabled {
            return Err(err_cold(1, DISABLED_MESSAGE));
        }
        return Ok(None);
    }
    if disabled {
        return Ok(None);
    }
    let (tokens, explicit_path) = strip_kuberc_flags(args)?;
    let env_path = std::env::var_os("KUBERC")
        .filter(|raw| !raw.is_empty())
        .filter(|raw| raw.to_string_lossy().trim() != "off")
        .map(PathBuf::from);
    let path = if explicit_path.is_some() {
        explicit_path
    } else if env_path.is_some() {
        env_path
    } else {
        default_kuberc_path().filter(|candidate| candidate.is_file())
    };
    let Some(path) = path else {
        return Ok(None);
    };
    let text = fs::read_to_string(&path).map_err(|error| {
        err_cold(
            1,
            format!("failed to read kuberc file {}: {error}", path.display()),
        )
    })?;
    let loaded = load_preferences(&text)?;
    for warning in &loaded.warnings {
        emit_stderr_line(&format!("warning: {warning}"));
    }
    let Some(pref) = loaded.preference else {
        if detect_verbosity(args) >= 5 {
            emit_stderr_line(&format!(
                "kuberc: no preferences found in {}",
                path.display()
            ));
        }
        return Ok(Some(KubercPreprocess {
            args: tokens,
            credential_plugin_policy: None,
            credential_plugin_allowlist: Vec::new(),
        }));
    };
    let credential_plugin_policy = pref.credential_plugin_policy.clone();
    let credential_plugin_allowlist = allowlist_commands(&pref.credential_plugin_allowlist);
    Ok(Some(KubercPreprocess {
        args: expand_tokens(tokens, &pref),
        credential_plugin_policy,
        credential_plugin_allowlist,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pref() -> Preference {
        Preference {
            api_version: DEFAULT_API_VERSION.to_owned(),
            kind: DEFAULT_KIND.to_owned(),
            aliases: vec![
                AliasRule {
                    name: "getn".to_owned(),
                    command: "get".to_owned(),
                    prepend_args: vec!["namespace".to_owned()],
                    append_args: Vec::new(),
                    options: vec![OptionPair {
                        name: "output".to_owned(),
                        default: "wide".to_owned(),
                    }],
                },
                AliasRule {
                    name: "runx".to_owned(),
                    command: "run".to_owned(),
                    prepend_args: Vec::new(),
                    append_args: vec![
                        "test-pod-2".to_owned(),
                        "--".to_owned(),
                        "custom-arg1".to_owned(),
                    ],
                    options: vec![OptionPair {
                        name: "image".to_owned(),
                        default: "nginx".to_owned(),
                    }],
                },
            ],
            defaults: vec![
                DefaultRule {
                    command: "get".to_owned(),
                    options: vec![
                        OptionPair {
                            name: "namespace".to_owned(),
                            default: "test-kuberc-ns".to_owned(),
                        },
                        OptionPair {
                            name: "output".to_owned(),
                            default: "json".to_owned(),
                        },
                    ],
                },
                DefaultRule {
                    command: "apply".to_owned(),
                    options: vec![OptionPair {
                        name: "server-side".to_owned(),
                        default: "true".to_owned(),
                    }],
                },
            ],
            credential_plugin_policy: None,
            credential_plugin_allowlist: Vec::new(),
        }
    }

    fn tokens(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn alias_expansion_respects_user_overrides_and_defaults() {
        let expanded = expand_tokens(tokens(&["getn", "test-kuberc-ns"]), &pref());
        assert_eq!(
            expanded,
            tokens(&[
                "get",
                "namespace",
                "--output=wide",
                "test-kuberc-ns",
                "--namespace=test-kuberc-ns",
            ])
        );

        let expanded = expand_tokens(
            tokens(&["getn", "test-kuberc-ns", "--output=json"]),
            &pref(),
        );
        assert!(!expanded.iter().any(|token| token == "--output=wide"));
        assert!(expanded.iter().any(|token| token == "--output=json"));
        assert!(
            expanded
                .iter()
                .any(|token| token == "--namespace=test-kuberc-ns")
        );

        let expanded = expand_tokens(tokens(&["get", "pod/x", "-n", "other"]), &pref());
        assert!(expanded.iter().any(|token| token == "--output=json"));
        assert!(
            !expanded
                .iter()
                .any(|token| token == "--namespace=test-kuberc-ns")
        );
        assert!(expanded.iter().any(|token| token == "-n"));

        let expanded = expand_tokens(tokens(&["apply", "-f", "pod.yaml"]), &pref());
        assert_eq!(
            expanded,
            tokens(&["apply", "-f", "pod.yaml", "--server-side=true"])
        );
    }

    #[test]
    fn runx_alias_keeps_separator_and_appends_command_args() {
        let expanded = expand_tokens(tokens(&["runx"]), &pref());
        assert_eq!(
            expanded,
            tokens(&["run", "--image=nginx", "test-pod-2", "--", "custom-arg1",])
        );
    }

    #[test]
    fn set_validation_errors_match_upstream() {
        let base = KubercInvocation::new(KubercAction::Set);
        let err = apply_set(Preference::default(), &base).expect_err("missing section");
        assert_eq!(err.to_string(), "required flag(s) \"section\" not set");

        let mut inv = base.clone();
        inv.section = Some("defaults".to_owned());
        let err = apply_set(Preference::default(), &inv).expect_err("missing command");
        assert_eq!(
            err.to_string(),
            "--command is required when --section=aliases or --section=defaults"
        );

        let mut inv = base;
        inv.section = Some("credentialplugin".to_owned());
        let err = apply_set(Preference::default(), &inv).expect_err("missing policy");
        assert_eq!(
            err.to_string(),
            "--policy is required when --section=credentialplugin"
        );

        inv.policy = Some("Foo".to_owned());
        let err = apply_set(Preference::default(), &inv).expect_err("invalid policy");
        assert_eq!(
            err.to_string(),
            "--policy must be  \"AllowAll\", \"DenyAll\", or \"Allowlist\", got: Foo"
        );

        inv.policy = Some("Allowlist".to_owned());
        let err = apply_set(Preference::default(), &inv).expect_err("missing allowlist");
        assert_eq!(
            err.to_string(),
            "--allowlist-entry is required when --section=credentialplugin and --policy=Allowlist"
        );

        inv.allowlist_entries = vec!["calvinball=foobar".to_owned()];
        let err = apply_set(Preference::default(), &inv).expect_err("unknown field");
        assert_eq!(
            err.to_string(),
            "unrecognized allowlist entry field: \"calvinball\""
        );

        inv.allowlist_entries = vec!["name=foobar".to_owned()];
        let err = apply_set(Preference::default(), &inv).expect_err("deprecated field");
        assert_eq!(
            err.to_string(),
            "allowlist entry field \"name\" is deprecated, use \"command\" instead"
        );

        inv.allowlist_entries = vec!["name_foobar".to_owned()];
        let err = apply_set(Preference::default(), &inv).expect_err("bad format");
        assert_eq!(
            err.to_string(),
            "improperly formatted allowlist entry: \"name_foobar\""
        );

        inv.allowlist_entries = vec!["command=".to_owned()];
        let err = apply_set(Preference::default(), &inv).expect_err("empty value");
        assert_eq!(
            err.to_string(),
            "empty value in allowlist entry for field \"command\""
        );

        inv.policy = Some("AllowAll".to_owned());
        inv.allowlist_entries = vec!["command=foobar".to_owned()];
        let err = apply_set(Preference::default(), &inv).expect_err("invalid combo");
        assert_eq!(
            err.to_string(),
            "--allowlist-entry may only be used when --section=credentialplugin and --policy=Allowlist"
        );
    }

    #[test]
    fn defaults_overwrite_merges_options_and_allowall_clears_allowlist() {
        let mut inv = KubercInvocation::new(KubercAction::Set);
        inv.section = Some("defaults".to_owned());
        inv.command = Some("get".to_owned());
        inv.options = vec![
            "namespace=test-kuberc-ns".to_owned(),
            "output=json".to_owned(),
        ];
        let pref = apply_set(Preference::default(), &inv).expect("first defaults");

        let mut duplicate = KubercInvocation::new(KubercAction::Set);
        duplicate.section = Some("defaults".to_owned());
        duplicate.command = Some("get".to_owned());
        duplicate.options = vec!["output=yaml".to_owned()];
        let err = apply_set(pref.clone(), &duplicate).expect_err("duplicate defaults");
        assert_eq!(
            err.to_string(),
            "defaults for command \"get\" already exist, use --overwrite to replace"
        );

        duplicate.overwrite = true;
        let merged = apply_set(pref, &duplicate).expect("overwrite defaults");
        let rule = merged
            .defaults
            .iter()
            .find(|rule| rule.command == "get")
            .expect("get rule");
        assert!(
            rule.options
                .iter()
                .any(|option| option.name == "namespace" && option.default == "test-kuberc-ns")
        );
        assert!(
            rule.options
                .iter()
                .any(|option| option.name == "output" && option.default == "yaml")
        );

        let mut cred = KubercInvocation::new(KubercAction::Set);
        cred.section = Some("credentialplugin".to_owned());
        cred.policy = Some("Allowlist".to_owned());
        cred.allowlist_entries = vec!["command=foobar".to_owned()];
        let with_allow = apply_set(Preference::default(), &cred).expect("allowlist");
        assert_eq!(with_allow.credential_plugin_allowlist.len(), 1);

        let mut allow_all = KubercInvocation::new(KubercAction::Set);
        allow_all.section = Some("credentialplugin".to_owned());
        allow_all.policy = Some("AllowAll".to_owned());
        let cleared = apply_set(with_allow, &allow_all).expect("allowall");
        assert_eq!(
            cleared.credential_plugin_policy.as_deref(),
            Some("AllowAll")
        );
        assert!(cleared.credential_plugin_allowlist.is_empty());
    }

    #[test]
    fn preference_document_roundtrips_yaml_and_json() {
        let doc = build_preference_doc(&pref()).expect("doc");
        let yaml = doc_to_yaml_string(&doc).expect("yaml");
        assert!(yaml.contains("apiVersion: kubectl.config.k8s.io/v1"));
        assert!(yaml.contains("kind: Preference"));
        assert!(yaml.contains("name: runx"));
        let loaded = load_preferences(&yaml).expect("reload");
        let round = loaded.preference.expect("preference");
        assert_eq!(round.aliases.len(), 2);
        assert_eq!(round.defaults.len(), 2);
        let mut buffer = ScratchBuf::new();
        encode_json_pretty(&doc, &mut buffer).expect("json");
        let json = buffer.as_str();
        assert!(json.contains("\"apiVersion\": \"kubectl.config.k8s.io/v1\""));
    }
}
