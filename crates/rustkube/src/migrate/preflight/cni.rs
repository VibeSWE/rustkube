//! CNI config and plugin preflight checks, reusing
//! `rustkube_server_single::default_cni` and `rk_cni::config`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rk_cni::CniVersion;
use rk_cni::config::{
    NetworkConfigList, discover_default_network, discover_default_network_strict,
};
use rustkube_server_single::config::{DEFAULT_CNI_BIN_DIR, DEFAULT_CNI_CONF_DIR};
use rustkube_server_single::default_cni::{
    self, ConfigRole, DISTRO_BIN_DIRS, FILE_NAME, FoundConfig, PLUGIN_PACKAGES, Plan,
    REQUIRED_PLUGINS,
};
use rustkube_server_single::redact::redact_text;
use serde_json::{Value, json};

use super::{Check, Status};

/// Inputs for CNI preflight evaluation.
pub(super) struct CniInput<'a> {
    pub(super) conf_dir: Option<&'a Path>,
    pub(super) bin_dirs: &'a [PathBuf],
    pub(super) no_default_cni: bool,
    pub(super) data_dir: Option<&'a Path>,
    pub(super) check_local_host: bool,
}

/// Evaluates `cni.config` and `cni.plugins`.
pub(super) fn evaluate(input: &CniInput<'_>) -> Vec<Check> {
    let default_conf = PathBuf::from(DEFAULT_CNI_CONF_DIR);
    let conf_dir = match input.conf_dir {
        Some(p) => p,
        None if input.check_local_host => default_conf.as_path(),
        None => return unverified_no_conf_dir(input),
    };
    let (search_dirs, bin_dirs_supplied) = resolve_bin_dirs(input);
    let default_config = !input.no_default_cni;
    let dummy_data = Path::new("<data-dir>");
    let plan_data = input.data_dir.unwrap_or(dummy_data);
    let plan = default_cni::plan_dirs(default_config, conf_dir, &search_dirs, plan_data);
    let found = default_cni::scan_conf_dir(conf_dir);
    let selected = discover_default_network(conf_dir);
    let strict_err = discover_default_network_strict(conf_dir).err();
    let decision = default_cni::conf_dir_decision(default_config, conf_dir, &plan);

    let cfg_check = eval_config(
        conf_dir,
        default_config,
        &plan,
        &found,
        &selected,
        strict_err.as_ref(),
        decision.as_ref(),
    );
    let plugin_check = eval_plugins(
        &plan,
        selected.as_ref().ok(),
        &search_dirs,
        bin_dirs_supplied,
    );
    vec![cfg_check, plugin_check]
}

fn resolve_bin_dirs(input: &CniInput<'_>) -> (Vec<PathBuf>, bool) {
    if !input.bin_dirs.is_empty() {
        let mut dirs = input.bin_dirs.to_vec();
        if dirs == [PathBuf::from(DEFAULT_CNI_BIN_DIR)] {
            dirs.extend(DISTRO_BIN_DIRS.iter().map(PathBuf::from));
        }
        return (dirs, true);
    }
    if input.check_local_host {
        let mut dirs = vec![PathBuf::from(DEFAULT_CNI_BIN_DIR)];
        dirs.extend(DISTRO_BIN_DIRS.iter().map(PathBuf::from));
        return (dirs, true);
    }
    (Vec::new(), false)
}

fn unverified_no_conf_dir(input: &CniInput<'_>) -> Vec<Check> {
    let cfg = Check::unverified(
        "cni.config",
        "cni",
        "CNI config directory not supplied; host network configs were not inspected",
        "pass --cni-conf-dir DIR (e.g. /etc/cni/net.d on the target node) or --check-local-host",
        json!({
            "checked": false,
            "no_default_cni": input.no_default_cni,
            "default_cni_file": FILE_NAME,
        }),
    );
    let (search_dirs, supplied) = resolve_bin_dirs(input);
    let plugins = if supplied {
        let req: Vec<String> = REQUIRED_PLUGINS.iter().map(|s| (*s).to_owned()).collect();
        let probe = inspect_plugins(&req, &search_dirs);
        Check::new(
            Status::Unverified,
            "cni.plugins",
            "cni",
            "CNI config directory was not supplied; only default CNI plugins were inspected",
            "pass --cni-conf-dir DIR so the exact selected conflist plugins can be verified",
            probe.to_json(&search_dirs, "default_only"),
        )
    } else {
        Check::unverified(
            "cni.plugins",
            "cni",
            "CNI plugin directories not supplied; plugin binaries were not inspected",
            "pass --cni-bin-dir DIR (repeatable) and --cni-conf-dir DIR, or --check-local-host",
            json!({
                "checked": false,
                "default_required_plugins": REQUIRED_PLUGINS,
                "packages": PLUGIN_PACKAGES,
            }),
        )
    };
    vec![cfg, plugins]
}

fn eval_config(
    conf_dir: &Path,
    default_config: bool,
    plan: &Plan,
    found: &[FoundConfig],
    selected: &Result<NetworkConfigList, rk_cni::CniError>,
    strict_err: Option<&rk_cni::CniError>,
    decision: Option<&(&'static str, String)>,
) -> Check {
    let dir_exists = conf_dir.exists();
    let dir_str = conf_dir.display().to_string();
    let ignored: Vec<&str> = found
        .iter()
        .filter(|c| c.role != ConfigRole::PodNetwork)
        .map(|c| c.file.as_str())
        .collect();
    let pod_configs: Vec<&str> = found
        .iter()
        .filter(|c| c.role == ConfigRole::PodNetwork)
        .map(|c| c.file.as_str())
        .collect();
    let plan_name = match plan {
        Plan::Keep => "keep",
        Plan::Write(_) => "write_default",
        Plan::MissingPlugins(_) => "missing_default_plugins",
    };
    let decision_event = decision.map_or("", |(e, _)| *e);
    let decision_detail = decision.map_or_else(String::new, |(_, d)| redact_text(d).into_owned());

    if !dir_exists && !default_config {
        return Check::block(
            "cni.config",
            "cni",
            format!("CNI config directory {dir_str} does not exist and --no-default-cni is set"),
            "create the CNI config directory with a valid conflist, pass --cni-conf-dir, or drop --no-default-cni",
            json!({
                "conf_dir": dir_str,
                "exists": false,
                "plan": plan_name,
                "default_config": default_config,
            }),
        );
    }

    match plan {
        Plan::Write(_) | Plan::MissingPlugins(_) => {
            let msg = if ignored.is_empty() {
                format!(
                    "no pod-network config in {dir_str}; RustKube will write default {FILE_NAME} under <data-dir>/cni/net.d"
                )
            } else {
                format!(
                    "no pod-network config in {dir_str} (ignored non-pod configs: {}); RustKube will write default {FILE_NAME} under <data-dir>/cni/net.d",
                    ignored.join(", ")
                )
            };
            Check::new(
                Status::Pass,
                "cni.config",
                "cni",
                msg,
                "",
                json!({
                    "conf_dir": dir_str,
                    "exists": dir_exists,
                    "plan": plan_name,
                    "default_config": default_config,
                    "ignored_files": ignored,
                    "decision_event": decision_event,
                    "decision_detail": decision_detail,
                }),
            )
        }
        Plan::Keep => eval_kept_config(
            conf_dir,
            default_config,
            found,
            &pod_configs,
            &ignored,
            selected,
            strict_err,
            (decision_event, &decision_detail),
        ),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn eval_kept_config(
    conf_dir: &Path,
    default_config: bool,
    found: &[FoundConfig],
    pod_configs: &[&str],
    ignored: &[&str],
    selected: &Result<NetworkConfigList, rk_cni::CniError>,
    strict_err: Option<&rk_cni::CniError>,
    decision: (&str, &str),
) -> Check {
    let dir_str = conf_dir.display().to_string();
    let list = match selected {
        Ok(l) => l,
        Err(e) => {
            let err_text = redact_text(&e.to_string()).into_owned();
            let msg = if found.is_empty() {
                format!("no usable CNI network config in {dir_str} and --no-default-cni is set")
            } else {
                format!(
                    "CNI directory {dir_str} holds config file(s) but none is usable by the kubelet: {err_text}"
                )
            };
            let fix = if default_config {
                format!(
                    "fix the config (supported cniVersion: {}), or move leftover K3s files out of {dir_str} to use RustKube's default {FILE_NAME}",
                    CniVersion::SUPPORTED_TEXT
                )
            } else {
                format!(
                    "install a valid CNI config (cniVersion {}) in {dir_str} or drop --no-default-cni",
                    CniVersion::SUPPORTED_TEXT
                )
            };
            return Check::block(
                "cni.config",
                "cni",
                msg,
                fix,
                json!({
                    "conf_dir": dir_str,
                    "plan": "keep",
                    "default_config": default_config,
                    "pod_network_files": pod_configs,
                    "ignored_files": ignored,
                    "error": err_text,
                    "decision_event": decision.0,
                    "decision_detail": decision.1,
                }),
            );
        }
    };

    let file = list
        .source_path
        .as_deref()
        .and_then(Path::file_name)
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default();
    let role = found
        .iter()
        .find(|c| c.file == file)
        .map_or(ConfigRole::PodNetwork, |c| c.role);
    let shadowed: Vec<&str> = found
        .iter()
        .filter(|c| {
            c.role == ConfigRole::PodNetwork
                && !c.file.starts_with('.')
                && c.file.as_bytes() > file.as_bytes()
                && NetworkConfigList::from_file(&conf_dir.join(&c.file)).is_ok()
        })
        .map(|c| c.file.as_str())
        .collect();
    let uses_flannel = list.plugins.iter().any(|p| p.plugin_type == "flannel")
        || file.to_ascii_lowercase().contains("flannel");
    let details = json!({
        "conf_dir": dir_str,
        "plan": "keep",
        "default_config": default_config,
        "selected_file": file,
        "selected_network": list.name,
        "selected_cni_version": list.cni_version,
        "selected_role": role_name(role),
        "selected_plugins": list.plugins.iter().map(|p| &p.plugin_type).collect::<Vec<_>>(),
        "shadowed_files": shadowed,
        "ignored_files": ignored,
        "k3s_flannel_detected": uses_flannel,
        "strict_first_file_error": strict_err.map(|e| redact_text(&e.to_string()).into_owned()),
        "decision_event": decision.0,
        "decision_detail": decision.1,
    });

    if role != ConfigRole::PodNetwork {
        return Check::block(
            "cni.config",
            "cni",
            format!(
                "selected CNI file `{file}` in {dir_str} is {} rather than a Kubernetes pod network, and shadows later configs because the kubelet picks the first usable file by name",
                role_name(role)
            ),
            format!(
                "move `{file}` out of {dir_str} or rename it to sort after the intended pod-network conflist"
            ),
            details,
        );
    }

    let mut warnings = Vec::new();
    let mut fixes = Vec::new();
    if let Some(err) = strict_err {
        warnings.push(format!(
            "an earlier-sorting config file in {dir_str} failed to parse ({}); the kubelet skipped it to select `{file}`",
            redact_text(&err.to_string())
        ));
        fixes.push(format!(
            "fix or remove the corrupt config file in {dir_str}"
        ));
    }
    if !shadowed.is_empty() {
        warnings.push(format!(
            "conflicting/shadowed pod-network config(s) ignored behind `{file}`: {}",
            shadowed.join(", ")
        ));
        fixes.push(format!(
            "remove unused CNI config files from {dir_str} so only the intended pod network remains"
        ));
    }
    if uses_flannel {
        warnings.push(format!(
            "selected config `{file}` references flannel (typically managed by K3s, which stops on cutover)"
        ));
        fixes.push(format!(
            "move `{file}` aside before starting RustKube to use the default {FILE_NAME}, or keep a standalone flannel daemon running and pass --cni-conf-dir {dir_str}"
        ));
    } else if default_config {
        warnings.push(format!(
            "existing pod-network config `{file}` will be kept; RustKube will NOT write its default {FILE_NAME}"
        ));
        fixes.push(format!(
            "confirm `{file}` is intended for RustKube (or pass --cni-conf-dir {dir_str} explicitly), or move it aside to use {FILE_NAME}"
        ));
    }

    if warnings.is_empty() {
        Check::new(
            Status::Pass,
            "cni.config",
            "cni",
            format!(
                "selected explicit CNI config `{file}` (network `{}`, cniVersion {}) in {dir_str}",
                list.name, list.cni_version
            ),
            "",
            details,
        )
    } else {
        Check::new(
            Status::Warn,
            "cni.config",
            "cni",
            warnings.join("; "),
            fixes.join("; "),
            details,
        )
    }
}

fn role_name(r: ConfigRole) -> &'static str {
    match r {
        ConfigRole::PodNetwork => "pod_network",
        ConfigRole::ContainerEngine => "container_engine",
        ConfigRole::LoopbackOnly => "loopback_only",
    }
}

fn eval_plugins(
    plan: &Plan,
    selected: Option<&NetworkConfigList>,
    search_dirs: &[PathBuf],
    bin_dirs_supplied: bool,
) -> Check {
    let (source_label, required) = match plan {
        Plan::Write(_) | Plan::MissingPlugins(_) => (
            "default_cni",
            REQUIRED_PLUGINS.iter().map(|s| (*s).to_owned()).collect(),
        ),
        Plan::Keep => {
            let Some(list) = selected else {
                return Check::unverified(
                    "cni.plugins",
                    "cni",
                    "cannot determine required CNI plugins because no usable CNI config was selected",
                    "resolve the cni.config blocker first, then re-run preflight",
                    json!({ "checked": false, "packages": PLUGIN_PACKAGES }),
                );
            };
            ("selected_config", required_plugins_for(list))
        }
    };

    if !bin_dirs_supplied {
        return Check::unverified(
            "cni.plugins",
            "cni",
            format!(
                "CNI plugin directories not supplied; could not verify required plugin(s): {}",
                required.join(", ")
            ),
            "pass --cni-bin-dir DIR (repeatable) or --check-local-host",
            json!({
                "checked": false,
                "source": source_label,
                "required": required,
                "packages": PLUGIN_PACKAGES,
            }),
        );
    }

    let probe = inspect_plugins(&required, search_dirs);
    let details = probe.to_json(search_dirs, source_label);
    if !probe.invalid.is_empty() {
        return Check::block(
            "cni.plugins",
            "cni",
            format!(
                "invalid CNI plugin name(s) in config: {}",
                probe.invalid.join(", ")
            ),
            "replace invalid plugin type names (must be a single filename without path separators)",
            details,
        );
    }
    if !probe.missing.is_empty() || !probe.non_executable.is_empty() {
        let mut parts = Vec::new();
        if !probe.missing.is_empty() {
            parts.push(format!("missing: {}", probe.missing.join(", ")));
        }
        if !probe.non_executable.is_empty() {
            parts.push(format!(
                "not executable: {}",
                probe.non_executable.join(", ")
            ));
        }
        return Check::block(
            "cni.plugins",
            "cni",
            format!("required CNI plugin(s) unavailable ({})", parts.join("; ")),
            format!(
                "install the missing CNI plugins ({PLUGIN_PACKAGES}), ensure they are executable, or pass --cni-bin-dir"
            ),
            details,
        );
    }

    Check::new(
        Status::Pass,
        "cni.plugins",
        "cni",
        format!(
            "all {} required CNI plugin(s) present and executable ({})",
            probe.required.len(),
            probe.required.join(", ")
        ),
        "",
        details,
    )
}

fn required_plugins_for(list: &NetworkConfigList) -> Vec<String> {
    let mut set = BTreeSet::new();
    for p in &list.plugins {
        set.insert(p.plugin_type.clone());
        if let Some(ipam_type) = p
            .raw
            .get("ipam")
            .and_then(|v| v.get("type"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            set.insert(ipam_type.to_owned());
        }
        if p.plugin_type == "flannel" {
            let delegate_type = p
                .raw
                .get("delegate")
                .and_then(|v| v.get("type"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("bridge");
            set.insert(delegate_type.to_owned());
        }
    }
    set.into_iter().collect()
}

struct PluginProbe {
    required: Vec<String>,
    found: BTreeMap<String, String>,
    missing: Vec<String>,
    non_executable: Vec<String>,
    invalid: Vec<String>,
}

impl PluginProbe {
    fn to_json(&self, search_dirs: &[PathBuf], source: &str) -> Value {
        json!({
            "checked": true,
            "source": source,
            "search_dirs": search_dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>(),
            "required": self.required,
            "found": self.found,
            "missing": self.missing,
            "non_executable": self.non_executable,
            "invalid": self.invalid,
            "packages": PLUGIN_PACKAGES,
        })
    }
}

fn inspect_plugins(required: &[String], search_dirs: &[PathBuf]) -> PluginProbe {
    let mut found = BTreeMap::new();
    let mut missing = Vec::new();
    let mut non_executable = Vec::new();
    let mut invalid = Vec::new();

    let mut sorted = required.to_vec();
    sorted.sort();
    sorted.dedup();

    for name in &sorted {
        if !is_safe_plugin_name(name) {
            invalid.push(name.clone());
            continue;
        }
        let mut hit_exec = None;
        let mut hit_non_exec = None;
        for dir in search_dirs {
            let cand = dir.join(name);
            let Ok(meta) = std::fs::metadata(&cand) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            if is_executable(&meta) {
                hit_exec = Some(cand.display().to_string());
                break;
            }
            if hit_non_exec.is_none() {
                hit_non_exec = Some(cand.display().to_string());
            }
        }
        if let Some(p) = hit_exec {
            found.insert(name.clone(), p);
        } else if let Some(p) = hit_non_exec {
            non_executable.push(format!("{name} ({p})"));
        } else {
            missing.push(name.clone());
        }
    }

    PluginProbe {
        required: sorted,
        found,
        missing,
        non_executable,
        invalid,
    }
}

fn is_safe_plugin_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
        && name.chars().all(|c| !c.is_control())
}

#[cfg(unix)]
fn is_executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &std::fs::Metadata) -> bool {
    true
}
