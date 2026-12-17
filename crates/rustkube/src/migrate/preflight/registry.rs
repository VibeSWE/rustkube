//! Node-local image registry dependency inspection, `registries.yaml`
//! metadata parsing (no credentials emitted), and explicit opt-in loopback
//! read-only HTTP `/v2/` probing.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant};

use rustkube_oci::{ImageReference, RegistryConfig};
use rustkube_server_single::redact::{redact_text, redact_value};
use serde_json::{Value, json};

use super::{Check, Status};

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_REGISTRIES_YAML_BYTES: u64 = 1024 * 1024;
const MAX_PROBE_RESPONSE_BYTES: usize = 4096;

/// One image reference extracted from a snapshot workload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ImageUsage {
    pub(super) workload: String,
    pub(super) image: String,
}

/// Inputs for registry preflight checks.
pub(super) struct RegistryInput<'a> {
    pub(super) images: Option<&'a [ImageUsage]>,
    pub(super) node_name: Option<&'a str>,
    pub(super) registries_config: Option<&'a Path>,
    pub(super) insecure_registries: &'a [String],
    pub(super) probe_targets: &'a [String],
}

/// Validates and normalizes an explicit `--probe-registry` argument.
///
/// Only loopback HTTP (`http://` or bare `host:port`) is permitted so preflight
/// can never be steered into probing remote/metadata endpoints.
///
/// # Errors
/// A redacted usage error message.
pub(super) fn validate_probe_target(raw: &str) -> Result<String, String> {
    let safe = redact_value(raw);
    if raw.is_empty() {
        return Err("--probe-registry must not be empty".to_owned());
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!(
            "--probe-registry `{safe}` contains whitespace or control characters"
        ));
    }
    if raw.contains('@') || raw.contains('?') || raw.contains('#') {
        return Err(format!(
            "--probe-registry `{safe}` must not contain credentials, query or fragment"
        ));
    }
    let rest = if let Some(after) = raw.strip_prefix("http://") {
        after
    } else if raw.contains("://") {
        return Err(format!(
            "--probe-registry `{safe}`: only loopback HTTP (`http://` or bare `host:port`) is \
             supported; verify HTTPS registries externally with your CA"
        ));
    } else {
        raw
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains('/') {
        return Err(format!(
            "--probe-registry `{safe}` must be a bare loopback `host:port` (no path)"
        ));
    }
    RegistryConfig::for_loopback_http(&[authority.to_owned()]).map_err(|_err| {
        format!(
            "--probe-registry `{safe}` must be a loopback `host:port` \
             (localhost, 127.0.0.0/8, or [::1]); non-loopback hosts are never probed"
        )
    })?;
    Ok(authority.to_ascii_lowercase())
}

/// Evaluates `registry.dependencies` and `registry.availability`.
pub(super) fn evaluate(input: &RegistryInput<'_>) -> Vec<Check> {
    let (reg_cfg, reg_cfg_err) = match input.registries_config {
        Some(p) => match parse_registries_yaml(p) {
            Ok(summary) => (Some(summary), None),
            Err(e) => (None, Some(e)),
        },
        None => (None, None),
    };

    let mut mirror_hosts = BTreeSet::new();
    if let Some(cfg) = &reg_cfg {
        for k in cfg.mirrors.keys() {
            mirror_hosts.insert(k.to_ascii_lowercase());
        }
    }

    let insecure_set: BTreeSet<String> = input
        .insecure_registries
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let mut probe_results = BTreeMap::new();
    for target in input.probe_targets {
        let norm = target.to_ascii_lowercase();
        probe_results
            .entry(norm.clone())
            .or_insert_with(|| probe_loopback_http(&norm));
    }

    let Some(images) = input.images else {
        let dep = unverified_dependencies(input.registries_config, reg_cfg.as_ref(), reg_cfg_err);
        let avail = eval_availability(&BTreeMap::new(), &probe_results, false);
        return vec![dep, avail];
    };

    let mut local_deps: BTreeMap<String, LocalDep> = BTreeMap::new();
    let mut external_regs: BTreeSet<String> = BTreeSet::new();
    let mut unparseable: Vec<Value> = Vec::new();

    for usage in images {
        match ImageReference::parse(&usage.image) {
            Ok(parsed) => {
                let reg = parsed.registry().to_ascii_lowercase();
                if let Some(cat) = classify_registry(&reg, input.node_name, &mirror_hosts) {
                    let entry = local_deps.entry(reg).or_insert_with(|| LocalDep {
                        category: cat,
                        workloads: BTreeSet::new(),
                        image_count: 0,
                    });
                    entry.workloads.insert(usage.workload.clone());
                    entry.image_count += 1;
                } else {
                    external_regs.insert(reg);
                }
            }
            Err(_) => {
                unparseable.push(json!({
                    "workload": usage.workload,
                    "image": redact_value(&usage.image),
                }));
            }
        }
    }

    let dep_check = build_dependencies_check(
        &local_deps,
        &external_regs,
        &unparseable,
        &insecure_set,
        &probe_results,
        input.registries_config,
        reg_cfg.as_ref(),
        reg_cfg_err,
    );
    let avail_check = eval_availability(&local_deps, &probe_results, true);
    vec![dep_check, avail_check]
}

struct LocalDep {
    category: &'static str,
    workloads: BTreeSet<String>,
    image_count: u64,
}

fn unverified_dependencies(
    cfg_path: Option<&Path>,
    reg_cfg: Option<&RegistriesFileSummary>,
    reg_cfg_err: Option<String>,
) -> Check {
    if let Some(err) = reg_cfg_err {
        return Check::block(
            "registry.dependencies",
            "registry",
            format!("failed to read registries config: {err}"),
            "fix or supply a readable --registries-config path",
            json!({
                "snapshot_loaded": false,
                "registries_config": cfg_path.map(|p| p.display().to_string()),
            }),
        );
    }
    Check::unverified(
        "registry.dependencies",
        "registry",
        "source snapshot not loaded; workload image registry dependencies were not inspected",
        "pass a source snapshot <SOURCE> (and optionally --registries-config PATH)",
        json!({
            "snapshot_loaded": false,
            "registries_config": cfg_path.map(|p| p.display().to_string()),
            "registries_config_summary": reg_cfg.map(RegistriesFileSummary::to_json),
        }),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_dependencies_check(
    local_deps: &BTreeMap<String, LocalDep>,
    external_regs: &BTreeSet<String>,
    unparseable: &[Value],
    insecure_set: &BTreeSet<String>,
    probe_results: &BTreeMap<String, ProbeResult>,
    cfg_path: Option<&Path>,
    reg_cfg: Option<&RegistriesFileSummary>,
    reg_cfg_err: Option<String>,
) -> Check {
    if let Some(err) = reg_cfg_err {
        return Check::block(
            "registry.dependencies",
            "registry",
            format!("failed to read registries config: {err}"),
            "fix or supply a readable --registries-config path",
            json!({
                "registries_config": cfg_path.map(|p| p.display().to_string()),
            }),
        );
    }

    let items: Vec<Value> = local_deps
        .iter()
        .map(|(reg, dep)| {
            let probe_state = probe_results.get(reg).map_or("not_probed", |r| {
                if r.reachable {
                    "reachable"
                } else {
                    "unreachable"
                }
            });
            json!({
                "registry": redact_value(reg),
                "category": dep.category,
                "image_count": dep.image_count,
                "workloads": dep.workloads,
                "covered_by_insecure_registry": insecure_set.contains(reg),
                "probe_status": probe_state,
            })
        })
        .collect();

    let has_mirrors = reg_cfg.is_some_and(|c| !c.mirrors.is_empty() || !c.configs.is_empty());
    let details = json!({
        "node_local_registries": items,
        "external_registry_count": external_regs.len(),
        "external_registries": external_regs,
        "unparseable_images": unparseable,
        "registries_config_path": cfg_path.map(|p| p.display().to_string()),
        "registries_config_inspected": reg_cfg.is_some(),
        "registries_config": reg_cfg.map(RegistriesFileSummary::to_json),
        "auto_probed": false,
    });

    let mut warnings = Vec::new();
    let mut fixes = Vec::new();
    if !local_deps.is_empty() {
        let names: Vec<&str> = local_deps.keys().map(String::as_str).collect();
        warnings.push(format!(
            "{} node-local/private/mirrored registry dependency(ies) referenced by workloads: {}",
            local_deps.len(),
            names.join(", ")
        ));
        fixes.push(
            "ensure each registry remains reachable after K3s stops; pass --insecure-registry \
             <HOST:PORT> for loopback HTTP registries on RustKube, and use explicit \
             --probe-registry <HOST:PORT> to check loopback reachability"
                .to_owned(),
        );
    }
    if has_mirrors {
        warnings.push(
            "K3s registries.yaml defines mirrors/configs; RustKube does not read K3s \
             registries.yaml directly"
                .to_owned(),
        );
        fixes.push(
            "translate mirrors/TLS/auth into RustKube's --insecure-registry, host OS CA bundle, \
             and imagePullSecrets (credentials were not printed)"
                .to_owned(),
        );
    }
    if !unparseable.is_empty() {
        warnings.push(format!(
            "{} workload image reference(s) failed OCI reference parsing",
            unparseable.len()
        ));
        fixes.push("fix invalid image references before cutover".to_owned());
    }

    if warnings.is_empty() {
        let msg = if reg_cfg.is_none() {
            format!(
                "no node-local registry references found ({} external registry(ies)); K3s \
                 registries.yaml was not supplied",
                external_regs.len()
            )
        } else {
            format!(
                "no node-local registry references or registries.yaml mirrors/configs found \
                 ({} external registry(ies))",
                external_regs.len()
            )
        };
        Check::new(
            Status::Pass,
            "registry.dependencies",
            "registry",
            msg,
            "",
            details,
        )
    } else {
        Check::new(
            Status::Warn,
            "registry.dependencies",
            "registry",
            warnings.join("; "),
            fixes.join("; "),
            details,
        )
    }
}

fn eval_availability(
    local_deps: &BTreeMap<String, LocalDep>,
    probe_results: &BTreeMap<String, ProbeResult>,
    snapshot_loaded: bool,
) -> Check {
    let probes_json: Vec<Value> = probe_results
        .iter()
        .map(|(target, r)| {
            json!({
                "target": target,
                "reachable": r.reachable,
                "http_status": r.http_status,
                "auth_required": r.auth_required,
                "error": r.error,
            })
        })
        .collect();
    let failed: Vec<&str> = probe_results
        .iter()
        .filter(|(_, r)| !r.reachable)
        .map(|(t, _)| t.as_str())
        .collect();
    let unprobed_local: Vec<&str> = local_deps
        .keys()
        .filter(|r| !probe_results.contains_key(r.as_str()))
        .map(String::as_str)
        .collect();
    let details = json!({
        "explicit_probes": probes_json,
        "unprobed_node_local_registries": unprobed_local,
        "auto_probed": false,
    });

    if !failed.is_empty() {
        return Check::block(
            "registry.availability",
            "registry",
            format!(
                "explicit read-only loopback registry probe failed for: {}",
                failed.join(", ")
            ),
            "start or fix the node-local registry and re-run with --probe-registry",
            details,
        );
    }
    if !unprobed_local.is_empty() {
        return Check::unverified(
            "registry.availability",
            "registry",
            format!(
                "{} referenced node-local/private registry(ies) were not probed automatically: {}",
                unprobed_local.len(),
                unprobed_local.join(", ")
            ),
            "preflight never probes untrusted hosts from snapshots; pass explicit \
             --probe-registry <loopback-host:port> for read-only loopback GET /v2/ checks, \
             and verify non-loopback registries externally",
            details,
        );
    }
    if !probe_results.is_empty() {
        return Check::new(
            Status::Pass,
            "registry.availability",
            "registry",
            format!(
                "all {} explicitly probed loopback registry(ies) responded to GET /v2/",
                probe_results.len()
            ),
            "",
            details,
        );
    }
    if !snapshot_loaded {
        return Check::unverified(
            "registry.availability",
            "registry",
            "no source snapshot loaded and no --probe-registry targets supplied",
            "pass <SOURCE> to discover registry dependencies and optional --probe-registry <HOST:PORT>",
            details,
        );
    }
    Check::new(
        Status::Pass,
        "registry.availability",
        "registry",
        "no node-local registries referenced and no explicit probes requested",
        "",
        details,
    )
}

#[derive(Clone, Debug)]
struct ProbeResult {
    reachable: bool,
    http_status: Option<u16>,
    auth_required: bool,
    error: Option<String>,
}

fn probe_loopback_http(authority: &str) -> ProbeResult {
    let addrs: Vec<SocketAddr> = match authority.to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(e) => {
            return ProbeResult {
                reachable: false,
                http_status: None,
                auth_required: false,
                error: Some(format!("resolve failed: {}", redact_text(&e.to_string()))),
            };
        }
    };
    probe_loopback_addrs(authority, &addrs, PROBE_TIMEOUT)
}

fn probe_loopback_addrs(authority: &str, addrs: &[SocketAddr], timeout: Duration) -> ProbeResult {
    let mut loopback_addrs: Vec<SocketAddr> = Vec::new();
    for &addr in addrs {
        if addr.ip().is_loopback() && !loopback_addrs.contains(&addr) {
            loopback_addrs.push(addr);
        }
    }
    if loopback_addrs.is_empty() {
        return ProbeResult {
            reachable: false,
            http_status: None,
            auth_required: false,
            error: Some("resolved address is not loopback; probe refused".to_owned()),
        };
    }
    let deadline = Instant::now() + timeout;
    let mut last_err: Option<String> = None;
    let mut stream = None;
    for addr in loopback_addrs {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            last_err.get_or_insert_with(|| "connect failed: timed out".to_owned());
            break;
        }
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => {
                last_err = Some(format!(
                    "connect failed ({addr}): {}",
                    redact_text(&e.to_string())
                ));
            }
        }
    }
    let Some(mut stream) = stream else {
        return ProbeResult {
            reachable: false,
            http_status: None,
            auth_required: false,
            error: last_err.or_else(|| Some("connect failed: timed out".to_owned())),
        };
    };
    let io_remaining = deadline.saturating_duration_since(Instant::now());
    if io_remaining.is_zero() {
        return ProbeResult {
            reachable: false,
            http_status: None,
            auth_required: false,
            error: Some("connect failed: timed out".to_owned()),
        };
    }
    drop(stream.set_read_timeout(Some(io_remaining)));
    drop(stream.set_write_timeout(Some(io_remaining)));
    let req = format!(
        "GET /v2/ HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nUser-Agent: rustkube-preflight\r\n\r\n"
    );
    if let Err(e) = stream.write_all(req.as_bytes()) {
        return ProbeResult {
            reachable: false,
            http_status: None,
            auth_required: false,
            error: Some(format!("write failed: {}", redact_text(&e.to_string()))),
        };
    }
    let mut buf = [0u8; MAX_PROBE_RESPONSE_BYTES];
    let n = match stream.read(&mut buf) {
        Ok(n) => n,
        Err(e) => {
            return ProbeResult {
                reachable: false,
                http_status: None,
                auth_required: false,
                error: Some(format!("read failed: {}", redact_text(&e.to_string()))),
            };
        }
    };
    let line = buf
        .get(..n)
        .unwrap_or_default()
        .split(|&b| b == b'\n')
        .next()
        .unwrap_or_default();
    let status = parse_http_status(line);
    match status {
        Some(200) => ProbeResult {
            reachable: true,
            http_status: Some(200),
            auth_required: false,
            error: None,
        },
        Some(401) => ProbeResult {
            reachable: true,
            http_status: Some(401),
            auth_required: true,
            error: None,
        },
        Some(code) => ProbeResult {
            reachable: false,
            http_status: Some(code),
            auth_required: false,
            error: Some(format!("unexpected HTTP status {code} from GET /v2/")),
        },
        None => ProbeResult {
            reachable: false,
            http_status: None,
            auth_required: false,
            error: Some("invalid or empty HTTP status line from GET /v2/".to_owned()),
        },
    }
}

fn parse_http_status(line: &[u8]) -> Option<u16> {
    let text = core::str::from_utf8(line).ok()?.trim_end_matches('\r');
    let mut parts = text.split_ascii_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/1.") {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 {
        return None;
    }
    code.parse::<u16>().ok()
}

fn classify_registry(
    registry: &str,
    node_name: Option<&str>,
    mirror_hosts: &BTreeSet<String>,
) -> Option<&'static str> {
    let host = strip_port(registry);
    if host.eq_ignore_ascii_case("localhost") || host == "0.0.0.0" {
        return Some("loopback");
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_loopback() {
            return Some("loopback");
        }
        if is_private_ip(ip) {
            return Some("private_ip");
        }
    }
    if node_name.is_some_and(|n| !n.is_empty() && host.eq_ignore_ascii_case(n)) {
        return Some("node_local");
    }
    if host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".svc")
        || host.ends_with(".cluster.local")
        || (!host.contains('.') && !host.contains(':'))
    {
        return Some("cluster_local");
    }
    if mirror_hosts.contains(registry) || mirror_hosts.contains(host) {
        return Some("mirror");
    }
    None
}

fn strip_port(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split_once(']').map_or(authority, |(h, _)| h);
    }
    authority.rsplit_once(':').map_or(authority, |(h, _)| h)
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local() || v6.is_unspecified(),
    }
}

#[derive(Default)]
struct RegistriesFileSummary {
    mirrors: BTreeMap<String, Vec<String>>,
    configs: BTreeMap<String, ConfigEntrySummary>,
}

#[derive(Default)]
struct ConfigEntrySummary {
    has_auth: bool,
    has_tls: bool,
}

impl RegistriesFileSummary {
    fn to_json(&self) -> Value {
        let cfgs: BTreeMap<&str, Value> = self
            .configs
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str(),
                    json!({ "has_auth": v.has_auth, "has_tls": v.has_tls }),
                )
            })
            .collect();
        json!({
            "mirrors": self.mirrors,
            "configs": cfgs,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Mirrors,
    Configs,
}

/// Parses the non-secret structure of a K3s `registries.yaml` file.
///
/// Credential values (`username`, `password`, `identitytoken`, TLS paths, URL
/// userinfo and query strings) are never stored or echoed.
fn parse_registries_yaml(path: &Path) -> Result<RegistriesFileSummary, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", redact_text(&path.display().to_string())))?;
    if !meta.is_file() {
        return Err(format!(
            "{} is not a regular file",
            redact_text(&path.display().to_string())
        ));
    }
    if meta.len() > MAX_REGISTRIES_YAML_BYTES {
        return Err(format!(
            "{} exceeds {} byte limit",
            redact_text(&path.display().to_string()),
            MAX_REGISTRIES_YAML_BYTES
        ));
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("{}: {e}", redact_text(&path.display().to_string())))?;

    let mut out = RegistriesFileSummary::default();
    let mut section = Section::None;
    let mut current_host: Option<String> = None;
    let mut in_endpoints = false;
    let mut host_indent: Option<usize> = None;

    for raw_line in raw.lines() {
        let line = strip_yaml_comment(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 0 {
            in_endpoints = false;
            current_host = None;
            host_indent = None;
            section = match trimmed.trim_end_matches(':') {
                "mirrors" if trimmed.ends_with(':') => Section::Mirrors,
                "configs" if trimmed.ends_with(':') => Section::Configs,
                _ => Section::None,
            };
            continue;
        }
        if section == Section::None {
            continue;
        }
        let is_host_level = match host_indent {
            Some(hi) => indent == hi && !trimmed.starts_with('-'),
            None => !trimmed.starts_with('-'),
        };
        if is_host_level {
            if let Some((raw_key, _)) = split_yaml_mapping(trimmed) {
                let key = unquote_yaml(raw_key.trim());
                if !key.is_empty() {
                    host_indent = Some(indent);
                    let scrubbed = redact_value(key).into_owned();
                    current_host = Some(scrubbed.clone());
                    in_endpoints = false;
                    match section {
                        Section::Mirrors => {
                            out.mirrors.entry(scrubbed).or_default();
                        }
                        Section::Configs => {
                            out.configs.entry(scrubbed).or_default();
                        }
                        Section::None => {}
                    }
                }
                continue;
            }
        }
        let Some(host) = current_host.as_deref() else {
            continue;
        };
        match section {
            Section::Mirrors => {
                if let Some(after) = trimmed.strip_prefix("endpoint:") {
                    let rest = after.trim();
                    if let Some(inner) = rest.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                        for item in inner.split(',') {
                            push_endpoint(&mut out.mirrors, host, item.trim());
                        }
                        in_endpoints = false;
                    } else {
                        in_endpoints = true;
                    }
                } else if in_endpoints && trimmed.starts_with('-') {
                    let item = trimmed.trim_start_matches('-').trim();
                    push_endpoint(&mut out.mirrors, host, item);
                } else if trimmed.contains(':') {
                    in_endpoints = false;
                }
            }
            Section::Configs => {
                let key = trimmed.split_once(':').map_or("", |(k, _)| k).trim();
                let entry = out.configs.entry(host.to_owned()).or_default();
                if matches!(key, "auth" | "username" | "password" | "identitytoken") {
                    entry.has_auth = true;
                } else if matches!(
                    key,
                    "tls" | "cert_file" | "key_file" | "ca_file" | "insecure_skip_verify"
                ) {
                    entry.has_tls = true;
                }
            }
            Section::None => {}
        }
    }
    for list in out.mirrors.values_mut() {
        list.sort();
        list.dedup();
    }
    Ok(out)
}

fn push_endpoint(mirrors: &mut BTreeMap<String, Vec<String>>, host: &str, raw: &str) {
    let item = unquote_yaml(raw);
    if item.is_empty() {
        return;
    }
    // Strip fragment and redact userinfo + query.
    let no_frag = item.split_once('#').map_or(item, |(before, _)| before);
    let scrubbed = redact_value(no_frag).into_owned();
    mirrors.entry(host.to_owned()).or_default().push(scrubbed);
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (i, c) in line.char_indices() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => {
                let prev = i.checked_sub(1).and_then(|p| line.as_bytes().get(p));
                if prev.is_none_or(|&b| b == b' ' || b == b'\t') {
                    return line.get(..i).unwrap_or(line);
                }
            }
            _ => {}
        }
    }
    line
}

fn split_yaml_mapping(s: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    for (i, c) in s.char_indices() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ':' if !in_single && !in_double => {
                let next = s.as_bytes().get(i + 1).copied();
                if next.is_none_or(|b| b == b' ' || b == b'\t') {
                    return Some((s.get(..i)?, s.get(i + 1..)?));
                }
            }
            _ => {}
        }
    }
    None
}

fn unquote_yaml(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')))
        .unwrap_or(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};

    fn spawn_once_http(status_line: &'static str) -> (SocketAddr, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).unwrap_or(0);
            let resp = format!("{status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = sock.write_all(resp.as_bytes());
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        (addr, handle)
    }

    #[test]
    fn probe_loopback_addrs_falls_back_from_refused_ipv6_or_ipv4_to_200_ok() {
        let (ok_addr, handle) = spawn_once_http("HTTP/1.1 200 OK");
        // Prefer an unused [::1] port so the exact ::1-refused -> 127.0.0.1-200 path is exercised
        // when IPv6 loopback is available; fall back to an unused 127.0.0.1 port otherwise.
        let refused_addr = TcpListener::bind((Ipv6Addr::LOCALHOST, 0))
            .or_else(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
            .unwrap()
            .local_addr()
            .unwrap();
        // Also include a non-loopback TEST-NET-1 address to prove it is strictly skipped.
        let non_loopback = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 99), ok_addr.port()));
        let addrs = [non_loopback, refused_addr, ok_addr];

        let res = probe_loopback_addrs(
            &format!("localhost:{}", ok_addr.port()),
            &addrs,
            Duration::from_secs(2),
        );
        assert!(res.reachable, "{res:?}");
        assert_eq!(res.http_status, Some(200));
        assert!(!res.auth_required);
        assert!(res.error.is_none());

        let req = handle.join().unwrap();
        assert!(req.starts_with("GET /v2/ HTTP/1.1\r\n"), "{req:?}");
        assert!(
            !req.to_ascii_lowercase().contains("authorization:"),
            "probe must never send credentials: {req:?}"
        );
    }

    #[test]
    fn probe_loopback_addrs_refuses_only_non_loopback_and_does_not_follow_redirects() {
        let only_remote = [SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 5000))];
        let res = probe_loopback_addrs("localhost:5000", &only_remote, Duration::from_secs(1));
        assert!(!res.reachable);
        assert!(
            res.error.as_deref().unwrap_or("").contains("not loopback"),
            "{res:?}"
        );

        let (redir_addr, handle) = spawn_once_http("HTTP/1.1 302 Found");
        let res = probe_loopback_addrs(
            &format!("127.0.0.1:{}", redir_addr.port()),
            &[redir_addr],
            Duration::from_secs(1),
        );
        let _ = handle.join();
        assert!(!res.reachable);
        assert_eq!(res.http_status, Some(302));
    }

    #[test]
    fn probe_loopback_http_succeeds_against_ipv4_localhost_server() {
        let (ok_addr, handle) = spawn_once_http("HTTP/1.1 200 OK");
        let authority = format!("localhost:{}", ok_addr.port());
        let res = probe_loopback_http(&authority);
        let _ = handle.join();
        assert!(res.reachable, "{authority}: {res:?}");
        assert_eq!(res.http_status, Some(200));
    }
}
