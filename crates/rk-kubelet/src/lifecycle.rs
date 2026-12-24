//! Container lifecycle policy: CrashLoopBackOff / ImagePullBackOff
//! ([`Backoff`], upstream `flowcontrol.Backoff` semantics), `restartPolicy`
//! decisions, `env` / `envFrom` / `$(VAR)` resolution, `command` / `args`
//! over the image `Entrypoint` / `Cmd`, `securityContext` → [`SecurityConfig`],
//! cgroup limits, CRI log paths and termination grace periods.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use tokio::time::Instant;

use crate::config::defaults;
use crate::downward::{PodRuntimeFacts, expand, field_ref_value, resource_field_value};
use crate::error::{ErrorKind, Result, err};
use crate::runtime::{ImageRef, ResourceLimits, SeccompProfile, SecurityConfig};
use crate::volumes::VolumeSources;

#[derive(Clone, Copy, Debug)]
struct Entry {
    delay: Duration,
    last_update: Instant,
}

/// Exponential back-off keyed by `(pod UID, container)`:
/// `initial, 2×, 4×, … ≤ max`; an entry idle for longer than `reset`
/// (a container that ran healthy for 10 min) starts over at `initial`.
#[derive(Debug)]
pub struct Backoff {
    initial: Duration,
    max: Duration,
    reset: Duration,
    entries: Mutex<HashMap<String, Entry>>,
}

impl Backoff {
    /// New back-off.
    #[must_use]
    pub fn new(initial: Duration, max: Duration, reset: Duration) -> Self {
        Self {
            initial,
            max,
            reset,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Remaining back-off if `key` is still backing off from an event at `since`.
    #[must_use]
    pub fn remaining(&self, key: &str, since: Instant, now: Instant) -> Option<Duration> {
        let g = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let e = g.get(key)?;
        // Upstream `hasExpired`: an event long after the last back-off update
        // (the container ran healthy for `reset`) is never in back-off.
        if since.saturating_duration_since(e.last_update) > self.reset {
            return None;
        }
        let elapsed = now.saturating_duration_since(since);
        (elapsed < e.delay).then(|| e.delay - elapsed)
    }

    /// Records an attempt at `now`, returning the delay now in force.
    pub fn next(&self, key: &str, now: Instant) -> Duration {
        let mut g = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let delay = match g.get(key) {
            Some(e) if now.saturating_duration_since(e.last_update) <= self.reset => {
                (e.delay * 2).min(self.max)
            }
            _ => self.initial,
        };
        g.insert(
            key.to_owned(),
            Entry {
                delay,
                last_update: now,
            },
        );
        delay
    }

    /// Current delay of `key`.
    #[must_use]
    pub fn delay(&self, key: &str) -> Option<Duration> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .map(|e| e.delay)
    }

    /// Drops `key`.
    pub fn reset(&self, key: &str) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
    }

    /// Drops every key of `pod_uid`.
    pub fn forget_pod(&self, pod_uid: &str) {
        let prefix = format!("{pod_uid}/");
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|k, _| !k.starts_with(&prefix) && !k.contains(&format!("/{prefix}")));
    }
}

/// Back-off key of a container.
#[must_use]
pub fn backoff_key(pod_uid: &str, container: &str) -> String {
    format!("{pod_uid}/{container}")
}

/// Back-off key of a container (upstream `kuberuntime.GetBackoffKey`):
/// includes `image` so an image update starts with a fresh back-off while
/// keeping the `{pod_uid}/` prefix so [`Backoff::forget_pod`] drops it.
#[must_use]
pub fn container_backoff_key(pod_uid: &str, container: &v1::Container) -> String {
    format!("{pod_uid}/{}/{}", container.name, container.image)
}

/// Pull back-off key of a container.
#[must_use]
pub fn pull_backoff_key(pod_uid: &str, container: &str) -> String {
    format!("pull/{pod_uid}/{container}")
}

/// Container `restartPolicy` decision after an exit with `code` (pod-level policy).
#[must_use]
pub fn should_restart(policy: &str, code: i32) -> bool {
    match policy {
        "Never" => false,
        "OnFailure" => code != 0,
        _ => true,
    }
}

/// Upstream `podutil.FindMatchingContainerRestartRule`: the first rule whose
/// `exitCodes` requirement matches `exit_code` (`In` / `NotIn`).
#[must_use]
pub fn find_matching_container_restart_rule(
    container: &v1::Container,
    exit_code: i32,
) -> Option<&v1::ContainerRestartRule> {
    container.restart_policy_rules.iter().find(|rule| {
        let Some(exit_codes) = rule.exit_codes.as_deref() else {
            return false;
        };
        let matched = exit_codes.values.contains(&exit_code);
        match exit_codes.operator.as_str() {
            "In" => matched,
            "NotIn" => !matched,
            _ => false,
        }
    })
}

/// F340-R3-11: upstream `podutil.ContainerShouldRestart` (v1.37.3, the
/// `ContainerRestartRules` gate on by default): whether container `c`
/// restarts after exiting with `code`. A container-level `restartPolicy`
/// wins over the pod's `pod_policy` (its first matching
/// `restartPolicyRules` entry with action `Restart` or
/// `RestartAllContainers` first); without one the pod's policy decides.
///
/// F340-R4-13: a matching `RestartAllContainers` rule is a restart here,
/// never a final exit; the pod worker performs the in-place whole-pod reset
/// (`RestartingAllContainers`: every other init/app container killed and
/// removed and the pod re-initialized without recreating the sandbox).
#[must_use]
pub fn container_should_restart(
    container: &v1::Container,
    pod: &v1::PodSpec,
    exit_code: i32,
) -> bool {
    restart_after_exit(container, &pod.restart_policy, exit_code)
}

/// Apply rules only when a real exit code is available.
#[must_use]
pub(crate) fn restart_after_exit(c: &v1::Container, pod_policy: &str, code: i32) -> bool {
    if let Some(policy) = c.restart_policy.as_deref() {
        if find_matching_container_restart_rule(c, code)
            .is_some_and(|r| r.action == "Restart" || r.action == "RestartAllContainers")
        {
            return true;
        }
        match policy {
            "Always" => return true,
            "OnFailure" => return code != 0,
            "Never" => return false,
            _ => {}
        }
    }
    should_restart(pod_policy, code)
}

/// [`container_should_restart`] for the named app or init container of `pod`.
#[must_use]
pub fn pod_container_should_restart(pod: &v1::Pod, name: &str, exit_code: i32) -> bool {
    match pod
        .spec
        .containers
        .iter()
        .flatten()
        .chain(&pod.spec.init_containers)
        .find(|c| c.name == name)
    {
        Some(container) => container_should_restart(container, &pod.spec, exit_code),
        // Synthetic statuses (and statuses for a container already removed
        // from the spec) fall back to the pod-level restart policy.
        None => should_restart(&pod.spec.restart_policy, exit_code),
    }
}

/// Whether the policy or a rule can allow a restart. A rule still needs
/// a matching exit code. Use [`policy_restarts`] for an unknown exit.
#[must_use]
pub fn container_restartable(container: &v1::Container, pod: &v1::PodSpec) -> bool {
    if let Some(policy) = container.restart_policy.as_deref() {
        if container
            .restart_policy_rules
            .iter()
            .any(|r| r.action == "Restart" || r.action == "RestartAllContainers")
        {
            return true;
        }
        return policy != "Never";
    }
    pod.restart_policy != "Never"
}

/// F340-R6-5: before an exit is observed (a failed probe or uncertain
/// history), only the policy can authorize a restart. A rule matching
/// exit 1 says nothing about how a stopped container will actually exit.
#[must_use]
pub fn restarts_on_failure(c: &v1::Container, pod_policy: &str) -> bool {
    policy_restarts(c, pod_policy)
}

/// F340-R4-12: container `c`'s effective restart policy (its own, else the
/// pod's) restarts it after some failure — decided from the policy alone,
/// for an attempt with no exit code (the CRI unknown state), so no rule is
/// ever matched against a fabricated code.
#[must_use]
pub fn policy_restarts(c: &v1::Container, pod_policy: &str) -> bool {
    c.restart_policy.as_deref().unwrap_or(pod_policy) != "Never"
}

/// F340-R3-11: container `c` succeeds once and for all: its effective
/// policy does not restart it after exit `0` (upstream `runOnce`).
#[must_use]
pub fn completes_on_success(c: &v1::Container, pod_policy: &str) -> bool {
    !restart_after_exit(c, pod_policy, 0)
}
/// Effective `imagePullPolicy` (`""` → `Always` for `:latest` / untagged, else `IfNotPresent`).
#[must_use]
pub fn pull_policy(c: &v1::Container) -> &str {
    if !c.image_pull_policy.is_empty() {
        return c.image_pull_policy.as_str();
    }
    default_pull_policy(&c.image)
}

/// Upstream defaulting of an omitted pull policy (`SetDefaults_Container`,
/// `SetDefaults_ImageVolumeSource`, both via `parsers.ParseImageName`):
/// the `:latest` tag → `Always`, even next to a digest
/// (`repo:latest@sha256:…`); neither tag nor digest (implicitly `latest`)
/// → `Always`; any other tag, or a digest without a tag → `IfNotPresent`.
#[must_use]
pub fn default_pull_policy(img: &str) -> &'static str {
    let (name, digest) = match img.split_once('@') {
        Some((name, digest)) => (name, Some(digest)),
        None => (img, None),
    };
    let last = name.rsplit('/').next().unwrap_or(name);
    match (last.split_once(':'), digest) {
        (Some((_, "latest")), _) | (None, None) => "Always",
        _ => "IfNotPresent",
    }
}

/// Effective `pullPolicy` of an `image` volume (KEP-4639, GA in 1.35):
/// the explicit policy, else [`default_pull_policy`] of its `reference`.
/// `None` for an explicit value other than `Always` / `IfNotPresent` /
/// `Never` — never guessed (the volume is not set up).
#[must_use]
pub fn image_volume_pull_policy(src: &v1::ImageVolumeSource) -> Option<&'static str> {
    match src.pull_policy.as_str() {
        "" => Some(default_pull_policy(&src.reference)),
        "Always" => Some("Always"),
        "IfNotPresent" => Some("IfNotPresent"),
        "Never" => Some("Never"),
        _ => None,
    }
}

/// Termination grace for deleting `pod`.
#[must_use]
pub fn pod_grace(pod: &v1::Pod) -> Duration {
    let s = pod
        .metadata
        .deletion_grace_period_seconds
        .or(pod.spec.termination_grace_period_seconds)
        .unwrap_or(defaults::TERMINATION_GRACE_SECONDS);
    Duration::from_secs(u64::try_from(s).unwrap_or(0))
}

/// Grace for a liveness / startup probe kill (probe-level override first).
#[must_use]
pub fn probe_kill_grace(pod: &v1::Pod, probe: Option<&v1::Probe>) -> Duration {
    probe
        .and_then(|p| p.termination_grace_period_seconds)
        .map_or_else(
            || pod_grace(pod),
            |s| Duration::from_secs(u64::try_from(s).unwrap_or(0)),
        )
}

fn valid_env_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('=') && name.bytes().all(|b| (0x20..0x7f).contains(&b))
}

fn push_env(out: &mut Vec<(String, String)>, k: String, v: String) {
    if let Some(slot) = out.iter_mut().find(|(n, _)| *n == k) {
        slot.1 = v;
    } else {
        out.push((k, v));
    }
}

/// The standard `default/kubernetes` Service environment variables
/// (`KUBERNETES_SERVICE_HOST`, `KUBERNETES_SERVICE_PORT`, ...) of a master
/// Service at `host:port` (one `https`/TCP port), built by the same
/// formatter as every Service link ([`service_link_env`]: an IPv6 `host` is
/// bracketed in the URLs, the port variables carry the real port).
#[must_use]
pub fn kubernetes_service_env(host: &str, port: u16) -> Vec<(String, String)> {
    let mut svc = v1::Service::default();
    "kubernetes".clone_into(&mut svc.metadata.name);
    host.clone_into(&mut svc.spec.cluster_ip);
    svc.spec.ports = vec![v1::ServicePort {
        name: "https".to_owned(),
        port: i32::from(port),
        protocol: "TCP".to_owned(),
        ..v1::ServicePort::default()
    }];
    service_link_env(&svc)
}

/// Injects [`kubernetes_service_env`] unless already present in `env` (so
/// explicit container `env` entries always take precedence).
pub fn inject_kubernetes_service_env(env: &mut Vec<(String, String)>, host: &str, port: u16) {
    for (k, v) in kubernetes_service_env(host, port) {
        if !env.iter().any(|(existing, _)| *existing == k) {
            env.push((k, v));
        }
    }
}

/// Upstream `v1helper.IsServiceIPSet`: a `ClusterIP` that is neither empty
/// (`ExternalName`) nor `None` (headless).
#[must_use]
pub fn is_service_ip_set(svc: &v1::Service) -> bool {
    !svc.spec.cluster_ip.is_empty() && svc.spec.cluster_ip != "None"
}

/// Upstream `envvars.makeEnvVariableName`: upper-cased, `-` → `_`.
fn env_var_name(s: &str) -> String {
    s.replace('-', "_").to_ascii_uppercase()
}

/// Upstream `envvars.FromServices` for one Service: `<NAME>_SERVICE_HOST`,
/// `<NAME>_SERVICE_PORT` (first port), `<NAME>_SERVICE_PORT_<PORTNAME>` (named
/// ports) and the Docker-link variables `<NAME>_PORT` (first port) and
/// `<NAME>_PORT_<port>_<PROTO>{,_PROTO,_PORT,_ADDR}`. Empty for a Service
/// without a cluster IP ([`is_service_ip_set`]) or without ports.
#[must_use]
pub fn service_link_env(svc: &v1::Service) -> Vec<(String, String)> {
    let Some(first) = svc.spec.ports.first() else {
        return Vec::new();
    };
    if !is_service_ip_set(svc) {
        return Vec::new();
    }
    let ip = svc.spec.cluster_ip.as_str();
    let prefix = env_var_name(&svc.metadata.name);
    let mut out = vec![
        (format!("{prefix}_SERVICE_HOST"), ip.to_owned()),
        (format!("{prefix}_SERVICE_PORT"), first.port.to_string()),
    ];
    for sp in &svc.spec.ports {
        if !sp.name.is_empty() {
            out.push((
                format!("{prefix}_SERVICE_PORT_{}", env_var_name(&sp.name)),
                sp.port.to_string(),
            ));
        }
    }
    for (i, sp) in svc.spec.ports.iter().enumerate() {
        let proto = if sp.protocol.is_empty() {
            "TCP"
        } else {
            sp.protocol.as_str()
        };
        let lower = proto.to_ascii_lowercase();
        // `net.JoinHostPort`: IPv6 literals are bracketed.
        let host_port = if ip.contains(':') {
            format!("[{ip}]:{}", sp.port)
        } else {
            format!("{ip}:{}", sp.port)
        };
        let url = format!("{lower}://{host_port}");
        if i == 0 {
            out.push((format!("{prefix}_PORT"), url.clone()));
        }
        let port_prefix = format!("{prefix}_PORT_{}_{}", sp.port, proto.to_ascii_uppercase());
        out.push((port_prefix.clone(), url));
        out.push((format!("{port_prefix}_PROTO"), lower));
        out.push((format!("{port_prefix}_PORT"), sp.port.to_string()));
        out.push((format!("{port_prefix}_ADDR"), ip.to_owned()));
    }
    out
}

/// Upstream `getServiceEnvVarMap`: the service environment of a container
/// of `pod`. `master` (the `default/kubernetes` variables, see
/// [`kubernetes_service_env`]) is always included, even with
/// `enableServiceLinks: false`; with service links enabled (the default)
/// every Service of the **pod's own namespace** in `services` that has a
/// cluster IP is added (sorted by name, so the result is deterministic; a
/// same-namespace Service named `kubernetes` replaces `master`). Services of
/// other namespaces are ignored. Duplicate names keep the last value.
#[must_use]
pub fn pod_service_env(
    pod: &v1::Pod,
    services: &[v1::Service],
    master: &[(String, String)],
) -> Vec<(String, String)> {
    let mut by_name: BTreeMap<&str, &v1::Service> = BTreeMap::new();
    if pod.spec.enable_service_links != Some(false) {
        for svc in services {
            if svc.metadata.namespace == pod.metadata.namespace && is_service_ip_set(svc) {
                by_name.insert(svc.metadata.name.as_str(), svc);
            }
        }
    }
    let mut out: Vec<(String, String)> = Vec::new();
    if !by_name.contains_key("kubernetes") {
        for (k, v) in master {
            push_env(&mut out, k.clone(), v.clone());
        }
    }
    for svc in by_name.values() {
        for (k, v) in service_link_env(svc) {
            push_env(&mut out, k, v);
        }
    }
    out
}

/// `envFrom` (in order) into `out`, recording every defined name in `explicit`.
fn apply_env_from(
    c: &v1::Container,
    sources: &VolumeSources,
    out: &mut Vec<(String, String)>,
    explicit: &mut BTreeSet<String>,
) -> Result<()> {
    for ef in &c.env_from {
        if let Some(r) = &ef.config_map_ref {
            let name = &r.local_object_reference.name;
            match sources.config_maps.get(name).and_then(Option::as_ref) {
                Some(cm) => {
                    for (k, v) in &cm.data {
                        let key = format!("{}{k}", ef.prefix);
                        if valid_env_name(&key) {
                            explicit.insert(key.clone());
                            push_env(out, key, v.clone());
                        }
                    }
                }
                None if r.optional.unwrap_or(false) => {}
                None => {
                    return Err(err(
                        ErrorKind::Config,
                        format!("configmap {name:?} not found"),
                    ));
                }
            }
        }
        if let Some(r) = &ef.secret_ref {
            let name = &r.local_object_reference.name;
            match sources.secrets.get(name).and_then(Option::as_ref) {
                Some(s) => {
                    for (k, v) in &s.data {
                        let key = format!("{}{k}", ef.prefix);
                        if valid_env_name(&key) {
                            explicit.insert(key.clone());
                            push_env(out, key, String::from_utf8_lossy(v).into_owned());
                        }
                    }
                }
                None if r.optional.unwrap_or(false) => {}
                None => {
                    return Err(err(ErrorKind::Config, format!("secret {name:?} not found")));
                }
            }
        }
    }
    Ok(())
}

/// Resolves the container environment: image `Env`, then `envFrom` (in
/// order), then `env` (with `$(VAR)` expansion against earlier entries) —
/// later definitions win, like upstream `makeEnvironmentVariables`.
///
/// # Errors
/// [`ErrorKind::Config`] (`CreateContainerConfigError`) for missing
/// non-optional ConfigMaps / Secrets / keys or bad `fieldRef`s.
pub fn resolve_env(
    pod: &v1::Pod,
    c: &v1::Container,
    image: &ImageRef,
    sources: &VolumeSources,
    facts: &PodRuntimeFacts,
) -> Result<Vec<(String, String)>> {
    resolve_env_with_service(pod, c, image, sources, facts, &[])
}

/// [`resolve_env`] with the kubelet-injected Service environment `service`
/// (e.g. [`kubernetes_service_env`]), ordered like upstream
/// `makeEnvironmentVariables`: the service variables are visible to `$(VAR)`
/// expansion of `env` entries (after explicit `envFrom` / earlier `env`
/// definitions, before image `Env`), and are added at the end for every name
/// not explicitly set by `envFrom` / `env` (explicit user env always wins;
/// image `Env` does not block them).
///
/// # Errors
/// As [`resolve_env`].
pub fn resolve_env_with_service(
    pod: &v1::Pod,
    c: &v1::Container,
    image: &ImageRef,
    sources: &VolumeSources,
    facts: &PodRuntimeFacts,
    service: &[(String, String)],
) -> Result<Vec<(String, String)>> {
    resolve_env_with_service_and_volumes(pod, c, image, sources, facts, service, None)
}

mod env_file;
use env_file::resolve_file_key_ref;

/// [`resolve_env_with_service`] with optional pod volume roots for
/// `env[].valueFrom.fileKeyRef` (KEP-3721).
///
/// # Errors
/// As [`resolve_env`].
pub fn resolve_env_with_service_and_volumes(
    pod: &v1::Pod,
    c: &v1::Container,
    image: &ImageRef,
    sources: &VolumeSources,
    facts: &PodRuntimeFacts,
    service: &[(String, String)],
    vols: Option<&crate::volumes::PodVolumes>,
) -> Result<Vec<(String, String)>> {
    let ns = pod.metadata.namespace.as_str();
    let mut out: Vec<(String, String)> = Vec::new();
    for kv in &image.env {
        if let Some((k, v)) = kv.split_once('=') {
            push_env(&mut out, k.to_owned(), v.to_owned());
        }
    }
    // Names defined by `envFrom` / `env` (the user's explicit environment).
    let mut explicit: BTreeSet<String> = BTreeSet::new();
    apply_env_from(c, sources, &mut out, &mut explicit)?;
    for e in &c.env {
        let value = if let Some(vf) = &e.value_from {
            if let Some(fr) = &vf.field_ref {
                Some(field_ref_value(pod, &fr.field_path, facts)?)
            } else if let Some(rf) = &vf.resource_field_ref {
                Some(resource_field_value(pod, &c.name, rf, facts)?)
            } else if let Some(r) = &vf.config_map_key_ref {
                let name = &r.local_object_reference.name;
                let opt = r.optional.unwrap_or(false);
                match sources.config_maps.get(name).and_then(Option::as_ref) {
                    Some(cm) => match cm.data.get(&r.key) {
                        Some(v) => Some(v.clone()),
                        None if opt => None,
                        None => {
                            return Err(err(
                                ErrorKind::Config,
                                format!("couldn't find key {} in ConfigMap {ns}/{name}", r.key),
                            ));
                        }
                    },
                    None if opt => None,
                    None => {
                        return Err(err(
                            ErrorKind::Config,
                            format!("configmap {name:?} not found"),
                        ));
                    }
                }
            } else if let Some(r) = &vf.secret_key_ref {
                let name = &r.local_object_reference.name;
                let opt = r.optional.unwrap_or(false);
                match sources.secrets.get(name).and_then(Option::as_ref) {
                    Some(s) => match s.data.get(&r.key) {
                        Some(v) => Some(String::from_utf8_lossy(v).into_owned()),
                        None if opt => None,
                        None => {
                            return Err(err(
                                ErrorKind::Config,
                                format!("couldn't find key {} in Secret {ns}/{name}", r.key),
                            ));
                        }
                    },
                    None if opt => None,
                    None => {
                        return Err(err(ErrorKind::Config, format!("secret {name:?} not found")));
                    }
                }
            } else if let Some(fkr) = &vf.file_key_ref {
                resolve_file_key_ref(fkr, vols)?
            } else {
                return Err(err(
                    ErrorKind::Config,
                    format!("env {:?}: unsupported valueFrom", e.name),
                ));
            }
        } else {
            let find = |list: &[(String, String)], k: &str| {
                list.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
            };
            let lookup = |k: &str| {
                if explicit.contains(k) {
                    find(&out, k)
                } else {
                    find(service, k).or_else(|| find(&out, k))
                }
            };
            Some(expand(&e.value, &lookup))
        };
        if let Some(v) = value {
            explicit.insert(e.name.clone());
            push_env(&mut out, e.name.clone(), v);
        }
    }
    for (k, v) in service {
        if !explicit.contains(k) {
            push_env(&mut out, k.clone(), v.clone());
        }
    }
    Ok(out)
}

/// Final argv: `command` (else image `Entrypoint`) + `args` (else image `Cmd`
/// when `command` is unset), with `$(VAR)` expansion.
///
/// # Errors
/// [`ErrorKind::Config`] when nothing is runnable.
pub fn container_argv(
    c: &v1::Container,
    image: &ImageRef,
    env: &[(String, String)],
) -> Result<Vec<String>> {
    let lookup = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let mut argv: Vec<String> = if c.command.is_empty() {
        image.entrypoint.clone()
    } else {
        c.command.iter().map(|s| expand(s, &lookup)).collect()
    };
    if !c.args.is_empty() {
        argv.extend(c.args.iter().map(|s| expand(s, &lookup)));
    } else if c.command.is_empty() {
        argv.extend(image.cmd.iter().cloned());
    }
    if argv.is_empty() {
        return Err(err(
            ErrorKind::Config,
            format!("container {:?}: no command specified", c.name),
        ));
    }
    Ok(argv)
}

/// Default capability set of a non-privileged container (containerd defaults).
///
/// `MKNOD` stays (containerd parity), so device access is closed by the
/// mounts instead (P0-2): the writable rootfs overlay is mounted `nodev` by
/// the kubelet runtime and `rustkube-launch` re-applies `MS_NODEV` to the
/// container's root and every submount on each launch, verifying `ST_NODEV`
/// on `/` before `execve`; pod volumes and `/dev` are `nodev` too. A node
/// the container creates anywhere writable can therefore never be opened.
pub const DEFAULT_CAPS: &[&str] = &[
    "CHOWN",
    "DAC_OVERRIDE",
    "FSETID",
    "FOWNER",
    "MKNOD",
    "NET_RAW",
    "SETGID",
    "SETUID",
    "SETFCAP",
    "SETPCAP",
    "NET_BIND_SERVICE",
    "SYS_CHROOT",
    "KILL",
    "AUDIT_WRITE",
];

const CAP_NAMES: [&str; 41] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "FOWNER",
    "FSETID",
    "KILL",
    "SETGID",
    "SETUID",
    "SETPCAP",
    "LINUX_IMMUTABLE",
    "NET_BIND_SERVICE",
    "NET_BROADCAST",
    "NET_ADMIN",
    "NET_RAW",
    "IPC_LOCK",
    "IPC_OWNER",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_CHROOT",
    "SYS_PTRACE",
    "SYS_PACCT",
    "SYS_ADMIN",
    "SYS_BOOT",
    "SYS_NICE",
    "SYS_RESOURCE",
    "SYS_TIME",
    "SYS_TTY_CONFIG",
    "MKNOD",
    "LEASE",
    "AUDIT_WRITE",
    "AUDIT_CONTROL",
    "SETFCAP",
    "MAC_OVERRIDE",
    "MAC_ADMIN",
    "SYSLOG",
    "WAKE_ALARM",
    "BLOCK_SUSPEND",
    "AUDIT_READ",
    "PERFMON",
    "BPF",
    "CHECKPOINT_RESTORE",
];

/// Capability bit for `name` (`CAP_` prefix optional, case-insensitive).
#[must_use]
pub fn cap_bit(name: &str) -> Option<u64> {
    let n = name.trim_start_matches("CAP_").to_ascii_uppercase();
    CAP_NAMES
        .iter()
        .position(|c| *c == n)
        .and_then(|i| u32::try_from(i).ok())
        .map(|i| 1u64 << i)
}

fn all_caps() -> u64 {
    (1u64 << CAP_NAMES.len()) - 1
}

fn id32(v: Option<i64>) -> Option<u32> {
    v.and_then(|v| u32::try_from(v).ok())
}

/// An image config `User` split into its parts (upstream `getImageUser` +
/// CRI `ImageStatus.uid` / `username`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImageUser {
    /// Numeric uid (`""` ⇒ `Some(0)`: an image without `USER` runs as root).
    pub uid: Option<u32>,
    /// Numeric gid from `uid:gid` (`None` for a named or out-of-range group).
    pub gid: Option<u32>,
    /// Non-numeric user name (`nginx`, `root`).
    pub name: String,
    /// Raw group component (`""` = none; `app`, `1001`, `99999999999`).
    pub group: String,
}

/// Parses an image `User` (`""`, `uid`, `uid:gid`, `user`, `user:group`).
#[must_use]
pub fn parse_image_user(user: &str) -> ImageUser {
    let (u, g) = user.split_once(':').unwrap_or((user, ""));
    let gid = g.parse().ok();
    let group = g.to_owned();
    if u.is_empty() {
        return ImageUser {
            uid: Some(0),
            gid,
            name: String::new(),
            group,
        };
    }
    match u.parse::<u32>() {
        Ok(uid) => ImageUser {
            uid: Some(uid),
            gid,
            name: String::new(),
            group,
        },
        Err(_) => ImageUser {
            uid: None,
            gid,
            name: u.to_owned(),
            group,
        },
    }
}

/// Account data from the image's topmost `/etc/passwd` and `/etc/group`
/// layers (OCI layers ordered topmost first).
#[derive(Clone, Debug, Default)]
struct ImageAccounts {
    /// `(name, uid, gid)` entries of `/etc/passwd`.
    passwd: Vec<(String, u32, u32)>,
    /// `(name, gid, members)` entries of `/etc/group`.
    groups: Vec<(String, u32, Vec<String>)>,
}

impl ImageAccounts {
    fn from_layers(layers: &[std::path::PathBuf]) -> Self {
        let parse_passwd = |text: &str| {
            text.lines()
                .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                .filter_map(|line| {
                    let mut it = line.split(':');
                    let name = it.next()?.trim().to_owned();
                    let _passwd = it.next()?;
                    let uid: u32 = it.next()?.trim().parse().ok()?;
                    let gid: u32 = it.next()?.trim().parse().ok()?;
                    (!name.is_empty()).then_some((name, uid, gid))
                })
                .collect::<Vec<_>>()
        };
        let parse_group = |text: &str| {
            text.lines()
                .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                .filter_map(|line| {
                    let mut it = line.split(':');
                    let name = it.next()?.trim().to_owned();
                    let _passwd = it.next()?;
                    let gid: u32 = it.next()?.trim().parse().ok()?;
                    let members = it
                        .next()
                        .unwrap_or("")
                        .split(',')
                        .map(str::trim)
                        .filter(|m| !m.is_empty())
                        .map(str::to_owned)
                        .collect::<Vec<_>>();
                    (!name.is_empty()).then_some((name, gid, members))
                })
                .collect::<Vec<_>>()
        };
        Self {
            passwd: read_image_layer_file(layers, "etc/passwd")
                .as_deref()
                .map(parse_passwd)
                .unwrap_or_default(),
            groups: read_image_layer_file(layers, "etc/group")
                .as_deref()
                .map(parse_group)
                .unwrap_or_default(),
        }
    }

    fn user_by_name(&self, name: &str) -> Option<&(String, u32, u32)> {
        self.passwd.iter().find(|(n, _, _)| n == name)
    }

    fn user_by_uid(&self, uid: u32) -> Option<&(String, u32, u32)> {
        self.passwd.iter().find(|(_, u, _)| *u == uid)
    }

    fn group_gid_by_name(&self, name: &str) -> Option<u32> {
        self.groups
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, g, _)| *g)
    }

    fn supplemental_groups_for(&self, username: &str) -> Vec<u32> {
        let mut out = Vec::new();
        for (_, gid, members) in &self.groups {
            if members.iter().any(|m| m == username) && !out.contains(gid) {
                out.push(*gid);
            }
        }
        out
    }
}

/// Maximum bytes read from an image layer's `/etc/passwd` or `/etc/group`.
const MAX_ETC_IDENTITY_BYTES: u64 = 1024 * 1024;

/// Reads a relative regular file from the topmost image layer containing it,
/// honoring OCI whiteouts (`.wh.<name>` / `.wh..wh..opq`) in upper layers.
/// Symlinks are never followed (`symlink_metadata`); missing/unreadable files
/// yield `None`.
fn read_image_layer_file(layers: &[std::path::PathBuf], rel: &str) -> Option<String> {
    let (dir, base) = rel.rsplit_once('/').unwrap_or(("", rel));
    for layer in layers {
        if !dir.is_empty() && std::fs::symlink_metadata(layer.join(format!(".wh.{dir}"))).is_ok() {
            return None;
        }
        let parent = if dir.is_empty() {
            layer.clone()
        } else {
            layer.join(dir)
        };
        let whiteout = parent.join(format!(".wh.{base}"));
        if std::fs::symlink_metadata(&whiteout).is_ok() {
            return None;
        }
        let candidate = parent.join(base);
        if let Ok(md) = std::fs::symlink_metadata(&candidate) {
            if md.file_type().is_file() && md.len() <= MAX_ETC_IDENTITY_BYTES {
                return std::fs::read_to_string(&candidate).ok();
            }
            return None;
        }
        let opaque = parent.join(".wh..wh..opq");
        if std::fs::symlink_metadata(&opaque).is_ok() {
            return None;
        }
    }
    None
}

fn pod_ref(pod: &v1::Pod) -> String {
    let m = &pod.metadata;
    format!("{}_{}({})", m.name, m.namespace, m.uid)
}

/// Upstream `verifyRunAsNonRoot` (`kuberuntime_container.go`): with an
/// effective `runAsNonRoot: true` the effective uid must be provably
/// non-zero — an explicit `runAsUser: 0`, an image without `USER` (root), an
/// image `USER 0`, or a non-numeric image user (unverifiable) is refused.
///
/// # Errors
/// [`ErrorKind::Config`] (`CreateContainerConfigError`).
pub fn verify_run_as_non_root(
    pod: &v1::Pod,
    c: &v1::Container,
    run_as_user: Option<i64>,
    img: &ImageUser,
) -> Result<()> {
    if crate::windows_sec::is_windows_pod(pod) {
        return crate::windows_sec::verify_windows_run_as_non_root(pod, c, &img.name);
    }
    let psc = pod.spec.security_context.as_deref();
    let csc = c.security_context.as_deref();
    let non_root = csc
        .and_then(|s| s.run_as_non_root)
        .or_else(|| psc.and_then(|s| s.run_as_non_root))
        .unwrap_or(false);
    if !non_root {
        return Ok(());
    }
    if let Some(u) = run_as_user {
        if u == 0 {
            return Err(err(
                ErrorKind::Config,
                format!(
                    "container's runAsUser breaks non-root policy (pod: {:?}, container: {})",
                    pod_ref(pod),
                    c.name
                ),
            ));
        }
        return Ok(());
    }
    match img.uid {
        Some(0) => Err(err(
            ErrorKind::Config,
            format!(
                "container has runAsNonRoot and image will run as root (pod: {:?}, container: {})",
                pod_ref(pod),
                c.name
            ),
        )),
        Some(_) => Ok(()),
        None => Err(err(
            ErrorKind::Config,
            format!(
                "container has runAsNonRoot and image has non-numeric user ({}), cannot verify user is non-root (pod: {:?}, container: {})",
                img.name,
                pod_ref(pod),
                c.name
            ),
        )),
    }
}

/// Parses a Linux signal name (with or without `SIG` prefix, case-insensitive)
/// or numeric signal (`1..=64`) as used in OCI `StopSignal` and
/// `container.lifecycle.stopSignal`.
#[must_use]
pub fn parse_stop_signal(sig: &str) -> Option<i32> {
    let trimmed = sig.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(num) = trimmed.parse::<i32>() {
        return (1..=64).contains(&num).then_some(num);
    }
    let upper = trimmed.to_ascii_uppercase();
    let name = upper.strip_prefix("SIG").unwrap_or(&upper);
    if let Some(rest) = name.strip_prefix("RTMIN+") {
        let offset = rest.parse::<i32>().ok()?;
        let num = 34i32.checked_add(offset)?;
        return (34..=64).contains(&num).then_some(num);
    }
    if let Some(rest) = name.strip_prefix("RTMAX-") {
        let offset = rest.parse::<i32>().ok()?;
        let num = 64i32.checked_sub(offset)?;
        return (34..=64).contains(&num).then_some(num);
    }
    match name {
        "HUP" => Some(1),
        "INT" => Some(2),
        "QUIT" => Some(3),
        "ILL" => Some(4),
        "TRAP" => Some(5),
        "ABRT" | "IOT" => Some(6),
        "BUS" => Some(7),
        "FPE" => Some(8),
        "KILL" => Some(9),
        "USR1" => Some(10),
        "SEGV" => Some(11),
        "USR2" => Some(12),
        "PIPE" => Some(13),
        "ALRM" => Some(14),
        "TERM" => Some(15),
        "STKFLT" => Some(16),
        "CHLD" | "CLD" => Some(17),
        "CONT" => Some(18),
        "STOP" => Some(19),
        "TSTP" => Some(20),
        "TTIN" => Some(21),
        "TTOU" => Some(22),
        "URG" => Some(23),
        "XCPU" => Some(24),
        "XFSZ" => Some(25),
        "VTALRM" => Some(26),
        "PROF" => Some(27),
        "WINCH" => Some(28),
        "IO" | "POLL" => Some(29),
        "PWR" => Some(30),
        "SYS" => Some(31),
        "RTMIN" => Some(34),
        "RTMAX" => Some(64),
        _ => None,
    }
}

/// Effective graceful stop signal for `c`: `lifecycle.stopSignal` overrides
/// OCI image `StopSignal`; `None` means default `SIGTERM`.
#[must_use]
pub fn resolve_stop_signal(c: &v1::Container, image: &ImageRef) -> Option<i32> {
    c.lifecycle
        .as_deref()
        .and_then(|l| l.stop_signal.as_deref())
        .and_then(parse_stop_signal)
        .or(image.stop_signal)
}

/// `securityContext` (container over pod) + image `USER` → [`SecurityConfig`].
///
/// Without `runAsUser` the image user applies (numeric `uid[:gid]`, `root`, or
/// a user/group name resolved from the unpacked image layers' `/etc/passwd`
/// and `/etc/group`). Unresolvable non-numeric users or groups fail closed
/// instead of silently running as root / GID 0.
///
/// # Errors
/// [`ErrorKind::Config`] (`CreateContainerConfigError`) for a
/// `runAsNonRoot` violation or an unresolvable image user / group.
pub fn security_config(
    pod: &v1::Pod,
    c: &v1::Container,
    image: &ImageRef,
) -> Result<SecurityConfig> {
    security_config_with_seccomp_default(pod, c, image, false)
}

/// Like [`security_config`], applying upstream `seccompDefault` when
/// `seccomp_default` is `true` and neither the container nor pod specifies a
/// `seccompProfile`.
///
/// # Errors
/// [`ErrorKind::Config`] (`CreateContainerConfigError`) for a
/// `runAsNonRoot` violation or an unresolvable image user / group.
#[allow(clippy::too_many_lines)]
pub fn security_config_with_seccomp_default(
    pod: &v1::Pod,
    c: &v1::Container,
    image: &ImageRef,
    seccomp_default: bool,
) -> Result<SecurityConfig> {
    let psc = pod.spec.security_context.as_deref();
    let csc = c.security_context.as_deref();
    let run_as_user = csc
        .and_then(|s| s.run_as_user)
        .or_else(|| psc.and_then(|s| s.run_as_user));
    let img = parse_image_user(&image.user);
    let accounts = ImageAccounts::from_layers(&image.layers);
    // Resolve the effective numeric/name identity from the image account
    // files (like container runtimes do): a named image USER resolves via
    // `/etc/passwd`; an explicit `runAsUser` still maps to its passwd name
    // for image supplemental-group membership.
    let image_passwd = if img.name.is_empty() {
        None
    } else {
        accounts.user_by_name(&img.name).cloned()
    };
    verify_run_as_non_root(pod, c, run_as_user, &img)?;
    if crate::windows_sec::is_windows_pod(pod) {
        let seccomp = resolve_seccomp_profile(&c.name, false, psc, csc, seccomp_default)?;
        let apparmor = crate::apparmor::resolve(pod, &c.name, csc)
            .map_err(|e| err(ErrorKind::Config, format!("container {:?}: {e}", c.name)))?;
        return Ok(crate::windows_sec::build_windows_security_config(
            pod, c, &img.name, seccomp, apparmor,
        ));
    }
    let uid = match run_as_user {
        Some(u) => u32::try_from(u).map_err(|_range| {
            err(
                ErrorKind::Config,
                format!("container {:?}: runAsUser {u} out of range", c.name),
            )
        })?,
        None => match img.uid {
            Some(u) => u,
            None if img.name == "root" => 0,
            None => match image_passwd.as_ref() {
                Some((_, u, _)) => *u,
                None => {
                    return Err(err(
                        ErrorKind::Config,
                        format!(
                            "container {:?}: image user {:?} is not numeric and cannot be resolved; set securityContext.runAsUser",
                            c.name, img.name
                        ),
                    ));
                }
            },
        },
    };
    let passwd_entry = accounts
        .user_by_uid(uid)
        .cloned()
        .or_else(|| (uid == 0 && img.name == "root").then(|| ("root".to_owned(), 0, 0)));
    let username = if run_as_user.is_some() {
        passwd_entry.as_ref().map(|(n, _, _)| n.clone())
    } else {
        image_passwd
            .as_ref()
            .map(|(n, _, _)| n.clone())
            .or_else(|| passwd_entry.as_ref().map(|(n, _, _)| n.clone()))
    }
    .unwrap_or_default();
    let run_as_group =
        id32(csc.and_then(|s| s.run_as_group)).or_else(|| id32(psc.and_then(|s| s.run_as_group)));
    let gid = match run_as_group {
        Some(g) => g,
        None => {
            let img_gid = match (img.group.as_str(), img.gid) {
                ("", g) => g,
                (_, Some(g)) => Some(g),
                // A named group resolves via the image's `/etc/group`; one
                // that is missing still fails closed (`img_gid.is_none()`
                // below) rather than silently running with GID 0.
                (group, None) => accounts.group_gid_by_name(group),
            };
            if !img.group.is_empty() && img_gid.is_none() {
                return Err(err(
                    ErrorKind::Config,
                    format!(
                        "container {:?}: image group {:?} is not a valid numeric GID and cannot be resolved; set securityContext.runAsGroup",
                        c.name, img.group
                    ),
                ));
            }
            if run_as_user.is_none() {
                img_gid
                    .or_else(|| passwd_entry.as_ref().map(|(_, _, gid)| *gid))
                    .unwrap_or(0)
            } else {
                // Explicit runAsUser without an image group: the image's
                // passwd primary GID applies (e.g. uid 1000 -> gid 1000).
                passwd_entry.as_ref().map_or(0, |(_, _, gid)| *gid)
            }
        }
    };
    let groups = resolve_effective_groups(psc, &accounts, &username, gid);
    let privileged = csc.and_then(|s| s.privileged).unwrap_or(false);
    let caps = resolve_capabilities(csc, privileged);
    let seccomp_profile = resolve_seccomp_profile(&c.name, privileged, psc, csc, seccomp_default)?;
    let apparmor_profile = crate::apparmor::resolve(pod, &c.name, csc)
        .map_err(|e| err(ErrorKind::Config, format!("container {:?}: {e}", c.name)))?;
    let supplemental_groups_policy = match psc.and_then(|s| s.supplemental_groups_policy.as_deref())
    {
        Some("Strict") => crate::runtime::SupplementalGroupsPolicy::Strict,
        _ => crate::runtime::SupplementalGroupsPolicy::Merge,
    };
    Ok(SecurityConfig {
        uid,
        gid,
        groups,
        supplemental_groups_policy,
        readonly_rootfs: csc
            .and_then(|s| s.read_only_root_filesystem)
            .unwrap_or(false),
        no_new_privs: !privileged && csc.and_then(|s| s.allow_privilege_escalation) == Some(false),
        privileged,
        capabilities: caps,
        // `procMount` is container-level only (upstream
        // `ConvertToRuntimeMaskedPaths`): anything but `Unmasked` is `Default`.
        unmasked_proc_mount: csc.and_then(|s| s.proc_mount.as_deref()) == Some("Unmasked"),
        seccomp_profile,
        apparmor_profile,
        windows: crate::windows_sec::extract_container_windows_options(pod, c),
    })
}

fn resolve_effective_groups(
    psc: Option<&v1::PodSecurityContext>,
    accounts: &ImageAccounts,
    username: &str,
    gid: u32,
) -> Vec<u32> {
    let policy_strict = psc.and_then(|s| s.supplemental_groups_policy.as_deref()) == Some("Strict");
    let mut groups: Vec<u32> = if policy_strict || username.is_empty() {
        Vec::new()
    } else {
        accounts
            .supplemental_groups_for(username)
            .into_iter()
            .filter(|g| *g != gid)
            .collect()
    };
    for g in psc
        .map(|s| {
            s.supplemental_groups
                .iter()
                .flatten()
                .filter_map(|g| u32::try_from(*g).ok())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
    {
        if !groups.contains(&g) {
            groups.push(g);
        }
    }
    if let Some(fsg) = id32(psc.and_then(|s| s.fs_group)) {
        if !groups.contains(&fsg) {
            groups.push(fsg);
        }
    }
    groups
}

/// Builds `containerStatuses[].user` from the effective [`SecurityConfig`]
/// (KEP-3619 / `SupplementalGroupsPolicy`). Upstream CRI/containerd includes
/// the primary `gid` first in `supplementalGroups`, followed by additional
/// groups deduplicated in order (matching Linux `id -G`).
#[must_use]
pub(crate) fn container_user_from_security(sec: &SecurityConfig) -> v1::ContainerUser {
    let primary = i64::from(sec.gid);
    let mut supplemental_groups = Vec::with_capacity(sec.groups.len() + 1);
    supplemental_groups.push(primary);
    for &g in &sec.groups {
        let g = i64::from(g);
        if !supplemental_groups.contains(&g) {
            supplemental_groups.push(g);
        }
    }
    v1::ContainerUser {
        linux: Some(Box::new(v1::LinuxContainerUser {
            uid: i64::from(sec.uid),
            gid: primary,
            supplemental_groups,
        })),
    }
}

fn resolve_capabilities(csc: Option<&v1::SecurityContext>, privileged: bool) -> u64 {
    let mut caps = if privileged {
        all_caps()
    } else {
        DEFAULT_CAPS
            .iter()
            .filter_map(|n| cap_bit(n))
            .fold(0, |a, b| a | b)
    };
    if let Some(cs) = csc.and_then(|s| s.capabilities.as_deref()) {
        for d in &cs.drop {
            if d.eq_ignore_ascii_case("ALL") {
                caps = 0;
            } else if let Some(b) = cap_bit(d) {
                caps &= !b;
            }
        }
        for a in &cs.add {
            if a.eq_ignore_ascii_case("ALL") {
                caps = all_caps();
            } else if let Some(b) = cap_bit(a) {
                caps |= b;
            }
        }
    }
    caps
}

/// Upstream `kubecontainer.HasPrivilegedContainer`: any regular, init or
/// ephemeral container of `pod` sets `securityContext.privileged: true`
/// (the CRI sandbox must then be privileged too).
#[must_use]
pub fn has_privileged_container(pod: &v1::Pod) -> bool {
    let privileged =
        |sc: Option<&v1::SecurityContext>| sc.and_then(|s| s.privileged).unwrap_or(false);
    pod.spec
        .containers
        .as_deref()
        .unwrap_or_default()
        .iter()
        .chain(&pod.spec.init_containers)
        .any(|c| privileged(c.security_context.as_deref()))
        || pod
            .spec
            .ephemeral_containers
            .iter()
            .any(|c| privileged(c.ephemeral_container_common.security_context.as_deref()))
}

/// Resolves the effective seccomp profile for one container.
///
/// Privileged containers (regular, init, or ephemeral `kubectl debug
/// --profile=sysadmin`) always run `Unconfined`, overriding any pod- or
/// container-level `RuntimeDefault`/`Localhost` profile — matching the CRI
/// runtimes Kubernetes ships with (containerd `generateSeccompSpecOpts` and
/// CRI-O skip seccomp entirely when `privileged: true`), so a privileged
/// container can `mount` and is never rejected for its pod's profile.
fn resolve_seccomp_profile(
    container_name: &str,
    privileged: bool,
    psc: Option<&v1::PodSecurityContext>,
    csc: Option<&v1::SecurityContext>,
    seccomp_default: bool,
) -> Result<SeccompProfile> {
    if privileged {
        return Ok(SeccompProfile::Unconfined);
    }
    let effective = csc
        .and_then(|s| s.seccomp_profile.as_deref())
        .or_else(|| psc.and_then(|s| s.seccomp_profile.as_deref()));
    let Some(sp) = effective else {
        return Ok(if seccomp_default {
            SeccompProfile::RuntimeDefault
        } else {
            SeccompProfile::Unconfined
        });
    };
    match sp.type_.as_str() {
        "Unconfined" => Ok(SeccompProfile::Unconfined),
        "RuntimeDefault" => Ok(SeccompProfile::RuntimeDefault),
        "Localhost" => {
            let Some(path) = sp.localhost_profile.as_deref().filter(|p| !p.is_empty()) else {
                return Err(err(
                    ErrorKind::Config,
                    format!(
                        "container {container_name:?}: seccompProfile.type Localhost requires non-empty localhostProfile"
                    ),
                ));
            };
            if path.starts_with('/')
                || path.contains('\0')
                || path.split('/').any(|seg| seg == "..")
            {
                return Err(err(
                    ErrorKind::Config,
                    format!(
                        "container {container_name:?}: invalid seccompProfile.localhostProfile {path:?}"
                    ),
                ));
            }
            Ok(SeccompProfile::Localhost(path.to_owned()))
        }
        other => Err(err(
            ErrorKind::Config,
            format!("container {container_name:?}: unsupported seccompProfile.type {other:?}"),
        )),
    }
}

/// Minimum cgroup v1-scale CPU shares (upstream `cm.MinShares`).
pub const MIN_CPU_SHARES: u64 = 2;
/// Maximum cgroup v1-scale CPU shares (upstream `cm.MaxShares`).
pub const MAX_CPU_SHARES: u64 = 262_144;
/// Shares per full CPU core (upstream `cm.SharesPerCPU`).
pub const SHARES_PER_CPU: u64 = 1024;
/// Default CFS quota period in microseconds (upstream `cm.QuotaPeriod`).
pub const CPU_QUOTA_PERIOD_US: u32 = 100_000;

/// Converts millicores to cgroup v1-scale CPU shares (upstream
/// `pkg/kubelet/cm/helpers_linux.go:MilliCPUToShares`).
#[must_use]
pub fn milli_cpu_to_shares(milli_cpu: u64) -> u64 {
    if milli_cpu == 0 {
        return MIN_CPU_SHARES;
    }
    (milli_cpu.saturating_mul(SHARES_PER_CPU) / 1000).clamp(MIN_CPU_SHARES, MAX_CPU_SHARES)
}

fn parse_bytes_limit(label: &str, q: &rk_api_meta::Quantity) -> Result<u64> {
    q.as_bytes_i64()
        .and_then(|b| u64::try_from(b).ok())
        .ok_or_else(|| {
            err(
                ErrorKind::Invalid,
                format!("unrepresentable {label} quantity {:?}", q.as_str()),
            )
        })
}

fn parse_milli_cpu(label: &str, q: &rk_api_meta::Quantity) -> Result<u64> {
    q.as_milli_i64()
        .and_then(|m| u64::try_from(m).ok())
        .ok_or_else(|| {
            err(
                ErrorKind::Invalid,
                format!("unrepresentable {label} quantity {:?}", q.as_str()),
            )
        })
}

/// Computes cgroup limits (`memory.max`, `cpu.max` quota/period, `cpu_shares`)
/// from a [`v1::ResourceRequirements`] block (container or pod-level).
///
/// Absent values map to `0` (unlimited / unset). Unrepresentable, negative, or
/// overflowing quantities are rejected with [`ErrorKind::Invalid`] instead of
/// falling back to `0` (unlimited).
///
/// # Errors
/// Any present `cpu` / `memory` quantity cannot be represented in cgroup units.
pub fn requirements_limits(r: &v1::ResourceRequirements) -> Result<ResourceLimits> {
    let lim = r.limits.as_ref();
    let req = r.requests.as_ref();
    let mem = match lim.and_then(|m| m.get("memory")) {
        None => 0,
        Some(q) => parse_bytes_limit("limits.memory", q)?,
    };
    let cpu_lim = match lim.and_then(|m| m.get("cpu")) {
        None => None,
        Some(q) => Some(parse_milli_cpu("limits.cpu", q)?),
    };
    let cpu_req = match req.and_then(|m| m.get("cpu")) {
        None => None,
        Some(q) => Some(parse_milli_cpu("requests.cpu", q)?),
    };
    // Also validate `requests.memory` if present so an unrepresentable request
    // never slips through actuation unnoticed.
    if let Some(q) = req.and_then(|m| m.get("memory")) {
        let _ = parse_bytes_limit("requests.memory", q)?;
    }
    let period = CPU_QUOTA_PERIOD_US;
    let quota = match cpu_lim {
        None | Some(0) => 0,
        Some(cpu_milli) => {
            let scaled = cpu_milli
                .checked_mul(u64::from(period))
                .ok_or_else(|| {
                    err(
                        ErrorKind::Invalid,
                        format!("limits.cpu ({cpu_milli}m) overflows cgroup quota"),
                    )
                })?
                .div_ceil(1000)
                .max(1000);
            u32::try_from(scaled).map_err(|e| {
                err(
                    ErrorKind::Invalid,
                    format!("limits.cpu ({cpu_milli}m) exceeds u32 cgroup quota: {e}"),
                )
            })?
        }
    };
    // Upstream `calculateLinuxResources`: if `requests.cpu` is unset and
    // `limits.cpu` is set, default shares to the limit; if neither is set,
    // leave `cpu_shares = 0` (unset) so BestEffort pods do not require `+cpu`.
    let cpu_shares = match (cpu_req, cpu_lim) {
        (Some(r_milli), _) => milli_cpu_to_shares(r_milli),
        (None, Some(l_milli)) => milli_cpu_to_shares(l_milli),
        (None, None) => 0,
    };
    Ok(ResourceLimits {
        memory_max: mem,
        cpu_quota_us: quota,
        cpu_period_us: if quota == 0 { 0 } else { period },
        pids_max: 0,
        cpu_shares,
    })
}

/// cgroup limits from `c.resources` (requests + limits) for one container's
/// own cgroup.
///
/// A container with **no** CPU request and no CPU limit gets `cpu_shares = 0`
/// ("no CPU request"), which is deliberately distinct from an explicit tiny
/// request (`1m`/`2m` → [`MIN_CPU_SHARES`]): for a container leaf the runtime
/// turns `0` into upstream `MinShares` (`cpu.weight = 1`, never the kernel
/// default `100`) **best effort** — only where the `cpu` controller is
/// delegated — while any explicit nonzero `cpu_shares` (including `2`) fails
/// closed without it (`rustkube_rt::cgroup::UnsetShares::BestEffortFloor`).
///
/// # Errors
/// Any present `cpu` / `memory` quantity is unrepresentable or overflows cgroup units.
pub fn resource_limits(c: &v1::Container) -> Result<ResourceLimits> {
    requirements_limits(&c.resources)
}

pub use crate::pod_resources::{container_oom_score_adj, container_resource_limits};

/// Pod-level parent-cgroup limits from `spec.resources`.
///
/// # Errors
/// Any present `cpu` / `memory` quantity is unrepresentable or overflows cgroup units.
pub fn pod_resource_limits(r: &v1::ResourceRequirements) -> Result<ResourceLimits> {
    requirements_limits(r)
}

/// `<log_root>/<ns>_<name>_<uid>/<container>/<attempt>.log`.
#[must_use]
pub fn log_path(
    log_root: &std::path::Path,
    pod: &v1::Pod,
    container: &str,
    attempt: u32,
) -> String {
    log_root
        .join(log_rel_path(pod, container, attempt))
        .to_string_lossy()
        .into_owned()
}

/// [`log_path`] relative to the log root:
/// `<ns>_<name>_<uid>/<container>/<attempt>.log`.
#[must_use]
pub fn log_rel_path(pod: &v1::Pod, container: &str, attempt: u32) -> String {
    let m = &pod.metadata;
    format!(
        "{}_{}_{}/{container}/{attempt}.log",
        m.namespace, m.name, m.uid
    )
}

/// F-340, upstream `calcRestartCountByLogDir` (`kuberuntime_container.go`):
/// the attempt of a container the runtime has no record of — after a node
/// reboot with a fresh runtime — is one past the highest attempt with a log
/// file in `<log_root>/<ns>_<name>_<uid>/<container>/` ([`log_attempt`]:
/// live `<n>.log` and rotated `<n>.log.<suffix>` alike), so `restartCount`
/// keeps counting and an old attempt's log (and container id) is never
/// reused. `0` when the directory is missing or unreadable. A count only:
/// the logs never supply an exit code or a finish time.
#[must_use]
pub fn restart_count_from_log_dir(
    log_root: &std::path::Path,
    pod: &v1::Pod,
    container: &str,
) -> u32 {
    let m = &pod.metadata;
    let dir = log_root
        .join(format!("{}_{}_{}", m.namespace, m.name, m.uid))
        .join(container);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0u32;
    for e in entries.flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        if let Some(n) = e.file_name().to_str().and_then(log_attempt) {
            count = count.max(n.saturating_add(1));
        }
    }
    count
}

/// The attempt a log file name counts for, as upstream's unanchored
/// `^(\d+)\.log(\..*)?` matches it: leading decimal digits followed by
/// `.log`, whatever comes after (`3.log`, `3.log.<rotation>`, and also
/// `3.logx`). A number past `u32` is skipped (upstream gives up and counts
/// `0`; skipping keeps every smaller attempt counted).
fn log_attempt(name: &str) -> Option<u32> {
    let digits = name.bytes().take_while(u8::is_ascii_digit).count();
    let (n, rest) = name.split_at_checked(digits)?;
    (digits > 0 && rest.starts_with(".log"))
        .then(|| n.parse().ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_projected::ConfigMapData;

    #[test]
    fn actual_exit_and_unknown_history_use_distinct_restart_decisions() {
        let decide: fn(&v1::Container, &v1::PodSpec, i32) -> bool = container_should_restart;
        let mut pod = v1::Pod::default();
        pod.spec.restart_policy = "OnFailure".into();
        for (action, operator, codes) in [
            ("Restart", "In", vec![0, 255]),
            ("RestartAllContainers", "NotIn", vec![1]),
        ] {
            let c = v1::Container {
                name: "app".into(),
                restart_policy: Some("Never".into()),
                restart_policy_rules: vec![v1::ContainerRestartRule {
                    action: action.into(),
                    exit_codes: Some(Box::new(v1::ContainerRestartRuleOnExitCodes {
                        operator: operator.into(),
                        values: codes,
                    })),
                }],
                ..v1::Container::default()
            };
            pod.spec.containers = Some(vec![c.clone()]);
            pod.spec.init_containers = vec![v1::Container {
                name: "init".into(),
                ..c.clone()
            }];
            assert!(container_restartable(&c, &pod.spec));
            assert!(!restarts_on_failure(&c, &pod.spec.restart_policy));
            assert!(!completes_on_success(&c, &pod.spec.restart_policy));
            for (code, expected) in [(0, true), (1, false), (255, true)] {
                assert_eq!(decide(&c, &pod.spec, code), expected);
                for name in ["app", "init"] {
                    assert_eq!(pod_container_should_restart(&pod, name, code), expected);
                }
                assert_eq!(
                    pod_container_should_restart(&pod, "absent", code),
                    code != 0
                );
            }
        }
    }

    /// F-340: upstream `calcRestartCountByLogDir` — one past the highest
    /// `<n>.log` (rotated files count), `0` without logs.
    #[test]
    fn restart_count_from_log_dir_matches_upstream() {
        let root = std::env::temp_dir().join(format!(
            "rk-f340-logs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let mut pod = v1::Pod::default();
        pod.metadata.namespace = "ns".into();
        pod.metadata.name = "p".into();
        pod.metadata.uid = "u1".into();
        assert_eq!(restart_count_from_log_dir(&root, &pod, "c"), 0, "no dir");
        let dir = root.join("ns_p_u1").join("c");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(restart_count_from_log_dir(&root, &pod, "c"), 0, "empty");
        for f in [
            "0.log",
            "2.log.20261214-120000.000000001",
            "x.log",
            "7.txt",
            "-1.log",
            "99999999999.log",
        ] {
            std::fs::write(dir.join(f), b"").unwrap();
        }
        std::fs::create_dir(dir.join("9.log")).unwrap();
        assert_eq!(restart_count_from_log_dir(&root, &pod, "c"), 3);
        std::fs::write(dir.join("5.log"), b"").unwrap();
        assert_eq!(restart_count_from_log_dir(&root, &pod, "c"), 6);
        // Upstream's regex is not anchored at the end: `8.logx` counts 8,
        // and as the highest attempt it decides the count.
        std::fs::write(dir.join("8.logx"), b"").unwrap();
        assert_eq!(restart_count_from_log_dir(&root, &pod, "c"), 9);
        assert_eq!(log_attempt("8.logx"), Some(8));
        assert_eq!(log_attempt("12.log.20261214-120000.000000001"), Some(12));
        assert_eq!(log_attempt("12.lo"), None);
        assert_eq!(log_attempt(".log"), None);
        assert_eq!(restart_count_from_log_dir(&root, &pod, "other"), 0);
        drop(std::fs::remove_dir_all(&root));
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_doubles_caps_and_resets() {
        let b = Backoff::new(
            Duration::from_secs(10),
            Duration::from_secs(300),
            Duration::from_secs(600),
        );
        let mut now = Instant::now();
        let seq: Vec<u64> = (0..7)
            .map(|_| {
                let d = b.next("k", now);
                now += d;
                d.as_secs()
            })
            .collect();
        assert_eq!(seq, vec![10, 20, 40, 80, 160, 300, 300]);
        assert!(b.remaining("k", now, now).is_some());
        assert!(
            b.remaining("k", now, now + Duration::from_secs(301))
                .is_none()
        );
        // Healthy for > 10 min ⇒ starts over.
        assert_eq!(b.next("k", now + Duration::from_secs(601)).as_secs(), 10);
    }

    #[test]
    fn env_resolution_order_and_errors() {
        let mut pod = v1::Pod::default();
        pod.metadata.name = "p".to_owned();
        pod.metadata.namespace = "ns".to_owned();
        let c = v1::Container {
            name: "c".to_owned(),
            env_from: vec![v1::EnvFromSource {
                prefix: "CM_".to_owned(),
                config_map_ref: Some(Box::new(v1::ConfigMapEnvSource {
                    local_object_reference: v1::LocalObjectReference {
                        name: "cfg".to_owned(),
                    },
                    optional: None,
                })),
                secret_ref: None,
            }],
            env: vec![
                v1::EnvVar {
                    name: "A".to_owned(),
                    value: "a".to_owned(),
                    value_from: None,
                },
                v1::EnvVar {
                    name: "B".to_owned(),
                    value: "$(A)-$(CM_k)".to_owned(),
                    value_from: None,
                },
                v1::EnvVar {
                    name: "POD".to_owned(),
                    value: String::new(),
                    value_from: Some(Box::new(v1::EnvVarSource {
                        field_ref: Some(Box::new(v1::ObjectFieldSelector {
                            api_version: "v1".to_owned(),
                            field_path: "metadata.name".to_owned(),
                        })),
                        ..v1::EnvVarSource::default()
                    })),
                },
            ],
            ..v1::Container::default()
        };
        let mut src = VolumeSources::default();
        assert!(
            resolve_env(
                &pod,
                &c,
                &ImageRef::default(),
                &src,
                &PodRuntimeFacts::default()
            )
            .is_err()
        );
        src.config_maps.insert(
            "cfg".to_owned(),
            Some(ConfigMapData {
                data: [("k".to_owned(), "v".to_owned())].into(),
                ..ConfigMapData::default()
            }),
        );
        let img = ImageRef {
            env: vec!["PATH=/bin".to_owned()],
            ..ImageRef::default()
        };
        let env = resolve_env(&pod, &c, &img, &src, &PodRuntimeFacts::default()).unwrap();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("PATH"), Some("/bin"));
        assert_eq!(get("CM_k"), Some("v"));
        assert_eq!(get("B"), Some("a-v"));
        assert_eq!(get("POD"), Some("p"));
    }

    /// R1 P2: the kubelet-injected `KUBERNETES_SERVICE_*` variables are
    /// visible to `$(VAR)` expansion, explicit user env wins over them, and
    /// image `Env` does not block them.
    #[test]
    fn service_env_is_injected_before_expansion_and_user_env_wins() {
        let pod = v1::Pod::default();
        let var = |n: &str, v: &str| v1::EnvVar {
            name: n.to_owned(),
            value: v.to_owned(),
            value_from: None,
        };
        let c = v1::Container {
            env: vec![
                var(
                    "API",
                    "https://$(KUBERNETES_SERVICE_HOST):$(KUBERNETES_SERVICE_PORT)",
                ),
                var("KUBERNETES_SERVICE_PORT", "6443"),
                var("PORT_AFTER", "$(KUBERNETES_SERVICE_PORT)"),
            ],
            ..v1::Container::default()
        };
        let img = ImageRef {
            env: vec!["KUBERNETES_SERVICE_HOST=image.example".to_owned()],
            ..ImageRef::default()
        };
        let svc = kubernetes_service_env("10.96.0.1", 443);
        let env = resolve_env_with_service(
            &pod,
            &c,
            &img,
            &VolumeSources::default(),
            &PodRuntimeFacts::default(),
            &svc,
        )
        .unwrap();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("API"), Some("https://10.96.0.1:443"));
        assert_eq!(get("KUBERNETES_SERVICE_PORT"), Some("6443"));
        assert_eq!(get("PORT_AFTER"), Some("6443"));
        assert_eq!(get("KUBERNETES_SERVICE_HOST"), Some("10.96.0.1"));
        assert_eq!(get("KUBERNETES_PORT_443_TCP_ADDR"), Some("10.96.0.1"));
        assert_eq!(
            env.iter()
                .filter(|(n, _)| n == "KUBERNETES_SERVICE_PORT")
                .count(),
            1
        );
    }

    #[test]
    fn argv_and_policies() {
        let img = ImageRef {
            entrypoint: vec!["/ep".to_owned()],
            cmd: vec!["default".to_owned()],
            ..ImageRef::default()
        };
        let mut c = v1::Container::default();
        assert_eq!(
            container_argv(&c, &img, &[]).unwrap(),
            vec!["/ep", "default"]
        );
        c.args = vec!["x".to_owned()];
        assert_eq!(container_argv(&c, &img, &[]).unwrap(), vec!["/ep", "x"]);
        c.command = vec!["/bin/sh".to_owned()];
        c.args.clear();
        assert_eq!(container_argv(&c, &img, &[]).unwrap(), vec!["/bin/sh"]);
        assert!(should_restart("Always", 0));
        assert!(!should_restart("OnFailure", 0));
        assert!(should_restart("OnFailure", 1));
        assert!(!should_restart("Never", 1));
        c.image = "nginx".to_owned();
        assert_eq!(pull_policy(&c), "Always");
        c.image = "nginx:1.27".to_owned();
        assert_eq!(pull_policy(&c), "IfNotPresent");
        c.image = "registry:5000/nginx".to_owned();
        assert_eq!(pull_policy(&c), "Always");
    }

    /// `ImageVolumeSource.pullPolicy`: explicit values win; omitted defaults
    /// like a container image (`:latest` / untagged → `Always`, otherwise
    /// `IfNotPresent`); an unknown value is refused, never guessed.
    #[test]
    fn image_volume_pull_policy_defaults_like_upstream() {
        let src = |reference: &str, policy: &str| v1::ImageVolumeSource {
            reference: reference.to_owned(),
            pull_policy: policy.to_owned(),
        };
        let kitten = "registry.k8s.io/e2e-test-images/kitten:1.8";
        assert_eq!(
            image_volume_pull_policy(&src(kitten, "Always")),
            Some("Always")
        );
        assert_eq!(
            image_volume_pull_policy(&src(kitten, "Never")),
            Some("Never")
        );
        assert_eq!(
            image_volume_pull_policy(&src(kitten, "")),
            Some("IfNotPresent")
        );
        for untagged in ["busybox", "busybox:latest", "registry:5000/img"] {
            assert_eq!(
                image_volume_pull_policy(&src(untagged, "")),
                Some("Always"),
                "{untagged}"
            );
        }
        assert_eq!(
            image_volume_pull_policy(&src("img@sha256:00", "")),
            Some("IfNotPresent")
        );
        // Upstream `ParseImageName`: a `latest` tag wins over a digest.
        for (img, want) in [
            ("repo:latest@sha256:00", "Always"),
            ("registry:5000/repo:latest@sha256:00", "Always"),
            ("registry:5000/repo@sha256:00", "IfNotPresent"),
            ("repo:1.8@sha256:00", "IfNotPresent"),
        ] {
            assert_eq!(default_pull_policy(img), want, "{img}");
            assert_eq!(image_volume_pull_policy(&src(img, "")), Some(want), "{img}");
        }
        assert_eq!(image_volume_pull_policy(&src(kitten, "always")), None);
        assert_eq!(image_volume_pull_policy(&src(kitten, "Sometimes")), None);
    }

    #[test]
    fn security_context_caps() {
        let pod = v1::Pod::default();
        let mut c = v1::Container::default();
        let base = security_config(&pod, &c, &ImageRef::default()).unwrap();
        assert_eq!(base.capabilities & cap_bit("NET_ADMIN").unwrap(), 0);
        assert_ne!(base.capabilities & cap_bit("CAP_CHOWN").unwrap(), 0);
        c.security_context = Some(Box::new(v1::SecurityContext {
            capabilities: Some(Box::new(v1::Capabilities {
                add: vec!["NET_ADMIN".to_owned()],
                drop: vec!["ALL".to_owned()],
            })),
            run_as_user: Some(1000),
            allow_privilege_escalation: Some(false),
            read_only_root_filesystem: Some(true),
            ..v1::SecurityContext::default()
        }));
        let s = security_config(&pod, &c, &ImageRef::default()).unwrap();
        assert_eq!(s.capabilities, cap_bit("NET_ADMIN").unwrap());
        assert_eq!(s.uid, 1000);
        assert!(s.no_new_privs && s.readonly_rootfs);
    }

    /// F-286: the effective AppArmor profile reaches `SecurityConfig`
    /// (annotation form here; precedence is pinned in `crate::apparmor`), and
    /// a `Localhost` profile without a name is a config error.
    #[test]
    fn security_config_carries_the_apparmor_profile() {
        use crate::runtime::AppArmorProfile;
        let mut pod = v1::Pod::default();
        let mut c = v1::Container {
            name: "app".to_owned(),
            ..v1::Container::default()
        };
        let s = security_config(&pod, &c, &ImageRef::default()).unwrap();
        assert_eq!(s.apparmor_profile, AppArmorProfile::Unset);
        pod.metadata.annotations = Some(std::collections::BTreeMap::from([(
            "container.apparmor.security.beta.kubernetes.io/app".to_owned(),
            "localhost/deny-write".to_owned(),
        )]));
        let s = security_config(&pod, &c, &ImageRef::default()).unwrap();
        assert_eq!(
            s.apparmor_profile,
            AppArmorProfile::Localhost("deny-write".to_owned())
        );
        c.security_context = Some(Box::new(v1::SecurityContext {
            app_armor_profile: Some(Box::new(v1::AppArmorProfile {
                type_: "Localhost".to_owned(),
                localhost_profile: None,
            })),
            ..v1::SecurityContext::default()
        }));
        let e = security_config(&pod, &c, &ImageRef::default()).unwrap_err();
        assert!(
            e.to_string()
                .contains("missing localhost apparmor profile name"),
            "{e}"
        );
    }

    #[test]
    fn proc_mount_and_privileged_pod_detection() {
        let mut pod = v1::Pod::default();
        let mut c = v1::Container::default();
        let s = security_config(&pod, &c, &ImageRef::default()).unwrap();
        assert!(!s.unmasked_proc_mount, "Default procMount keeps masking");
        c.security_context = Some(Box::new(v1::SecurityContext {
            proc_mount: Some("Unmasked".to_owned()),
            ..v1::SecurityContext::default()
        }));
        let s = security_config(&pod, &c, &ImageRef::default()).unwrap();
        assert!(s.unmasked_proc_mount);

        assert!(!has_privileged_container(&pod));
        pod.spec.containers = Some(vec![c]);
        assert!(!has_privileged_container(&pod));
        let privileged = Some(Box::new(v1::SecurityContext {
            privileged: Some(true),
            ..v1::SecurityContext::default()
        }));
        pod.spec.init_containers = vec![v1::Container {
            security_context: privileged.clone(),
            ..v1::Container::default()
        }];
        assert!(has_privileged_container(&pod), "init container");
        pod.spec.init_containers.clear();
        pod.spec.ephemeral_containers = vec![v1::EphemeralContainer {
            ephemeral_container_common: v1::EphemeralContainerCommon {
                security_context: privileged,
                ..v1::EphemeralContainerCommon::default()
            },
            ..v1::EphemeralContainer::default()
        }];
        assert!(has_privileged_container(&pod), "ephemeral container");
    }

    fn image_with_user(user: &str) -> ImageRef {
        ImageRef {
            user: user.to_owned(),
            ..ImageRef::default()
        }
    }

    #[test]
    fn image_user_is_preserved_and_parsed() {
        assert_eq!(parse_image_user("").uid, Some(0));
        assert_eq!(
            parse_image_user("1000:2000"),
            ImageUser {
                uid: Some(1000),
                gid: Some(2000),
                name: String::new(),
                group: "2000".to_owned(),
            }
        );
        assert_eq!(parse_image_user("nginx").name, "nginx");
        let pod = v1::Pod::default();
        let c = v1::Container::default();
        let s = security_config(&pod, &c, &image_with_user("1000:2000")).unwrap();
        assert_eq!(
            (s.uid, s.gid),
            (1000, 2000),
            "image USER applies without runAsUser"
        );
        let s = security_config(&pod, &c, &image_with_user("root")).unwrap();
        assert_eq!(s.uid, 0);
        let e = security_config(&pod, &c, &image_with_user("nginx")).unwrap_err();
        assert_eq!(
            e.kind(),
            ErrorKind::Config,
            "unresolvable user fails closed"
        );
    }

    #[test]
    fn unresolved_image_group_fails_closed_instead_of_gid_0() {
        let pod = v1::Pod::default();
        let c = v1::Container {
            name: "c".to_owned(),
            ..v1::Container::default()
        };
        for user in [
            "1001:app",
            "1001:4294967296",
            "1001:-1",
            "root:wheel",
            ":app",
        ] {
            let e = security_config(&pod, &c, &image_with_user(user)).expect_err(user);
            assert_eq!(e.kind(), ErrorKind::Config, "{user}");
            assert!(e.detail().contains("image group"), "{}", e.detail());
        }
        // runAsUser alone does not resolve a named image group either.
        let mut with_user = c.clone();
        with_user.security_context = Some(Box::new(v1::SecurityContext {
            run_as_user: Some(1001),
            ..v1::SecurityContext::default()
        }));
        assert!(security_config(&pod, &with_user, &image_with_user("1001:app")).is_err());
        // An explicit numeric runAsGroup overrides the image group.
        let mut with_group = c.clone();
        with_group.security_context = Some(Box::new(v1::SecurityContext {
            run_as_group: Some(3000),
            ..v1::SecurityContext::default()
        }));
        let s = security_config(&pod, &with_group, &image_with_user("1001:app")).expect("ok");
        assert_eq!((s.uid, s.gid), (1001, 3000));
        // Numeric groups still resolve.
        let s = security_config(&pod, &c, &image_with_user("1001:2002")).expect("ok");
        assert_eq!((s.uid, s.gid), (1001, 2002));
        // R3 P1.2: the named group `root` fails closed like any other name
        // (`CreateContainerConfigError`), unless a numeric runAsGroup is set.
        let e = security_config(&pod, &c, &image_with_user("1001:root")).expect_err("1001:root");
        assert_eq!(e.kind(), ErrorKind::Config);
        assert!(
            e.detail().contains("image group \"root\""),
            "{}",
            e.detail()
        );
        let s = security_config(&pod, &with_group, &image_with_user("1001:root")).expect("ok");
        assert_eq!((s.uid, s.gid), (1001, 3000));
        let s = security_config(&pod, &c, &image_with_user("1001")).expect("ok");
        assert_eq!((s.uid, s.gid), (1001, 0));
    }

    #[test]
    fn image_account_files_resolve_primary_gid_and_supplemental_groups() {
        let dir = tempfile::tempdir().expect("tempdir");
        let etc = dir.path().join("etc");
        std::fs::create_dir_all(&etc).expect("etc");
        std::fs::write(
            etc.join("passwd"),
            "root:x:0:0:root:/root:/bin/sh\nuser-defined-in-image:x:1000:1000::/home/u:/bin/sh\n",
        )
        .expect("passwd");
        std::fs::write(
            etc.join("group"),
            "root:x:0:\ngroup-defined-in-image:x:50000:user-defined-in-image\n",
        )
        .expect("group");
        let image = ImageRef {
            layers: vec![dir.path().to_path_buf()],
            ..ImageRef::default()
        };
        let mut pod = v1::Pod::default();
        pod.spec.security_context = Some(Box::new(v1::PodSecurityContext {
            run_as_user: Some(1000),
            supplemental_groups: Some(vec![60000]),
            ..v1::PodSecurityContext::default()
        }));
        let c = v1::Container {
            name: "app".to_owned(),
            ..v1::Container::default()
        };
        let s = security_config(&pod, &c, &image).expect("security config");
        assert_eq!((s.uid, s.gid), (1000, 1000));
        assert_eq!(s.groups, vec![50000, 60000]);

        // Strict policy keeps only explicit supplemental groups.
        pod.spec.security_context = Some(Box::new(v1::PodSecurityContext {
            run_as_user: Some(1000),
            supplemental_groups: Some(vec![60000]),
            supplemental_groups_policy: Some("Strict".to_owned()),
            ..v1::PodSecurityContext::default()
        }));
        let strict = security_config(&pod, &c, &image).expect("strict security config");
        assert_eq!((strict.uid, strict.gid), (1000, 1000));
        assert_eq!(strict.groups, vec![60000]);

        // A named image USER resolves through passwd.
        let mut named = image;
        named.user = "user-defined-in-image".to_owned();
        let np = v1::Pod::default();
        let resolved = security_config(&np, &c, &named).expect("named user");
        assert_eq!((resolved.uid, resolved.gid), (1000, 1000));
        assert_eq!(resolved.groups, vec![50000]);
    }

    #[test]
    fn named_image_user_and_group_resolve_from_image_layers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("base");
        let top = dir.path().join("top");
        std::fs::create_dir_all(base.join("etc")).unwrap();
        std::fs::create_dir_all(top.join("etc")).unwrap();
        std::fs::write(
            base.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/sbin/nologin\nnginx:x:101:101:nginx:/var/cache/nginx:/sbin/nologin\n",
        )
        .unwrap();
        std::fs::write(
            base.join("etc/group"),
            "root:x:0:\nnginx:x:101:\napp:x:2001:nginx\n",
        )
        .unwrap();

        let pod = v1::Pod::default();
        let c = v1::Container {
            name: "web".to_owned(),
            ..v1::Container::default()
        };
        let mut img = image_with_user("nginx");
        img.layers = vec![top.clone(), base];
        let s = security_config(&pod, &c, &img).expect("nginx resolved");
        assert_eq!((s.uid, s.gid), (101, 101));

        img.user = "nginx:app".to_owned();
        let s = security_config(&pod, &c, &img).expect("nginx:app resolved");
        assert_eq!((s.uid, s.gid), (101, 2001));

        img.user = "101".to_owned();
        let s = security_config(&pod, &c, &img).expect("primary gid from passwd");
        assert_eq!((s.uid, s.gid), (101, 101));

        // Whiteout in topmost layer hides base `/etc/passwd`.
        std::fs::write(top.join("etc/.wh.passwd"), b"").unwrap();
        img.user = "nginx".to_owned();
        assert!(security_config(&pod, &c, &img).is_err());
    }

    #[test]
    fn parse_and_resolve_stop_signals() {
        assert_eq!(parse_stop_signal("SIGTERM"), Some(15));
        assert_eq!(parse_stop_signal("SIGQUIT"), Some(3));
        assert_eq!(parse_stop_signal("quit"), Some(3));
        assert_eq!(parse_stop_signal("SIGINT"), Some(2));
        assert_eq!(parse_stop_signal("SIGWINCH"), Some(28));
        assert_eq!(parse_stop_signal("SIGRTMIN+3"), Some(37));
        assert_eq!(parse_stop_signal("9"), Some(9));
        assert_eq!(parse_stop_signal("0"), None);
        assert_eq!(parse_stop_signal("99"), None);
        assert_eq!(parse_stop_signal("NOTASIG"), None);

        let img = ImageRef {
            stop_signal: Some(3),
            ..ImageRef::default()
        };
        let mut c = v1::Container::default();
        assert_eq!(resolve_stop_signal(&c, &img), Some(3));
        c.lifecycle = Some(Box::new(v1::Lifecycle {
            stop_signal: Some("SIGUSR1".to_owned()),
            ..v1::Lifecycle::default()
        }));
        assert_eq!(resolve_stop_signal(&c, &img), Some(10));
    }

    #[test]
    fn supplemental_groups_policy_merge_vs_strict_and_file_key_ref() {
        let dir =
            std::env::temp_dir().join(format!("rk-kubelet-wave3a-test-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let layer = dir.join("layer");
        let vol_dir = dir.join("vol");
        std::fs::create_dir_all(layer.join("etc")).unwrap();
        std::fs::create_dir_all(&vol_dir).unwrap();
        std::fs::write(layer.join("etc/passwd"), "app:x:1000:1000::/:/bin/sh\n").unwrap();
        std::fs::write(
            layer.join("etc/group"),
            "app:x:1000:\nextra:x:5000:app\nwheel:x:10:root,app\n",
        )
        .unwrap();
        std::fs::write(
            vol_dir.join("config.env"),
            "# comment\nFOO=bar\nQUOTED=\"baz\"\n",
        )
        .unwrap();

        let mut img = image_with_user("1000:1000");
        img.layers = vec![layer];

        let mut pod = v1::Pod::default();
        pod.spec.security_context = Some(Box::new(v1::PodSecurityContext {
            supplemental_groups: Some(vec![2000]),
            ..v1::PodSecurityContext::default()
        }));
        let mut c = v1::Container {
            name: "app".to_owned(),
            ..v1::Container::default()
        };
        // Default / Merge includes /etc/group entries (5000, 10) alongside 2000.
        let merged = security_config(&pod, &c, &img).unwrap();
        assert!(merged.groups.contains(&2000));
        assert!(merged.groups.contains(&5000));
        assert!(merged.groups.contains(&10));

        // Strict keeps only explicit pod supplementalGroups (2000).
        pod.spec
            .security_context
            .as_deref_mut()
            .unwrap()
            .supplemental_groups_policy = Some("Strict".to_owned());
        let strict = security_config(&pod, &c, &img).unwrap();
        assert_eq!(strict.groups, vec![2000]);
        let merged_user = container_user_from_security(&merged).linux.unwrap();
        assert_eq!(merged_user.uid, 1000);
        assert_eq!(merged_user.gid, 1000);
        assert_eq!(merged_user.supplemental_groups[0], 1000);
        assert!(merged_user.supplemental_groups.contains(&2000));
        assert!(merged_user.supplemental_groups.contains(&5000));
        let strict_user = container_user_from_security(&strict).linux.unwrap();
        assert_eq!(strict_user.supplemental_groups, vec![1000, 2000]);

        // An explicit runAsUser overriding a named image USER resolves
        // /etc/group membership for runAsUser's UID rather than the image user.
        let mut named_img = image_with_user("app");
        named_img.layers = img.layers.clone();
        let mut override_pod = v1::Pod::default();
        override_pod.spec.security_context = Some(Box::new(v1::PodSecurityContext {
            run_as_user: Some(2001),
            supplemental_groups: Some(vec![3000]),
            ..v1::PodSecurityContext::default()
        }));
        let overridden = security_config(&override_pod, &c, &named_img).unwrap();
        assert_eq!(overridden.uid, 2001);
        assert_eq!(overridden.groups, vec![3000]);

        // fileKeyRef resolves keys from mounted volume files and respects optional.
        c.env = vec![
            v1::EnvVar {
                name: "FROM_FILE".to_owned(),
                value_from: Some(Box::new(v1::EnvVarSource {
                    file_key_ref: Some(Box::new(v1::FileKeySelector {
                        volume_name: "cfg".to_owned(),
                        path: "config.env".to_owned(),
                        key: "QUOTED".to_owned(),
                        optional: None,
                    })),
                    ..v1::EnvVarSource::default()
                })),
                ..v1::EnvVar::default()
            },
            v1::EnvVar {
                name: "MISSING_OPT".to_owned(),
                value_from: Some(Box::new(v1::EnvVarSource {
                    file_key_ref: Some(Box::new(v1::FileKeySelector {
                        volume_name: "cfg".to_owned(),
                        path: "config.env".to_owned(),
                        key: "NOPE".to_owned(),
                        optional: Some(true),
                    })),
                    ..v1::EnvVarSource::default()
                })),
                ..v1::EnvVar::default()
            },
        ];
        let mut vols = crate::volumes::PodVolumes::default();
        vols.paths.insert("cfg".to_owned(), vol_dir);
        let env = resolve_env_with_service_and_volumes(
            &pod,
            &c,
            &img,
            &VolumeSources::default(),
            &PodRuntimeFacts::default(),
            &[],
            Some(&vols),
        )
        .unwrap();
        assert_eq!(env, vec![("FROM_FILE".to_owned(), "baz".to_owned())]);
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn run_as_non_root_is_enforced_like_upstream() {
        let mut pod = v1::Pod::default();
        pod.metadata.name = "p".to_owned();
        pod.spec.security_context = Some(Box::new(v1::PodSecurityContext {
            run_as_non_root: Some(true),
            ..v1::PodSecurityContext::default()
        }));
        let c = v1::Container {
            name: "c".to_owned(),
            ..v1::Container::default()
        };
        for (user, ok) in [
            ("", false),
            ("0", false),
            ("0:0", false),
            ("root", false),
            ("nginx", false),
            ("1000", true),
            ("65532:65532", true),
        ] {
            let r = security_config(&pod, &c, &image_with_user(user));
            assert_eq!(r.is_ok(), ok, "image user {user:?}");
            if let Err(e) = r {
                assert_eq!(e.kind(), ErrorKind::Config);
            }
        }
        let e = security_config(&pod, &c, &image_with_user("")).unwrap_err();
        assert!(
            e.detail().contains("image will run as root"),
            "{}",
            e.detail()
        );
        // Explicit runAsUser wins over the image, and 0 is refused.
        let mut c2 = c;
        c2.security_context = Some(Box::new(v1::SecurityContext {
            run_as_user: Some(0),
            ..v1::SecurityContext::default()
        }));
        let e = security_config(&pod, &c2, &image_with_user("1000")).unwrap_err();
        assert!(e.detail().contains("runAsUser breaks non-root policy"));
        c2.security_context = Some(Box::new(v1::SecurityContext {
            run_as_user: Some(1001),
            ..v1::SecurityContext::default()
        }));
        assert_eq!(
            security_config(&pod, &c2, &image_with_user("nginx"))
                .unwrap()
                .uid,
            1001
        );
        // Container-level runAsNonRoot: false overrides the pod.
        c2.security_context = Some(Box::new(v1::SecurityContext {
            run_as_non_root: Some(false),
            ..v1::SecurityContext::default()
        }));
        assert_eq!(
            security_config(&pod, &c2, &image_with_user(""))
                .unwrap()
                .uid,
            0
        );
    }

    #[test]
    fn resource_limits_rejects_unrepresentable_quantities_and_computes_cpu_shares() {
        use std::collections::BTreeMap;
        let mut c = v1::Container {
            name: "app".to_owned(),
            ..v1::Container::default()
        };
        // Absent quantities -> unlimited and `cpu_shares = 0` ("no CPU
        // request", the runtime's best-effort `MinShares` floor), never the
        // explicit-request value `MIN_CPU_SHARES`.
        let empty = resource_limits(&c).unwrap();
        assert_eq!(empty.memory_max, 0);
        assert_eq!(empty.cpu_quota_us, 0);
        assert_eq!(empty.cpu_period_us, 0);
        assert_eq!(empty.cpu_shares, 0);
        assert_eq!(pod_resource_limits(&c.resources).unwrap().cpu_shares, 0);

        // Memory-only container: still no CPU request.
        c.resources.requests = Some(BTreeMap::from([(
            "memory".to_owned(),
            rk_api_meta::Quantity::parse("35Mi").unwrap(),
        )]));
        assert_eq!(resource_limits(&c).unwrap().cpu_shares, 0);

        // Request-only CPU computes shares with no quota.
        c.resources.requests = Some(BTreeMap::from([(
            "cpu".to_owned(),
            rk_api_meta::Quantity::parse("500m").unwrap(),
        )]));
        let req_only = resource_limits(&c).unwrap();
        assert_eq!(req_only.cpu_quota_us, 0);
        assert_eq!(req_only.cpu_shares, 512);

        // Negative or i64-overflowing quantities are rejected instead of collapsing to 0.
        c.resources.limits = Some(BTreeMap::from([(
            "memory".to_owned(),
            rk_api_meta::Quantity::parse("-100Mi").unwrap(),
        )]));
        assert!(resource_limits(&c).is_err());

        c.resources.limits = Some(BTreeMap::from([(
            "memory".to_owned(),
            rk_api_meta::Quantity::parse("99999999999999999999999").unwrap(),
        )]));
        assert!(resource_limits(&c).is_err());

        c.resources.limits = Some(BTreeMap::from([(
            "cpu".to_owned(),
            rk_api_meta::Quantity::parse("99999999999999999999").unwrap(),
        )]));
        assert!(resource_limits(&c).is_err());
    }

    /// Upstream conformance `Pod InPlace Resize Container` cgroup
    /// expectations (`test/e2e/common/node/framework/cgroups`): `cpu.max`
    /// quota is `MilliCPUToQuota` (floor `1000`, period `100000`), no limit is
    /// `max`, and `cpu.weight` follows `MilliCPUToShares` (floor `2`).
    #[test]
    fn resize_cgroup_values_match_upstream_conformance_expectations() {
        use std::collections::BTreeMap;
        let res = |req: &[(&str, &str)], lim: &[(&str, &str)]| {
            let m = |kv: &[(&str, &str)]| {
                (!kv.is_empty()).then(|| {
                    kv.iter()
                        .map(|(k, v)| ((*k).to_owned(), rk_api_meta::Quantity::parse(v).unwrap()))
                        .collect::<BTreeMap<_, _>>()
                })
            };
            let c = v1::Container {
                name: "c".to_owned(),
                resources: v1::ResourceRequirements {
                    requests: m(req),
                    limits: m(lim),
                    ..v1::ResourceRequirements::default()
                },
                ..v1::Container::default()
            };
            resource_limits(&c).unwrap()
        };
        // "6 containers": c1 CPU request only -> + CPU limit.
        let c1_before = res(&[("cpu", "20m")], &[]);
        assert_eq!((c1_before.cpu_quota_us, c1_before.cpu_shares), (0, 20));
        let c1_after = res(&[("cpu", "25m")], &[("cpu", "35m")]);
        assert_eq!(
            (
                c1_after.cpu_quota_us,
                c1_after.cpu_period_us,
                c1_after.cpu_shares
            ),
            (3500, CPU_QUOTA_PERIOD_US, 25)
        );
        // c2 memory request only -> + memory limit: still no CPU request.
        let c2_after = res(&[("memory", "30Mi")], &[("memory", "50Mi")]);
        assert_eq!(c2_after.memory_max, 50 << 20);
        assert_eq!((c2_after.cpu_quota_us, c2_after.cpu_shares), (0, 0));
        // An explicit tiny request is NOT "no request": 1m/2m -> 2 (explicit),
        // which the runtime enforces fail-closed (unlike the `0` floor).
        assert_eq!(res(&[("cpu", "1m")], &[]).cpu_shares, MIN_CPU_SHARES);
        assert_eq!(res(&[("cpu", "2m")], &[]).cpu_shares, MIN_CPU_SHARES);
        // c5 memory only -> + CPU request: shares (and so cpu.weight) never decrease.
        let c5_before = res(&[("memory", "35Mi")], &[]);
        let c5_after = res(&[("cpu", "20m"), ("memory", "40Mi")], &[]);
        assert!(c5_after.cpu_shares >= c5_before.cpu_shares);
        // Rollback removing the CPU limit -> unlimited quota (`max 100000`).
        assert_eq!(res(&[("cpu", "20m")], &[]).cpu_quota_us, 0);
        // "resize with equivalents": 2m/10m -> 1m/5m are the same cgroup values.
        let eq_before = res(&[("cpu", "2m")], &[("cpu", "10m")]);
        let eq_after = res(&[("cpu", "1m")], &[("cpu", "5m")]);
        assert_eq!((eq_before.cpu_quota_us, eq_before.cpu_shares), (1000, 2));
        assert_eq!(eq_before, eq_after);
        // Limit-only CPU: shares default to the limit (upstream).
        assert_eq!(res(&[], &[("cpu", "500m")]).cpu_shares, 512);
    }

    #[test]
    fn security_config_propagates_explicit_and_inherited_seccomp_for_ephemeral_containers() {
        let img = ImageRef::default();
        let mut pod = v1::Pod::default();
        pod.spec.security_context = Some(Box::new(v1::PodSecurityContext {
            seccomp_profile: Some(Box::new(v1::SeccompProfile {
                type_: "RuntimeDefault".to_owned(),
                localhost_profile: None,
                ..v1::SeccompProfile::default()
            })),
            ..v1::PodSecurityContext::default()
        }));
        // Ephemeral container without its own seccompProfile inherits pod RuntimeDefault.
        let ec_inherit = v1::EphemeralContainer {
            ephemeral_container_common: v1::EphemeralContainerCommon {
                name: "dbg-inherit".to_owned(),
                image: "busybox".to_owned(),
                ..v1::EphemeralContainerCommon::default()
            },
            target_container_name: "app".to_owned(),
        };
        let as_ctr =
            rk_api_core::validation::ephemeral_as_container(&ec_inherit.ephemeral_container_common);
        let sec = security_config(&pod, &as_ctr, &img).unwrap();
        assert_eq!(sec.seccomp_profile, SeccompProfile::RuntimeDefault);

        // Explicit container Localhost overrides pod RuntimeDefault.
        let ec_local = v1::EphemeralContainer {
            ephemeral_container_common: v1::EphemeralContainerCommon {
                name: "dbg-local".to_owned(),
                image: "busybox".to_owned(),
                security_context: Some(Box::new(v1::SecurityContext {
                    seccomp_profile: Some(Box::new(v1::SeccompProfile {
                        type_: "Localhost".to_owned(),
                        localhost_profile: Some("profiles/audit.json".to_owned()),
                        ..v1::SeccompProfile::default()
                    })),
                    ..v1::SecurityContext::default()
                })),
                ..v1::EphemeralContainerCommon::default()
            },
            target_container_name: "app".to_owned(),
        };
        let as_ctr_local =
            rk_api_core::validation::ephemeral_as_container(&ec_local.ephemeral_container_common);
        let sec_local = security_config(&pod, &as_ctr_local, &img).unwrap();
        assert_eq!(
            sec_local.seccomp_profile,
            SeccompProfile::Localhost("profiles/audit.json".to_owned())
        );

        // Traversal or empty localhostProfile fails closed.
        let mut bad_ctr = as_ctr_local;
        bad_ctr
            .security_context
            .as_deref_mut()
            .unwrap()
            .seccomp_profile = Some(Box::new(v1::SeccompProfile {
            type_: "Localhost".to_owned(),
            localhost_profile: Some("../escape.json".to_owned()),
            ..v1::SeccompProfile::default()
        }));
        assert!(security_config(&pod, &bad_ctr, &img).is_err());
    }

    #[test]
    fn privileged_regular_and_ephemeral_containers_resolve_unconfined_seccomp() {
        let img = ImageRef::default();
        let privileged_sc = || {
            Some(Box::new(v1::SecurityContext {
                privileged: Some(true),
                ..v1::SecurityContext::default()
            }))
        };
        for pod_profile in [
            v1::SeccompProfile {
                type_: "RuntimeDefault".to_owned(),
                localhost_profile: None,
                ..v1::SeccompProfile::default()
            },
            v1::SeccompProfile {
                type_: "Localhost".to_owned(),
                localhost_profile: Some("profiles/deny-mount.json".to_owned()),
                ..v1::SeccompProfile::default()
            },
        ] {
            let mut pod = v1::Pod::default();
            pod.spec.security_context = Some(Box::new(v1::PodSecurityContext {
                seccomp_profile: Some(Box::new(pod_profile.clone())),
                ..v1::PodSecurityContext::default()
            }));

            // Regular privileged container inherits nothing: Unconfined.
            let regular = v1::Container {
                name: "app".to_owned(),
                image: "busybox".to_owned(),
                security_context: privileged_sc(),
                ..v1::Container::default()
            };
            let sec = security_config(&pod, &regular, &img).unwrap();
            assert!(sec.privileged);
            assert_eq!(
                sec.seccomp_profile,
                SeccompProfile::Unconfined,
                "privileged regular container under pod {:?}",
                pod_profile.type_
            );

            // Privileged ephemeral (kubectl debug --profile=sysadmin) container.
            let ec = v1::EphemeralContainer {
                ephemeral_container_common: v1::EphemeralContainerCommon {
                    name: "dbg".to_owned(),
                    image: "busybox".to_owned(),
                    security_context: privileged_sc(),
                    ..v1::EphemeralContainerCommon::default()
                },
                target_container_name: "app".to_owned(),
            };
            let as_ctr =
                rk_api_core::validation::ephemeral_as_container(&ec.ephemeral_container_common);
            let sec = security_config(&pod, &as_ctr, &img).unwrap();
            assert!(sec.privileged);
            assert_eq!(
                sec.seccomp_profile,
                SeccompProfile::Unconfined,
                "privileged ephemeral container under pod {:?}",
                pod_profile.type_
            );

            // Even an explicit container-level profile is overridden for privileged.
            let mut explicit = regular.clone();
            explicit
                .security_context
                .as_deref_mut()
                .unwrap()
                .seccomp_profile = Some(Box::new(pod_profile));
            assert_eq!(
                security_config(&pod, &explicit, &img)
                    .unwrap()
                    .seccomp_profile,
                SeccompProfile::Unconfined
            );

            // Non-privileged sibling still inherits the pod profile.
            let mut plain = regular;
            plain.security_context = None;
            assert_ne!(
                security_config(&pod, &plain, &img).unwrap().seccomp_profile,
                SeccompProfile::Unconfined
            );
            // privileged: Some(false) is not privileged.
            plain.security_context = Some(Box::new(v1::SecurityContext {
                privileged: Some(false),
                ..v1::SecurityContext::default()
            }));
            assert_ne!(
                security_config(&pod, &plain, &img).unwrap().seccomp_profile,
                SeccompProfile::Unconfined
            );
        }
    }

    fn svc(ns: &str, name: &str, ip: &str, ports: &[(&str, i32, &str)]) -> v1::Service {
        let mut s = v1::Service::default();
        s.metadata.namespace = ns.to_owned();
        s.metadata.name = name.to_owned();
        s.spec.cluster_ip = ip.to_owned();
        s.spec.ports = ports
            .iter()
            .map(|(n, p, proto)| v1::ServicePort {
                name: (*n).to_owned(),
                port: *p,
                protocol: (*proto).to_owned(),
                ..v1::ServicePort::default()
            })
            .collect();
        s
    }

    #[test]
    fn service_link_env_matches_upstream_from_services() {
        let env = service_link_env(&svc(
            "ns",
            "my-svc",
            "fd00::1",
            &[("", 53, "UDP"), ("metrics", 9090, "")],
        ));
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("MY_SVC_SERVICE_HOST"), Some("fd00::1"));
        assert_eq!(get("MY_SVC_SERVICE_PORT"), Some("53"));
        assert_eq!(get("MY_SVC_SERVICE_PORT_METRICS"), Some("9090"));
        assert_eq!(get("MY_SVC_PORT"), Some("udp://[fd00::1]:53"));
        assert_eq!(get("MY_SVC_PORT_53_UDP"), Some("udp://[fd00::1]:53"));
        assert_eq!(get("MY_SVC_PORT_53_UDP_PROTO"), Some("udp"));
        assert_eq!(get("MY_SVC_PORT_9090_TCP"), Some("tcp://[fd00::1]:9090"));
        assert_eq!(get("MY_SVC_PORT_9090_TCP_ADDR"), Some("fd00::1"));
        // No cluster IP (headless / ExternalName) or no ports: nothing.
        assert!(service_link_env(&svc("ns", "h", "None", &[("", 80, "TCP")])).is_empty());
        assert!(service_link_env(&svc("ns", "x", "", &[("", 80, "TCP")])).is_empty());
        assert!(service_link_env(&svc("ns", "p", "10.0.0.1", &[])).is_empty());
    }

    #[test]
    fn master_service_env_uses_the_service_link_formatter() {
        let env = kubernetes_service_env("fd00:10:96::1", 6443);
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("KUBERNETES_SERVICE_HOST"), Some("fd00:10:96::1"));
        assert_eq!(get("KUBERNETES_SERVICE_PORT"), Some("6443"));
        assert_eq!(get("KUBERNETES_SERVICE_PORT_HTTPS"), Some("6443"));
        assert_eq!(get("KUBERNETES_PORT"), Some("tcp://[fd00:10:96::1]:6443"));
        assert_eq!(
            get("KUBERNETES_PORT_6443_TCP"),
            Some("tcp://[fd00:10:96::1]:6443")
        );
        assert_eq!(get("KUBERNETES_PORT_6443_TCP_ADDR"), Some("fd00:10:96::1"));
        assert_eq!(get("KUBERNETES_PORT_443_TCP"), None);
        // Identical to the link env of the equivalent `default/kubernetes`.
        assert_eq!(
            kubernetes_service_env("10.96.0.1", 443),
            service_link_env(&svc(
                "default",
                "kubernetes",
                "10.96.0.1",
                &[("https", 443, "TCP")]
            ))
        );
    }

    #[test]
    fn pod_service_env_honours_enable_service_links_and_namespace() {
        let master = kubernetes_service_env("10.96.0.1", 443);
        let services = vec![
            svc("ns", "foo", "10.0.0.2", &[("", 80, "TCP")]),
            svc("other", "bar", "10.0.0.3", &[("", 80, "TCP")]),
        ];
        let mut pod = v1::Pod::default();
        pod.metadata.namespace = "ns".to_owned();
        let env = pod_service_env(&pod, &services, &master);
        let has = |e: &[(String, String)], k: &str| e.iter().any(|(n, _)| n == k);
        assert!(has(&env, "FOO_SERVICE_HOST") && has(&env, "KUBERNETES_SERVICE_HOST"));
        assert!(
            !has(&env, "BAR_SERVICE_HOST"),
            "other namespaces never leak in"
        );
        pod.spec.enable_service_links = Some(false);
        let env = pod_service_env(&pod, &services, &master);
        assert!(!has(&env, "FOO_SERVICE_HOST"));
        assert!(
            has(&env, "KUBERNETES_SERVICE_HOST"),
            "master service always present"
        );
        // A same-namespace `kubernetes` Service replaces the master variables.
        pod.spec.enable_service_links = None;
        let local = vec![svc(
            "ns",
            "kubernetes",
            "10.0.0.9",
            &[("https", 443, "TCP")],
        )];
        let env = pod_service_env(&pod, &local, &master);
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("KUBERNETES_SERVICE_HOST"), Some("10.0.0.9"));
        assert_eq!(
            env.iter()
                .filter(|(n, _)| n == "KUBERNETES_SERVICE_HOST")
                .count(),
            1
        );
    }
}
