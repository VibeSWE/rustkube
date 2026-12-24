//! `PodSecurity` built-in admission plugin (Pod Security Standards).
//!
//! Mirrors upstream `k8s.io/pod-security-admission` (Kubernetes v1.37.3):
//!
//! * The namespace labels `pod-security.kubernetes.io/{enforce,audit,warn}`
//!   select a level (`privileged`, `baseline`, `restricted`) and the
//!   `…-version` labels a policy version (`latest` or `v1.<minor>`).
//!   Missing labels default to `privileged:latest`; an invalid level fails
//!   closed to `restricted`, an invalid version to `latest`. Like upstream
//!   `PolicyToEvaluate`, `warn` follows an explicitly set, more restrictive
//!   `enforce` level when no `warn` label is present.
//! * **Pods** (`CREATE`, significant `UPDATE`s and
//!   `pods/ephemeralcontainers`): an `enforce` violation is a `403 Forbidden`
//!   (`violates PodSecurity "<level>:<version>": <reason> (<detail>), …`),
//!   a `warn` violation adds a `would violate PodSecurity …` warning, an
//!   `audit` violation adds the `pod-security.kubernetes.io/audit-violations`
//!   audit annotation.
//! * **Pod-template controllers** (Deployment, ReplicaSet, DaemonSet,
//!   StatefulSet, ReplicationController, Job, CronJob) are never denied:
//!   only `warn` / `audit` apply, on their pod template.
//! * **Namespaces**: invalid `pod-security.kubernetes.io/*` labels are a
//!   `403 Forbidden`; tightening `enforce` warns about existing Pods that
//!   would violate the new level.
//!
//! Every check of the upstream registry is implemented with the upstream
//! reason / detail wording and evaluation order (`check_*.go` file order),
//! including the restricted overrides of `seccompProfile_baseline` and
//! `capabilities_baseline`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use rk_api_core::{Container, Pod, PodSpec, SecurityContext, Volume};
use rk_api_meta::{GroupResource, ObjectMeta};

use crate::error::AdmissionError;
use crate::lookup::ClusterStateLookup;
use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "PodSecurity";

/// `pod-security.kubernetes.io/enforce` namespace label.
pub const ENFORCE_LEVEL_LABEL: &str = "pod-security.kubernetes.io/enforce";
/// `pod-security.kubernetes.io/enforce-version` namespace label.
pub const ENFORCE_VERSION_LABEL: &str = "pod-security.kubernetes.io/enforce-version";
/// `pod-security.kubernetes.io/audit` namespace label.
pub const AUDIT_LEVEL_LABEL: &str = "pod-security.kubernetes.io/audit";
/// `pod-security.kubernetes.io/audit-version` namespace label.
pub const AUDIT_VERSION_LABEL: &str = "pod-security.kubernetes.io/audit-version";
/// `pod-security.kubernetes.io/warn` namespace label.
pub const WARN_LEVEL_LABEL: &str = "pod-security.kubernetes.io/warn";
/// `pod-security.kubernetes.io/warn-version` namespace label.
pub const WARN_VERSION_LABEL: &str = "pod-security.kubernetes.io/warn-version";

/// Audit annotation carrying the evaluated enforce policy.
pub const AUDIT_ANNOTATION_ENFORCE_POLICY: &str = "pod-security.kubernetes.io/enforce-policy";
/// Audit annotation carrying `audit`-level violations.
pub const AUDIT_ANNOTATION_AUDIT_VIOLATIONS: &str = "pod-security.kubernetes.io/audit-violations";

/// Legacy pod-level seccomp alpha annotation (`v1.0`–`v1.18` baseline policy).
pub const SECCOMP_POD_ANNOTATION: &str = "seccomp.security.alpha.kubernetes.io/pod";
/// Legacy container-level seccomp alpha annotation prefix (`v1.0`–`v1.18` baseline policy).
pub const SECCOMP_CONTAINER_ANNOTATION_PREFIX: &str =
    "container.seccomp.security.alpha.kubernetes.io/";

/// Latest policy minor version this implementation knows (`v1.38`).
pub const LATEST_MINOR: u16 = 38;

/// Pod Security Admission exemptions (upstream
/// `PodSecurityConfiguration.exemptions`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PodSecurityExemptions {
    /// Authenticated usernames exempt from Pod Security enforcement, auditing
    /// and warnings on Pods and pod-template controllers.
    pub usernames: BTreeSet<String>,
    /// Namespaces exempt from Pod Security enforcement, auditing and warnings
    /// (and from namespace-level enforcement checks on existing Pods).
    pub namespaces: BTreeSet<String>,
    /// `spec.runtimeClassName` values exempt from Pod Security enforcement,
    /// auditing and warnings.
    pub runtime_classes: BTreeSet<String>,
}

impl PodSecurityExemptions {
    /// Empty exemption set (nothing exempt).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds exempt authenticated usernames.
    #[must_use]
    pub fn with_usernames<I, S>(mut self, usernames: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.usernames.extend(usernames.into_iter().map(Into::into));
        self
    }

    /// Adds exempt namespace names.
    #[must_use]
    pub fn with_namespaces<I, S>(mut self, namespaces: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.namespaces
            .extend(namespaces.into_iter().map(Into::into));
        self
    }

    /// Adds exempt `runtimeClassName` values.
    #[must_use]
    pub fn with_runtime_classes<I, S>(mut self, runtime_classes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.runtime_classes
            .extend(runtime_classes.into_iter().map(Into::into));
        self
    }

    /// Whether `username` is exempt.
    #[must_use]
    pub fn is_username_exempt(&self, username: &str) -> bool {
        !username.is_empty() && self.usernames.contains(username)
    }

    /// Whether `namespace` is exempt.
    #[must_use]
    pub fn is_namespace_exempt(&self, namespace: &str) -> bool {
        !namespace.is_empty() && self.namespaces.contains(namespace)
    }

    /// Whether `runtime_class` is exempt.
    #[must_use]
    pub fn is_runtime_class_exempt(&self, runtime_class: Option<&str>) -> bool {
        runtime_class.is_some_and(|rc| !rc.is_empty() && self.runtime_classes.contains(rc))
    }
}

/// Pod Security Standards level.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum Level {
    /// Unrestricted.
    Privileged = 0,
    /// Minimally restrictive (known privilege escalations prevented).
    Baseline = 1,
    /// Hardened best practices.
    Restricted = 2,
}

impl Level {
    /// The label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Privileged => "privileged",
            Self::Baseline => "baseline",
            Self::Restricted => "restricted",
        }
    }

    /// Upstream `ParseLevel`: an unknown value fails closed to `restricted`.
    ///
    /// # Errors
    /// The upstream "must be one of" message when `s` is not a level.
    pub fn parse(s: &str) -> Result<Self, (Self, String)> {
        match s {
            "privileged" => Ok(Self::Privileged),
            "baseline" => Ok(Self::Baseline),
            "restricted" => Ok(Self::Restricted),
            _ => Err((
                Self::Restricted,
                "must be one of privileged, baseline, restricted".to_owned(),
            )),
        }
    }
}

/// Policy version: `None` = `latest`, `Some(minor)` = `v1.<minor>`.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct Version(Option<u16>);

impl Version {
    /// `latest`.
    pub const LATEST: Self = Self(None);

    /// `v1.<minor>`.
    #[must_use]
    pub const fn v1(minor: u16) -> Self {
        Self(Some(minor))
    }

    /// Upstream `ParseVersion` (`latest` or `v1.<minor>`; an invalid value
    /// evaluates as `latest`).
    ///
    /// # Errors
    /// The upstream message for a malformed version.
    pub fn parse(s: &str) -> Result<Self, (Self, String)> {
        if s == "latest" {
            return Ok(Self::LATEST);
        }
        let bad = || {
            (
                Self::LATEST,
                "must be 'latest' or of the form v1.x, e.g. v1.38".to_owned(),
            )
        };
        let minor = s.strip_prefix("v1.").ok_or_else(bad)?;
        if minor.is_empty() || !minor.bytes().all(|b| b.is_ascii_digit()) || minor.len() > 4 {
            return Err(bad());
        }
        if minor.len() > 1 && minor.starts_with('0') {
            return Err(bad());
        }
        minor.parse::<u16>().map(Self::v1).map_err(|_e| bad())
    }

    /// The effective minor version for check selection (`latest` and
    /// future versions evaluate with the newest checks).
    #[must_use]
    pub fn effective_minor(self) -> u16 {
        self.0.map_or(LATEST_MINOR, |m| m.min(LATEST_MINOR))
    }

    fn at_least(self, minor: u16) -> bool {
        self.effective_minor() >= minor
    }
}

impl core::fmt::Display for Version {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            None => f.write_str("latest"),
            Some(m) => write!(f, "v1.{m}"),
        }
    }
}

/// One `(level, version)` pair.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct LevelVersion {
    /// Level.
    pub level: Level,
    /// Version.
    pub version: Version,
}

impl LevelVersion {
    const PRIVILEGED_LATEST: Self = Self {
        level: Level::Privileged,
        version: Version::LATEST,
    };
}

impl core::fmt::Display for LevelVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}:{}", self.level.as_str(), self.version)
    }
}

/// The `enforce` / `audit` / `warn` policy of a namespace.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct Policy {
    /// Denies violating Pods.
    pub enforce: LevelVersion,
    /// Records violations as audit annotations.
    pub audit: LevelVersion,
    /// Returns violations as warnings.
    pub warn: LevelVersion,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enforce: LevelVersion::PRIVILEGED_LATEST,
            audit: LevelVersion::PRIVILEGED_LATEST,
            warn: LevelVersion::PRIVILEGED_LATEST,
        }
    }
}

/// Upstream `PolicyToEvaluate` over namespace `labels`: the effective
/// policy and the label errors as `(label, value, message)`.
#[must_use]
pub fn policy_to_evaluate(
    labels: Option<&BTreeMap<String, String>>,
) -> (Policy, Vec<(&'static str, String, String)>) {
    let mut p = Policy::default();
    let mut errs = Vec::new();
    let Some(labels) = labels else {
        return (p, errs);
    };
    let mut level = |label: &'static str, slot: &mut Level| -> bool {
        let Some(v) = labels.get(label) else {
            return false;
        };
        match Level::parse(v) {
            Ok(l) => {
                *slot = l;
                true
            }
            Err((l, msg)) => {
                *slot = l;
                errs.push((label, v.clone(), msg));
                false
            }
        }
    };
    let has_enforce = level(ENFORCE_LEVEL_LABEL, &mut p.enforce.level);
    level(AUDIT_LEVEL_LABEL, &mut p.audit.level);
    let has_warn_label = labels.contains_key(WARN_LEVEL_LABEL);
    level(WARN_LEVEL_LABEL, &mut p.warn.level);
    let mut version = |label: &'static str, slot: &mut Version| {
        if let Some(v) = labels.get(label) {
            match Version::parse(v) {
                Ok(ver) => *slot = ver,
                Err((ver, msg)) => {
                    *slot = ver;
                    errs.push((label, v.clone(), msg));
                }
            }
        }
    };
    version(ENFORCE_VERSION_LABEL, &mut p.enforce.version);
    version(AUDIT_VERSION_LABEL, &mut p.audit.version);
    let has_warn_version = labels.contains_key(WARN_VERSION_LABEL);
    version(WARN_VERSION_LABEL, &mut p.warn.version);
    // Default warn to the enforce level when explicitly set to a more
    // restrictive level.
    if !has_warn_label && has_enforce && p.enforce.level > p.warn.level {
        p.warn.level = p.enforce.level;
        if !has_warn_version {
            p.warn.version = p.enforce.version;
        }
    }
    (p, errs)
}

/// One failed check: upstream `ForbiddenReason` / `ForbiddenDetail`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Violation {
    /// Short reason (e.g. `allowPrivilegeEscalation != false`).
    pub reason: String,
    /// Detail (may be empty).
    pub detail: String,
}

fn violation(reason: impl Into<String>, detail: impl Into<String>) -> Violation {
    Violation {
        reason: reason.into(),
        detail: detail.into(),
    }
}

/// `"a", "b"` (upstream `joinQuote`).
fn join_quote<S: AsRef<str>>(items: &[S]) -> String {
    let mut out = String::new();
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&quote(s.as_ref()));
    }
    out
}

/// Go `%q` for the printable ASCII subset (escapes `"` and `\`).
fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn pluralize<'a>(singular: &'a str, plural: &'a str, n: usize) -> &'a str {
    if n == 1 { singular } else { plural }
}

fn containers_label(names: &[String]) -> String {
    format!(
        "{} {}",
        pluralize("container", "containers", names.len()),
        join_quote(names)
    )
}

/// A container of any kind, visited in upstream `visitContainers` order
/// (init, regular, ephemeral).
struct C<'a> {
    name: &'a str,
    host_cgroup_namespace: bool,
    sc: Option<&'a SecurityContext>,
    ports: &'a [rk_api_core::ContainerPort],
    probes: [Option<&'a rk_api_core::ProbeHandler>; 3],
    lifecycle: [Option<&'a rk_api_core::LifecycleHandler>; 2],
}

fn container_view(c: &Container) -> C<'_> {
    let lc = c.lifecycle.as_deref();
    C {
        name: &c.name,
        host_cgroup_namespace: c.host_cgroup_namespace == Some(true),
        sc: c.security_context.as_deref(),
        ports: &c.ports,
        probes: [
            c.liveness_probe.as_deref().map(|p| &p.probe_handler),
            c.readiness_probe.as_deref().map(|p| &p.probe_handler),
            c.startup_probe.as_deref().map(|p| &p.probe_handler),
        ],
        lifecycle: [
            lc.and_then(|l| l.post_start.as_deref()),
            lc.and_then(|l| l.pre_stop.as_deref()),
        ],
    }
}

fn containers(spec: &PodSpec) -> Vec<C<'_>> {
    let mut out: Vec<C<'_>> = spec
        .init_containers
        .iter()
        .chain(spec.containers.iter().flatten())
        .map(container_view)
        .collect();
    for ec in &spec.ephemeral_containers {
        let c = &ec.ephemeral_container_common;
        let lc = c.lifecycle.as_deref();
        out.push(C {
            name: &c.name,
            host_cgroup_namespace: c.host_cgroup_namespace == Some(true),
            sc: c.security_context.as_deref(),
            ports: c.ports.as_deref().unwrap_or(&[]),
            probes: [
                c.liveness_probe.as_deref().map(|p| &p.probe_handler),
                c.readiness_probe.as_deref().map(|p| &p.probe_handler),
                c.startup_probe.as_deref().map(|p| &p.probe_handler),
            ],
            lifecycle: [
                lc.and_then(|l| l.post_start.as_deref()),
                lc.and_then(|l| l.pre_stop.as_deref()),
            ],
        });
    }
    out
}

fn is_windows(spec: &PodSpec) -> bool {
    spec.os.as_deref().is_some_and(|o| o.name == "windows")
}

// ---------------------------------------------------------------------------
// Checks (upstream `check_*.go` file order).
// ---------------------------------------------------------------------------

/// `allowPrivilegeEscalation` (restricted).
///
/// Upstream registers this check with `MinimumVersion: v1.8`, so policies
/// pinned to `v1.0`..`v1.7` never evaluate it.
fn check_allow_privilege_escalation(spec: &PodSpec, cs: &[C<'_>], v: Version) -> Option<Violation> {
    if !v.at_least(8) {
        return None;
    }
    if v.at_least(25) && is_windows(spec) {
        return None;
    }
    let bad: Vec<String> = cs
        .iter()
        .filter(|c| c.sc.and_then(|s| s.allow_privilege_escalation) != Some(false))
        .map(|c| c.name.to_owned())
        .collect();
    (!bad.is_empty()).then(|| {
        violation(
            "allowPrivilegeEscalation != false",
            format!(
                "{} must set securityContext.allowPrivilegeEscalation=false",
                containers_label(&bad)
            ),
        )
    })
}

const APPARMOR_ANNOTATION_PREFIX: &str = "container.apparmor.security.beta.kubernetes.io/";

fn apparmor_type_ok(t: &str) -> bool {
    matches!(t, "" | "RuntimeDefault" | "Localhost")
}

/// `appArmorProfile` (baseline).
fn check_apparmor(meta: &ObjectMeta, spec: &PodSpec, cs: &[C<'_>]) -> Option<Violation> {
    let mut setters = Vec::new();
    if let Some(p) = spec
        .security_context
        .as_deref()
        .and_then(|s| s.app_armor_profile.as_deref())
        .filter(|p| !apparmor_type_ok(&p.type_))
    {
        setters.push(format!(
            "pod must not set securityContext.appArmorProfile.type to {}",
            quote(&p.type_)
        ));
    }
    let mut bad = Vec::new();
    let mut values = BTreeSet::new();
    for c in cs {
        if let Some(p) =
            c.sc.and_then(|s| s.app_armor_profile.as_deref())
                .filter(|p| !apparmor_type_ok(&p.type_))
        {
            bad.push(c.name.to_owned());
            values.insert(p.type_.clone());
        }
    }
    if !bad.is_empty() {
        let values: Vec<String> = values.into_iter().collect();
        setters.push(format!(
            "{} must not set securityContext.appArmorProfile.type to {}",
            containers_label(&bad),
            join_quote(&values)
        ));
    }
    let bad_annotations: Vec<String> = meta
        .annotations
        .iter()
        .flatten()
        .filter(|(k, v)| {
            k.starts_with(APPARMOR_ANNOTATION_PREFIX)
                && !(v.is_empty() || *v == "runtime/default" || v.starts_with("localhost/"))
        })
        .map(|(k, v)| format!("{k}={}", quote(v)))
        .collect();
    if !bad_annotations.is_empty() {
        setters.push(format!(
            "{} {}",
            pluralize("annotation", "annotations", bad_annotations.len()),
            bad_annotations.join(", ")
        ));
    }
    (!setters.is_empty()).then(|| violation("forbidden AppArmor profile", setters.join(", ")))
}

const BASELINE_CAPABILITIES: &[&str] = &[
    "AUDIT_WRITE",
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "MKNOD",
    "NET_BIND_SERVICE",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_CHROOT",
];

/// `capabilities_baseline`.
fn check_capabilities_baseline(cs: &[C<'_>]) -> Option<Violation> {
    let mut bad = Vec::new();
    let mut caps = BTreeSet::new();
    for c in cs {
        let mut found = false;
        for cap in
            c.sc.and_then(|s| s.capabilities.as_deref())
                .map(|c| c.add.as_slice())
                .unwrap_or_default()
        {
            if !BASELINE_CAPABILITIES.contains(&cap.as_str()) {
                found = true;
                caps.insert(cap.clone());
            }
        }
        if found {
            bad.push(c.name.to_owned());
        }
    }
    (!bad.is_empty()).then(|| {
        let caps: Vec<String> = caps.into_iter().collect();
        violation(
            "non-default capabilities",
            format!(
                "{} must not include {} in securityContext.capabilities.add",
                containers_label(&bad),
                join_quote(&caps)
            ),
        )
    })
}

/// `capabilities_restricted` (overrides `capabilities_baseline`).
fn check_capabilities_restricted(spec: &PodSpec, cs: &[C<'_>], v: Version) -> Option<Violation> {
    if !v.at_least(22) {
        return None;
    }
    if v.at_least(25) && is_windows(spec) {
        return None;
    }
    let mut missing_drop = Vec::new();
    let mut adding = Vec::new();
    let mut forbidden = BTreeSet::new();
    for c in cs {
        let caps = c.sc.and_then(|s| s.capabilities.as_deref());
        if !caps.is_some_and(|c| c.drop.iter().any(|d| d == "ALL")) {
            missing_drop.push(c.name.to_owned());
        }
        let mut found = false;
        for cap in caps.map(|c| c.add.as_slice()).unwrap_or_default() {
            if cap != "NET_BIND_SERVICE" {
                found = true;
                forbidden.insert(cap.clone());
            }
        }
        if found {
            adding.push(c.name.to_owned());
        }
    }
    let mut details = Vec::new();
    if !missing_drop.is_empty() {
        details.push(format!(
            "{} must set securityContext.capabilities.drop=[\"ALL\"]",
            containers_label(&missing_drop)
        ));
    }
    if !adding.is_empty() {
        let forbidden: Vec<String> = forbidden.into_iter().collect();
        details.push(format!(
            "{} must not include {} in securityContext.capabilities.add",
            containers_label(&adding),
            join_quote(&forbidden)
        ));
    }
    (!details.is_empty()).then(|| violation("unrestricted capabilities", details.join("; ")))
}

/// `cgroupOptions` (restricted, every version): writable cgroups are
/// forbidden. `CgroupOptions` is off, so a new pod never carries the field;
/// the rule still guards a stored one.
fn check_cgroup_options(cs: &[C<'_>]) -> Option<Violation> {
    let mut bad = Vec::new();
    let mut modes = BTreeSet::new();
    for c in cs {
        let mode =
            c.sc.and_then(|s| s.cgroup_options.as_deref())
                .and_then(|o| o.mount_mode.as_deref());
        if let Some(mode) = mode.filter(|m| *m != "ReadOnly") {
            bad.push(c.name.to_owned());
            modes.insert(mode);
        }
    }
    (!bad.is_empty()).then(|| {
        let modes: Vec<&str> = modes.into_iter().collect();
        violation(
            "cgroupOptions",
            format!(
                "{} must not set securityContext.cgroupOptions.mountMode to {}",
                containers_label(&bad),
                join_quote(&modes)
            ),
        )
    })
}

/// `hostNamespaces` (baseline). `hostCgroupNamespace` is checked in every
/// policy version, as upstream does.
fn check_host_namespaces(spec: &PodSpec, cs: &[C<'_>]) -> Option<Violation> {
    let mut ns: Vec<Cow<'static, str>> = Vec::new();
    if spec.host_network {
        ns.push("hostNetwork=true".into());
    }
    if spec.host_pid {
        ns.push("hostPID=true".into());
    }
    if spec.host_ipc {
        ns.push("hostIPC=true".into());
    }
    let bad: Vec<String> = cs
        .iter()
        .filter(|c| c.host_cgroup_namespace)
        .map(|c| c.name.to_owned())
        .collect();
    if !bad.is_empty() {
        ns.push(
            format!(
                "{} must not set hostCgroupNamespace=true",
                containers_label(&bad)
            )
            .into(),
        );
    }
    (!ns.is_empty()).then(|| violation("host namespaces", ns.join(", ")))
}

/// `hostPathVolumes` (baseline).
fn check_host_path_volumes(spec: &PodSpec) -> Option<Violation> {
    let bad: Vec<&str> = spec
        .volumes
        .iter()
        .filter(|v| v.volume_source.host_path.is_some())
        .map(|v| v.name.as_str())
        .collect();
    (!bad.is_empty()).then(|| {
        violation(
            "hostPath volumes",
            format!(
                "{} {}",
                pluralize("volume", "volumes", bad.len()),
                join_quote(&bad)
            ),
        )
    })
}

/// `hostPorts` (baseline).
fn check_host_ports(cs: &[C<'_>]) -> Option<Violation> {
    let mut bad = Vec::new();
    let mut ports = BTreeSet::new();
    for c in cs {
        let mut found = false;
        for p in c.ports {
            if p.host_port != 0 {
                found = true;
                ports.insert(p.host_port.to_string());
            }
        }
        if found {
            bad.push(c.name.to_owned());
        }
    }
    (!bad.is_empty()).then(|| {
        let ports: Vec<String> = ports.into_iter().collect();
        violation(
            "hostPort",
            format!(
                "{} {} {} {}",
                containers_label(&bad),
                pluralize("uses", "use", bad.len()),
                pluralize("hostPort", "hostPorts", ports.len()),
                ports.join(", ")
            ),
        )
    })
}

/// `hostProbesAndHostLifecycle` (baseline, v1.34+).
fn check_host_probes_and_lifecycle(cs: &[C<'_>], v: Version) -> Option<Violation> {
    if !v.at_least(34) {
        return None;
    }
    let mut bad = Vec::new();
    let mut hosts = BTreeSet::new();
    for c in cs {
        let mut found = false;
        let mut note = |h: &str| {
            if !h.is_empty() {
                found = true;
                hosts.insert(h.to_owned());
            }
        };
        for p in c.probes.iter().flatten() {
            if let Some(g) = p.http_get.as_deref() {
                note(&g.host);
            }
            if let Some(t) = p.tcp_socket.as_deref() {
                note(&t.host);
            }
        }
        for l in c.lifecycle.iter().flatten() {
            if let Some(g) = l.http_get.as_deref() {
                note(&g.host);
            }
            if let Some(t) = l.tcp_socket.as_deref() {
                note(&t.host);
            }
        }
        if found {
            bad.push(c.name.to_owned());
        }
    }
    (!bad.is_empty()).then(|| {
        let hosts: Vec<String> = hosts.into_iter().collect();
        violation(
            "probe or lifecycle host",
            format!(
                "{} {} {} {}",
                containers_label(&bad),
                pluralize("uses", "use", bad.len()),
                pluralize(
                    "probe or lifecycle host",
                    "probe or lifecycle hosts",
                    hosts.len()
                ),
                join_quote(&hosts)
            ),
        )
    })
}

/// `privileged` (baseline).
fn check_privileged(cs: &[C<'_>]) -> Option<Violation> {
    let bad: Vec<String> = cs
        .iter()
        .filter(|c| c.sc.and_then(|s| s.privileged) == Some(true))
        .map(|c| c.name.to_owned())
        .collect();
    (!bad.is_empty()).then(|| {
        violation(
            "privileged",
            format!(
                "{} must not set securityContext.privileged=true",
                containers_label(&bad)
            ),
        )
    })
}

/// `procMount` (baseline; v1.35+ relaxes for user-namespaced pods) and
/// `procMount_restricted` (restricted; v1.35+ overrides baseline to keep
/// forbidding non-`Default` `procMount` unconditionally).
///
/// Upstream: `k8s.io/pod-security-admission@v0.37.3/policy/check_procMount_baseline.go:48-106`,
/// `policy/check_procMount_restricted.go:40-56`.
fn check_proc_mount(
    spec: &PodSpec,
    cs: &[C<'_>],
    v: Version,
    restricted: bool,
) -> Option<Violation> {
    // Baseline v1.35+ relaxes procMount for user-namespaced Pods (`hostUsers: false`);
    // Restricted overrides this check (`procMount_restricted`) to keep forbidding Unmasked.
    if !restricted && v.at_least(35) && spec.host_users == Some(false) {
        return None;
    }
    let mut bad = Vec::new();
    let mut types = BTreeSet::new();
    for c in cs {
        if let Some(pm) =
            c.sc.and_then(|s| s.proc_mount.as_deref())
                .filter(|pm| !pm.is_empty() && *pm != "Default")
        {
            bad.push(c.name.to_owned());
            types.insert(pm.to_owned());
        }
    }
    (!bad.is_empty()).then(|| {
        let types: Vec<String> = types.into_iter().collect();
        violation(
            "procMount",
            format!(
                "{} must not set securityContext.procMount to {}",
                containers_label(&bad),
                join_quote(&types)
            ),
        )
    })
}

/// The restricted-forbidden volume type of `v`, if any.
fn restricted_volume_type(v: &Volume) -> Option<&'static str> {
    let s = &v.volume_source;
    let allowed = s.config_map.is_some()
        || s.csi.is_some()
        || s.downward_api.is_some()
        || s.empty_dir.is_some()
        || s.ephemeral.is_some()
        || s.persistent_volume_claim.is_some()
        || s.projected.is_some()
        || s.secret.is_some()
        || s.image.is_some();
    if allowed {
        return None;
    }
    let named: [(bool, &'static str); 21] = [
        (s.host_path.is_some(), "hostPath"),
        (s.gce_persistent_disk.is_some(), "gcePersistentDisk"),
        (s.aws_elastic_block_store.is_some(), "awsElasticBlockStore"),
        (s.git_repo.is_some(), "gitRepo"),
        (s.nfs.is_some(), "nfs"),
        (s.iscsi.is_some(), "iscsi"),
        (s.glusterfs.is_some(), "glusterfs"),
        (s.rbd.is_some(), "rbd"),
        (s.flex_volume.is_some(), "flexVolume"),
        (s.cinder.is_some(), "cinder"),
        (s.cephfs.is_some(), "cephfs"),
        (s.flocker.is_some(), "flocker"),
        (s.fc.is_some(), "fc"),
        (s.azure_file.is_some(), "azureFile"),
        (s.vsphere_volume.is_some(), "vsphereVolume"),
        (s.quobyte.is_some(), "quobyte"),
        (s.azure_disk.is_some(), "azureDisk"),
        (s.portworx_volume.is_some(), "portworxVolume"),
        (s.photon_persistent_disk.is_some(), "photonPersistentDisk"),
        (s.scale_io.is_some(), "scaleIO"),
        (s.storageos.is_some(), "storageos"),
    ];
    Some(
        named
            .iter()
            .find(|(set, _)| *set)
            .map_or("unknown", |(_, n)| *n),
    )
}

/// `restrictedVolumes` (restricted).
fn check_restricted_volumes(spec: &PodSpec) -> Option<Violation> {
    let mut bad = Vec::new();
    let mut types = BTreeSet::new();
    for v in &spec.volumes {
        if let Some(t) = restricted_volume_type(v) {
            bad.push(v.name.as_str());
            types.insert(t);
        }
    }
    (!bad.is_empty()).then(|| {
        let types: Vec<&str> = types.into_iter().collect();
        violation(
            "restricted volume types",
            format!(
                "{} {} {} {} {}",
                pluralize("volume", "volumes", bad.len()),
                join_quote(&bad),
                pluralize("uses", "use", bad.len()),
                pluralize(
                    "restricted volume type",
                    "restricted volume types",
                    types.len()
                ),
                join_quote(&types)
            ),
        )
    })
}

/// `runAsNonRoot` (restricted).
fn check_run_as_non_root(spec: &PodSpec, cs: &[C<'_>], v: Version) -> Option<Violation> {
    // User-namespaced Pods (`hostUsers: false`) are exempt from `runAsNonRoot`
    // starting in v1.35 (upstream `pod-security-admission` v0.35+ / KEP-127).
    if v.at_least(35) && spec.host_users == Some(false) {
        return None;
    }
    let pod = spec
        .security_context
        .as_deref()
        .and_then(|s| s.run_as_non_root);
    let mut setters = Vec::new();
    if pod == Some(false) {
        setters.push("pod must not set securityContext.runAsNonRoot=false".to_owned());
    }
    let mut explicit = Vec::new();
    let mut implicit = Vec::new();
    for c in cs {
        match c.sc.and_then(|s| s.run_as_non_root) {
            Some(false) => explicit.push(c.name.to_owned()),
            None => implicit.push(c.name.to_owned()),
            Some(true) => {}
        }
    }
    if !explicit.is_empty() {
        setters.push(format!(
            "{} must not set securityContext.runAsNonRoot=false",
            containers_label(&explicit)
        ));
    }
    if pod != Some(true) && !implicit.is_empty() {
        setters.push(format!(
            "pod or {} must set securityContext.runAsNonRoot=true",
            containers_label(&implicit)
        ));
    }
    (!setters.is_empty()).then(|| violation("runAsNonRoot != true", setters.join("; ")))
}

/// `runAsUser` (restricted, v1.23+; relaxed for `hostUsers: false` in v1.35+).
fn check_run_as_user(spec: &PodSpec, cs: &[C<'_>], v: Version) -> Option<Violation> {
    if !v.at_least(23) {
        return None;
    }
    if v.at_least(35) && spec.host_users == Some(false) {
        return None;
    }
    let mut setters = Vec::new();
    if spec.security_context.as_deref().and_then(|s| s.run_as_user) == Some(0) {
        setters.push("pod".to_owned());
    }
    let bad: Vec<String> = cs
        .iter()
        .filter(|c| c.sc.and_then(|s| s.run_as_user) == Some(0))
        .map(|c| c.name.to_owned())
        .collect();
    if !bad.is_empty() {
        setters.push(containers_label(&bad));
    }
    (!setters.is_empty()).then(|| {
        violation(
            "runAsUser=0",
            format!("{} must not set runAsUser=0", setters.join(" and ")),
        )
    })
}

/// `seLinuxOptions` (baseline).
fn check_selinux(spec: &PodSpec, cs: &[C<'_>], v: Version) -> Option<Violation> {
    let mut bad_types = BTreeSet::new();
    let (mut set_user, mut set_role) = (false, false);
    let mut check = |o: Option<&rk_api_core::SELinuxOptions>| -> bool {
        let Some(o) = o else {
            return false;
        };
        let mut bad = false;
        let type_ok = matches!(
            o.type_.as_str(),
            "" | "container_t" | "container_init_t" | "container_kvm_t"
        ) || (v.at_least(31) && o.type_ == "container_engine_t");
        if !type_ok {
            bad_types.insert(o.type_.clone());
            bad = true;
        }
        if !o.user.is_empty() {
            set_user = true;
            bad = true;
        }
        if !o.role.is_empty() {
            set_role = true;
            bad = true;
        }
        bad
    };
    let mut setters = Vec::new();
    if check(
        spec.security_context
            .as_deref()
            .and_then(|s| s.se_linux_options.as_deref()),
    ) {
        setters.push("pod".to_owned());
    }
    let bad: Vec<String> = cs
        .iter()
        .filter(|c| check(c.sc.and_then(|s| s.se_linux_options.as_deref())))
        .map(|c| c.name.to_owned())
        .collect();
    if !bad.is_empty() {
        setters.push(containers_label(&bad));
    }
    if setters.is_empty() {
        return None;
    }
    let mut data = Vec::new();
    if !bad_types.is_empty() {
        let types: Vec<String> = bad_types.into_iter().collect();
        data.push(format!(
            "{} {}",
            pluralize("type", "types", types.len()),
            join_quote(&types)
        ));
    }
    if set_user {
        data.push("user may not be set".to_owned());
    }
    if set_role {
        data.push("role may not be set".to_owned());
    }
    Some(violation(
        "seLinuxOptions",
        format!(
            "{} set forbidden securityContext.seLinuxOptions: {}",
            setters.join(" and "),
            data.join("; ")
        ),
    ))
}

fn seccomp_type(sc: Option<&rk_api_core::SeccompProfile>) -> Option<&str> {
    sc.map(|p| p.type_.as_str())
}

fn seccomp_annotation_ok(val: &str) -> bool {
    val == "runtime/default" || val == "docker/default" || val.starts_with("localhost/")
}

/// `seccompProfile_baseline` (`v1.0`–`v1.18`: legacy annotations; `v1.19+`:
/// structured `securityContext.seccompProfile`).
fn check_seccomp_baseline(
    meta: &ObjectMeta,
    spec: &PodSpec,
    cs: &[C<'_>],
    v: Version,
) -> Option<Violation> {
    if !v.at_least(19) {
        let bad_annotations: Vec<String> = meta
            .annotations
            .iter()
            .flatten()
            .filter(|(k, val)| {
                (*k == SECCOMP_POD_ANNOTATION || k.starts_with(SECCOMP_CONTAINER_ANNOTATION_PREFIX))
                    && !seccomp_annotation_ok(val)
            })
            .map(|(k, val)| format!("{k}={}", quote(val)))
            .collect();
        return (!bad_annotations.is_empty()).then(|| {
            violation(
                "seccompProfile",
                format!(
                    "forbidden seccomp {} {}",
                    pluralize("annotation", "annotations", bad_annotations.len()),
                    bad_annotations.join(", ")
                ),
            )
        });
    }
    let ok = |t: &str| t == "RuntimeDefault" || t == "Localhost";
    let mut setters = Vec::new();
    let mut values = BTreeSet::new();
    let pod = seccomp_type(
        spec.security_context
            .as_deref()
            .and_then(|s| s.seccomp_profile.as_deref()),
    );
    if let Some(t) = pod.filter(|t| !ok(t)) {
        setters.push("pod".to_owned());
        values.insert(t.to_owned());
    }
    let mut bad = Vec::new();
    for c in cs {
        if let Some(t) =
            seccomp_type(c.sc.and_then(|s| s.seccomp_profile.as_deref())).filter(|t| !ok(t))
        {
            bad.push(c.name.to_owned());
            values.insert(t.to_owned());
        }
    }
    if !bad.is_empty() {
        setters.push(containers_label(&bad));
    }
    (!setters.is_empty()).then(|| {
        let values: Vec<String> = values.into_iter().collect();
        violation(
            "seccompProfile",
            format!(
                "{} must not set securityContext.seccompProfile.type to {}",
                setters.join(" and "),
                join_quote(&values)
            ),
        )
    })
}

/// `seccompProfile_restricted` (overrides `seccompProfile_baseline`).
fn check_seccomp_restricted(spec: &PodSpec, cs: &[C<'_>], v: Version) -> Option<Violation> {
    if v.at_least(25) && is_windows(spec) {
        return None;
    }
    let ok = |t: &str| t == "RuntimeDefault" || t == "Localhost";
    let mut setters = Vec::new();
    let pod = seccomp_type(
        spec.security_context
            .as_deref()
            .and_then(|s| s.seccomp_profile.as_deref()),
    );
    let pod_set = pod.is_some_and(ok);
    if let Some(t) = pod.filter(|t| !ok(t)) {
        setters.push(format!(
            "pod must not set securityContext.seccompProfile.type to {}",
            quote(t)
        ));
    }
    let mut explicit = Vec::new();
    let mut implicit = Vec::new();
    let mut values = BTreeSet::new();
    for c in cs {
        match seccomp_type(c.sc.and_then(|s| s.seccomp_profile.as_deref())) {
            Some(t) if !ok(t) => {
                explicit.push(c.name.to_owned());
                values.insert(t.to_owned());
            }
            Some(_) => {}
            None => implicit.push(c.name.to_owned()),
        }
    }
    if !explicit.is_empty() {
        let values: Vec<String> = values.into_iter().collect();
        setters.push(format!(
            "{} must not set securityContext.seccompProfile.type to {}",
            containers_label(&explicit),
            join_quote(&values)
        ));
    }
    if !pod_set && !implicit.is_empty() {
        setters.push(format!(
            "pod or {} must set securityContext.seccompProfile.type to \"RuntimeDefault\" or \"Localhost\"",
            containers_label(&implicit)
        ));
    }
    (!setters.is_empty()).then(|| violation("seccompProfile", setters.join("; ")))
}

fn sysctl_allowed(name: &str, v: Version) -> bool {
    match name {
        "kernel.shm_rmid_forced"
        | "net.ipv4.ip_local_port_range"
        | "net.ipv4.ip_unprivileged_port_start"
        | "net.ipv4.tcp_syncookies"
        | "net.ipv4.ping_group_range" => true,
        "net.ipv4.ip_local_reserved_ports" => v.at_least(27),
        "net.ipv4.tcp_keepalive_time"
        | "net.ipv4.tcp_fin_timeout"
        | "net.ipv4.tcp_keepalive_intvl"
        | "net.ipv4.tcp_keepalive_probes" => v.at_least(29),
        "net.ipv4.tcp_rmem" | "net.ipv4.tcp_wmem" => v.at_least(32),
        "net.ipv4.tcp_slow_start_after_idle" | "net.ipv4.tcp_notsent_lowat" => v.at_least(37),
        _ => false,
    }
}

/// `sysctls` (baseline).
fn check_sysctls(spec: &PodSpec, v: Version) -> Option<Violation> {
    let bad: Vec<&str> = spec
        .security_context
        .as_deref()
        .map(|s| s.sysctls.as_slice())
        .unwrap_or_default()
        .iter()
        .filter(|s| !sysctl_allowed(&s.name, v))
        .map(|s| s.name.as_str())
        .collect();
    (!bad.is_empty()).then(|| violation("forbidden sysctls", bad.join(", ")))
}

/// `windowsHostProcess` (baseline).
fn check_windows_host_process(spec: &PodSpec, cs: &[C<'_>]) -> Option<Violation> {
    let mut setters = Vec::new();
    if spec
        .security_context
        .as_deref()
        .and_then(|s| s.windows_options.as_deref())
        .and_then(|w| w.host_process)
        == Some(true)
    {
        setters.push("pod".to_owned());
    }
    let bad: Vec<String> = cs
        .iter()
        .filter(|c| {
            c.sc.and_then(|s| s.windows_options.as_deref())
                .and_then(|w| w.host_process)
                == Some(true)
        })
        .map(|c| c.name.to_owned())
        .collect();
    if !bad.is_empty() {
        setters.push(containers_label(&bad));
    }
    (!setters.is_empty()).then(|| {
        violation(
            "hostProcess",
            format!(
                "{} must not set securityContext.windowsOptions.hostProcess=true",
                setters.join(" and ")
            ),
        )
    })
}

/// Evaluates `(meta, spec)` (a Pod or a pod template) against `lv`: every
/// failed check, in upstream order (empty = allowed).
#[must_use]
pub fn evaluate(lv: LevelVersion, meta: &ObjectMeta, spec: &PodSpec) -> Vec<Violation> {
    if lv.level == Level::Privileged {
        return Vec::new();
    }
    let v = lv.version;
    let cs = containers(spec);
    let restricted = lv.level == Level::Restricted;
    let mut out = Vec::new();
    let mut push = |r: Option<Violation>| {
        if let Some(r) = r {
            out.push(r);
        }
    };
    if restricted {
        push(check_allow_privilege_escalation(spec, &cs, v));
    }
    push(check_apparmor(meta, spec, &cs));
    if restricted && v.at_least(22) {
        push(check_capabilities_restricted(spec, &cs, v));
    } else {
        push(check_capabilities_baseline(&cs));
    }
    if restricted {
        push(check_cgroup_options(&cs));
    }
    push(check_host_namespaces(spec, &cs));
    push(check_host_path_volumes(spec));
    push(check_host_ports(&cs));
    push(check_host_probes_and_lifecycle(&cs, v));
    push(check_privileged(&cs));
    push(check_proc_mount(spec, &cs, v, restricted));
    if restricted {
        push(check_restricted_volumes(spec));
        push(check_run_as_non_root(spec, &cs, v));
        push(check_run_as_user(spec, &cs, v));
    }
    push(check_selinux(spec, &cs, v));
    if restricted && v.at_least(19) {
        push(check_seccomp_restricted(spec, &cs, v));
    } else {
        push(check_seccomp_baseline(meta, spec, &cs, v));
    }
    push(check_sysctls(spec, v));
    push(check_windows_host_process(spec, &cs));
    out
}

/// `<reason> (<detail>), …` (upstream aggregate of failed checks).
#[must_use]
pub fn aggregate(violations: &[Violation]) -> String {
    let mut out = String::new();
    for (i, v) in violations.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&v.reason);
        if !v.detail.is_empty() {
            out.push_str(" (");
            out.push_str(&v.detail);
            out.push(')');
        }
    }
    out
}

/// What one admission call produced besides the verdict.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PodSecurityResult {
    /// `Warning` header texts.
    pub warnings: Vec<String>,
    /// Audit annotations `(key, value)`.
    pub audit_annotations: Vec<(String, String)>,
}

/// The pod template of a pod-template-bearing controller.
fn template_of(obj: &AdmissionObject) -> Option<(&ObjectMeta, &PodSpec)> {
    let t = obj.pod_template()?;
    Some((&t.metadata, &t.spec))
}

fn is_controller_resource(attrs: &AdmissionAttributes) -> bool {
    let g = attrs.gvr.group.as_str();
    let r = attrs.gvr.resource.as_str();
    matches!(
        (g, r),
        (
            "apps",
            "deployments" | "replicasets" | "daemonsets" | "statefulsets"
        ) | ("", "replicationcontrollers" | "podtemplates")
            | ("batch", "jobs" | "cronjobs")
    )
}

/// Upstream `isSignificantPodUpdate`: removing or reordering volumes and
/// containers cannot introduce a violation, so only added or changed ones
/// count. Init containers are fixed after creation and compared by position.
fn is_significant_pod_update(new: &Pod, old: &Pod) -> bool {
    let n = &new.spec;
    let o = &old.spec;
    if n.init_containers.len() != o.init_containers.len() {
        return true;
    }
    if n.volumes.iter().any(|v| {
        o.volumes
            .iter()
            .find(|old| old.name == v.name)
            .is_none_or(|old| is_significant_volume_update(v, old))
    }) {
        return true;
    }
    // Compares the per-container seccomp annotation values in place: one
    // reused key buffer, no key `format!` and no value clones per container
    // (and no key at all when neither Pod has annotations).
    let new_ann = new.metadata.annotations.as_ref();
    let old_ann = old.metadata.annotations.as_ref();
    let mut key = String::new();
    let mut differs = |a: &str, b: &str, name: &str| {
        if a != b {
            return true;
        }
        if new_ann.is_none() && old_ann.is_none() {
            return false;
        }
        key.clear();
        key.reserve(SECCOMP_CONTAINER_ANNOTATION_PREFIX.len() + name.len());
        key.push_str(SECCOMP_CONTAINER_ANNOTATION_PREFIX);
        key.push_str(name);
        new_ann.and_then(|m| m.get(key.as_str())) != old_ann.and_then(|m| m.get(key.as_str()))
    };
    n.containers.iter().flatten().any(|c| {
        o.containers
            .iter()
            .flatten()
            .find(|old| old.name == c.name)
            .is_none_or(|old| differs(&c.image, &old.image, &c.name))
    }) || n
        .init_containers
        .iter()
        .zip(&o.init_containers)
        .any(|(a, b)| differs(&a.image, &b.image, &a.name))
        || n.ephemeral_containers.iter().any(|c| {
            let c = &c.ephemeral_container_common;
            o.ephemeral_containers
                .iter()
                .map(|old| &old.ephemeral_container_common)
                .find(|old| old.name == c.name)
                .is_none_or(|old| differs(&c.image, &old.image, &c.name))
        })
}

/// Upstream `isSignificantVolumeUpdate`: any change but an `emptyDir`
/// `sizeLimit`, which `pods/resize` may update.
fn is_significant_volume_update(new: &Volume, old: &Volume) -> bool {
    if new == old {
        return false;
    }
    let without_size_limit = |v: &Volume| {
        let mut v = v.clone();
        if let Some(e) = v.volume_source.empty_dir.as_deref_mut() {
            e.size_limit = None;
        }
        v
    };
    new.volume_source.empty_dir.is_none()
        || old.volume_source.empty_dir.is_none()
        || without_size_limit(new) != without_size_limit(old)
}

fn label_errors_invalid(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    errs: &[(&'static str, String, String)],
) -> AdmissionError {
    let msg = errs
        .iter()
        .map(|(label, value, m)| {
            format!(
                "metadata.labels[{label}]: Invalid value: {}: {m}",
                quote(value)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let msg = if errs.len() > 1 {
        format!("[{msg}]")
    } else {
        msg
    };
    // Upstream `invalidResponse` overrides the plugin's generic forbidden
    // status: `422 Invalid`, `namespaces "<name>" is invalid: …` (the
    // `details` of the forbidden error are kept).
    let name = attrs.effective_name(obj);
    let mut status = AdmissionError::forbidden(
        PLUGIN_NAME,
        GroupResource::new("", "namespaces"),
        name,
        &msg,
    )
    .into_status();
    status.code = 422;
    "Invalid".clone_into(&mut status.reason);
    status.message = format!("namespaces {} is invalid: {msg}", quote(name));
    AdmissionError::from_status(PLUGIN_NAME, status)
}

/// Validating phase of `PodSecurity` (no exemptions).
///
/// # Errors
/// `403 Forbidden` for an `enforce` violation of a Pod or `422 Invalid` for
/// invalid namespace labels.
pub fn validate(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
) -> Result<PodSecurityResult, AdmissionError> {
    validate_with_exemptions(attrs, obj, old_obj, state, None)
}

/// Validating phase of `PodSecurity` with optional [`PodSecurityExemptions`].
///
/// # Errors
/// `403 Forbidden` for an `enforce` violation of a Pod (carrying any evaluated
/// audit annotations and warnings on the error) or `422 Invalid` for invalid
/// namespace labels.
pub fn validate_with_exemptions(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
    exemptions: Option<&PodSecurityExemptions>,
) -> Result<PodSecurityResult, AdmissionError> {
    if !matches!(
        attrs.operation,
        AdmissionOperation::Create | AdmissionOperation::Update
    ) {
        return Ok(PodSecurityResult::default());
    }
    if attrs.is_core_resource("namespaces") {
        return validate_namespace(attrs, obj, old_obj, state, exemptions);
    }
    if attrs.is_core_resource("pods") {
        return validate_pod(attrs, obj, old_obj, state, exemptions);
    }
    if is_controller_resource(attrs) && !attrs.has_subresource() {
        return Ok(validate_controller(attrs, obj, old_obj, state, exemptions));
    }
    Ok(PodSecurityResult::default())
}

fn validate_pod(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
    exemptions: Option<&PodSecurityExemptions>,
) -> Result<PodSecurityResult, AdmissionError> {
    let sub = attrs.subresource_str();
    if !(sub.is_empty() || sub == "ephemeralcontainers") {
        return Ok(PodSecurityResult::default());
    }
    let Some(pod) = obj.as_pod() else {
        return Ok(PodSecurityResult::default());
    };
    if attrs.operation == AdmissionOperation::Update && sub.is_empty() {
        if let Some(old) = old_obj.and_then(AdmissionObject::as_pod) {
            if !is_significant_pod_update(pod, old) {
                return Ok(PodSecurityResult::default());
            }
        }
    }
    let ns = attrs.effective_namespace(obj);
    if let Some(ex) = exemptions {
        if ex.is_username_exempt(&attrs.identity.username)
            || ex.is_namespace_exempt(ns)
            || ex.is_runtime_class_exempt(pod.spec.runtime_class_name.as_deref())
        {
            return Ok(PodSecurityResult::default());
        }
    }
    let labels = state.get_namespace_labels(ns);
    let (policy, _errs) = policy_to_evaluate(labels.as_ref());
    let mut out = PodSecurityResult::default();
    let enforce = evaluate(policy.enforce, &pod.metadata, &pod.spec);
    if policy.enforce.level != Level::Privileged {
        out.audit_annotations.push((
            AUDIT_ANNOTATION_ENFORCE_POLICY.to_owned(),
            policy.enforce.to_string(),
        ));
    }
    // Always evaluate audit and warn even when enforce denies, so denied
    // requests still carry `audit-violations` and `enforce-policy` into the
    // request audit record.
    warn_and_audit(
        &policy,
        &pod.metadata,
        &pod.spec,
        Some(enforce.as_slice()),
        &mut out,
    );
    if !enforce.is_empty() {
        let msg = format!(
            "violates PodSecurity {}: {}",
            quote(&policy.enforce.to_string()),
            aggregate(&enforce)
        );
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            attrs.effective_name(obj),
            &msg,
        )
        .with_warnings(out.warnings)
        .with_audit_annotations(out.audit_annotations));
    }
    Ok(out)
}

/// Adds the `warn` / `audit` results of `policy` for `(meta, spec)` to `out`.
///
/// [`evaluate`] is a pure function of `(level, version, meta, spec)`, so a
/// `LevelVersion` already evaluated for this object — `enforce` (when the
/// caller passes its violations) or `warn` — is reused instead of re-run:
/// with the default `warn` = `enforce` (and the common `audit` = `warn`)
/// policies one Pod is checked once, not three times.
fn warn_and_audit(
    policy: &Policy,
    meta: &ObjectMeta,
    spec: &PodSpec,
    enforce: Option<&[Violation]>,
    out: &mut PodSecurityResult,
) {
    let warn_owned;
    let warn: &[Violation] = match enforce {
        Some(e) if policy.warn == policy.enforce => e,
        _ => {
            warn_owned = evaluate(policy.warn, meta, spec);
            &warn_owned
        }
    };
    if !warn.is_empty() {
        out.warnings.push(format!(
            "would violate PodSecurity {}: {}",
            quote(&policy.warn.to_string()),
            aggregate(warn)
        ));
    }
    let audit_owned;
    let audit: &[Violation] = match enforce {
        _ if policy.audit == policy.warn => warn,
        Some(e) if policy.audit == policy.enforce => e,
        _ => {
            audit_owned = evaluate(policy.audit, meta, spec);
            &audit_owned
        }
    };
    if !audit.is_empty() {
        out.audit_annotations.push((
            AUDIT_ANNOTATION_AUDIT_VIOLATIONS.to_owned(),
            format!(
                "would violate PodSecurity {}: {}",
                quote(&policy.audit.to_string()),
                aggregate(audit)
            ),
        ));
    }
}

fn validate_controller(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
    exemptions: Option<&PodSecurityExemptions>,
) -> PodSecurityResult {
    let mut out = PodSecurityResult::default();
    let Some((meta, spec)) = template_of(obj) else {
        return out;
    };
    if attrs.operation == AdmissionOperation::Update {
        if let Some((om, os)) = old_obj.and_then(template_of) {
            if om == meta && os == spec {
                return out;
            }
        }
    }
    let ns = attrs.effective_namespace(obj);
    if let Some(ex) = exemptions {
        if ex.is_username_exempt(&attrs.identity.username)
            || ex.is_namespace_exempt(ns)
            || ex.is_runtime_class_exempt(spec.runtime_class_name.as_deref())
        {
            return out;
        }
    }
    let labels = state.get_namespace_labels(ns);
    let (policy, _errs) = policy_to_evaluate(labels.as_ref());
    warn_and_audit(&policy, meta, spec, None, &mut out);
    out
}

fn validate_namespace(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
    exemptions: Option<&PodSecurityExemptions>,
) -> Result<PodSecurityResult, AdmissionError> {
    if attrs.has_subresource() {
        return Ok(PodSecurityResult::default());
    }
    let labels = obj.metadata().labels.as_ref();
    let (policy, errs) = policy_to_evaluate(labels);
    if !errs.is_empty() {
        return Err(label_errors_invalid(attrs, obj, &errs));
    }
    let mut out = PodSecurityResult::default();
    if attrs.operation != AdmissionOperation::Update {
        return Ok(out);
    }
    let name = attrs.effective_name(obj);
    if exemptions.is_some_and(|ex| ex.is_namespace_exempt(name)) {
        return Ok(out);
    }
    let old_policy = old_obj.map_or_else(Policy::default, |o| {
        policy_to_evaluate(o.metadata().labels.as_ref()).0
    });
    if policy.enforce == old_policy.enforce || policy.enforce.level == Level::Privileged {
        return Ok(out);
    }
    // Group the violating Pods by their (reason-only) violation summary.
    let mut by_summary: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pod in state.list_pods(name) {
        if exemptions
            .is_some_and(|ex| ex.is_runtime_class_exempt(pod.spec.runtime_class_name.as_deref()))
        {
            continue;
        }
        let v = evaluate(policy.enforce, &pod.metadata, &pod.spec);
        if v.is_empty() {
            continue;
        }
        let summary = v
            .iter()
            .map(|x| x.reason.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        by_summary
            .entry(summary)
            .or_default()
            .push(pod.metadata.name);
    }
    if by_summary.is_empty() {
        return Ok(out);
    }
    out.warnings.push(format!(
        "existing pods in namespace {} violate the new PodSecurity enforce level {}",
        quote(name),
        quote(&policy.enforce.to_string())
    ));
    for (summary, mut pods) in by_summary {
        pods.sort();
        let first = pods.first().cloned().unwrap_or_default();
        let w = match pods.len() {
            1 => format!("{first}: {summary}"),
            2 => format!("{first} (and 1 other pod): {summary}"),
            n => format!("{first} (and {} other pods): {summary}", n - 1),
        };
        out.warnings.push(w);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parse() {
        assert_eq!(Version::parse("latest"), Ok(Version::LATEST));
        assert_eq!(Version::parse("v1.30"), Ok(Version::v1(30)));
        assert!(Version::parse("v1.030").is_err());
        assert!(Version::parse("1.30").is_err());
        assert!(Version::parse("v2.1").is_err());
        assert_eq!(Version::v1(99).effective_minor(), LATEST_MINOR);
        assert_eq!(Version::v1(30).to_string(), "v1.30");
    }

    #[test]
    fn policy_defaults_warn_to_enforce() {
        let labels = BTreeMap::from([(ENFORCE_LEVEL_LABEL.to_owned(), "baseline".to_owned())]);
        let (p, errs) = policy_to_evaluate(Some(&labels));
        assert!(errs.is_empty());
        assert_eq!(p.enforce.level, Level::Baseline);
        assert_eq!(p.warn.level, Level::Baseline);
        assert_eq!(p.audit.level, Level::Privileged);

        let bad = BTreeMap::from([(ENFORCE_LEVEL_LABEL.to_owned(), "bogus".to_owned())]);
        let (p, errs) = policy_to_evaluate(Some(&bad));
        assert_eq!(p.enforce.level, Level::Restricted);
        assert_eq!(errs.len(), 1);
    }

    /// `warn` / `audit` reuse an already evaluated `LevelVersion` (the
    /// sentinel `enforce` result surfaces) and evaluate only a distinct one.
    #[test]
    fn warn_and_audit_reuse_equal_level_versions() {
        let lv = |level, minor| LevelVersion {
            level,
            version: Version::v1(minor),
        };
        let meta = ObjectMeta::default();
        let spec = PodSpec {
            containers: Some(vec![Container {
                name: "c".to_owned(),
                ..Container::default()
            }]),
            ..PodSpec::default()
        };
        let sentinel = [violation("sentinel", "")];
        let audit_is_sentinel = |out: &PodSecurityResult| {
            assert_eq!(
                out.audit_annotations,
                [(
                    AUDIT_ANNOTATION_AUDIT_VIOLATIONS.to_owned(),
                    "would violate PodSecurity \"restricted:v1.30\": sentinel".to_owned()
                )]
            );
        };
        let run = |policy: &Policy| {
            let mut out = PodSecurityResult::default();
            warn_and_audit(policy, &meta, &spec, Some(sentinel.as_slice()), &mut out);
            out
        };

        let all_equal = Policy {
            enforce: lv(Level::Restricted, 30),
            warn: lv(Level::Restricted, 30),
            audit: lv(Level::Restricted, 30),
        };
        let out = run(&all_equal);
        assert_eq!(
            out.warnings,
            ["would violate PodSecurity \"restricted:v1.30\": sentinel"]
        );
        audit_is_sentinel(&out);

        // `audit` equal to `enforce` only; `warn` is evaluated for real.
        let audit_eq_enforce = Policy {
            enforce: lv(Level::Restricted, 30),
            warn: lv(Level::Restricted, 31),
            audit: lv(Level::Restricted, 30),
        };
        let out = run(&audit_eq_enforce);
        let real = aggregate(&evaluate(audit_eq_enforce.warn, &meta, &spec));
        assert!(!real.is_empty());
        assert_eq!(
            out.warnings,
            [format!(
                "would violate PodSecurity \"restricted:v1.31\": {real}"
            )]
        );
        audit_is_sentinel(&out);

        // Without a caller result every level is evaluated.
        let mut out = PodSecurityResult::default();
        warn_and_audit(&all_equal, &meta, &spec, None, &mut out);
        let real = aggregate(&evaluate(all_equal.warn, &meta, &spec));
        assert_eq!(
            out.warnings,
            [format!(
                "would violate PodSecurity \"restricted:v1.30\": {real}"
            )]
        );
    }

    /// Whether a container's image or its (`format!`ed) seccomp annotation
    /// differs, for pods whose containers have the same names.
    fn reference_is_significant_pod_update(new: &Pod, old: &Pod) -> bool {
        let seccomp_key =
            |name: &str| format!("container.seccomp.security.alpha.kubernetes.io/{name}");
        let images = |p: &Pod| -> Vec<(String, String)> {
            let ann = |name: &str| {
                p.metadata
                    .annotations
                    .as_ref()
                    .and_then(|m| m.get(&seccomp_key(name)).cloned())
                    .unwrap_or_default()
            };
            let s = &p.spec;
            s.init_containers
                .iter()
                .chain(s.containers.iter().flatten())
                .map(|c| (c.image.clone(), ann(&c.name)))
                .chain(s.ephemeral_containers.iter().map(|c| {
                    let c = &c.ephemeral_container_common;
                    (c.image.clone(), ann(&c.name))
                }))
                .collect()
        };
        images(new) != images(old)
    }

    #[test]
    fn significant_pod_update_matches_reference() {
        let c = |name: &str, image: &str| Container {
            name: name.to_owned(),
            image: image.to_owned(),
            ..Container::default()
        };
        let ec = |name: &str, image: &str| rk_api_core::EphemeralContainer {
            ephemeral_container_common: rk_api_core::EphemeralContainerCommon {
                name: name.to_owned(),
                image: image.to_owned(),
                ..rk_api_core::EphemeralContainerCommon::default()
            },
            ..rk_api_core::EphemeralContainer::default()
        };
        let pod = |image: &str, annotations: Option<&[(&str, &str)]>| Pod {
            metadata: ObjectMeta {
                annotations: annotations.map(|a| {
                    a.iter()
                        .map(|&(k, v)| (k.to_owned(), v.to_owned()))
                        .collect()
                }),
                ..ObjectMeta::default()
            },
            spec: PodSpec {
                containers: Some(vec![c("app", image), c("side", "s:1")]),
                init_containers: vec![c("init", "i:1")],
                ephemeral_containers: vec![ec("debug", "d:1")],
                ..PodSpec::default()
            },
            ..Pod::default()
        };
        let key = |name: &str| format!("{SECCOMP_CONTAINER_ANNOTATION_PREFIX}{name}");
        let (app, init, debug) = (key("app"), key("init"), key("debug"));
        let annotation_sets: [Option<Vec<(&str, &str)>>; 7] = [
            None,
            Some(Vec::new()),
            Some(vec![("other", "x")]),
            Some(vec![(app.as_str(), "runtime/default")]),
            Some(vec![(app.as_str(), "unconfined")]),
            Some(vec![(init.as_str(), "runtime/default")]),
            Some(vec![(debug.as_str(), "unconfined"), ("other", "y")]),
        ];
        let mut cases = 0;
        for image in ["a:1", "a:2"] {
            for new_ann in &annotation_sets {
                for old_ann in &annotation_sets {
                    let new = pod(image, new_ann.as_deref());
                    let old = pod("a:1", old_ann.as_deref());
                    assert_eq!(
                        is_significant_pod_update(&new, &old),
                        reference_is_significant_pod_update(&new, &old),
                        "image={image} new={new_ann:?} old={old_ann:?}"
                    );
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 98);
        // Removing or reordering containers is not significant, adding is.
        let base = pod("a:1", None);
        let mut fewer = base.clone();
        fewer.spec.ephemeral_containers.clear();
        fewer.spec.containers.as_mut().unwrap().remove(0);
        assert!(!is_significant_pod_update(&fewer, &base));
        assert!(is_significant_pod_update(&base, &fewer));
        let mut swapped = base.clone();
        swapped.spec.containers.as_mut().unwrap().reverse();
        assert!(!is_significant_pod_update(&swapped, &base));
        let mut fewer_init = base.clone();
        fewer_init.spec.init_containers.clear();
        assert!(is_significant_pod_update(&fewer_init, &base));
        let mut debug_image = pod("a:1", None);
        debug_image.spec.ephemeral_containers = vec![ec("debug", "d:2")];
        assert!(is_significant_pod_update(&debug_image, &pod("a:1", None)));
    }

    #[test]
    fn significant_pod_update_compares_volumes_by_name() {
        let pod = |volumes: &serde_json::Value| -> Pod {
            let raw = serde_json::to_vec(&serde_json::json!({
                "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"},
                "spec": {"containers": [], "volumes": volumes},
            }))
            .unwrap();
            rk_wire::decode_json(&raw, &rk_wire::DecodeOptions::default(), &mut Vec::new()).unwrap()
        };
        let mem = |limit: &str| serde_json::json!({"name": "m", "emptyDir": {"medium": "Memory", "sizeLimit": limit}});
        let secret = serde_json::json!({"name": "s", "secret": {"secretName": "a"}});
        let old = pod(&serde_json::json!([mem("1Mi"), secret]));
        for (volumes, significant) in [
            (serde_json::json!([secret, mem("2Mi")]), false),
            (serde_json::json!([secret]), false),
            (serde_json::json!([{"name": "m", "emptyDir": {}}]), true),
            (
                serde_json::json!([{"name": "m", "hostPath": {"path": "/"}}]),
                true,
            ),
            (serde_json::json!([{"name": "new", "emptyDir": {}}]), true),
        ] {
            assert_eq!(
                is_significant_pod_update(&pod(&volumes), &old),
                significant,
                "{volumes}"
            );
        }
    }

    #[test]
    fn quoting_and_plurals() {
        assert_eq!(join_quote(&["a", "b"]), "\"a\", \"b\"");
        assert_eq!(quote("x\"y"), "\"x\\\"y\"");
        assert_eq!(containers_label(&["c".to_owned()]), "container \"c\"");
    }

    #[test]
    fn validate_namespace_rejects_invalid_psa_label() {
        let mut ns = rk_api_core::core_v1::Namespace::default();
        ns.metadata.name = "bad-ns".to_owned();
        ns.metadata.labels = Some(BTreeMap::from([(
            "pod-security.kubernetes.io/enforce".to_owned(),
            "not-a-valid-level".to_owned(),
        )]));
        let obj = AdmissionObject::Namespace(Box::new(ns));
        let attrs = AdmissionAttributes::new(
            rk_client_api::GroupVersionResource::core_v1("namespaces"),
            AdmissionOperation::Create,
            rk_client_api::Identity::default(),
        );
        let state = crate::FakeClusterState::default();
        let err = validate_namespace(&attrs, &obj, None, &state, None)
            .expect_err("invalid PSA enforce label must be rejected");
        assert_eq!(err.status_code(), 422);
    }
}
