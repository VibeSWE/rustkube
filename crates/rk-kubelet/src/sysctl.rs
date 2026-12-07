//! Pod `securityContext.sysctls`, matching upstream Kubernetes v1.37.3
//! (`pkg/kubelet/sysctl`: `safe_sysctls.go`, `allowlist.go`;
//! `k8s.io/component-helpers/node/util/sysctl`: `namespace.go`,
//! `NormalizeName`; `pkg/apis/policy/validation.IsValidSysctlPattern`).
//!
//! * **Allowlist** ([`Allowlist`]): the 14 [`SAFE_SYSCTLS`] plus the
//!   kubelet's `allowedUnsafeSysctls` patterns. Every entry must be a valid
//!   sysctl pattern **and** known to be namespaced ([`namespace_of`]: the
//!   exact upstream table): an invalid or node-global pattern is a
//!   configuration error ([`validate_allowed_unsafe`], checked when the
//!   kubelet is built), never silently ignored.
//! * **Admission** ([`admit`]): every pod sysctl must be allowlisted; a
//!   network sysctl is refused for a `hostNetwork` pod, an IPC sysctl for a
//!   `hostIPC` pod and a user-namespace sysctl for a pod in the host user
//!   namespace (they would rewrite the node's own namespace). Names must be
//!   valid sysctl names representable as a confined `/proc/sys` path
//!   ([`proc_sys_path`]) and values must be [`valid_value`]s. A refused pod
//!   is `Failed` with reason [`FORBIDDEN_REASON`].
//! * **Application**: the admitted, normalized `(name, value)` pairs travel
//!   in [`crate::runtime::SandboxConfig::sysctls`]; the runtime re-validates
//!   them ([`namespace_of`], [`proc_sys_path`], [`valid_value`]) and writes
//!   them inside the sandbox's own namespaces before any container starts.

use rk_api_core::core_v1 as v1;

/// Upstream `sysctl.ForbiddenReason`.
pub const FORBIDDEN_REASON: &str = "SysctlForbidden";

/// Upstream v1.37.3 `safeSysctls` (every kernel gate is met by the kernels
/// `rustkube-rt` supports: the newest, `tcp_notsent_lowat`, is 4.6+; an
/// older kernel fails the sandbox closed when the write finds no file).
pub const SAFE_SYSCTLS: [&str; 14] = [
    "kernel.shm_rmid_forced",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.ping_group_range",
    "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.ip_local_reserved_ports",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
    "net.ipv4.tcp_slow_start_after_idle",
    "net.ipv4.tcp_notsent_lowat",
];

/// Longest sysctl value the kubelet hands to the runtime.
pub const MAX_VALUE_LEN: usize = 4096;

/// Upstream `validation.SysctlMaxLength`.
pub const MAX_NAME_LEN: usize = 253;

/// Kernel namespace a sysctl lives in (upstream `utilsysctl.Namespace`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Namespace {
    /// IPC namespace.
    Ipc,
    /// Network namespace.
    Net,
    /// UTS namespace.
    Uts,
    /// User namespace.
    User,
}

impl Namespace {
    /// Upstream namespace name (`IPC` / `Net` / `UTS` / `User`), as used in
    /// the admission message.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipc => "IPC",
            Self::Net => "Net",
            Self::Uts => "UTS",
            Self::User => "User",
        }
    }
}

/// Upstream `nameToNamespace` (exact names; `kernel.shm` / `kernel.msg` are
/// there for the `kernel.shm*` / `kernel.msg*` patterns).
const NAME_TO_NAMESPACE: [(&str, Namespace); 11] = [
    ("kernel.domainname", Namespace::Uts),
    ("kernel.sem", Namespace::Ipc),
    ("kernel.shmall", Namespace::Ipc),
    ("kernel.shmmax", Namespace::Ipc),
    ("kernel.shmmni", Namespace::Ipc),
    ("kernel.shm_rmid_forced", Namespace::Ipc),
    ("kernel.shm", Namespace::Ipc),
    ("kernel.msgmax", Namespace::Ipc),
    ("kernel.msgmnb", Namespace::Ipc),
    ("kernel.msgmni", Namespace::Ipc),
    ("kernel.msg", Namespace::Ipc),
];

/// Upstream `prefixToNamespace` (matched as `<prefix>.`).
const PREFIX_TO_NAMESPACE: [(&str, Namespace); 3] = [
    ("net", Namespace::Net),
    ("fs.mqueue", Namespace::Ipc),
    ("user", Namespace::User),
];

/// Upstream `NormalizeName`: a name whose first separator is `/` uses `/`
/// as separator and `.` inside components (`net/ipv4/conf/eth0.100/x`): the
/// two are swapped, so every name is in dotted form.
#[must_use]
pub fn normalize_name(name: &str) -> String {
    match name.find(['.', '/']) {
        Some(i) if name.as_bytes().get(i) == Some(&b'/') => name
            .chars()
            .map(|c| match c {
                '.' => '/',
                '/' => '.',
                other => other,
            })
            .collect(),
        _ => name.to_owned(),
    }
}

/// Upstream `namespaceOf` of a normalized name (or pattern prefix): the
/// exact-name table first, then `<prefix>.`; `None` for a sysctl that is not
/// known to be namespaced (node-global).
#[must_use]
pub fn namespace_of(name: &str) -> Option<Namespace> {
    if let Some((_, ns)) = NAME_TO_NAMESPACE.iter().find(|(n, _)| *n == name) {
        return Some(*ns);
    }
    PREFIX_TO_NAMESPACE.iter().find_map(|(p, ns)| {
        name.strip_prefix(p)
            .is_some_and(|rest| rest.starts_with('.'))
            .then_some(*ns)
    })
}

/// Upstream `SysctlSegmentFmt` `[a-z0-9]([-_a-z0-9]*[a-z0-9])?`.
fn is_segment(s: &[u8]) -> bool {
    let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    match (s.first(), s.last()) {
        (Some(f), Some(l)) => {
            alnum(f) && alnum(l) && s.iter().all(|b| alnum(b) || matches!(b, b'-' | b'_'))
        }
        _ => false,
    }
}

/// Upstream `sysctlPatternSegmentFmt` `([a-z0-9][-_a-z0-9]*)?[a-z0-9*]`.
fn is_pattern_segment(s: &[u8]) -> bool {
    let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let Some((last, head)) = s.split_last() else {
        return false;
    };
    (alnum(last) || *last == b'*')
        && head.first().is_none_or(alnum)
        && head.iter().all(|b| alnum(b) || matches!(b, b'-' | b'_'))
}

/// `(segment [./])* last` with at most [`MAX_NAME_LEN`] bytes.
fn matches_sysctl_fmt(s: &str, last_ok: fn(&[u8]) -> bool) -> bool {
    if s.len() > MAX_NAME_LEN {
        return false;
    }
    let mut segs = s.as_bytes().split(|&b| b == b'.' || b == b'/');
    let Some(last) = segs.next_back() else {
        return false;
    };
    last_ok(last) && segs.all(is_segment)
}

/// Upstream `IsValidSysctlName` (`SysctlContainSlashFmt`, at most 253 bytes).
#[must_use]
pub fn is_valid_name(name: &str) -> bool {
    matches_sysctl_fmt(name, is_segment)
}

/// Upstream `IsValidSysctlPattern` (`SysctlContainSlashPatternFmt`).
#[must_use]
pub fn is_valid_pattern(pattern: &str) -> bool {
    matches_sysctl_fmt(pattern, is_pattern_segment)
}

/// A value the runtime may write: at most [`MAX_VALUE_LEN`] bytes and free
/// of NUL, `\n` and `\r` (a newline would let one value carry a second
/// write to a procfs file that parses several lines).
#[must_use]
pub fn valid_value(value: &str) -> bool {
    value.len() <= MAX_VALUE_LEN && !value.contains(['\0', '\n', '\r'])
}

/// Upstream `patternAllowlist`: exact names and `*` prefixes, each tagged
/// with its namespace.
#[derive(Clone, Debug, Default)]
pub struct Allowlist {
    sysctls: Vec<(String, Namespace)>,
    prefixes: Vec<(String, Namespace)>,
}

impl Allowlist {
    /// Upstream `NewAllowlist(append(SafeSysctlAllowlist(), allowedUnsafe...))`.
    ///
    /// # Errors
    /// The upstream message for an invalid pattern or one that is not known
    /// to be namespaced.
    pub fn new(allowed_unsafe: &[String]) -> Result<Self, String> {
        let mut w = Self::default();
        for p in SAFE_SYSCTLS
            .iter()
            .copied()
            .chain(allowed_unsafe.iter().map(String::as_str))
        {
            if !is_valid_pattern(p) {
                return Err(format!(
                    "sysctl {p:?} must have at most {MAX_NAME_LEN} characters and match regex ([a-z0-9]([-_a-z0-9]*[a-z0-9])?[\\./])*([a-z0-9][-_a-z0-9]*)?[a-z0-9*]"
                ));
            }
            let norm = normalize_name(p);
            let (prefix, prefixed) = match norm.find('*') {
                Some(i) => (norm.get(..i).unwrap_or_default().to_owned(), true),
                None => (norm, false),
            };
            let Some(ns) = namespace_of(&prefix) else {
                return Err(format!(
                    "the sysctls {prefix:?} are not known to be namespaced"
                ));
            };
            if prefixed {
                w.prefixes.push((prefix, ns));
            } else {
                w.sysctls.push((prefix, ns));
            }
        }
        Ok(w)
    }

    /// Upstream `validateSysctl` of the normalized `name`.
    ///
    /// # Errors
    /// `"<name>" not allowlisted` / `"<name>" not allowed with host <NS> enabled`.
    pub fn validate(
        &self,
        name: &str,
        host_net: bool,
        host_ipc: bool,
        host_users: bool,
    ) -> Result<Namespace, String> {
        let ns = self
            .sysctls
            .iter()
            .find(|(n, _)| n == name)
            .or_else(|| {
                self.prefixes
                    .iter()
                    .find(|(p, _)| name.starts_with(p.as_str()))
            })
            .map(|(_, ns)| *ns)
            .ok_or_else(|| format!("{name:?} not allowlisted"))?;
        let shared = match ns {
            Namespace::Ipc => host_ipc,
            Namespace::Net => host_net,
            Namespace::User => host_users,
            Namespace::Uts => false,
        };
        if shared {
            return Err(format!(
                "{name:?} not allowed with host {} enabled",
                ns.as_str()
            ));
        }
        Ok(ns)
    }
}

/// Validates the kubelet's `allowedUnsafeSysctls` (upstream refuses to
/// start with an invalid or non-namespaced entry).
///
/// # Errors
/// The first offending entry.
pub fn validate_allowed_unsafe(allowed_unsafe: &[String]) -> Result<(), String> {
    Allowlist::new(allowed_unsafe).map(drop)
}

/// The pod's sysctls as written in its spec.
fn spec_sysctls(pod: &v1::Pod) -> &[v1::Sysctl] {
    pod.spec
        .security_context
        .as_deref()
        .map_or(&[][..], |sc| sc.sysctls.as_slice())
}

/// Upstream `patternAllowlist.Admit` (plus name / value confinement):
/// `Err(message)` (reason [`FORBIDDEN_REASON`]) for the first sysctl that is
/// invalid, not allowlisted, or targets a namespace the pod shares with the
/// host.
///
/// # Errors
/// The rejection message (`forbidden sysctl: ...`).
pub fn admit(pod: &v1::Pod, allowed_unsafe: &[String]) -> Result<(), String> {
    let sysctls = spec_sysctls(pod);
    if sysctls.is_empty() {
        return Ok(());
    }
    let deny = |why: String| Err(format!("forbidden sysctl: {why}"));
    let allow = match Allowlist::new(allowed_unsafe) {
        Ok(a) => a,
        Err(e) => return deny(e),
    };
    // The default for `hostUsers` is `true`: unset shares the host user ns.
    let host_users = pod.spec.host_users.is_none_or(|h| h);
    for s in sysctls {
        let name = normalize_name(&s.name);
        if !is_valid_name(&s.name) || proc_sys_path(&name).is_none() {
            return deny(format!("{name:?} not allowlisted"));
        }
        if let Err(why) =
            allow.validate(&name, pod.spec.host_network, pod.spec.host_ipc, host_users)
        {
            return deny(why);
        }
        if !valid_value(&s.value) {
            return deny(format!("{name:?} has an invalid value"));
        }
    }
    Ok(())
}

/// The pod's sysctls for the sandbox request: normalized names, spec order
/// (a later duplicate wins when applied).
#[must_use]
pub fn pod_sysctls(pod: &v1::Pod) -> Vec<(String, String)> {
    spec_sysctls(pod)
        .iter()
        .map(|s| (normalize_name(&s.name), s.value.clone()))
        .collect()
}

/// Path of the normalized sysctl `name` relative to `/proc/sys`
/// (`kernel.shm_rmid_forced` → `kernel/shm_rmid_forced`; a `/` inside a
/// dotted name is a literal `.` of an interface name). `None` unless every
/// component is a plain name of `[A-Za-z0-9_.-]` other than `.` / `..`.
#[must_use]
pub fn proc_sys_path(name: &str) -> Option<String> {
    let mut out = String::with_capacity(name.len());
    for (i, comp) in name.split('.').enumerate() {
        let comp = comp.replace('/', ".");
        let ok = !comp.is_empty()
            && comp != "."
            && comp != ".."
            && comp
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        if !ok {
            return None;
        }
        if i > 0 {
            out.push('/');
        }
        out.push_str(&comp);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod_with(sysctls: &[(&str, &str)]) -> v1::Pod {
        let mut p = v1::Pod::default();
        p.spec.security_context = Some(Box::new(v1::PodSecurityContext {
            sysctls: sysctls
                .iter()
                .map(|(n, v)| v1::Sysctl {
                    name: (*n).to_owned(),
                    value: (*v).to_owned(),
                })
                .collect(),
            ..v1::PodSecurityContext::default()
        }));
        p
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn normalizes_slash_separated_names() {
        assert_eq!(
            normalize_name("kernel.shm_rmid_forced"),
            "kernel.shm_rmid_forced"
        );
        assert_eq!(
            normalize_name("kernel/shm_rmid_forced"),
            "kernel.shm_rmid_forced"
        );
        assert_eq!(
            normalize_name("net/ipv4/conf/eno2.100/rp_filter"),
            "net.ipv4.conf.eno2/100.rp_filter"
        );
        assert_eq!(
            proc_sys_path("net.ipv4.conf.eno2/100.rp_filter").as_deref(),
            Some("net/ipv4/conf/eno2.100/rp_filter")
        );
    }

    #[test]
    fn all_upstream_safe_sysctls_are_admitted_and_listed() {
        for name in SAFE_SYSCTLS {
            assert_eq!(admit(&pod_with(&[(name, "1")]), &[]), Ok(()), "{name}");
        }
        let p = pod_with(&[
            ("kernel.shm_rmid_forced", "1"),
            ("net/ipv4/tcp_syncookies", "1"),
            ("net.ipv4.tcp_notsent_lowat", "16384"),
            ("net.ipv4.tcp_slow_start_after_idle", "0"),
        ]);
        assert_eq!(admit(&p, &[]), Ok(()));
        assert_eq!(
            pod_sysctls(&p),
            vec![
                ("kernel.shm_rmid_forced".to_owned(), "1".to_owned()),
                ("net.ipv4.tcp_syncookies".to_owned(), "1".to_owned()),
                ("net.ipv4.tcp_notsent_lowat".to_owned(), "16384".to_owned()),
                (
                    "net.ipv4.tcp_slow_start_after_idle".to_owned(),
                    "0".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn unsafe_sysctls_are_forbidden_unless_allowed() {
        let p = pod_with(&[("kernel.msgmax", "10000")]);
        assert_eq!(
            admit(&p, &[]),
            Err("forbidden sysctl: \"kernel.msgmax\" not allowlisted".to_owned())
        );
        assert_eq!(admit(&p, &strings(&["kernel.msg*"])), Ok(()));
        assert_eq!(admit(&p, &strings(&["kernel.msgmax"])), Ok(()));
        assert_eq!(admit(&p, &strings(&["kernel.shm*"])).map_err(drop), Err(()));
        // A UTS sysctl is admitted (there is no host-UTS check upstream).
        let p = pod_with(&[("kernel.domainname", "example")]);
        assert_eq!(admit(&p, &strings(&["kernel.domainname"])), Ok(()));
    }

    #[test]
    fn invalid_or_non_namespaced_allowlist_entries_are_errors() {
        for bad in [
            "kernel.*",
            "kernel.core_pattern",
            "*",
            "vm.overcommit_memory",
            "fs.*",
            "Net.ipv4.*",
            "net..ipv4",
            "net.ipv4.*.x",
            "net.ipv4.-x",
            "",
        ] {
            assert!(
                validate_allowed_unsafe(&strings(&[bad])).is_err(),
                "{bad:?}"
            );
            // Admission fails closed for such a configuration.
            let p = pod_with(&[("kernel.shm_rmid_forced", "1")]);
            assert!(admit(&p, &strings(&[bad])).is_err(), "{bad:?}");
        }
        for ok in [
            "net.*",
            "net/ipv4/*",
            "kernel.msg*",
            "fs.mqueue.*",
            "user.*",
        ] {
            assert_eq!(validate_allowed_unsafe(&strings(&[ok])), Ok(()), "{ok}");
        }
        assert_eq!(validate_allowed_unsafe(&[]), Ok(()));
        let long = format!("net.{}", "a".repeat(MAX_NAME_LEN));
        assert!(validate_allowed_unsafe(&[long]).is_err());
    }

    #[test]
    fn host_namespaces_refuse_their_sysctls() {
        let mut p = pod_with(&[("net.ipv4.ip_local_port_range", "1024 65000")]);
        p.spec.host_network = true;
        assert_eq!(
            admit(&p, &[]),
            Err(
                "forbidden sysctl: \"net.ipv4.ip_local_port_range\" not allowed with host Net enabled"
                    .to_owned()
            )
        );
        let mut p = pod_with(&[("kernel.shm_rmid_forced", "1")]);
        p.spec.host_ipc = true;
        assert!(admit(&p, &[]).unwrap_err().contains("host IPC"));
        // User-namespace sysctls need `hostUsers: false`.
        let mut p = pod_with(&[("user.max_user_namespaces", "10")]);
        let allow = strings(&["user.*"]);
        assert!(admit(&p, &allow).unwrap_err().contains("host User"));
        p.spec.host_users = Some(false);
        assert_eq!(admit(&p, &allow), Ok(()));
    }

    #[test]
    fn path_traversal_and_bad_values_are_refused() {
        for name in [
            "net.ipv4.conf.../../kernel.core_pattern",
            // Slash form: `..` components survive normalization as `//`.
            "net/ipv4/conf/../../../kernel/core_pattern",
            "net..ipv4",
            "net.ipv4.conf.a b.x",
            "net.ipv4.",
            "net.ipv4.TCP_syncookies",
        ] {
            let p = pod_with(&[(name, "1")]);
            assert!(admit(&p, &strings(&["net.*"])).is_err(), "{name}");
        }
        assert_eq!(
            proc_sys_path(&normalize_name(
                "net/ipv4/conf/../../../kernel/core_pattern"
            )),
            None
        );
        for value in ["1\0", "1\n2", "1\r", &"9".repeat(MAX_VALUE_LEN + 1)] {
            let p = pod_with(&[("kernel.shm_rmid_forced", value)]);
            assert_eq!(
                admit(&p, &[]),
                Err("forbidden sysctl: \"kernel.shm_rmid_forced\" has an invalid value".to_owned()),
                "{value:?}"
            );
        }
        assert!(valid_value("4096 87380 6291456"));
    }

    #[test]
    fn namespaces_match_upstream() {
        assert_eq!(namespace_of("kernel.sem"), Some(Namespace::Ipc));
        assert_eq!(namespace_of("kernel.shmmax"), Some(Namespace::Ipc));
        assert_eq!(namespace_of("kernel.shm"), Some(Namespace::Ipc));
        assert_eq!(namespace_of("kernel.msgmni"), Some(Namespace::Ipc));
        assert_eq!(namespace_of("fs.mqueue.msg_max"), Some(Namespace::Ipc));
        assert_eq!(namespace_of("net.core.somaxconn"), Some(Namespace::Net));
        assert_eq!(namespace_of("kernel.domainname"), Some(Namespace::Uts));
        assert_eq!(
            namespace_of("user.max_user_namespaces"),
            Some(Namespace::User)
        );
        // Exact table only: no `kernel.shm*` / `kernel.msg*` prefix match.
        assert_eq!(namespace_of("kernel.shmfoo"), None);
        assert_eq!(namespace_of("kernel.msg_next_id"), None);
        assert_eq!(namespace_of("kernel.semx"), None);
        assert_eq!(namespace_of("kernel.hostname"), None);
        assert_eq!(namespace_of("netx.y"), None);
        assert_eq!(namespace_of("net"), None);
        assert_eq!(namespace_of("vm.swappiness"), None);
    }
}
