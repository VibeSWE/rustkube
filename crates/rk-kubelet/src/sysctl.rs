//! Pod `securityContext.sysctls` (upstream `pkg/kubelet/sysctl`:
//! `safe_sysctls.go`, `namespace.go`, `allowlist.go` and
//! `k8s.io/component-helpers/node/util/sysctl.NormalizeName`).
//!
//! * **Admission** ([`admit`]): every pod sysctl must be a
//!   [`SAFE_SYSCTLS`] entry or match a kubelet `allowedUnsafeSysctls`
//!   pattern — and patterns only ever admit **namespaced** sysctls (IPC:
//!   `kernel.shm*`, `kernel.msg*`, `kernel.sem`, `fs.mqueue.*`; network:
//!   `net.*`), so a pod can never reach a node-global knob. A network
//!   sysctl is refused for a `hostNetwork` pod and an IPC sysctl for a
//!   `hostIPC` pod (they would rewrite the node's own namespace). A refused
//!   pod is `Failed` with reason [`FORBIDDEN_REASON`].
//! * **Application**: the admitted, normalized `(name, value)` pairs travel
//!   in [`crate::runtime::SandboxConfig::sysctls`]; the runtime writes them
//!   inside the sandbox's own IPC / network namespaces before any container
//!   starts, at the `/proc/sys` path given by [`proc_sys_path`] (strict
//!   component validation: no `..`, no empty or absolute component).

use rk_api_core::core_v1 as v1;

/// Upstream `sysctl.ForbiddenReason`.
pub const FORBIDDEN_REASON: &str = "SysctlForbidden";

/// Upstream `SafeSysctlAllowlist` (every kernel gate is met by the kernels
/// `rustkube-rt` supports).
pub const SAFE_SYSCTLS: [&str; 12] = [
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
];

/// Longest sysctl value the kubelet hands to the runtime.
pub const MAX_VALUE_LEN: usize = 4096;

/// Kernel namespace a sysctl lives in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Namespace {
    /// IPC namespace.
    Ipc,
    /// Network namespace.
    Net,
}

impl Namespace {
    /// Upstream namespace name (`ipc` / `net`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipc => "ipc",
            Self::Net => "net",
        }
    }
}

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

/// Upstream `GetNamespace` of a normalized name (or prefix): `None` for a
/// sysctl that is not namespaced (node-global).
#[must_use]
pub fn namespace_of(name: &str) -> Option<Namespace> {
    if name == "kernel.sem"
        || name.starts_with("kernel.shm")
        || name.starts_with("kernel.msg")
        || name.starts_with("fs.mqueue.")
    {
        Some(Namespace::Ipc)
    } else if name.starts_with("net.") {
        Some(Namespace::Net)
    } else {
        None
    }
}

/// `true` when the kubelet admits the normalized sysctl `name`: a
/// [`SAFE_SYSCTLS`] entry, or a namespaced name matching an
/// `allowed_unsafe` pattern (exact, or a prefix ending in `*`). Patterns
/// that would admit a non-namespaced sysctl are ignored (upstream refuses
/// to start with them).
#[must_use]
pub fn is_allowlisted(name: &str, allowed_unsafe: &[String]) -> bool {
    if SAFE_SYSCTLS.contains(&name) {
        return true;
    }
    if namespace_of(name).is_none() {
        return false;
    }
    allowed_unsafe.iter().any(|p| {
        let p = normalize_name(p);
        match p.strip_suffix('*') {
            Some(prefix) => namespace_of(prefix).is_some() && name.starts_with(prefix),
            None => p == name,
        }
    })
}

/// The pod's sysctls as written in its spec.
fn spec_sysctls(pod: &v1::Pod) -> &[v1::Sysctl] {
    pod.spec
        .security_context
        .as_deref()
        .map_or(&[][..], |sc| sc.sysctls.as_slice())
}

/// Upstream `patternAllowlist.Admit`: `Err(message)` (reason
/// [`FORBIDDEN_REASON`]) for the first sysctl that is not allowlisted, not
/// representable as a confined `/proc/sys` path, or targets a namespace the
/// pod shares with the host.
///
/// # Errors
/// The rejection message (`forbidden sysctl: ...`).
pub fn admit(pod: &v1::Pod, allowed_unsafe: &[String]) -> Result<(), String> {
    for s in spec_sysctls(pod) {
        let name = normalize_name(&s.name);
        let deny = |why: String| Err(format!("forbidden sysctl: {why}"));
        if !is_allowlisted(&name, allowed_unsafe) || proc_sys_path(&name).is_none() {
            return deny(format!("{name:?} not allowlisted"));
        }
        match namespace_of(&name) {
            Some(Namespace::Net) if pod.spec.host_network => {
                return deny(format!("{name:?} not allowed with host net enabled"));
            }
            Some(Namespace::Ipc) if pod.spec.host_ipc => {
                return deny(format!("{name:?} not allowed with host ipc enabled"));
            }
            Some(_) => {}
            None => return deny(format!("{name:?} not allowlisted")),
        }
        if s.value.len() > MAX_VALUE_LEN || s.value.contains('\0') {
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
    fn safe_sysctls_are_admitted_and_listed() {
        let p = pod_with(&[
            ("kernel.shm_rmid_forced", "1"),
            ("net/ipv4/tcp_syncookies", "1"),
        ]);
        assert_eq!(admit(&p, &[]), Ok(()));
        assert_eq!(
            pod_sysctls(&p),
            vec![
                ("kernel.shm_rmid_forced".to_owned(), "1".to_owned()),
                ("net.ipv4.tcp_syncookies".to_owned(), "1".to_owned()),
            ]
        );
        assert_eq!(
            proc_sys_path("kernel.shm_rmid_forced").as_deref(),
            Some("kernel/shm_rmid_forced")
        );
    }

    #[test]
    fn unsafe_sysctls_are_forbidden_unless_allowed_and_namespaced() {
        let p = pod_with(&[("kernel.msgmax", "10000")]);
        assert_eq!(
            admit(&p, &[]),
            Err("forbidden sysctl: \"kernel.msgmax\" not allowlisted".to_owned())
        );
        assert_eq!(admit(&p, &["kernel.msg*".to_owned()]), Ok(()));
        assert_eq!(admit(&p, &["kernel.msgmax".to_owned()]), Ok(()));
        // Node-global sysctls are never admitted, whatever the patterns say.
        for (name, pattern) in [
            ("kernel.core_pattern", "kernel.*"),
            ("kernel.core_pattern", "kernel.core_pattern"),
            ("vm.overcommit_memory", "*"),
            ("fs.file-max", "fs.*"),
        ] {
            let p = pod_with(&[(name, "1")]);
            assert!(
                admit(&p, &[pattern.to_owned()]).is_err(),
                "{name} via {pattern}"
            );
        }
    }

    #[test]
    fn host_namespaces_refuse_their_sysctls() {
        let mut p = pod_with(&[("net.ipv4.ip_local_port_range", "1024 65000")]);
        p.spec.host_network = true;
        assert_eq!(
            admit(&p, &[]),
            Err(
                "forbidden sysctl: \"net.ipv4.ip_local_port_range\" not allowed with host net enabled"
                    .to_owned()
            )
        );
        let mut p = pod_with(&[("kernel.shm_rmid_forced", "1")]);
        p.spec.host_ipc = true;
        assert!(admit(&p, &[]).unwrap_err().contains("host ipc"));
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
        ] {
            assert_eq!(proc_sys_path(&normalize_name(name)), None, "{name}");
            let p = pod_with(&[(name, "1")]);
            assert!(admit(&p, &["net.*".to_owned()]).is_err(), "{name}");
        }
        let p = pod_with(&[("kernel.shm_rmid_forced", "1\0")]);
        assert!(admit(&p, &[]).is_err());
    }

    #[test]
    fn namespaces_match_upstream() {
        assert_eq!(namespace_of("kernel.sem"), Some(Namespace::Ipc));
        assert_eq!(namespace_of("kernel.shmmax"), Some(Namespace::Ipc));
        assert_eq!(namespace_of("fs.mqueue.msg_max"), Some(Namespace::Ipc));
        assert_eq!(namespace_of("net.core.somaxconn"), Some(Namespace::Net));
        assert_eq!(namespace_of("kernel.semx"), None);
        assert_eq!(namespace_of("vm.swappiness"), None);
    }
}
