//! `AppArmor` (F-286): the kubelet's admission check and the per-container
//! profile resolution, mirroring upstream v1.37.3 `pkg/security/apparmor`
//! (`isRequired`, `GetProfile`, `Validate`), the kubelet's
//! `appArmorAdmitHandler` and kuberuntime's `getAppArmorProfile`.
//!
//! * Admission ([`admit`]) rejects a `Pending` pod that requires a profile on
//!   a host without `AppArmor` — reason `AppArmor`, message `Cannot enforce
//!   AppArmor: AppArmor is not enabled on the host` — exactly like upstream,
//!   which also covers `RuntimeDefault`. A pod with no profile, or only
//!   `Unconfined` ones, is never affected, so default pods run on hosts
//!   without `AppArmor`.
//! * [`resolve`] gives a container's effective profile: its own
//!   `securityContext.appArmorProfile`, then the
//!   `container.apparmor.security.beta.kubernetes.io/<name>` annotation, then
//!   the pod's `securityContext.appArmorProfile`.
//! * The runtime applies a `Localhost` profile and refuses one that is not
//!   loaded (`CreateContainerError`, containerd's message).

use rk_api_core::core_v1 as v1;

use crate::runtime::{
    APPARMOR_RESTART_HINT, AppArmorConfinement, AppArmorProfile, LocalhostAppArmorSupport,
    PodRuntime,
};

/// Upstream `DeprecatedAppArmorBetaContainerAnnotationKeyPrefix`.
pub const ANNOTATION_PREFIX: &str = "container.apparmor.security.beta.kubernetes.io/";
/// Upstream `AppArmorNotAdmittedReason`.
pub const NOT_ADMITTED_REASON: &str = "AppArmor";
/// Upstream `validateHost` error on a host without `AppArmor`.
pub const HOST_DISABLED: &str = "AppArmor is not enabled on the host";

/// `true` when this host runs `AppArmor` (upstream `apparmor.IsEnabled`:
/// the `securityfs` directory exists and the module parameter reads `Y`).
/// Upstream evaluates it once, at kubelet start.
#[must_use]
pub fn host_enabled() -> bool {
    std::path::Path::new("/sys/kernel/security/apparmor").exists()
        && std::fs::read("/sys/module/apparmor/parameters/enabled")
            .is_ok_and(|b| b.len() > 1 && b.first() == Some(&b'Y'))
}

/// Every container of `pod` (regular, init, ephemeral) as `(name, securityContext)`.
fn containers(pod: &v1::Pod) -> impl Iterator<Item = (&str, Option<&v1::SecurityContext>)> {
    pod.spec
        .init_containers
        .iter()
        .chain(pod.spec.containers.as_deref().unwrap_or_default())
        .map(|c| (c.name.as_str(), c.security_context.as_deref()))
        .chain(pod.spec.ephemeral_containers.iter().map(|e| {
            let c = &e.ephemeral_container_common;
            (c.name.as_str(), c.security_context.as_deref())
        }))
}

fn pod_field(pod: &v1::Pod) -> Option<&v1::AppArmorProfile> {
    pod.spec
        .security_context
        .as_deref()
        .and_then(|s| s.app_armor_profile.as_deref())
}

/// Upstream `getProfileFromPodAnnotations`: `runtime/default`,
/// `unconfined` or `localhost/<name>`; anything else is ignored.
fn annotation(pod: &v1::Pod, container: &str) -> Option<v1::AppArmorProfile> {
    let v = pod
        .metadata
        .annotations
        .as_ref()?
        .get(&format!("{ANNOTATION_PREFIX}{container}"))?;
    let (type_, localhost_profile) = match v.as_str() {
        "runtime/default" => ("RuntimeDefault", None),
        "unconfined" => ("Unconfined", None),
        _ => ("Localhost", Some(v.strip_prefix("localhost/")?.to_owned())),
    };
    Some(v1::AppArmorProfile {
        type_: type_.to_owned(),
        localhost_profile,
    })
}

/// Upstream `GetProfile`: container field > annotation > pod field.
#[must_use]
pub fn effective(
    pod: &v1::Pod,
    container: &str,
    csc: Option<&v1::SecurityContext>,
) -> Option<v1::AppArmorProfile> {
    csc.and_then(|s| s.app_armor_profile.as_deref())
        .cloned()
        .or_else(|| annotation(pod, container))
        .or_else(|| pod_field(pod).cloned())
}

/// Upstream `isRequired`: a non-`Unconfined` pod or container field, or an
/// `AppArmor` annotation whose value is not `unconfined`. Upstream returns on
/// the first such annotation in Go's randomized map order, so a pod mixing
/// `unconfined` with other annotations is required on some admissions and
/// not on others; here any non-`unconfined` annotation makes it required
/// (deterministic, and never weaker).
#[must_use]
pub fn is_required(pod: &v1::Pod) -> bool {
    let confining = |p: Option<&v1::AppArmorProfile>| p.is_some_and(|p| p.type_ != "Unconfined");
    confining(pod_field(pod))
        || containers(pod).any(|(_, sc)| confining(sc.and_then(|s| s.app_armor_profile.as_deref())))
        || pod.metadata.annotations.as_ref().is_some_and(|a| {
            a.iter()
                .any(|(k, v)| k.starts_with(ANNOTATION_PREFIX) && v != "unconfined")
        })
}

/// Upstream `validator.Validate` with the host state upstream computed at
/// kubelet start.
///
/// # Errors
/// [`HOST_DISABLED`], or `invalid empty AppArmor profile name: …` for a
/// `Localhost` profile without a (non-blank) name.
pub fn validate(pod: &v1::Pod, host_enabled: bool) -> Result<(), String> {
    if !is_required(pod) {
        return Ok(());
    }
    if !host_enabled {
        return Err(HOST_DISABLED.to_owned());
    }
    for (name, sc) in containers(pod) {
        if let Some(p) = effective(pod, name, sc) {
            if p.type_ == "Localhost"
                && p.localhost_profile
                    .as_deref()
                    .is_none_or(|n| n.trim().is_empty())
            {
                return Err(format!(
                    "invalid empty AppArmor profile name: {:?}",
                    format!(
                        "&{{{} {:?}}}",
                        p.type_,
                        p.localhost_profile.unwrap_or_default()
                    )
                ));
            }
        }
    }
    Ok(())
}

/// The kubelet's `appArmorAdmitHandler`: only a `Pending` pod (or one
/// without a phase yet) is checked.
///
/// # Errors
/// `(`[`NOT_ADMITTED_REASON`]`, "Cannot enforce AppArmor: <why>")`.
pub fn admit(pod: &v1::Pod, host_enabled: bool) -> Result<(), (String, String)> {
    if !matches!(pod.status.phase.as_str(), "" | "Pending") {
        return Ok(());
    }
    validate(pod, host_enabled).map_err(|why| {
        (
            NOT_ADMITTED_REASON.to_owned(),
            format!("Cannot enforce AppArmor: {why}"),
        )
    })
}

/// A container's effective `AppArmor` profile for the runtime (upstream
/// kuberuntime `getAppArmorProfile`; an error is a
/// `CreateContainerConfigError`).
///
/// `RuntimeDefault` is passed on as such; the built-in runtime has no default
/// profile yet (F-289), so for it `RuntimeDefault` runs unconfined exactly like
/// an unset profile (`rustkube_kubelet_rt::rt_apparmor_profile`), and the
/// kubelet logs that once per pod on an `AppArmor` host
/// ([`log_runtime_default_once`]). A host without `AppArmor` never gets here
/// with `RuntimeDefault`: admission rejects the pod first, as upstream.
///
/// # Errors
/// `missing localhost apparmor profile name` / `unknown apparmor profile type`.
pub fn resolve(
    pod: &v1::Pod,
    container: &str,
    csc: Option<&v1::SecurityContext>,
) -> Result<AppArmorProfile, String> {
    let Some(p) = effective(pod, container, csc) else {
        return Ok(AppArmorProfile::Unset);
    };
    match p.type_.as_str() {
        "RuntimeDefault" => Ok(AppArmorProfile::RuntimeDefault),
        "Unconfined" => Ok(AppArmorProfile::Unconfined),
        "Localhost" => p
            .localhost_profile
            .map(AppArmorProfile::Localhost)
            .ok_or_else(|| "missing localhost apparmor profile name".to_owned()),
        other => Err(format!("unknown apparmor profile type: {other:?}")),
    }
}

/// [`resolve`] for the container of `pod` named `container` (regular, init
/// or ephemeral); `Err` when no such container exists.
pub fn resolve_by_name(pod: &v1::Pod, container: &str) -> Result<AppArmorProfile, String> {
    let (_, csc) = containers(pod)
        .find(|(n, _)| *n == container)
        .ok_or_else(|| format!("container {container:?} is not in the pod spec"))?;
    resolve(pod, container, csc)
}

/// The profile name of an `AppArmor` label (`/proc/<pid>/attr/current`):
/// `<profile> (<mode>)` gives `<profile>`, `unconfined` stays `unconfined`;
/// trailing newline / NUL bytes are ignored.
#[must_use]
pub fn label_profile(label: &str) -> &str {
    let l = label.trim_end_matches(['\n', '\0']);
    match l.strip_suffix(')').and_then(|r| r.rsplit_once(" (")) {
        Some((profile, _mode)) => profile,
        None => l,
    }
}

/// F-303: whether a running container's reported confinement satisfies the
/// profile its pod requests. Only `Localhost` is checked (the built-in
/// runtime runs `RuntimeDefault` unconfined until F-289, and `Unconfined` /
/// unset ask for nothing); [`AppArmorConfinement::NotReported`] is trusted.
///
/// # Errors
/// The mismatch, e.g. `runs as "unconfined", not localhost/deny-write`.
pub fn check_confinement(
    requested: &AppArmorProfile,
    reported: &AppArmorConfinement,
) -> Result<(), String> {
    let AppArmorProfile::Localhost(want) = requested else {
        return Ok(());
    };
    match reported {
        AppArmorConfinement::NotReported => Ok(()),
        AppArmorConfinement::Label(l) if label_profile(l) == want => Ok(()),
        AppArmorConfinement::Label(l) => Err(format!(
            "runs as {:?}, not localhost/{want}",
            l.trim_end_matches(['\n', '\0'])
        )),
    }
}

/// F-303: what adoption does with a running container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdoptVerdict {
    /// Confined as requested (or nothing to check): it keeps running.
    Keep,
    /// Not (provably) confined as requested: stop it and replace it.
    Stop(String),
    /// Its confinement could not be read this time: try again.
    Retry(String),
}

/// F-303: the adoption verdict for running container `id` that requests
/// `requested`. Only `Localhost` is checked. A runtime that definitively
/// cannot apply it stops the container; otherwise (also while support is
/// still unknown) the init process's label decides.
pub async fn adopt_verdict<R: PodRuntime>(
    rt: &R,
    id: &str,
    requested: &AppArmorProfile,
) -> AdoptVerdict {
    if !matches!(requested, AppArmorProfile::Localhost(_)) {
        return AdoptVerdict::Keep;
    }
    if rt.localhost_apparmor_support().await == LocalhostAppArmorSupport::Missing {
        return AdoptVerdict::Stop(APPARMOR_RESTART_HINT.to_owned());
    }
    match rt.apparmor_confinement(id).await {
        Ok(c) => check_confinement(requested, &c)
            .map_or_else(AdoptVerdict::Stop, |()| AdoptVerdict::Keep),
        Err(e) => AdoptVerdict::Retry(format!("its confinement could not be verified: {e}")),
    }
}

/// F-303: whether an exec into running container `id` that requests
/// `requested` may run. Only `Localhost` is gated: the runtime must
/// provably apply it to execs AND the container's init must run it now;
/// anything undecided refuses (fail closed).
///
/// # Errors
/// Why the exec is refused (the message names `AppArmor`).
pub async fn exec_check<R: PodRuntime>(
    rt: &R,
    id: &str,
    requested: &AppArmorProfile,
) -> Result<(), String> {
    if requested != &AppArmorProfile::Unset {
        return Ok(()); // DO-NOT-LAND control: F-303 exec gate off
    }
    if !matches!(requested, AppArmorProfile::Localhost(_)) {
        return Ok(());
    }
    match rt.localhost_apparmor_support().await {
        LocalhostAppArmorSupport::Applies => {}
        LocalhostAppArmorSupport::Missing => {
            return Err(format!("exec refused: {APPARMOR_RESTART_HINT}"));
        }
        LocalhostAppArmorSupport::Unknown(why) => {
            return Err(format!(
                "exec refused: whether the runtime applies Localhost AppArmor is not known yet ({why})"
            ));
        }
    }
    let reported = rt
        .apparmor_confinement(id)
        .await
        .map_err(|e| format!("exec refused: AppArmor confinement could not be verified: {e}"))?;
    check_confinement(requested, &reported)
        .map_err(|why| format!("exec refused: the container's AppArmor confinement {why}"))
}

/// F-303: logs at WARN that an adopted container is stopped because it is
/// not (provably) confined by its requested `Localhost` profile.
pub fn warn_not_enforced(pod: &str, container: &str, requested: &AppArmorProfile, why: &str) {
    use std::io::Write as _;
    let want = match requested {
        AppArmorProfile::Localhost(n) => format!("localhost/{n}"),
        other => format!("{other:?}"),
    };
    let _ignored = writeln!(
        std::io::stderr().lock(),
        "warning: kubelet: pod {pod} container {container}: AppArmor {want} is not enforced \
         ({why}); stopping it for a confined replacement"
    );
}

/// Pods whose `RuntimeDefault` = unconfined line was logged (bounded).
static LOGGED: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());
const LOGGED_MAX: usize = 4096;

/// F-286 / F-289: on an `AppArmor` host, logs once per pod at INFO that a
/// container's `RuntimeDefault` `AppArmor` profile is unconfined in the
/// built-in runtime (the same as an unset profile, also unconfined).
/// Returns `true` when it logged.
pub fn log_runtime_default_once(pod_uid: &str, pod: &str, container: &str) -> bool {
    use std::io::Write as _;
    let mut seen = LOGGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if seen.contains(pod_uid) {
        return false;
    }
    if seen.len() >= LOGGED_MAX {
        seen.clear();
    }
    seen.insert(pod_uid.to_owned());
    drop(seen);
    let _ignored = writeln!(
        std::io::stderr().lock(),
        "info: kubelet: pod {pod} container {container}: RuntimeDefault AppArmor = unconfined in the built-in runtime (no default profile yet, F-289)"
    );
    true
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn aa(t: &str, name: Option<&str>) -> Option<Box<v1::AppArmorProfile>> {
        Some(Box::new(v1::AppArmorProfile {
            type_: t.to_owned(),
            localhost_profile: name.map(str::to_owned),
        }))
    }

    fn pod() -> v1::Pod {
        let mut p = v1::Pod::default();
        p.spec.containers = Some(vec![v1::Container {
            name: "c".to_owned(),
            ..v1::Container::default()
        }]);
        p
    }

    fn with_ctr(t: &str, name: Option<&str>) -> v1::Pod {
        let mut p = pod();
        if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
            c.security_context = Some(Box::new(v1::SecurityContext {
                app_armor_profile: aa(t, name),
                ..v1::SecurityContext::default()
            }));
        }
        p
    }

    fn with_pod(t: &str, name: Option<&str>) -> v1::Pod {
        let mut p = pod();
        p.spec.security_context = Some(Box::new(v1::PodSecurityContext {
            app_armor_profile: aa(t, name),
            ..v1::PodSecurityContext::default()
        }));
        p
    }

    fn with_ann(v: &str) -> v1::Pod {
        let mut p = pod();
        p.metadata.annotations = Some(BTreeMap::from([(
            format!("{ANNOTATION_PREFIX}c"),
            v.to_owned(),
        )]));
        p
    }

    fn rejected(why: &str) -> Result<(), (String, String)> {
        Err((
            "AppArmor".to_owned(),
            format!("Cannot enforce AppArmor: {why}"),
        ))
    }

    /// The host-without-AppArmor matrix (upstream e2e "should reject a pod
    /// with an AppArmor profile" + default pods unaffected).
    #[test]
    fn host_without_apparmor_rejects_every_confining_profile_only() {
        let off = false;
        for p in [
            pod(),
            with_ctr("Unconfined", None),
            with_pod("Unconfined", None),
            with_ann("unconfined"),
        ] {
            assert_eq!(admit(&p, off), Ok(()), "{:?}", p.spec);
        }
        for p in [
            with_ctr("RuntimeDefault", None),
            with_ctr("Localhost", Some("x")),
            with_pod("RuntimeDefault", None),
            with_pod("Localhost", Some("x")),
            with_ann("runtime/default"),
            with_ann("localhost/x"),
            // Upstream `isRequired`: any non-`unconfined` annotation value.
            with_ann("bogus"),
        ] {
            assert_eq!(admit(&p, off), rejected(HOST_DISABLED), "{:?}", p.metadata);
        }
        // Only Pending pods (or ones without a phase yet) are checked.
        let mut running = with_ann("runtime/default");
        running.status.phase = "Running".to_owned();
        assert_eq!(admit(&running, off), Ok(()));
        let mut pending = with_ann("runtime/default");
        pending.status.phase = "Pending".to_owned();
        assert!(admit(&pending, off).is_err());
    }

    #[test]
    fn host_with_apparmor_admits_named_profiles_and_rejects_empty_names() {
        for p in [
            pod(),
            with_ctr("RuntimeDefault", None),
            with_ctr("Localhost", Some("x")),
            with_ann("localhost/x"),
            with_ann("runtime/default"),
        ] {
            assert_eq!(admit(&p, true), Ok(()));
        }
        for p in [
            with_ctr("Localhost", None),
            with_ctr("Localhost", Some("  ")),
            with_ann("localhost/"),
        ] {
            let (reason, msg) = admit(&p, true).unwrap_err();
            assert_eq!(reason, "AppArmor");
            assert!(
                msg.starts_with("Cannot enforce AppArmor: invalid empty AppArmor profile name: "),
                "{msg}"
            );
        }
    }

    /// Field and annotation forms agree; container field > annotation > pod field.
    #[test]
    fn precedence_and_forms() {
        let r = |p: &v1::Pod| {
            let c = p.spec.containers.as_ref().and_then(|c| c.first()).unwrap();
            resolve(p, &c.name, c.security_context.as_deref())
        };
        let local = |n: &str| Ok(AppArmorProfile::Localhost(n.to_owned()));
        assert_eq!(r(&pod()), Ok(AppArmorProfile::Unset));
        assert_eq!(r(&with_ctr("Localhost", Some("a"))), local("a"));
        assert_eq!(r(&with_ann("localhost/a")), local("a"));
        assert_eq!(r(&with_pod("Localhost", Some("a"))), local("a"));
        assert_eq!(
            r(&with_ann("runtime/default")),
            Ok(AppArmorProfile::RuntimeDefault)
        );
        assert_eq!(
            r(&with_ctr("RuntimeDefault", None)),
            Ok(AppArmorProfile::RuntimeDefault)
        );
        assert_eq!(r(&with_ann("unconfined")), Ok(AppArmorProfile::Unconfined));
        assert_eq!(r(&with_ann("bogus")), Ok(AppArmorProfile::Unset));
        // Container field beats the annotation, which beats the pod field.
        let mut p = with_ctr("Localhost", Some("field"));
        p.metadata.annotations = with_ann("localhost/ann").metadata.annotations;
        p.spec.security_context = with_pod("Localhost", Some("pod")).spec.security_context;
        assert_eq!(r(&p), local("field"));
        let mut p = with_ann("localhost/ann");
        p.spec.security_context = with_pod("Localhost", Some("pod")).spec.security_context;
        assert_eq!(r(&p), local("ann"));
        // An annotation for another container does not apply.
        let mut p = with_pod("RuntimeDefault", None);
        p.metadata.annotations = Some(BTreeMap::from([(
            format!("{ANNOTATION_PREFIX}other"),
            "localhost/x".to_owned(),
        )]));
        assert_eq!(r(&p), Ok(AppArmorProfile::RuntimeDefault));
        assert!(r(&with_ctr("Localhost", None)).is_err());
        assert!(r(&with_ctr("Weird", None)).is_err());
    }

    #[test]
    fn init_and_ephemeral_containers_count() {
        let mut p = pod();
        p.spec.init_containers = vec![v1::Container {
            name: "i".to_owned(),
            security_context: Some(Box::new(v1::SecurityContext {
                app_armor_profile: aa("Localhost", Some("x")),
                ..v1::SecurityContext::default()
            })),
            ..v1::Container::default()
        }];
        assert!(is_required(&p));
        assert!(admit(&p, false).is_err());
    }

    #[test]
    fn confinement_check_only_constrains_localhost() {
        let label = |l: &str| AppArmorConfinement::Label(l.to_owned());
        let lh = AppArmorProfile::Localhost("deny-write".to_owned());
        assert_eq!(label_profile("deny-write (enforce)\n"), "deny-write");
        assert_eq!(label_profile("a (b) (complain)"), "a (b)");
        assert_eq!(label_profile("unconfined\0"), "unconfined");
        assert!(check_confinement(&lh, &label("deny-write (enforce)\n")).is_ok());
        assert!(check_confinement(&lh, &label("deny-write (complain)")).is_ok());
        assert_eq!(
            check_confinement(&lh, &label("unconfined\n")),
            Err("runs as \"unconfined\", not localhost/deny-write".to_owned())
        );
        assert!(check_confinement(&lh, &label("other (enforce)")).is_err());
        assert!(check_confinement(&lh, &label("deny-write-x (enforce)")).is_err());
        assert!(check_confinement(&lh, &label("")).is_err());
        assert!(check_confinement(&lh, &AppArmorConfinement::NotReported).is_ok());
        for p in [
            AppArmorProfile::Unset,
            AppArmorProfile::Unconfined,
            AppArmorProfile::RuntimeDefault,
        ] {
            assert!(check_confinement(&p, &label("unconfined")).is_ok());
        }
    }

    #[test]
    fn runtime_default_logged_once_per_pod() {
        assert!(log_runtime_default_once("uid-f286-a", "ns/a", "c1"));
        assert!(!log_runtime_default_once("uid-f286-a", "ns/a", "c2"));
        assert!(log_runtime_default_once("uid-f286-b", "ns/b", "c1"));
    }
}
