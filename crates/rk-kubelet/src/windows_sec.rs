//! Windows container and pod security options extracted from Kubernetes
//! `v1.WindowsSecurityContextOptions` (N5).

use rk_api_core as v1;

use crate::error::{ErrorKind, Result, err};

/// Effective Windows container / sandbox security context options.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WindowsSecurityOptions {
    /// `windowsOptions.runAsUserName` (e.g. `ContainerUser`, `NT AUTHORITY\SYSTEM`).
    pub run_as_username: Option<String>,
    /// `windowsOptions.gmsaCredentialSpec` (inline JSON credential spec).
    pub credential_spec: Option<String>,
    /// `windowsOptions.hostProcess` (runs directly on the Windows host; default OFF).
    pub host_process: bool,
    /// Set when pod/container `windowsOptions.hostProcess` values are mixed or
    /// contradict an explicit pod-level `hostProcess: false` (must fail closed).
    pub host_process_conflict: bool,
}

/// `true` for a Windows drive-absolute path (e.g. `C:\data` or `C:/data`).
#[must_use]
pub fn is_windows_drive_absolute(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 3
        && b.first().is_some_and(u8::is_ascii_alphabetic)
        && b.get(1) == Some(&b':')
        && matches!(b.get(2), Some(b'\\' | b'/'))
}

/// `true` when `pod` targets Windows (`spec.os.name == "windows"`) or this
/// kubelet itself runs on Windows (`NODE_OS == "windows"`).
#[must_use]
pub fn is_windows_pod(pod: &v1::Pod) -> bool {
    pod.spec
        .os
        .as_deref()
        .is_some_and(|os| os.name == "windows")
        || crate::node::NODE_OS == "windows"
}

fn from_api(wo: &v1::WindowsSecurityContextOptions) -> WindowsSecurityOptions {
    WindowsSecurityOptions {
        run_as_username: wo.run_as_user_name.clone().filter(|s| !s.is_empty()),
        credential_spec: wo.gmsa_credential_spec.clone().filter(|s| !s.is_empty()),
        host_process: wo.host_process.unwrap_or(false),
        host_process_conflict: false,
    }
}

/// Extracts pod-level [`WindowsSecurityOptions`] for [`crate::runtime::SandboxConfig`].
///
/// Mirrors upstream Kubernetes `validateWindowsHostProcessPod`: if any container
/// enables `hostProcess`, every container must agree and pod-level `hostProcess`
/// must not explicitly be `Some(false)`; any mismatch sets
/// [`WindowsSecurityOptions::host_process_conflict`] so runtime admission fails
/// closed.
#[must_use]
pub fn extract_pod_windows_options(pod: &v1::Pod) -> Option<WindowsSecurityOptions> {
    let pod_wo = pod
        .spec
        .security_context
        .as_deref()
        .and_then(|sc| sc.windows_options.as_deref());
    let pod_hp = pod_wo.and_then(|w| w.host_process);

    let mut any_true = false;
    let mut any_false = false;
    let mut record = |hp: Option<bool>| match hp.or(pod_hp).unwrap_or(false) {
        true => any_true = true,
        false => any_false = true,
    };
    for c in pod
        .spec
        .containers
        .iter()
        .flatten()
        .chain(pod.spec.init_containers.iter())
    {
        let hp = c
            .security_context
            .as_deref()
            .and_then(|sc| sc.windows_options.as_deref())
            .and_then(|w| w.host_process);
        record(hp);
    }
    for c in &pod.spec.ephemeral_containers {
        let hp = c
            .ephemeral_container_common
            .security_context
            .as_deref()
            .and_then(|sc| sc.windows_options.as_deref())
            .and_then(|w| w.host_process);
        record(hp);
    }

    let conflict = (any_true && any_false) || (any_true && pod_hp == Some(false));
    let mut out = pod_wo.map(from_api);
    if any_true || conflict {
        let opts = out.get_or_insert_with(WindowsSecurityOptions::default);
        if any_true {
            opts.host_process = true;
        }
        if conflict {
            opts.host_process_conflict = true;
        }
    }
    out
}

/// Extracts effective container [`WindowsSecurityOptions`], merging pod-level
/// defaults with container-level overrides (matching upstream Kubernetes).
#[must_use]
pub fn extract_container_windows_options(
    pod: &v1::Pod,
    c: &v1::Container,
) -> Option<WindowsSecurityOptions> {
    let pod_wo = pod
        .spec
        .security_context
        .as_deref()
        .and_then(|sc| sc.windows_options.as_deref());
    let ctr_wo = c
        .security_context
        .as_deref()
        .and_then(|sc| sc.windows_options.as_deref());
    if pod_wo.is_none() && ctr_wo.is_none() {
        return None;
    }
    let mut out = pod_wo.map(from_api).unwrap_or_default();
    if let Some(cw) = ctr_wo {
        if let Some(u) = cw.run_as_user_name.as_deref().filter(|s| !s.is_empty()) {
            out.run_as_username = Some(u.to_owned());
        }
        if let Some(cs) = cw.gmsa_credential_spec.as_deref().filter(|s| !s.is_empty()) {
            out.credential_spec = Some(cs.to_owned());
        }
        if let Some(hp) = cw.host_process {
            out.host_process = hp;
        }
    }
    Some(out)
}

/// Upstream Windows `verifyRunAsNonRoot` (`kuberuntime_container_windows.go`):
/// ignores Linux `runAsUser`, resolves the effective Windows username from
/// `windowsOptions.runAsUserName` (falling back to the image `USER`), and
/// rejects `"ContainerAdministrator"` (case-insensitive) or an unset user
/// (which defaults to `ContainerAdministrator` on Windows).
///
/// # Errors
/// [`ErrorKind::Config`] (`CreateContainerConfigError`).
pub fn verify_windows_run_as_non_root(
    pod: &v1::Pod,
    c: &v1::Container,
    img_user: &str,
) -> Result<()> {
    let psc = pod.spec.security_context.as_deref();
    let csc = c.security_context.as_deref();
    let non_root = csc
        .and_then(|s| s.run_as_non_root)
        .or_else(|| psc.and_then(|s| s.run_as_non_root))
        .unwrap_or(false);
    if !non_root {
        return Ok(());
    }
    let effective = extract_container_windows_options(pod, c)
        .and_then(|w| w.run_as_username)
        .unwrap_or_else(|| img_user.trim().to_owned());
    if effective.is_empty() || effective.eq_ignore_ascii_case("ContainerAdministrator") {
        return Err(err(
            ErrorKind::Config,
            format!(
                "container has runAsNonRoot and image will run as administrator ({effective:?}) (pod: {}/{}, container: {})",
                pod.metadata.namespace, pod.metadata.name, c.name
            ),
        ));
    }
    Ok(())
}

/// Builds a [`crate::runtime::SecurityConfig`] for a Windows container without
/// invoking Linux `/etc/passwd` UID/GID resolution (passing the image user
/// through when `windowsOptions.runAsUserName` is unset).
#[must_use]
pub fn build_windows_security_config(
    pod: &v1::Pod,
    c: &v1::Container,
    img_user: &str,
    seccomp_profile: crate::runtime::SeccompProfile,
    apparmor_profile: crate::runtime::AppArmorProfile,
) -> crate::runtime::SecurityConfig {
    let csc = c.security_context.as_deref();
    let mut windows = extract_container_windows_options(pod, c);
    if !img_user.is_empty() && windows.as_ref().is_none_or(|w| w.run_as_username.is_none()) {
        windows
            .get_or_insert_with(WindowsSecurityOptions::default)
            .run_as_username = Some(img_user.to_owned());
    }
    crate::runtime::SecurityConfig {
        readonly_rootfs: csc
            .and_then(|s| s.read_only_root_filesystem)
            .unwrap_or(false),
        no_new_privs: csc.and_then(|s| s.allow_privilege_escalation) == Some(false),
        privileged: csc.and_then(|s| s.privileged).unwrap_or(false),
        unmasked_proc_mount: csc.and_then(|s| s.proc_mount.as_deref()) == Some("Unmasked"),
        seccomp_profile,
        apparmor_profile,
        windows,
        ..crate::runtime::SecurityConfig::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_pod_and_container_windows_options_and_detects_conflicts() {
        let mut pod = v1::Pod::default();
        pod.spec.security_context = Some(Box::new(v1::PodSecurityContext {
            windows_options: Some(Box::new(v1::WindowsSecurityContextOptions {
                run_as_user_name: Some("ContainerUser".to_owned()),
                gmsa_credential_spec: Some("{\"CmsPlugins\":[]}".to_owned()),
                host_process: Some(false),
                ..v1::WindowsSecurityContextOptions::default()
            })),
            ..v1::PodSecurityContext::default()
        }));
        let ctr = v1::Container {
            name: "hp".to_owned(),
            security_context: Some(Box::new(v1::SecurityContext {
                windows_options: Some(Box::new(v1::WindowsSecurityContextOptions {
                    run_as_user_name: Some(r"NT AUTHORITY\SYSTEM".to_owned()),
                    host_process: Some(true),
                    ..v1::WindowsSecurityContextOptions::default()
                })),
                ..v1::SecurityContext::default()
            })),
            ..v1::Container::default()
        };
        pod.spec.containers = Some(vec![ctr.clone()]);

        let pod_opts = extract_pod_windows_options(&pod).expect("pod windows options");
        assert!(pod_opts.host_process);
        assert!(
            pod_opts.host_process_conflict,
            "container hostProcess=true overriding pod hostProcess=false must flag conflict"
        );

        // When pod doesn't contradict and all containers agree, conflict is false.
        pod.spec.security_context = None;
        let clean = extract_pod_windows_options(&pod).expect("clean pod options");
        assert!(clean.host_process);
        assert!(!clean.host_process_conflict);

        // Mixing hostProcess=true and hostProcess=false containers flags conflict.
        let non_hp = v1::Container {
            name: "regular".to_owned(),
            ..v1::Container::default()
        };
        pod.spec.containers = Some(vec![ctr, non_hp]);
        let mixed = extract_pod_windows_options(&pod).expect("mixed");
        assert!(mixed.host_process_conflict);
    }

    #[test]
    fn windows_run_as_non_root_blocks_container_administrator_even_with_run_as_user() {
        let mut pod = v1::Pod::default();
        pod.spec.os = Some(Box::new(v1::PodOS {
            name: "windows".to_owned(),
        }));
        let ctr = v1::Container {
            name: "app".to_owned(),
            security_context: Some(Box::new(v1::SecurityContext {
                run_as_non_root: Some(true),
                run_as_user: Some(1000),
                windows_options: Some(Box::new(v1::WindowsSecurityContextOptions {
                    run_as_user_name: Some("containeradministrator".to_owned()),
                    ..v1::WindowsSecurityContextOptions::default()
                })),
                ..v1::SecurityContext::default()
            })),
            ..v1::Container::default()
        };
        assert!(verify_windows_run_as_non_root(&pod, &ctr, "").is_err());

        // ContainerUser succeeds under runAsNonRoot.
        let ok_ctr = v1::Container {
            name: "app".to_owned(),
            security_context: Some(Box::new(v1::SecurityContext {
                run_as_non_root: Some(true),
                ..v1::SecurityContext::default()
            })),
            ..v1::Container::default()
        };
        assert!(verify_windows_run_as_non_root(&pod, &ok_ctr, "ContainerUser").is_ok());
        assert!(verify_windows_run_as_non_root(&pod, &ok_ctr, "").is_err());
    }
}
