//! Preflight detection of workload volume mounts targeting container kernel
//! interfaces (`/sys`, `/sys/fs/cgroup`, `/proc`).
//!
//! `rustkube-rt` refuses to attach volumes onto `/proc` or `/sys/fs/cgroup` at
//! container creation and refuses any bind whose pinned target lies on `sysfs`
//! or `cgroup2` at launch (`check_bind_target_fs`). RustKube already mounts a
//! read-only `sysfs` at `/sys` (masking `firmware`, `devices/virtual/powercap`,
//! and per-CPU `thermal_throttle` in non-privileged containers), so identical
//! read-only `hostPath` mounts of unmasked, non-namespaced subtrees such as
//! `/sys/class/drm` (used by standard `intel/intel-gpu-plugin` DaemonSets) are
//! redundant and should be removed rather than weakening runtime isolation.

use std::collections::BTreeMap;

use rk_api_core::{PodSpec, SecurityContext, Volume, VolumeMount};
use rk_kubelet::devices::DEFAULT_PLUGIN_DIR;
use rustkube_rt::launch::{DEFAULT_SYS_MASKED_PATHS, is_cgroup_view_destination};
use rustkube_server_single::redact::redact_text;
use serde_json::{Value, json};

use super::{Check, Status};

/// Stable preflight check identifier.
pub(super) const CHECK_ID: &str = "workloads.kernel_interface_mounts";

const CDI_PATHS: [&str; 2] = ["/var/run/cdi", "/run/cdi"];
const DRM_SYSFS_PATH: &str = "/sys/class/drm";
const DRI_DEV_PATH: &str = "/dev/dri";

/// Metadata for one workload `volumeMount` targeting `/sys` or `/proc`.
#[derive(Clone, Debug)]
pub(super) struct KernelInterfaceMount {
    pub(super) kind: &'static str,
    pub(super) namespace: String,
    pub(super) name: String,
    pub(super) container: String,
    pub(super) container_kind: &'static str,
    pub(super) volume_name: String,
    pub(super) mount_path: String,
    pub(super) sub_path: String,
    pub(super) read_only: bool,
    pub(super) volume_kind: &'static str,
    pub(super) host_path: Option<String>,
    pub(super) host_path_type: String,
    pub(super) active: bool,
    pub(super) target_fs: &'static str,
    pub(super) redundant_ro_sysfs: bool,
    pub(super) not_redundant_reason: Option<&'static str>,
    pub(super) device_plugin_workload: bool,
    pub(super) has_dri_mount: bool,
    pub(super) has_cdi_mount: bool,
}

/// Workload-level context used to classify `volumeMount`s without repeating lookups.
struct PodMountContext<'a> {
    kind: &'static str,
    namespace: &'a str,
    name: &'a str,
    active: bool,
    host_network: bool,
    host_users_false: bool,
    volumes: BTreeMap<&'a str, &'a Volume>,
    has_plugin_dir_mount: bool,
    has_dri_mount: bool,
    has_cdi_mount: bool,
}

/// Per-container context for inspecting its `volumeMounts`.
struct ContainerMountContext<'a> {
    container: &'a str,
    container_kind: &'static str,
    image: &'a str,
    privileged: bool,
    unmasked_proc_mount: bool,
}

/// Records any `volumeMount` in `spec` targeting `/sys` or `/proc`.
pub(super) fn collect_pod_spec(
    kind: &'static str,
    namespace: &str,
    name: &str,
    spec: &PodSpec,
    active: bool,
    out: &mut Vec<KernelInterfaceMount>,
) {
    let volumes: BTreeMap<&str, &Volume> =
        spec.volumes.iter().map(|v| (v.name.as_str(), v)).collect();
    let has_plugin_dir_mount = spec.volumes.iter().any(|v| {
        v.volume_source
            .host_path
            .as_deref()
            .and_then(|hp| normalize_abs_path(&hp.path))
            .is_some_and(|p| {
                p == DEFAULT_PLUGIN_DIR || p.starts_with(&format!("{DEFAULT_PLUGIN_DIR}/"))
            })
    });
    let has_dri_mount = spec.volumes.iter().any(|v| {
        v.volume_source
            .host_path
            .as_deref()
            .and_then(|hp| normalize_abs_path(&hp.path))
            .is_some_and(|p| p == DRI_DEV_PATH || p.starts_with(&format!("{DRI_DEV_PATH}/")))
    });
    let has_cdi_mount = spec.volumes.iter().any(|v| {
        v.volume_source
            .host_path
            .as_deref()
            .and_then(|hp| normalize_abs_path(&hp.path))
            .is_some_and(|p| {
                CDI_PATHS
                    .iter()
                    .any(|c| p == *c || p.starts_with(&format!("{c}/")))
            })
    });

    let pod_ctx = PodMountContext {
        kind,
        namespace,
        name,
        active,
        host_network: spec.host_network,
        host_users_false: spec.host_users == Some(false),
        volumes,
        has_plugin_dir_mount,
        has_dri_mount,
        has_cdi_mount,
    };

    for c in spec.containers.iter().flatten() {
        let (privileged, unmasked_proc_mount) = sec_flags(c.security_context.as_deref());
        let ctr_ctx = ContainerMountContext {
            container: &c.name,
            container_kind: "container",
            image: &c.image,
            privileged,
            unmasked_proc_mount,
        };
        collect_mounts(&pod_ctx, &ctr_ctx, &c.volume_mounts, out);
    }
    for c in &spec.init_containers {
        let (privileged, unmasked_proc_mount) = sec_flags(c.security_context.as_deref());
        let ctr_ctx = ContainerMountContext {
            container: &c.name,
            container_kind: "initContainer",
            image: &c.image,
            privileged,
            unmasked_proc_mount,
        };
        collect_mounts(&pod_ctx, &ctr_ctx, &c.volume_mounts, out);
    }
    for ec in &spec.ephemeral_containers {
        let common = &ec.ephemeral_container_common;
        let (privileged, unmasked_proc_mount) = sec_flags(common.security_context.as_deref());
        let ctr_ctx = ContainerMountContext {
            container: &common.name,
            container_kind: "ephemeralContainer",
            image: &common.image,
            privileged,
            unmasked_proc_mount,
        };
        collect_mounts(&pod_ctx, &ctr_ctx, &common.volume_mounts, out);
    }
}

/// Deterministically sorts recorded kernel-interface mounts.
pub(super) fn sort_mounts(items: &mut [KernelInterfaceMount]) {
    items.sort_by(|a, b| {
        (
            a.mount_path.as_str(),
            a.kind,
            a.namespace.as_str(),
            a.name.as_str(),
            a.container_kind,
            a.container.as_str(),
            a.volume_name.as_str(),
        )
            .cmp(&(
                b.mount_path.as_str(),
                b.kind,
                b.namespace.as_str(),
                b.name.as_str(),
                b.container_kind,
                b.container.as_str(),
                b.volume_name.as_str(),
            ))
    });
}

/// Evaluates `workloads.kernel_interface_mounts` for a loaded snapshot.
pub(super) fn evaluate(items: &[KernelInterfaceMount]) -> Check {
    let active_count = items.iter().filter(|m| m.active).count();
    let inactive_count = items.len().saturating_sub(active_count);
    let redundant_count = items.iter().filter(|m| m.redundant_ro_sysfs).count();
    let has_device_plugin = items.iter().any(|m| m.device_plugin_workload);
    let has_dri = items.iter().any(|m| m.has_dri_mount);
    let has_cdi = items
        .iter()
        .any(|m| m.device_plugin_workload && m.has_cdi_mount);

    let json_items: Vec<Value> = items.iter().map(item_to_json).collect();
    let details = json!({
        "total": items.len(),
        "active_count": active_count,
        "inactive_count": inactive_count,
        "redundant_ro_sysfs_count": redundant_count,
        "default_device_plugin_dir": DEFAULT_PLUGIN_DIR,
        "items": json_items,
    });

    if items.is_empty() {
        return Check::new(
            Status::Pass,
            CHECK_ID,
            "workloads",
            "no workload volumeMounts target container kernel interfaces (/sys or /proc)",
            "",
            details,
        );
    }

    let remediation = build_remediation(
        redundant_count,
        items.len(),
        has_device_plugin,
        has_dri,
        has_cdi,
    );
    if active_count > 0 {
        let redundant_note = if redundant_count > 0 {
            format!(
                " ({redundant_count} are identical read-only sysfs hostPath mount(s) already \
                 exposed by RustKube's built-in read-only /sys)"
            )
        } else {
            String::new()
        };
        let inactive_note = if inactive_count > 0 {
            format!("; {inactive_count} additional inactive mount(s)")
        } else {
            String::new()
        };
        let msg = format!(
            "found {active_count} active workload volumeMount(s) targeting container kernel \
             interfaces (/sys or /proc) that rustkube-launch will refuse{redundant_note}\
             {inactive_note}"
        );
        return Check::block(CHECK_ID, "workloads", msg, remediation, details);
    }

    Check::new(
        Status::Warn,
        CHECK_ID,
        "workloads",
        format!(
            "found {inactive_count} inactive/scaled-to-zero workload volumeMount(s) targeting \
             container kernel interfaces (/sys or /proc); rustkube-launch will refuse them if started"
        ),
        remediation,
        details,
    )
}

fn sec_flags(sc: Option<&SecurityContext>) -> (bool, bool) {
    match sc {
        Some(s) => (
            s.privileged == Some(true),
            s.proc_mount.as_deref() == Some("Unmasked"),
        ),
        None => (false, false),
    }
}

fn collect_mounts(
    pod: &PodMountContext<'_>,
    ctr: &ContainerMountContext<'_>,
    mounts: &[VolumeMount],
    out: &mut Vec<KernelInterfaceMount>,
) {
    let device_plugin_workload = pod.has_plugin_dir_mount || image_is_device_plugin(ctr.image);
    for m in mounts {
        let Some(norm_dst) = normalize_abs_path(&m.mount_path) else {
            continue;
        };
        let comps: Vec<&str> = norm_dst.split('/').filter(|s| !s.is_empty()).collect();
        let Some(target_fs) = classify_target_fs(&comps) else {
            continue;
        };

        let vol = pod.volumes.get(m.name.as_str()).copied();
        let (volume_kind, host_path, host_path_type) = match vol {
            Some(v) => match v.volume_source.host_path.as_deref() {
                Some(hp) => (
                    "hostPath",
                    normalize_abs_path(&hp.path),
                    hp.type_.clone().unwrap_or_default(),
                ),
                None => ("other", None, String::new()),
            },
            None => ("unknown", None, String::new()),
        };

        let (redundant_ro_sysfs, not_redundant_reason) = if target_fs == "sysfs" {
            match check_redundant_ro_sysfs(
                &norm_dst,
                &comps,
                m,
                volume_kind,
                host_path.as_deref(),
                &host_path_type,
                pod,
                ctr,
            ) {
                Ok(()) => (true, None),
                Err(reason) => (false, Some(reason)),
            }
        } else {
            (false, None)
        };

        out.push(KernelInterfaceMount {
            kind: pod.kind,
            namespace: pod.namespace.to_owned(),
            name: pod.name.to_owned(),
            container: ctr.container.to_owned(),
            container_kind: ctr.container_kind,
            volume_name: m.name.clone(),
            mount_path: redact_text(&norm_dst).into_owned(),
            sub_path: redact_text(&m.sub_path).into_owned(),
            read_only: m.read_only,
            volume_kind,
            host_path: host_path.map(|p| redact_text(&p).into_owned()),
            host_path_type,
            active: pod.active,
            target_fs,
            redundant_ro_sysfs,
            not_redundant_reason,
            device_plugin_workload: device_plugin_workload
                || norm_dst == DRM_SYSFS_PATH && pod.has_dri_mount,
            has_dri_mount: pod.has_dri_mount,
            has_cdi_mount: pod.has_cdi_mount,
        });
    }
}

fn classify_target_fs(comps: &[&str]) -> Option<&'static str> {
    match comps {
        ["proc", ..] => Some("procfs"),
        ["sys", "fs", "cgroup", ..] => Some("cgroup2"),
        ["sys", ..] => Some("sysfs"),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn check_redundant_ro_sysfs(
    norm_dst: &str,
    comps: &[&str],
    m: &VolumeMount,
    volume_kind: &str,
    host_path: Option<&str>,
    host_path_type: &str,
    pod: &PodMountContext<'_>,
    ctr: &ContainerMountContext<'_>,
) -> Result<(), &'static str> {
    if is_cgroup_view_destination(comps) {
        return Err("covers the container's /sys/fs/cgroup view");
    }
    if !m.read_only {
        return Err("mount is writable (readOnly is not true)");
    }
    if !m.sub_path_expr.is_empty() {
        return Err("subPathExpr cannot be verified statically");
    }
    if volume_kind != "hostPath" {
        return Err("volume is not a hostPath");
    }
    if pod.host_users_false {
        return Err("pod uses hostUsers: false (user namespace)");
    }
    if !matches!(host_path_type, "" | "Directory" | "File") {
        return Err("hostPath type is not Directory, File, or unset");
    }
    let Some(base) = host_path else {
        return Err("hostPath is not a normalized absolute path");
    };
    let effective = join_sub_path(base, &m.sub_path);
    if effective.as_deref() != Some(norm_dst) {
        return Err("hostPath does not match mountPath");
    }
    let rel = comps.get(1..).unwrap_or_default();
    if !ctr.privileged && !ctr.unmasked_proc_mount && overlaps_masked_sysfs(rel) {
        return Err("overlaps a masked sysfs path in non-privileged containers");
    }
    if !pod.host_network && overlaps_prefix(rel, &["class", "net"]) {
        return Err("overlaps network-namespaced /sys/class/net without hostNetwork: true");
    }
    Ok(())
}

fn overlaps_masked_sysfs(rel: &[&str]) -> bool {
    for masked in DEFAULT_SYS_MASKED_PATHS {
        let masked_comps: Vec<&str> = masked.split('/').filter(|s| !s.is_empty()).collect();
        if overlaps_prefix(rel, &masked_comps) {
            return true;
        }
    }
    overlaps_cpu_thermal_throttle(rel)
}

fn overlaps_cpu_thermal_throttle(rel: &[&str]) -> bool {
    match rel {
        ["devices"] | ["devices", "system"] | ["devices", "system", "cpu"] => true,
        ["devices", "system", "cpu", cpu]
        | ["devices", "system", "cpu", cpu, "thermal_throttle", ..] => is_cpu_dir(cpu),
        _ => false,
    }
}

fn is_cpu_dir(name: &str) -> bool {
    name.strip_prefix("cpu")
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

fn overlaps_prefix(a: &[&str], b: &[&str]) -> bool {
    a.iter().zip(b.iter()).all(|(x, y)| x == y)
}

fn image_is_device_plugin(image: &str) -> bool {
    let lower = image.to_ascii_lowercase();
    let without_digest = lower.split_once('@').map_or(lower.as_str(), |(a, _)| a);
    let without_tag = match without_digest.rsplit_once(':') {
        Some((a, b)) if !b.contains('/') => a,
        _ => without_digest,
    };
    let base = without_tag.rsplit('/').next().unwrap_or(without_tag);
    base == "intel-gpu-plugin" || base.ends_with("-device-plugin")
}

fn normalize_abs_path(raw: &str) -> Option<String> {
    if !raw.starts_with('/') || raw.contains('\0') {
        return None;
    }
    let mut stack: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            p => stack.push(p),
        }
    }
    if stack.is_empty() {
        Some("/".to_owned())
    } else {
        Some(format!("/{}", stack.join("/")))
    }
}

fn join_sub_path(base_norm: &str, sub: &str) -> Option<String> {
    if sub.is_empty() {
        return Some(base_norm.to_owned());
    }
    if sub.starts_with('/') || sub.contains('\0') {
        return None;
    }
    let mut stack: Vec<&str> = base_norm.split('/').filter(|s| !s.is_empty()).collect();
    for part in sub.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            p => stack.push(p),
        }
    }
    if stack.is_empty() {
        Some("/".to_owned())
    } else {
        Some(format!("/{}", stack.join("/")))
    }
}

fn item_guidance(m: &KernelInterfaceMount) -> String {
    let mut out = if m.redundant_ro_sysfs {
        format!(
            "RustKube already mounts a read-only sysfs at /sys with `{}` exposed read-only. \
             Remove volumeMount `{}` (and volume `{}` if unused) instead of mounting over /sys.",
            m.mount_path, m.mount_path, m.volume_name
        )
    } else {
        match m.target_fs {
            "cgroup2" => format!(
                "RustKube mounts a read-only cgroup2 view at /sys/fs/cgroup and rejects any \
                 volume covering `{}`. Remove this volumeMount.",
                m.mount_path
            ),
            "procfs" => format!(
                "RustKube rejects any volume covering `{}` (container /proc). Remove this \
                 volumeMount or mount the volume outside /proc.",
                m.mount_path
            ),
            _ => {
                let why = m
                    .not_redundant_reason
                    .map(|r| format!(" ({r})"))
                    .unwrap_or_default();
                format!(
                    "RustKube rejects any volume covering `{}` (container /sys), and this mount \
                     is not an identical read-only unmasked sysfs hostPath{why}. Remove the mount \
                     or adjust the workload to avoid mounting over /sys.",
                    m.mount_path
                )
            }
        }
    };
    if m.device_plugin_workload && m.mount_path == DRM_SYSFS_PATH && m.redundant_ro_sysfs {
        let keep = if m.has_dri_mount {
            format!(
                " Keep `{DRI_DEV_PATH}` and `{DEFAULT_PLUGIN_DIR}` (RustKube's default \
                 --device-plugin-dir) mounts."
            )
        } else {
            format!(" Keep `{DEFAULT_PLUGIN_DIR}` (RustKube's default --device-plugin-dir) mount.")
        };
        out.push_str(&keep);
        if m.has_cdi_mount {
            out.push_str(
                " Keep `/var/run/cdi` only if the plugin expects it; ensure the plugin returns \
                 DeviceSpecs in AllocateResponse (RustKube rejects CDI-only responses and ignores \
                 extra cdi_devices when DeviceSpecs are present).",
            );
        }
    }
    out
}

fn build_remediation(
    redundant_count: usize,
    total: usize,
    has_device_plugin: bool,
    has_dri: bool,
    has_cdi: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if redundant_count > 0 {
        parts.push(
            "remove identical read-only /sys hostPath volumeMounts (and their unused hostPath \
             volumes) from the workload specs; RustKube already mounts a read-only sysfs at /sys"
                .to_owned(),
        );
    }
    if total > redundant_count {
        parts.push(
            "for non-redundant /sys, /sys/fs/cgroup, or /proc mounts, remove the mount or rework \
             the workload not to mount volumes over kernel interfaces (see details.items[].guidance)"
                .to_owned(),
        );
    }
    if has_device_plugin && has_dri {
        parts.push(format!(
            "for GPU device-plugin DaemonSets, keep {DRI_DEV_PATH} and {DEFAULT_PLUGIN_DIR} \
             (RustKube's default --device-plugin-dir)"
        ));
    } else if has_device_plugin {
        parts.push(format!(
            "for device-plugin DaemonSets, keep {DEFAULT_PLUGIN_DIR} \
             (RustKube's default --device-plugin-dir)"
        ));
    }
    if has_cdi {
        parts.push(
            "ensure device plugins return DeviceSpecs rather than CDI-only AllocateResponse \
             (extra cdi_devices alongside DeviceSpecs are ignored)"
                .to_owned(),
        );
    }
    parts.join("; ")
}

fn item_to_json(m: &KernelInterfaceMount) -> Value {
    json!({
        "kind": m.kind,
        "namespace": m.namespace,
        "name": m.name,
        "container": m.container,
        "container_kind": m.container_kind,
        "volume_name": m.volume_name,
        "mount_path": m.mount_path,
        "sub_path": m.sub_path,
        "read_only": m.read_only,
        "volume_kind": m.volume_kind,
        "host_path": m.host_path,
        "host_path_type": m.host_path_type,
        "active": m.active,
        "target_fs": m.target_fs,
        "redundant_ro_sysfs": m.redundant_ro_sysfs,
        "not_redundant_reason": m.not_redundant_reason,
        "device_plugin_workload": m.device_plugin_workload,
        "guidance": item_guidance(m),
    })
}
