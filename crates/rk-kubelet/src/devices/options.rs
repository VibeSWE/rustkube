//! Per-container run options from checkpointed allocations (upstream
//! `GetDeviceRunContainerOptions`).
//!
//! * `DeviceSpecs` become [`DeviceMapping`]s; a plugin mount whose host path
//!   resolves (symlinks followed) to one of the container's own device nodes
//!   becomes an extra read-only mapping at the mount path (the GPU plugin's
//!   `/dev/dri/by-path` links). Every other mount stays an ordinary bind
//!   (`nodev` in the runtime).
//! * Plugin envs come before the container's `env`, whose value wins on a
//!   clash (upstream `GenerateRunContainerOptions` appends the pod's envs
//!   after the device manager's; the runtime keeps the last).
//! * CDI names are ignored with a one-time warning when `DeviceSpecs` are
//!   present; a CDI-only response cannot be run.

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::PathBuf;

use rk_api_core::core_v1 as v1;
use rk_csi_node::proto::Message as _;
use rk_device_plugin::api::ContainerAllocateResponse;

use super::{CHECKPOINT_FILE, DeviceManager, devices_in};
use crate::error::{ErrorKind, Result, err};
use crate::runtime::{DeviceMapping, Mount, MountPropagation, VolumeHandle};

/// Most device nodes one container may be given (upstream has no limit;
/// the runtime passes one fd per node).
pub const MAX_DEVICES_PER_CONTAINER: usize = 64;

/// A bind mount a plugin asked for (not a device node of the container).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginMount {
    /// Host path, as the plugin gave it.
    pub host_path: String,
    /// Absolute path in the container.
    pub container_path: String,
    /// Read-only bind.
    pub read_only: bool,
}

/// What a container's device allocations add to its runtime config.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceRunOptions {
    /// Device nodes (`DeviceSpecs`, plus mounts of those same nodes).
    pub devices: Vec<DeviceMapping>,
    /// Other plugin mounts, placed before the pod's volume mounts.
    pub mounts: Vec<PluginMount>,
    /// Plugin environment, placed before the container's own `env` (whose
    /// value wins on a clash, as upstream).
    pub envs: Vec<(String, String)>,
    /// Warnings to report once (CDI names ignored).
    pub warnings: Vec<String>,
}

impl DeviceManager {
    /// Upstream `GetDeviceRunContainerOptions`: `PreStartContainer` where
    /// required, then the container's checkpointed allocations as runtime
    /// options. Called before every `CreateContainer`.
    ///
    /// # Errors
    /// A missing allocation, a plugin that is gone or fails
    /// `PreStartContainer`, or an invalid / CDI-only response
    /// (`CreateContainerConfigError`).
    pub async fn run_options(
        &self,
        pod: &v1::Pod,
        container: &v1::Container,
    ) -> std::result::Result<DeviceRunOptions, String> {
        let uid = pod.metadata.uid.as_str();
        let (entries, missing, suspect) = {
            let st = self.lock();
            let entries = st
                .pods
                .get(uid)
                .and_then(|p| p.get(&container.name))
                .cloned()
                .unwrap_or_default();
            let missing: Vec<String> = container
                .resources
                .limits
                .iter()
                .flatten()
                .filter(|(r, q)| {
                    devices_in(q).unwrap_or(1) > 0
                        && !entries.contains_key(*r)
                        && self.is_device_resource(&st, r)
                        && !super::is_dra_backed(pod, &container.name, r)
                })
                .map(|(r, _)| r.clone())
                .collect();
            let suspect = st.suspects.as_ref().is_some_and(|s| s.contains(uid));
            (entries, missing, suspect)
        };
        if let Some(r) = missing.first() {
            return Err(if suspect {
                format!(
                    "the device allocation of {r} is unknown ({CHECKPOINT_FILE} was unreadable): \
                     delete the pod to run it again"
                )
            } else {
                format!(
                    "no device allocation of {r} for container {}",
                    container.name
                )
            });
        }
        let mut out = DeviceRunOptions::default();
        for (res, e) in entries {
            let view = self.plugins.resource(&res).ok_or_else(|| {
                format!("endpoint not found in cache for a registered resource: {res}")
            })?;
            if view.pre_start_required {
                self.plugins
                    .pre_start(&res, e.ids.clone())
                    .await
                    .map_err(|why| format!("PreStartContainer of {res} failed: {why}"))?;
            }
            let resp = ContainerAllocateResponse::decode(&e.resp)
                .map_err(|why| format!("checkpointed allocation of {res}: {why}"))?;
            let warn_cdi =
                !resp.cdi_devices.is_empty() && self.lock().cdi_warned.insert(res.clone());
            // Offload blocking `std::fs::metadata` and `std::fs::canonicalize`
            // calls inside `merge_allocate_response` off Tokio worker threads.
            let res_name = res.clone();
            out = tokio::task::spawn_blocking(move || {
                merge_allocate_response(&res_name, resp, warn_cdi, &mut out)?;
                Ok::<_, String>(out)
            })
            .await
            .map_err(|e| format!("device plugin options task failed for {res}: {e}"))??;
        }
        if out.devices.len() > MAX_DEVICES_PER_CONTAINER {
            return Err(format!(
                "device plugins gave container {} {} device nodes (at most {MAX_DEVICES_PER_CONTAINER})",
                container.name,
                out.devices.len()
            ));
        }
        Ok(out)
    }

    #[cfg(test)]
    fn add_response(
        &self,
        res: &str,
        resp: ContainerAllocateResponse,
        out: &mut DeviceRunOptions,
    ) -> std::result::Result<(), String> {
        let warn_cdi =
            !resp.cdi_devices.is_empty() && self.lock().cdi_warned.insert(res.to_owned());
        merge_allocate_response(res, resp, warn_cdi, out)
    }
}

fn merge_allocate_response(
    res: &str,
    resp: ContainerAllocateResponse,
    warn_cdi: bool,
    out: &mut DeviceRunOptions,
) -> std::result::Result<(), String> {
    let bad = |what: &str, why: &str| format!("device plugin for {res}: {what}: {why}");
    if !resp.cdi_devices.is_empty() {
        let names: Vec<String> = resp.cdi_devices.iter().map(|d| d.name.clone()).collect();
        match crate::cdi::resolve_default(&names) {
            Ok(cdi_opts) => {
                let merged = crate::dra::merge_run_options(core::mem::take(out), cdi_opts)?;
                *out = merged;
            }
            Err(_) if resp.devices.is_empty() => {
                return Err(bad(
                    "CDI-only response",
                    "CDI devices are not supported, the plugin must return DeviceSpecs",
                ));
            }
            Err(_) if warn_cdi => {
                out.warnings.push(format!(
                    "device plugin for {res}: CDI devices ({}) ignored, using its DeviceSpecs",
                    names.join(", ")
                ));
            }
            Err(_) => {}
        }
    }
    let mut nodes: Vec<u64> = Vec::new();
    for d in resp.devices {
        check_container_path(&d.container_path).map_err(|w| bad(&d.container_path, w))?;
        check_host_path(&d.host_path).map_err(|w| bad(&d.host_path, w))?;
        if d.permissions.is_empty() || !d.permissions.chars().all(|c| "rwm".contains(c)) {
            return Err(bad(
                &d.permissions,
                "permissions must be a non-empty subset of rwm",
            ));
        }
        if let Some(rdev) = device_node(&d.host_path) {
            nodes.push(rdev);
        }
        push_device(
            &mut out.devices,
            DeviceMapping {
                host_path: d.host_path,
                container_path: d.container_path,
                permissions: d.permissions,
                node: None,
            },
        )
        .map_err(|w| bad("devices", &w))?;
    }
    for m in resp.mounts {
        check_container_path(&m.container_path).map_err(|w| bad(&m.container_path, w))?;
        check_host_path(&m.host_path).map_err(|w| bad(&m.host_path, w))?;
        let resolved = std::fs::canonicalize(&m.host_path).ok();
        let own_node = resolved
            .as_ref()
            .and_then(|p| device_node(&p.to_string_lossy()))
            .is_some_and(|rdev| nodes.contains(&rdev));
        match resolved {
            Some(p) if own_node => push_device(
                &mut out.devices,
                DeviceMapping {
                    host_path: p.to_string_lossy().into_owned(),
                    container_path: m.container_path,
                    permissions: "r".to_owned(),
                    node: None,
                },
            )
            .map_err(|w| bad("mounts", &w))?,
            _ => out.mounts.push(PluginMount {
                host_path: m.host_path,
                container_path: m.container_path,
                read_only: m.read_only,
            }),
        }
    }
    for (k, v) in &resp.envs {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            return Err(bad(
                k,
                "env names must be non-empty without '=' or NUL, values without NUL",
            ));
        }
    }
    out.envs.extend(resp.envs);
    Ok(())
}

/// Upstream env order: the device plugins' envs first, the container's
/// after (the runtime keeps the last value). Returned deduplicated: the
/// container's value wins, then the later plugin value.
#[must_use]
pub fn with_plugin_env(
    plugin: Vec<(String, String)>,
    env: Vec<(String, String)>,
) -> Vec<(String, String)> {
    if plugin.is_empty() {
        return env;
    }
    let mut out: Vec<(String, String)> = Vec::with_capacity(plugin.len() + env.len());
    for (k, v) in plugin {
        if env.iter().any(|(n, _)| *n == k) {
            continue;
        }
        match out.iter_mut().find(|(n, _)| *n == k) {
            Some(slot) => slot.1 = v,
            None => out.push((k, v)),
        }
    }
    out.extend(env);
    out
}

/// The plugin mounts as runtime binds placed before the pod's `volumes`
/// (upstream order), each host path pinned now (`O_PATH`, symlinks followed
/// like upstream's bind). A pod volume at the same container path wins
/// (upstream stacks it on top), so that plugin mount is left out. A missing
/// host path is created as a 0755 directory first, as containerd's CRI
/// `WithMounts` does for every container mount: the upstream e2e
/// `sample-device-plugin` answers `Allocate` with `/tmp/Dev-N` files it made
/// in its own container's `/tmp`, absent on the host.
///
/// # Errors
/// A host path that cannot be created or opened (`CreateContainerConfigError`).
pub fn with_plugin_mounts(plugin: &[PluginMount], volumes: Vec<Mount>) -> Result<Vec<Mount>> {
    use std::os::unix::fs::DirBuilderExt as _;

    use rk_mount::rustix::fs::{Mode, OFlags, open};
    use rk_mount::rustix::io::Errno;
    let open_path = |path: &str| open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty());
    let mut out: Vec<Mount> = plugin
        .iter()
        .filter(|m| !volumes.iter().any(|v| v.container_path == m.container_path))
        .map(|m| {
            let fd = match open_path(&m.host_path) {
                Err(e) if e == Errno::NOENT => {
                    std::fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o755)
                        .create(&m.host_path)
                        .map_err(|e| {
                            err(
                                ErrorKind::Config,
                                format!(
                                    "device plugin mount {}: create {}: {e}",
                                    m.container_path, m.host_path
                                ),
                            )
                        })?;
                    open_path(&m.host_path)
                }
                r => r,
            }
            .map_err(|e| {
                err(
                    ErrorKind::Config,
                    format!(
                        "device plugin mount {}: open {}: {e}",
                        m.container_path, m.host_path
                    ),
                )
            })?;
            Ok(Mount {
                host_path: PathBuf::from(&m.host_path),
                root: Some(VolumeHandle::new(fd)),
                sub_path: String::new(),
                container_path: m.container_path.clone(),
                read_only: m.read_only,
                non_recursive_read_only: false,
                atomic_writer: false,
                kubelet_managed: false,
                create_missing_sub_path: false,
                is_host_path: true,
                propagation: MountPropagation::None,
            })
        })
        .collect::<Result<_>>()?;
    out.extend(volumes);
    Ok(out)
}

/// Async wrapper over [`with_plugin_mounts`] that offloads blocking `open(O_PATH)`
/// calls via [`tokio::task::spawn_blocking`] (fast-pathing when `plugin` is empty).
///
/// # Errors
/// As [`with_plugin_mounts`].
pub async fn with_plugin_mounts_async(
    plugin: Vec<PluginMount>,
    volumes: Vec<Mount>,
) -> Result<Vec<Mount>> {
    if plugin.is_empty() {
        return Ok(volumes);
    }
    tokio::task::spawn_blocking(move || with_plugin_mounts(&plugin, volumes))
        .await
        .map_err(|e| err(ErrorKind::Config, format!("device plugin mount task: {e}")))?
}

/// `rdev` of the char / block node at `path` (symlinks followed).
fn device_node(path: &str) -> Option<u64> {
    let md = std::fs::metadata(path).ok()?;
    let ft = md.file_type();
    (ft.is_char_device() || ft.is_block_device()).then(|| md.rdev())
}

fn push_device(
    devices: &mut Vec<DeviceMapping>,
    d: DeviceMapping,
) -> std::result::Result<(), String> {
    match devices
        .iter()
        .find(|x| x.container_path == d.container_path)
    {
        Some(x) if *x == d => Ok(()),
        Some(x) => Err(format!(
            "{} is mapped from both {} and {}",
            d.container_path, x.host_path, d.host_path
        )),
        None => {
            devices.push(d);
            Ok(())
        }
    }
}

fn check_container_path(p: &str) -> std::result::Result<(), &'static str> {
    if !p.starts_with('/') {
        return Err("container path must be absolute");
    }
    if p.contains('\0') || p.split('/').any(|c| c == "..") {
        return Err("container path must not contain NUL or ..");
    }
    Ok(())
}

fn check_host_path(p: &str) -> std::result::Result<(), &'static str> {
    if !p.starts_with('/') || p.contains('\0') {
        return Err("host path must be absolute and NUL-free");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
