#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::Ordering;

use rk_device_plugin::api::{CdiDevice, ContainerAllocateResponse, DeviceSpec, Mount};

use super::super::tests::{Fake, GPU, ctr, mgr, pod};
use super::*;
use crate::checkpoint::CheckpointDir;
use crate::devices::{CHECKPOINT_FILE, DevicePlugins};

#[tokio::test]
async fn container_recreation_rebuilds_the_checkpointed_options_without_allocate() {
    let f = Fake::with(&["g0", "g1"]);
    f.edit(|r| r.pre_start_required = true);
    let store = Arc::new(CheckpointDir::in_memory());
    let p = pod("p", vec![], vec![ctr("c", "1")]);
    mgr(&f, &store).allocate_pod(&p).await.unwrap();
    // Kubelet restart: the pod is re-admitted from the checkpoint.
    let m = mgr(&f, &store);
    m.allocate_pod(&p).await.unwrap();
    // Every (re)creation — e.g. after the runtime lost a created
    // container's device fds — rebuilds the same options and calls
    // PreStartContainer again, never Allocate.
    let c = &p.spec.containers.as_ref().unwrap()[0];
    let first = m.run_options(&p, c).await.unwrap();
    let second = m.run_options(&p, c).await.unwrap();
    assert_eq!(first, second);
    assert_eq!(
        first.devices,
        [DeviceMapping {
            host_path: "/dev/g0".to_owned(),
            container_path: "/dev/g0".to_owned(),
            permissions: "rw".to_owned(),
            node: None,
        }]
    );
    assert_eq!(f.allocs.load(Ordering::SeqCst), 1);
    assert_eq!(f.pre_starts.load(Ordering::SeqCst), 2);
    // The plugin is gone: the container cannot start.
    f.resources.lock().unwrap().clear();
    let e = m.run_options(&p, c).await.unwrap_err();
    assert!(e.contains("endpoint not found in cache"), "{e}");
}

#[tokio::test]
async fn a_suspect_pods_containers_cannot_get_devices() {
    let f = Fake::with(&["g0"]);
    let store = Arc::new(CheckpointDir::in_memory());
    store.store(CHECKPOINT_FILE, b"v9\n").unwrap();
    let plugins: Arc<dyn DevicePlugins> = f.clone();
    let m = DeviceManager::new(plugins, store, ["old".to_owned()]);
    let old = pod("old", vec![], vec![ctr("c", "1")]);
    m.allocate_pod(&old).await.unwrap();
    let e = m
        .run_options(&old, &old.spec.containers.as_ref().unwrap()[0])
        .await
        .unwrap_err();
    assert!(e.contains("delete the pod"), "{e}");
    assert_eq!(f.allocs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn responses_become_device_mappings_mounts_and_envs() {
    let dir = std::env::temp_dir().join(format!("rk-devices-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join("by-path-card");
    let _absent = std::fs::remove_file(&link).is_err();
    std::os::unix::fs::symlink("/dev/null", &link).unwrap();
    let f = Fake::with(&["null"]);
    {
        let mut shape = f.shape.lock().unwrap();
        shape.envs.insert("GPU_ID".to_owned(), "0".to_owned());
        shape.cdi_devices.push(CdiDevice {
            name: "example.com/gpu=card0".to_owned(),
        });
        shape.mounts.push(Mount {
            container_path: "/dev/by-path/card".to_owned(),
            host_path: link.to_string_lossy().into_owned(),
            read_only: true,
        });
        shape.mounts.push(Mount {
            container_path: "/etc/gpu".to_owned(),
            host_path: "/etc".to_owned(),
            read_only: true,
        });
    }
    let m = mgr(&f, &Arc::new(CheckpointDir::in_memory()));
    let p = pod("p", vec![], vec![ctr("c", "1"), ctr("d", "0")]);
    m.allocate_pod(&p).await.unwrap();
    let cs = p.spec.containers.as_ref().unwrap();
    let o = m.run_options(&p, &cs[0]).await.unwrap();
    let _cleanup = std::fs::remove_dir_all(&dir).is_err();
    let map = |h: &str, c: &str, perm: &str| DeviceMapping {
        host_path: h.to_owned(),
        container_path: c.to_owned(),
        permissions: perm.to_owned(),
        node: None,
    };
    assert_eq!(
        o.devices,
        [
            map("/dev/null", "/dev/null", "rw"),
            map("/dev/null", "/dev/by-path/card", "r")
        ]
    );
    assert_eq!(
        o.mounts,
        [PluginMount {
            host_path: "/etc".to_owned(),
            container_path: "/etc/gpu".to_owned(),
            read_only: true,
        }]
    );
    assert_eq!(o.envs, [("GPU_ID".to_owned(), "0".to_owned())]);
    assert_eq!(o.warnings.len(), 1, "{:?}", o.warnings);
    // Reported once per resource.
    assert!(m.run_options(&p, &cs[0]).await.unwrap().warnings.is_empty());
    // A container with a zero request has no devices.
    assert_eq!(
        m.run_options(&p, &cs[1]).await.unwrap(),
        DeviceRunOptions::default()
    );
}

#[test]
fn invalid_responses_are_refused() {
    let m = mgr(&Fake::with(&[]), &Arc::new(CheckpointDir::in_memory()));
    let spec = |c: &str, h: &str, p: &str| DeviceSpec {
        container_path: c.to_owned(),
        host_path: h.to_owned(),
        permissions: p.to_owned(),
    };
    let cases = [
        (vec![spec("dev/x", "/dev/x", "rw")], "must be absolute"),
        (vec![spec("/dev/../x", "/dev/x", "rw")], "NUL or .."),
        (vec![spec("/dev/x", "/dev/x", "")], "subset of rwm"),
        (vec![spec("/dev/x", "/dev/x", "rwx")], "subset of rwm"),
        (
            vec![spec("/dev/x", "/dev/x", "r"), spec("/dev/x", "/dev/y", "r")],
            "mapped from both",
        ),
    ];
    for (devices, want) in cases {
        let resp = ContainerAllocateResponse {
            devices,
            ..ContainerAllocateResponse::default()
        };
        let e = m
            .add_response(GPU, resp, &mut DeviceRunOptions::default())
            .unwrap_err();
        assert!(e.contains(want), "{e} !~ {want}");
    }
    let bad_env = ContainerAllocateResponse {
        envs: std::collections::BTreeMap::from([("A=B".to_owned(), "1".to_owned())]),
        ..ContainerAllocateResponse::default()
    };
    let e = m
        .add_response(GPU, bad_env, &mut DeviceRunOptions::default())
        .unwrap_err();
    assert!(e.contains("env names"), "{e}");
    let cdi_only = ContainerAllocateResponse {
        cdi_devices: vec![CdiDevice {
            name: "example.com/gpu=0".to_owned(),
        }],
        ..ContainerAllocateResponse::default()
    };
    let e = m
        .add_response(GPU, cdi_only, &mut DeviceRunOptions::default())
        .unwrap_err();
    assert!(e.contains("CDI-only response"), "{e}");
    let mut out = DeviceRunOptions::default();
    let same = ContainerAllocateResponse {
        devices: vec![
            spec("/dev/x", "/dev/x", "rw"),
            spec("/dev/x", "/dev/x", "rw"),
        ],
        ..ContainerAllocateResponse::default()
    };
    m.add_response(GPU, same, &mut out).unwrap();
    assert_eq!(out.devices.len(), 1);
}

#[test]
fn intel_gpu_plugin_allocation_shape_maps_card_render_and_by_path() {
    const INTEL_GPU: &str = "gpu.intel.com/i915";
    let dir = std::env::temp_dir().join(format!("rk-intel-gpu-{}", std::process::id()));
    let _rm = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let card_link = dir.join("pci-0000:00:02.0-card");
    let render_link = dir.join("pci-0000:00:02.0-render");
    std::os::unix::fs::symlink("/dev/null", &card_link).unwrap();
    std::os::unix::fs::symlink("/dev/zero", &render_link).unwrap();

    let m = mgr(&Fake::with(&[]), &Arc::new(CheckpointDir::in_memory()));
    let resp = ContainerAllocateResponse {
        devices: vec![
            DeviceSpec {
                container_path: "/dev/dri/card0".to_owned(),
                host_path: "/dev/null".to_owned(),
                permissions: "rw".to_owned(),
            },
            DeviceSpec {
                container_path: "/dev/dri/renderD128".to_owned(),
                host_path: "/dev/zero".to_owned(),
                permissions: "rw".to_owned(),
            },
        ],
        mounts: vec![
            Mount {
                container_path: "/dev/dri/by-path/pci-0000:00:02.0-card".to_owned(),
                host_path: card_link.to_string_lossy().into_owned(),
                read_only: true,
            },
            Mount {
                container_path: "/dev/dri/by-path/pci-0000:00:02.0-render".to_owned(),
                host_path: render_link.to_string_lossy().into_owned(),
                read_only: true,
            },
        ],
        cdi_devices: vec![CdiDevice {
            name: "intel.com/gpu=card0".to_owned(),
        }],
        ..ContainerAllocateResponse::default()
    };

    let mut out = DeviceRunOptions::default();
    let res = m.add_response(INTEL_GPU, resp.clone(), &mut out);
    let mut second = DeviceRunOptions::default();
    let res2 = m.add_response(INTEL_GPU, resp, &mut second);
    let cdi_only = ContainerAllocateResponse {
        cdi_devices: vec![CdiDevice {
            name: "intel.com/gpu=card0".to_owned(),
        }],
        ..ContainerAllocateResponse::default()
    };
    let cdi_err = m
        .add_response(INTEL_GPU, cdi_only, &mut DeviceRunOptions::default())
        .unwrap_err();
    let _cleanup = std::fs::remove_dir_all(&dir);

    res.unwrap();
    res2.unwrap();
    let map = |h: &str, c: &str, perm: &str| DeviceMapping {
        host_path: h.to_owned(),
        container_path: c.to_owned(),
        permissions: perm.to_owned(),
        node: None,
    };
    assert_eq!(
        out.devices,
        [
            map("/dev/null", "/dev/dri/card0", "rw"),
            map("/dev/zero", "/dev/dri/renderD128", "rw"),
            map("/dev/null", "/dev/dri/by-path/pci-0000:00:02.0-card", "r"),
            map("/dev/zero", "/dev/dri/by-path/pci-0000:00:02.0-render", "r"),
        ]
    );
    assert!(out.mounts.is_empty(), "{:?}", out.mounts);
    assert_eq!(out.warnings.len(), 1, "{:?}", out.warnings);
    assert!(
        out.warnings[0].contains("CDI devices"),
        "{:?}",
        out.warnings
    );
    assert!(second.warnings.is_empty(), "{:?}", second.warnings);
    assert!(cdi_err.contains("CDI-only response"), "{cdi_err}");
}

/// Upstream DRA e2e "supports extended resources together with ResourceClaim":
/// `sample-device-plugin` answers `Allocate` with `/tmp/Dev-N` binds that do
/// not exist on the host; like containerd's CRI the kubelet creates them as
/// directories instead of failing `CreateContainerConfigError`.
#[test]
fn missing_plugin_mount_host_path_is_created_as_a_directory() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("tmp/Dev-1");
    let existing = dir.path().join("present");
    std::fs::write(&existing, b"x").unwrap();
    let plugin = [
        PluginMount {
            host_path: missing.to_string_lossy().into_owned(),
            container_path: "/tmp/Dev-1".to_owned(),
            read_only: false,
        },
        PluginMount {
            host_path: existing.to_string_lossy().into_owned(),
            container_path: "/present".to_owned(),
            read_only: true,
        },
    ];
    let mounts = with_plugin_mounts(&plugin, Vec::new()).unwrap();
    let md = std::fs::metadata(&missing).unwrap();
    assert!(md.is_dir());
    assert_eq!(md.permissions().mode() & 0o777, 0o755 & !current_umask());
    assert_eq!(
        mounts
            .iter()
            .map(|m| m.container_path.as_str())
            .collect::<Vec<_>>(),
        ["/tmp/Dev-1", "/present"]
    );
    assert!(mounts.iter().all(|m| m.root.is_some() && m.is_host_path));
    // An existing file is pinned as is, never replaced by a directory.
    assert!(std::fs::metadata(&existing).unwrap().is_file());

    // A path under a regular file cannot be created: still a config error.
    let bad = [PluginMount {
        host_path: existing.join("sub").to_string_lossy().into_owned(),
        container_path: "/bad".to_owned(),
        read_only: false,
    }];
    let e = with_plugin_mounts(&bad, Vec::new()).unwrap_err();
    assert!(e.to_string().contains("device plugin mount /bad"), "{e}");
}

fn current_umask() -> u32 {
    let probe = tempfile::tempdir().unwrap();
    let p = probe.path().join("m");
    std::fs::DirBuilder::new().create(&p).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    0o777 & !std::fs::metadata(&p).unwrap().permissions().mode()
}
