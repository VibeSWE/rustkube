//! Phase-1 volumes: real materialisation through `HostVolumeManager`
//! (`rk-projected` / `rk-mount`, unprivileged: tmpfs falls back to disk)
//! and kubelet integration (mounts, `subPath`, `readOnly`, missing sources).

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_client_api::{Identity, RequestContext};
use rk_kubelet::SystemClock;
use rk_kubelet::downward::PodRuntimeFacts;
use rk_kubelet::fake::{FakeApiServer, FakeVerb};
use rk_kubelet::volumes::{HostVolumeManager, VolumeManager, fetch_volume_sources, plan_volumes};

use crate::harness::{Harness, NS, container, pod, wait_until, waiting_reason};

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "rk-kubelet-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&d).expect("scratch");
    d
}

fn vol(name: &str, src: v1::VolumeSource) -> v1::Volume {
    v1::Volume {
        name: name.to_owned(),
        volume_source: src,
    }
}

fn key(k: &str, p: &str, mode: Option<i32>) -> v1::KeyToPath {
    v1::KeyToPath {
        key: k.to_owned(),
        path: p.to_owned(),
        mode,
        ..v1::KeyToPath::default()
    }
}

fn config_map(name: &str, data: &[(&str, &str)]) -> v1::ConfigMap {
    let mut cm = v1::ConfigMap::default();
    name.clone_into(&mut cm.metadata.name);
    NS.clone_into(&mut cm.metadata.namespace);
    cm.data = Some(
        data.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    );
    cm
}

fn cm_source(name: &str) -> v1::LocalObjectReference {
    v1::LocalObjectReference {
        name: name.to_owned(),
    }
}

fn phase1_pod(host_dir: &str) -> v1::Pod {
    let mut p = pod("vols", vec![container("app")]);
    "pod-vols-1".clone_into(&mut p.metadata.uid);
    p.metadata.labels = Some(BTreeMap::from([("app".to_owned(), "web".to_owned())]));
    p.spec.volumes = vec![
        vol(
            "scratch",
            v1::VolumeSource {
                empty_dir: Some(Box::default()),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "cache",
            v1::VolumeSource {
                empty_dir: Some(Box::new(v1::EmptyDirVolumeSource {
                    medium: "Memory".to_owned(),
                    size_limit: Some(rk_api_meta::Quantity::new(
                        64 << 20,
                        rk_api_meta::Format::BinarySI,
                    )),
                    ..v1::EmptyDirVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "host",
            v1::VolumeSource {
                host_path: Some(Box::new(v1::HostPathVolumeSource {
                    path: host_dir.to_owned(),
                    type_: Some("DirectoryOrCreate".to_owned()),
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "config",
            v1::VolumeSource {
                config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                    local_object_reference: cm_source("app-config"),
                    items: vec![key("mode", "conf/mode.txt", None)],
                    default_mode: Some(0o440),
                    ..v1::ConfigMapVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "creds",
            v1::VolumeSource {
                secret: Some(Box::new(v1::SecretVolumeSource {
                    secret_name: "app-secret".to_owned(),
                    items: vec![key("password", "password", Some(0o400))],
                    ..v1::SecretVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "podinfo",
            v1::VolumeSource {
                downward_api: Some(Box::new(v1::DownwardAPIVolumeSource {
                    items: vec![v1::DownwardAPIVolumeFile {
                        path: "labels".to_owned(),
                        field_ref: Some(Box::new(v1::ObjectFieldSelector {
                            field_path: "metadata.labels".to_owned(),
                            ..v1::ObjectFieldSelector::default()
                        })),
                        ..v1::DownwardAPIVolumeFile::default()
                    }],
                    ..v1::DownwardAPIVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "kube-api-access",
            v1::VolumeSource {
                projected: Some(Box::new(v1::ProjectedVolumeSource {
                    sources: Some(vec![
                        v1::VolumeProjection {
                            service_account_token: Some(Box::new(
                                v1::ServiceAccountTokenProjection {
                                    audience: "api".to_owned(),
                                    expiration_seconds: Some(3607),
                                    path: "token".to_owned(),
                                    ..v1::ServiceAccountTokenProjection::default()
                                },
                            )),
                            ..v1::VolumeProjection::default()
                        },
                        v1::VolumeProjection {
                            config_map: Some(Box::new(v1::ConfigMapProjection {
                                local_object_reference: cm_source("app-config"),
                                items: vec![key("mode", "mode", None)],
                                ..v1::ConfigMapProjection::default()
                            })),
                            ..v1::VolumeProjection::default()
                        },
                        v1::VolumeProjection {
                            downward_api: Some(Box::new(v1::DownwardAPIProjection {
                                items: vec![v1::DownwardAPIVolumeFile {
                                    path: "namespace".to_owned(),
                                    field_ref: Some(Box::new(v1::ObjectFieldSelector {
                                        field_path: "metadata.namespace".to_owned(),
                                        ..v1::ObjectFieldSelector::default()
                                    })),
                                    ..v1::DownwardAPIVolumeFile::default()
                                }],
                            })),
                            ..v1::VolumeProjection::default()
                        },
                    ]),
                    default_mode: Some(0o420),
                    ..v1::ProjectedVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
    ];
    p
}

fn read(p: &std::path::Path) -> String {
    std::fs::read_to_string(p).expect("read volume file")
}

fn mode(p: &std::path::Path) -> u32 {
    std::fs::metadata(p).expect("stat").permissions().mode() & 0o777
}

#[tokio::test]
async fn host_volume_manager_materialises_every_phase1_volume() {
    let root = scratch("vols");
    let host_dir = root.join("host-data");
    let api = FakeApiServer::new(Arc::new(SystemClock));
    api.create(&config_map("app-config", &[("mode", "prod")]))
        .expect("cm");
    let mut secret = v1::Secret::default();
    secret.metadata.name = "app-secret".to_owned();
    secret.metadata.namespace = NS.to_owned();
    secret.data = Some(BTreeMap::from([(
        "password".to_owned(),
        Some(b"hunter2".to_vec()),
    )]));
    api.create(&secret).expect("secret");

    let p = phase1_pod(host_dir.to_str().expect("utf8"));
    let ctx = RequestContext::new(Identity::node("node-1").expect("id"));
    let sources = fetch_volume_sources(&api, &ctx, &p, None, std::time::SystemTime::now())
        .await
        .expect("sources");
    assert_eq!(sources.tokens.len(), 1, "one bound SA token requested");
    let facts = PodRuntimeFacts {
        host_ip: "192.168.1.10".to_owned(),
        ..PodRuntimeFacts::default()
    };
    let plans = plan_volumes(&p, &sources, &facts).expect("plans");
    assert_eq!(plans.len(), 7);

    let mgr = HostVolumeManager::new(&root, false);
    let vols = mgr.setup("pod-vols-1", &plans).expect("setup");
    let path = |n: &str| vols.paths.get(n).cloned().expect(n);
    assert!(path("scratch").is_dir());
    assert!(path("cache").is_dir());
    assert!(host_dir.is_dir(), "DirectoryOrCreate created the host path");
    assert_eq!(read(&path("config").join("conf/mode.txt")), "prod");
    assert_eq!(mode(&path("config").join("conf/mode.txt")), 0o440);
    assert_eq!(read(&path("creds").join("password")), "hunter2");
    assert_eq!(mode(&path("creds").join("password")), 0o400);
    assert_eq!(read(&path("podinfo").join("labels")), "app=\"web\"");
    let token = read(&path("kube-api-access").join("token"));
    assert!(
        token.starts_with("fake-token:default/default:api:3607:vols"),
        "{token}"
    );
    assert_eq!(read(&path("kube-api-access").join("mode")), "prod");
    assert_eq!(read(&path("kube-api-access").join("namespace")), NS);
    assert_eq!(mode(&path("kube-api-access").join("token")), 0o420);
    assert_eq!(
        mgr.list_pods().expect("list"),
        vec!["pod-vols-1".to_owned()]
    );

    // Idempotent re-setup, then teardown removes everything of the pod.
    mgr.setup("pod-vols-1", &plans).expect("re-setup");
    mgr.teardown("pod-vols-1").expect("teardown");
    assert!(!path("config").exists());
    assert!(mgr.list_pods().expect("list").is_empty());
    assert!(host_dir.is_dir(), "hostPath contents are never removed");
    mgr.teardown("pod-vols-1").expect("teardown is idempotent");
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test(start_paused = true)]
async fn mounts_sub_path_read_only_and_missing_sources() {
    let h = Harness::start().await;
    let mut c = container("app");
    c.volume_mounts = vec![
        v1::VolumeMount {
            name: "config".to_owned(),
            mount_path: "/etc/app".to_owned(),
            read_only: true,
            ..v1::VolumeMount::default()
        },
        v1::VolumeMount {
            name: "data".to_owned(),
            mount_path: "/var/lib/app".to_owned(),
            sub_path: "app".to_owned(),
            ..v1::VolumeMount::default()
        },
    ];
    let mut p = pod("web", vec![c]);
    p.spec.volumes = vec![
        vol(
            "config",
            v1::VolumeSource {
                config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                    local_object_reference: cm_source("late-config"),
                    ..v1::ConfigMapVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "data",
            v1::VolumeSource {
                empty_dir: Some(Box::default()),
                ..v1::VolumeSource::default()
            },
        ),
    ];
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    // Upstream `VolumeToMount.GenerateError` text, which node e2e
    // pod_conditions waits for ("MountVolume.SetUp failed for volume").
    wait_until("FailedMount", Duration::from_secs(10), || {
        h.has_event(
            "FailedMount",
            "MountVolume.SetUp failed for volume \"config\" : ConfigMap \"late-config\" not found",
        )
    })
    .await;
    let pending = h.pod("web").expect("pod");
    assert_eq!(
        waiting_reason(&pending, "app").as_deref(),
        Some("ContainerCreating")
    );
    assert!(
        h.rt.sandbox_uids().is_empty(),
        "no sandbox before volumes are ready"
    );

    h.api
        .create(&config_map("late-config", &[("k", "v")]))
        .expect("cm");
    wait_until("running", Duration::from_secs(120), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let info = h.containers_named(&uid, "app").pop().expect("container");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    let config_mount = cfg
        .mounts
        .iter()
        .find(|m| m.container_path == "/etc/app")
        .expect("config mount");
    assert!(config_mount.read_only);
    assert_eq!(
        config_mount.host_path,
        PathBuf::from(format!("/fake/pods/{uid}/volumes/config"))
    );
    let data = cfg
        .mounts
        .iter()
        .find(|m| m.container_path == "/var/lib/app")
        .expect("data mount");
    assert_eq!(data.sub_path, "app");
    assert!(!data.read_only);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn invalid_sub_path_and_unsupported_volume_types_are_reported() {
    let h = Harness::start().await;
    let mut c = container("app");
    c.volume_mounts = vec![v1::VolumeMount {
        name: "data".to_owned(),
        mount_path: "/data".to_owned(),
        sub_path: "../escape".to_owned(),
        ..v1::VolumeMount::default()
    }];
    let mut p = pod("escape", vec![c]);
    p.spec.volumes = vec![vol(
        "data",
        v1::VolumeSource {
            empty_dir: Some(Box::default()),
            ..v1::VolumeSource::default()
        },
    )];
    h.create_pod(&p);

    let mut unsupported = pod("unsupported", vec![container("app")]);
    unsupported.spec.volumes = vec![vol(
        "remote",
        v1::VolumeSource {
            fc: Some(Box::default()),
            ..v1::VolumeSource::default()
        },
    )];
    h.create_pod(&unsupported);

    wait_until("subPath rejected", Duration::from_secs(10), || {
        h.pod("escape").is_some_and(|p| {
            waiting_reason(&p, "app").as_deref() == Some("CreateContainerConfigError")
        })
    })
    .await;
    assert!(h.has_event("Failed", "invalid subPath \"../escape\""));
    wait_until("fc unsupported", Duration::from_secs(10), || {
        h.has_event("FailedMount", "not supported by the Phase-1 kubelet")
    })
    .await;
    h.kubelet.shutdown().await;
}

#[test]
fn whole_file_host_path_binds_with_an_empty_sub_path() {
    use std::os::unix::fs::MetadataExt;

    use rk_kubelet::ErrorKind;
    use rk_kubelet::runtime::Mount;
    use rk_kubelet::volumes::{VolumeKind, VolumePlan};

    let root = scratch("hostfile");
    let file = root.join("host.conf");
    std::fs::write(&file, b"cfg").expect("host file");
    let mgr = HostVolumeManager::new(&root.join("kubelet"), false);
    let plans = vec![VolumePlan {
        name: "conf".to_owned(),
        kind: VolumeKind::HostPath {
            path: file.to_str().expect("utf-8").to_owned(),
            type_: "File".to_owned(),
            read_only: false,
        },
    }];
    let vols = mgr.setup("pod-hostfile-1", &plans).expect("setup");
    let mount = |sub: &str| Mount {
        host_path: file.clone(),
        root: vols.handles.get("conf").cloned(),
        sub_path: sub.to_owned(),
        container_path: "/etc/app.conf".to_owned(),
        read_only: true,
        non_recursive_read_only: false,
        atomic_writer: false,
        kubelet_managed: false,
        create_missing_sub_path: false,
        is_host_path: true,
        propagation: Default::default(),
    };
    let fd = mount("").open_source().expect("whole-file bind source");
    let got = std::fs::File::from(fd).metadata().expect("fstat");
    let want = std::fs::metadata(&file).expect("stat");
    assert!(got.is_file());
    assert_eq!(
        (got.dev(), got.ino()),
        (want.dev(), want.ino()),
        "the pinned file itself"
    );
    // Nothing resolves *beneath* a file.
    assert_eq!(
        mount("x").open_source().map_err(|e| e.kind()).err(),
        Some(ErrorKind::Config)
    );
    mgr.teardown("pod-hostfile-1").expect("teardown");
    assert!(file.exists(), "hostPath sources are never removed");
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn host_path_device_types_setup_and_rejection() {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    use rk_kubelet::ErrorKind;
    use rk_kubelet::runtime::Mount;
    use rk_kubelet::volumes::{VolumeKind, VolumePlan};

    let root = scratch("hostdev");
    let mgr = HostVolumeManager::new(&root.join("kubelet"), false);
    let plan = |path: &str, type_: &str| {
        vec![VolumePlan {
            name: "host".to_owned(),
            kind: VolumeKind::HostPath {
                path: path.to_owned(),
                type_: type_.to_owned(),
                read_only: false,
            },
        }]
    };
    let check_ok = |uid: &str, path: &str, type_: &str, expect_block: bool| {
        let vols = mgr
            .setup(uid, &plan(path, type_))
            .unwrap_or_else(|e| panic!("{path} type={type_:?}: {e}"));
        let mount = Mount {
            host_path: std::path::PathBuf::from(path),
            root: vols.handles.get("host").cloned(),
            sub_path: String::new(),
            container_path: "/mnt/test".to_owned(),
            read_only: false,
            non_recursive_read_only: false,
            atomic_writer: false,
            kubelet_managed: false,
            create_missing_sub_path: true,
            is_host_path: true,
            propagation: Default::default(),
        };
        let fd = mount.open_source().expect("pin hostPath device");
        let got = std::fs::File::from(fd).metadata().expect("fstat device");
        let want = std::fs::symlink_metadata(path).expect("lstat device");
        assert_eq!(got.file_type().is_block_device(), expect_block);
        assert_eq!(got.file_type().is_char_device(), !expect_block);
        assert_eq!((got.dev(), got.ino()), (want.dev(), want.ino()));
        mgr.teardown(uid).expect("teardown");
    };
    let check_err = |uid: &str, path: &str, type_: &str, needle: &str| {
        let err = mgr
            .setup(uid, &plan(path, type_))
            .expect_err(&format!("{path} type={type_:?} must fail"));
        assert_eq!(err.kind(), ErrorKind::Volume, "{path} {type_:?}: {err}");
        let msg = err.to_string();
        assert!(
            msg.contains("hostPath type check failed") && msg.contains(needle),
            "{path} {type_:?}: {msg}"
        );
    };

    check_ok("pod-hostdev-c1", "/dev/null", "CharDevice", false);
    check_ok("pod-hostdev-c2", "/dev/null", "", false);
    for (i, ty) in ["BlockDevice", "Directory", "File", "Socket"]
        .iter()
        .enumerate()
    {
        check_err(
            &format!("pod-hostdev-cerr-{i}"),
            "/dev/null",
            ty,
            "character device",
        );
    }

    let blk = std::fs::read_dir("/dev").ok().and_then(|mut rd| {
        rd.find_map(|entry| {
            let p = entry.ok()?.path();
            std::fs::symlink_metadata(&p)
                .ok()?
                .file_type()
                .is_block_device()
                .then(|| p.to_str().map(str::to_owned))
                .flatten()
        })
    });
    if let Some(blk) = blk.as_deref() {
        check_ok("pod-hostdev-b1", blk, "BlockDevice", true);
        check_ok("pod-hostdev-b2", blk, "", true);
        for (i, ty) in ["CharDevice", "Directory", "File", "Socket"]
            .iter()
            .enumerate()
        {
            check_err(&format!("pod-hostdev-berr-{i}"), blk, ty, "block device");
        }
    }

    for (uid, rel, ty) in [
        ("pod-hostdev-m1", "does-not-exist-blk-dev", "BlockDevice"),
        ("pod-hostdev-m2", "does-not-exist-char-dev", "CharDevice"),
    ] {
        let missing = root.join(rel);
        check_err(uid, missing.to_str().expect("utf-8"), ty, "does not exist");
        assert!(!missing.exists(), "missing device must not be created");
    }

    std::fs::remove_dir_all(&root).ok();
}

/// Upstream `SetVolumeOwnership` on `emptyDir` (the `EmptyDir volumes when
/// FSGroup is specified` e2e specs): the pod's `fsGroup` reaches every
/// `emptyDir` plan, and setup gives the volume root that group, `setgid`
/// (files the containers create inherit the group) and `ug+rwx`; a pod
/// without `fsGroup` keeps the plain `0777` root.
#[test]
fn empty_dir_root_takes_the_pod_fs_group_with_setgid() {
    use std::os::unix::fs::MetadataExt;

    use rk_kubelet::volumes::{VolumeKind, VolumePlan, VolumeSources};

    let mut p = pod("fsg", vec![container("app")]);
    p.spec.volumes = vec![vol(
        "scratch",
        v1::VolumeSource {
            empty_dir: Some(Box::default()),
            ..v1::VolumeSource::default()
        },
    )];
    let plan = |p: &v1::Pod| {
        plan_volumes(p, &VolumeSources::default(), &PodRuntimeFacts::default())
            .expect("plans")
            .remove(0)
            .kind
    };
    let unowned = VolumeKind::EmptyDir {
        memory: false,
        size_limit: None,
        mode: None,
        fs_group: None,
    };
    assert_eq!(plan(&p), unowned, "no fsGroup, no ownership");
    p.spec.security_context = Some(Box::new(v1::PodSecurityContext {
        fs_group: Some(4321),
        ..v1::PodSecurityContext::default()
    }));
    assert_eq!(
        plan(&p),
        VolumeKind::EmptyDir {
            memory: false,
            size_limit: None,
            mode: None,
            fs_group: Some(4321),
        },
        "the pod fsGroup reaches the emptyDir plan"
    );

    let root = scratch("fsgroup");
    // A group this unprivileged test may give a directory: its own.
    let gid = std::fs::metadata(&root).expect("stat").gid();
    let mgr = HostVolumeManager::new(&root, false);
    let setup = |uid: &str, kind: VolumeKind| {
        let plans = vec![VolumePlan {
            name: "scratch".to_owned(),
            kind,
        }];
        let vols = mgr.setup(uid, &plans).expect("setup");
        let dir = vols.paths.get("scratch").cloned().expect("path");
        std::fs::metadata(dir).expect("stat volume")
    };
    let owned = setup(
        "pod-fsg-1",
        VolumeKind::EmptyDir {
            memory: false,
            size_limit: None,
            mode: None,
            fs_group: Some(gid),
        },
    );
    assert_eq!(owned.gid(), gid, "root group is the fsGroup");
    assert_eq!(
        owned.mode() & 0o7777,
        0o2777,
        "setgid added to the 0777 emptyDir root"
    );
    let plain = setup("pod-fsg-2", unowned);
    assert_eq!(plain.mode() & 0o7777, 0o777, "no fsGroup: no setgid");
    mgr.teardown("pod-fsg-1").expect("teardown");
    mgr.teardown("pod-fsg-2").expect("teardown");
    std::fs::remove_dir_all(&root).ok();
}

/// Upstream `emptyDir.SetUpAt` returns early on its `ready` marker: after a
/// kubelet restart (a fresh manager: no in-memory fingerprints) a set-up
/// `emptyDir` is reused as it stands. The fsGroup walk does not run again
/// (a file a container made `0600` stays `0600`, not `0660`) and the root
/// keeps the mode the container gave it; a volume directory that went
/// missing is set up again, ownership included.
#[test]
fn empty_dir_ownership_is_applied_once_across_kubelet_restarts() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use rk_kubelet::volumes::{VolumeKind, VolumePlan};

    let root = scratch("fsgroup-restart");
    let gid = std::fs::metadata(&root).expect("stat").gid();
    let plans = vec![VolumePlan {
        name: "scratch".to_owned(),
        kind: VolumeKind::EmptyDir {
            memory: false,
            size_limit: None,
            mode: None,
            fs_group: Some(gid),
        },
    }];
    let mode = |p: &std::path::Path| std::fs::metadata(p).expect("stat").mode() & 0o7777;
    let chmod = |p: &std::path::Path, m: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).expect("chmod");
    };
    // Every call is a freshly started kubelet over the same root.
    let setup = || {
        HostVolumeManager::new(&root, false)
            .setup("pod-fsg-r", &plans)
            .expect("setup")
            .paths
            .get("scratch")
            .cloned()
            .expect("path")
    };
    let dir = setup();
    assert_eq!(mode(&dir), 0o2777, "first setup applies fsGroup");
    let file = dir.join("private");
    std::fs::write(&file, b"x").expect("write");
    chmod(&file, 0o600);
    chmod(&dir, 0o2770);

    assert_eq!(setup(), dir);
    assert_eq!(
        mode(&file),
        0o600,
        "a restart does not walk fsGroup ownership again"
    );
    assert_eq!(mode(&dir), 0o2770, "a restart does not re-chmod the root");

    std::fs::remove_dir_all(&dir).expect("remove volume dir");
    let fresh = setup();
    assert_eq!(
        mode(&fresh),
        0o2777,
        "a missing volume is set up again, ownership included"
    );
    assert_eq!(std::fs::metadata(&fresh).expect("stat").gid(), gid);
    HostVolumeManager::new(&root, false)
        .teardown("pod-fsg-r")
        .expect("teardown");
    std::fs::remove_dir_all(&root).ok();
}

/// A fsGroup `emptyDir` named `scratch` of pod `pod` on `root`; every call
/// is a freshly started kubelet (no in-memory fingerprints).
fn fsg_setup(
    root: &std::path::Path,
    memory: bool,
    gid: u32,
) -> rk_kubelet::Result<std::path::PathBuf> {
    use rk_kubelet::volumes::{VolumeKind, VolumePlan};
    let plans = vec![VolumePlan {
        name: "scratch".to_owned(),
        kind: VolumeKind::EmptyDir {
            memory,
            size_limit: None,
            mode: None,
            fs_group: Some(gid),
        },
    }];
    HostVolumeManager::new(root, memory)
        .setup("pod", &plans)
        .map(|v| v.paths.get("scratch").cloned().expect("path"))
}

fn mode_of(p: &std::path::Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).expect("stat").mode() & 0o7777
}

fn chmod_to(p: &std::path::Path, m: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).expect("chmod");
}

/// The ready marker goes BEFORE a setup that is not a reuse (upstream
/// `SetUpAt` removes it when the volume directory is missing): a setup that
/// then fails — here the volume directory was replaced by a file — leaves no
/// stale "ready" that a later retry could trust.
#[test]
fn empty_dir_ready_marker_goes_before_a_setup_that_is_not_a_reuse() {
    use std::os::unix::fs::MetadataExt;

    let root = scratch("fsgroup-ready-a");
    let gid = std::fs::metadata(&root).expect("stat").gid();
    let marker = root.join("pods/pod/emptydir-ready/scratch");
    let dir = fsg_setup(&root, false, gid).expect("setup");
    assert!(marker.is_file(), "ready after a successful setup");

    std::fs::remove_dir_all(&dir).expect("remove volume dir");
    std::fs::write(&dir, b"not a directory").expect("file in its place");
    assert!(fsg_setup(&root, false, gid).is_err(), "setup fails");
    assert!(
        !marker.exists(),
        "the ready marker went before the failed setup"
    );

    std::fs::remove_file(&dir).expect("remove file");
    let again = fsg_setup(&root, false, gid).expect("setup");
    assert_eq!(mode_of(&again), 0o2777);
    assert!(marker.is_file(), "ready again");
    HostVolumeManager::new(&root, false)
        .teardown("pod")
        .expect("teardown");
    std::fs::remove_dir_all(&root).ok();
}

/// A ready fsGroup `emptyDir` is reused only while its root still has the
/// group and `setgid`; a root that lost them is set up and walked again.
#[test]
fn empty_dir_reuse_requires_the_fs_group_on_the_root() {
    use std::os::unix::fs::MetadataExt;

    let root = scratch("fsgroup-ready-b");
    let gid = std::fs::metadata(&root).expect("stat").gid();
    let dir = fsg_setup(&root, false, gid).expect("setup");
    let file = dir.join("private");
    std::fs::write(&file, b"x").expect("write");
    chmod_to(&file, 0o600);
    chmod_to(&dir, 0o777);
    fsg_setup(&root, false, gid).expect("setup");
    assert_eq!(
        mode_of(&dir),
        0o2777,
        "a root without setgid is not reused: fsGroup is applied again"
    );
    assert_eq!(mode_of(&file), 0o660, "and the tree is walked again");
    HostVolumeManager::new(&root, false)
        .teardown("pod")
        .expect("teardown");
    std::fs::remove_dir_all(&root).ok();
}

/// Root only (`RK_REQUIRE_PRIVILEGED=1` turns the skip into a failure): a
/// memory `emptyDir` whose tmpfs is still mounted is reused as it stands —
/// unless its root lacks the fsGroup, as a tmpfs remounted after a reboot
/// does when the kubelet died before the walk finished (`root:root 1777`
/// under a stale ready marker): that one is walked again.
#[test]
fn memory_empty_dir_ready_window_is_walked_again_as_root() {
    use std::os::unix::fs::MetadataExt;

    if !rk_mount::rustix::process::geteuid().is_root() {
        assert!(
            std::env::var_os("RK_REQUIRE_PRIVILEGED").is_none(),
            "RK_REQUIRE_PRIVILEGED is set but not running as root"
        );
        eprintln!("SKIP memory_empty_dir_ready_window_is_walked_again_as_root: needs root");
        return;
    }
    const GID: u32 = 4321;
    let root = scratch("fsgroup-ready-mem");
    let dir = fsg_setup(&root, true, GID).expect("setup");
    let st = std::fs::metadata(&dir).expect("stat");
    assert_eq!((st.gid(), mode_of(&dir)), (GID, 0o3777), "tmpfs root owned");
    let file = dir.join("private");
    std::fs::write(&file, b"x").expect("write");
    chmod_to(&file, 0o600);

    fsg_setup(&root, true, GID).expect("setup");
    assert_eq!(mode_of(&file), 0o600, "a mounted, owned tmpfs is reused");

    std::os::unix::fs::chown(&dir, Some(0), Some(0)).expect("chown");
    chmod_to(&dir, 0o1777);
    fsg_setup(&root, true, GID).expect("setup");
    let st = std::fs::metadata(&dir).expect("stat");
    assert_eq!(
        (st.gid(), mode_of(&dir)),
        (GID, 0o3777),
        "a ready tmpfs whose root lacks the fsGroup is walked again"
    );
    assert_eq!(mode_of(&file), 0o660);
    HostVolumeManager::new(&root, true)
        .teardown("pod")
        .expect("teardown");
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn sub_paths_resolve_beneath_the_pinned_volume_root_only() {
    use rk_kubelet::ErrorKind;
    use rk_kubelet::runtime::Mount;
    use rk_kubelet::volumes::{VolumeKind, VolumePlan};

    let root = scratch("subpath");
    let mgr = HostVolumeManager::new(&root, false);
    let plans = vec![VolumePlan {
        name: "data".to_owned(),
        kind: VolumeKind::EmptyDir {
            memory: false,
            size_limit: None,
            mode: None,
            fs_group: None,
        },
    }];
    let vols = mgr.setup("pod-subpath-1", &plans).expect("setup");
    let dir = vols.paths.get("data").cloned().expect("path");
    std::fs::create_dir_all(dir.join("app/conf")).expect("mkdir");
    std::fs::write(dir.join("app/conf/file"), b"x").expect("write");
    std::os::unix::fs::symlink("/etc", dir.join("evil")).expect("symlink");
    std::os::unix::fs::symlink("../../..", dir.join("app/up")).expect("symlink");
    let mount = |sub: &str| Mount {
        host_path: dir.clone(),
        root: vols.handles.get("data").cloned(),
        sub_path: sub.to_owned(),
        container_path: "/data".to_owned(),
        read_only: false,
        non_recursive_read_only: false,
        atomic_writer: false,
        kubelet_managed: false,
        create_missing_sub_path: vols.kubelet_managed.contains("data"),
        is_host_path: false,
        propagation: Default::default(),
    };
    assert!(
        vols.kubelet_managed.contains("data"),
        "emptyDir is kubelet-managed"
    );
    assert!(mount("").open_source().is_ok());
    assert!(mount("app/conf/file").open_source().is_ok());
    std::os::unix::fs::symlink("conf", dir.join("app/in-tree")).expect("symlink");
    // A writable volume: no symlink at all may steer subPath (in-tree too).
    for escape in [
        "../outside",
        "evil/passwd",
        "app/up/etc",
        "/etc",
        "app/in-tree/file",
    ] {
        let e = mount(escape).open_source().expect_err(escape);
        assert_eq!(e.kind(), ErrorKind::Config, "{escape}: {}", e.detail());
    }
    // Atomic-writer volumes (kubelet-owned `..data` symlinks) follow in-tree
    // symlinks but still reject every escape.
    let aw = |sub: &str| Mount {
        atomic_writer: true,
        kubelet_managed: false,
        ..mount(sub)
    };
    assert!(aw("app/in-tree/file").open_source().is_ok());
    for escape in ["../outside", "evil/passwd", "app/up/etc", "/etc"] {
        let e = aw(escape).open_source().expect_err(escape);
        assert_eq!(e.kind(), ErrorKind::Config, "{escape}: {}", e.detail());
    }
    // Swapping the volume directory after setup cannot redirect the bind:
    // resolution goes through the fd pinned at setup time.
    let moved = root.join("moved-away");
    std::fs::rename(&dir, &moved).expect("rename");
    std::os::unix::fs::symlink("/etc", &dir).expect("swap in a symlink");
    assert!(mount("app/conf/file").open_source().is_ok());
    // Read-only mount never creates missing subPaths and never follows `/etc`.
    let ro = Mount {
        read_only: true,
        ..mount("passwd")
    };
    assert_eq!(
        ro.open_source().map_err(|e| e.kind()).err(),
        Some(ErrorKind::Config)
    );
    // Writable mount auto-creates missing `subPath` beneath the *pinned* root
    // (`moved-away/auto/sub`), never beneath the swapped `/etc` symlink.
    let created = mount("auto/sub")
        .open_source()
        .expect("writable subPath auto-mkdir");
    assert!(
        std::fs::File::from(created)
            .metadata()
            .expect("fstat")
            .is_dir()
    );
    assert!(moved.join("auto/sub").is_dir());
    // Symlink / `..` escapes are still rejected on auto-mkdir paths.
    for escape in [
        "evil/newdir",
        "app/up/newdir",
        "app/in-tree/newdir",
        "../newdir",
    ] {
        let e = mount(escape).open_source().expect_err(escape);
        assert_eq!(e.kind(), ErrorKind::Config, "{escape}: {}", e.detail());
    }
    let unpinned = Mount {
        root: None,
        ..mount("")
    };
    assert_eq!(
        unpinned.open_source().map_err(|e| e.kind()).err(),
        Some(ErrorKind::Volume)
    );
    std::fs::remove_file(&dir).ok();
    std::fs::rename(&moved, &dir).ok();
    mgr.teardown("pod-subpath-1").expect("teardown");
    std::fs::remove_dir_all(&root).ok();
}

/// Upstream `pkg/volume/local` / `pkg/volume/hostpath`: a claim bound to a
/// plain filesystem-mode `local` (or `hostPath`) PV plans as a host-path
/// bind of the existing directory; the claim's `readOnly` makes every mount
/// read-only (without turning it into an atomic-writer volume); a raw block
/// PV and a source this kubelet has no plugin for stay `Unsupported`. (e2e
/// "Pre-provisioned PV" + "PersistentVolumes-local": "persistentvolume
/// local-pv… is not a CSI or local-path volume".)
#[test]
fn local_and_host_path_pvs_are_bound_as_host_paths_honouring_claim_read_only() {
    use rk_kubelet::ErrorKind;
    use rk_kubelet::volumes::{
        ClaimSource, LocalVolume, VolumeKind, VolumeSources, claim_source, container_mounts,
    };

    let root = scratch("local-pv");
    let disk = root.join("disk");
    std::fs::create_dir_all(&disk).expect("disk dir");
    std::fs::write(disk.join("data"), b"local").expect("data");
    let disk_s = disk.to_str().expect("utf-8").to_owned();
    let mut pv = v1::PersistentVolume::default();
    pv.metadata.name = "local-pv".to_owned();
    pv.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
    pv.spec.storage_class_name = "provisioning-1234".to_owned();
    pv.spec.persistent_volume_source.local = Some(Box::new(v1::LocalVolumeSource {
        path: disk_s.clone(),
        fs_type: None,
    }));
    let src = claim_source("local-pv", &pv);
    assert_eq!(
        src,
        ClaimSource::Local {
            pv_name: "local-pv".to_owned(),
            path: disk_s.clone(),
            fs_type: String::new(),
            block: false,
        }
    );
    let mut block = pv;
    block.spec.volume_mode = Some("Block".to_owned());
    assert_eq!(
        claim_source("local-pv", &block),
        ClaimSource::Local {
            pv_name: "local-pv".to_owned(),
            path: disk_s.clone(),
            fs_type: String::new(),
            block: true,
        }
    );
    let mut nfs = v1::PersistentVolume::default();
    nfs.spec.mount_options = vec!["vers=3".to_owned()];
    nfs.spec.persistent_volume_source.nfs = Some(Box::new(v1::NFSVolumeSource {
        server: "10.0.0.1".to_owned(),
        path: "/export".to_owned(),
        read_only: false,
    }));
    assert_eq!(
        claim_source("nfs-pv", &nfs),
        ClaimSource::Nfs(Box::new(rk_kubelet::volumes::NfsVolume {
            pv_name: "nfs-pv".to_owned(),
            server: "10.0.0.1".to_owned(),
            path: "/export".to_owned(),
            read_only: false,
            mount_options: vec!["vers=3".to_owned()],
        }))
    );
    let mut nfs_block = nfs;
    nfs_block.spec.volume_mode = Some("Block".to_owned());
    assert!(matches!(
        claim_source("nfs-block-pv", &nfs_block),
        ClaimSource::Unsupported(_)
    ));
    let mut fc = v1::PersistentVolume::default();
    fc.spec.persistent_volume_source.fc = Some(Box::default());
    assert!(matches!(
        claim_source("fc-pv", &fc),
        ClaimSource::Unsupported(_)
    ));

    let claim = |name: &str, ro: bool| v1::VolumeSource {
        persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
            claim_name: name.to_owned(),
            read_only: ro,
        })),
        ..v1::VolumeSource::default()
    };
    let mut p = pod("local-pv-pod", vec![container("c")]);
    p.metadata.uid = "uid-local-pv".to_owned();
    p.spec.volumes = vec![
        vol("ro", claim("ro-pvc", true)),
        vol("rw", claim("rw-pvc", false)),
    ];
    mount_all(&mut p);
    let mut sources = VolumeSources::default();
    sources.claims.insert("ro-pvc".to_owned(), src.clone());
    sources.claims.insert("rw-pvc".to_owned(), src);
    let plans = plan_volumes(&p, &sources, &PodRuntimeFacts::default()).expect("plans");
    let local = |ro: bool| {
        VolumeKind::Local(Box::new(LocalVolume {
            pv_name: "local-pv".to_owned(),
            path: disk_s.clone(),
            fs_type: String::new(),
            block: false,
            read_only: ro,
            fs_group: None,
            fs_group_change_policy: String::new(),
        }))
    };
    let kinds: Vec<_> = plans
        .iter()
        .map(|pl| (pl.name.as_str(), pl.kind.clone()))
        .collect();
    assert_eq!(kinds, vec![("ro", local(true)), ("rw", local(false))]);

    let mgr = HostVolumeManager::new(&root.join("kubelet"), false);
    let can_mount = std::fs::File::open(&disk)
        .ok()
        .is_some_and(|f| rk_mount::clone_tree(&f, false).is_ok());
    if can_mount {
        let vols = mgr.setup("uid-local-pv", &plans).expect("setup");
        assert!(!vols.host_paths.contains("ro") && !vols.host_paths.contains("rw"));
        assert!(vols.kubelet_managed.contains("ro") && vols.kubelet_managed.contains("rw"));
        assert!(vols.managed.contains("ro") && vols.managed.contains("rw"));
        assert!(vols.read_only.contains("ro") && !vols.read_only.contains("rw"));
        let mut c = container("app");
        let vm = |name: &str, path: &str, sub: &str, expr: &str| v1::VolumeMount {
            name: name.to_owned(),
            mount_path: path.to_owned(),
            sub_path: sub.to_owned(),
            sub_path_expr: expr.to_owned(),
            ..v1::VolumeMount::default()
        };
        c.volume_mounts = vec![
            vm("ro", "/ro", "", ""),
            vm("ro", "/ro-again", "", ""),
            vm("ro", "/ro-sub", "data", ""),
            vm("ro", "/ro-expr", "", "data"),
            vm("rw", "/rw", "", ""),
            vm("rw", "/rw-sub", "data", ""),
        ];
        let mounts = container_mounts(
            &c,
            &vols,
            &std::collections::BTreeSet::new(),
            false,
            true,
            &str::to_owned,
        )
        .expect("mounts");
        assert_eq!(mounts.len(), 6, "one mount per volumeMount");
        let by_path = |p: &str| {
            mounts
                .iter()
                .find(|m| m.container_path == p)
                .expect("mount")
        };
        for p in ["/ro", "/ro-again", "/ro-sub", "/ro-expr"] {
            let ro = by_path(p);
            assert!(
                ro.read_only,
                "{p}: claim readOnly makes the mount read-only"
            );
            assert!(
                !ro.atomic_writer && !ro.is_host_path && ro.kubelet_managed,
                "{p}"
            );
            assert_eq!(
                ro.host_path, vols.paths["ro"],
                "{p}: binds the staging path"
            );
            assert_ne!(ro.host_path, disk, "{p}: never the host source");
        }
        assert_eq!(by_path("/ro-sub").sub_path, "data");
        assert_eq!(by_path("/ro-expr").sub_path, "data");
        for p in ["/rw", "/rw-sub"] {
            let rw = by_path(p);
            assert!(
                !rw.read_only && !rw.atomic_writer && !rw.is_host_path && rw.kubelet_managed,
                "{p}"
            );
        }
        assert_eq!(
            std::fs::read(vols.paths["rw"].join("data")).unwrap(),
            b"local"
        );
    }

    // A `local` PV path must exist: a missing one fails setup (never created).
    let gone = root.join("gone");
    let missing = vec![rk_kubelet::volumes::VolumePlan {
        name: "gone".to_owned(),
        kind: VolumeKind::Local(Box::new(LocalVolume {
            pv_name: "local-gone".to_owned(),
            path: gone.to_str().expect("utf-8").to_owned(),
            fs_type: String::new(),
            block: false,
            read_only: false,
            fs_group: None,
            fs_group_change_policy: String::new(),
        })),
    }];
    let e = mgr
        .setup("uid-local-pv-2", &missing)
        .expect_err("missing local path");
    assert_eq!(e.kind(), ErrorKind::Volume, "{}", e.detail());
    assert!(!gone.exists(), "a local PV path is never created");
}

/// Upstream parity (`pkg/kubelet/kubelet_pods.go` `makeMounts` ->
/// `SafeMakeDir`): a missing writable `subPath` beneath a pod-supplied
/// `hostPath` root is created through the pinned root fd
/// (`openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`), inheriting the root's
/// mode; a symlink in the root or `..` still cannot steer creation out of
/// it, a read-only mount creates nothing, and the `hostPath` root itself
/// stays non-kubelet-managed (it is staged for the runtime by pinned inode).
#[test]
fn writable_sub_path_beneath_a_host_path_root_is_created_strictly() {
    use std::os::unix::fs::MetadataExt;

    use rk_kubelet::ErrorKind;
    use rk_kubelet::runtime::Mount;
    use rk_kubelet::volumes::{VolumeKind, VolumePlan, container_mounts};

    let root = scratch("hostpath-subpath");
    let host_dir = root.join("host-outside-volume-root");
    std::fs::create_dir_all(&host_dir).expect("host dir");
    std::fs::set_permissions(&host_dir, std::fs::Permissions::from_mode(0o1777)).expect("chmod");
    let mgr = HostVolumeManager::new(&root.join("kubelet"), false);
    let plans = vec![
        VolumePlan {
            name: "host".to_owned(),
            kind: VolumeKind::HostPath {
                path: host_dir.to_str().expect("utf-8").to_owned(),
                type_: "Directory".to_owned(),
                read_only: false,
            },
        },
        VolumePlan {
            name: "scratch".to_owned(),
            kind: VolumeKind::EmptyDir {
                memory: false,
                size_limit: None,
                mode: None,
                fs_group: None,
            },
        },
        VolumePlan {
            name: "host-ro".to_owned(),
            kind: VolumeKind::HostPath {
                path: host_dir.to_str().expect("utf-8").to_owned(),
                type_: "Directory".to_owned(),
                read_only: true,
            },
        },
    ];
    let vols = mgr.setup("pod-hostpath-subpath-1", &plans).expect("setup");
    // The hostPath root is not a kubelet-materialised volume (it is neither
    // handed over as a private path nor removed on teardown); the creation
    // allowance comes from `host_paths`, not from `kubelet_managed`.
    assert!(!vols.kubelet_managed.contains("host"));
    assert!(!vols.managed.contains("host"));
    assert!(vols.kubelet_managed.contains("scratch"));

    let mut c = container("app");
    c.volume_mounts = vec![
        v1::VolumeMount {
            name: "host".to_owned(),
            mount_path: "/host".to_owned(),
            sub_path: "created/by/kubelet".to_owned(),
            ..v1::VolumeMount::default()
        },
        v1::VolumeMount {
            name: "scratch".to_owned(),
            mount_path: "/scratch".to_owned(),
            sub_path: "created/by/kubelet".to_owned(),
            ..v1::VolumeMount::default()
        },
        v1::VolumeMount {
            name: "host-ro".to_owned(),
            mount_path: "/host-ro".to_owned(),
            sub_path: "ro-claim/missing".to_owned(),
            ..v1::VolumeMount::default()
        },
    ];
    let mounts = container_mounts(
        &c,
        &vols,
        &std::collections::BTreeSet::new(),
        false,
        true,
        &str::to_owned,
    )
    .expect("mounts");
    let host = mounts
        .iter()
        .find(|m| m.container_path == "/host")
        .expect("host mount");
    assert!(!host.read_only && !host.atomic_writer && !host.kubelet_managed);
    assert!(
        host.create_missing_sub_path,
        "a writable hostPath subPath is created like upstream"
    );
    let fd = host.open_source().expect("hostPath subPath auto-mkdir");
    let made = host_dir.join("created/by/kubelet");
    let pinned = std::fs::File::from(fd).metadata().expect("fstat resolved");
    let on_disk = std::fs::metadata(&made).expect("stat created");
    assert!(on_disk.is_dir());
    assert_eq!(
        on_disk.mode() & 0o7777,
        0o1777,
        "root mode inherited (incl. sticky)"
    );
    assert_eq!(
        (pinned.dev(), pinned.ino()),
        (on_disk.dev(), on_disk.ino()),
        "the bind source is the created directory"
    );
    // The second container of the upstream test mounts the same hostPath
    // without a subPath and reads what the first wrote through it.
    std::fs::write(made.join("test-file"), b"mount-tester new file").expect("write");
    assert_eq!(
        std::fs::read(host_dir.join("created/by/kubelet/test-file")).expect("read"),
        b"mount-tester new file"
    );
    // A retry adopts the existing subPath (same inode, contents kept).
    let again = std::fs::File::from(host.open_source().expect("existing subPath"))
        .metadata()
        .expect("fstat retry");
    assert_eq!((again.dev(), again.ino()), (on_disk.dev(), on_disk.ino()));
    assert_eq!(
        std::fs::read(made.join("test-file")).expect("kept"),
        b"mount-tester new file"
    );
    // Symlinks planted in the (container-writable) hostPath root never steer
    // creation or resolution outside it: an absolute target, an in-tree
    // target and a dangling one all fail under RESOLVE_NO_SYMLINKS.
    let outside = root.join("outside-target");
    std::fs::create_dir_all(&outside).expect("outside dir");
    std::fs::create_dir_all(host_dir.join("real")).expect("real dir");
    std::os::unix::fs::symlink(&outside, host_dir.join("evil")).expect("symlink");
    std::os::unix::fs::symlink(host_dir.join("real"), host_dir.join("in-tree")).expect("in-tree");
    std::os::unix::fs::symlink(host_dir.join("nowhere"), host_dir.join("dangling"))
        .expect("dangling");
    for escape in [
        "evil/rk-never-created",
        "in-tree/planted",
        "dangling/x",
        "../outside",
    ] {
        let m = Mount {
            sub_path: escape.to_owned(),
            ..host.clone()
        };
        let e = m.open_source().expect_err(escape);
        assert_eq!(e.kind(), ErrorKind::Config, "{escape}: {}", e.detail());
    }
    assert!(!outside.join("rk-never-created").exists());
    assert!(!host_dir.join("real/planted").exists());
    assert!(!host_dir.join("nowhere").exists());
    assert!(!root.join("outside").exists());
    // An intermediate component that is a regular file is a wrong type, not
    // a directory to create through.
    std::fs::write(host_dir.join("plain-file"), b"x").expect("plain file");
    let not_dir = Mount {
        sub_path: "plain-file/child".to_owned(),
        ..host.clone()
    };
    let e = not_dir.open_source().expect_err("file as intermediate");
    assert_eq!(e.kind(), ErrorKind::Config, "{}", e.detail());
    assert!(host_dir.join("plain-file").is_file());
    // A read-only volume claim still refuses creation (`open_source` is
    // defense in depth) and the mount flag is already cleared.
    let host_ro = mounts
        .iter()
        .find(|m| m.container_path == "/host-ro")
        .expect("read-only hostPath mount");
    assert!(host_ro.read_only && !host_ro.create_missing_sub_path);
    assert_eq!(
        host_ro.open_source().map_err(|e| e.kind()).err(),
        Some(ErrorKind::Config)
    );
    assert!(!host_dir.join("ro-claim").exists());
    // A read-only mount never creates a missing subPath.
    let ro = Mount {
        sub_path: "read-only/missing".to_owned(),
        read_only: true,
        ..host.clone()
    };
    assert_eq!(
        ro.open_source().map_err(|e| e.kind()).err(),
        Some(ErrorKind::Config)
    );
    assert!(!host_dir.join("read-only").exists());
    // Even a hand-built writable mount of the hostPath handle without the
    // creation flag creates nothing.
    let hand = Mount {
        host_path: host_dir.clone(),
        root: vols.handles.get("host").cloned(),
        sub_path: "other".to_owned(),
        container_path: "/h".to_owned(),
        read_only: false,
        non_recursive_read_only: false,
        atomic_writer: false,
        kubelet_managed: false,
        create_missing_sub_path: false,
        is_host_path: true,
        propagation: Default::default(),
    };
    assert_eq!(
        hand.open_source().map_err(|e| e.kind()).err(),
        Some(ErrorKind::Config)
    );
    assert!(!host_dir.join("other").exists());
    // The kubelet-managed emptyDir of the same pod still auto-creates.
    let scratch_mount = mounts
        .iter()
        .find(|m| m.container_path == "/scratch")
        .expect("scratch mount");
    assert!(scratch_mount.create_missing_sub_path);
    scratch_mount
        .open_source()
        .expect("emptyDir subPath auto-mkdir");
    let scratch_dir = vols.paths.get("scratch").cloned().expect("scratch path");
    assert!(scratch_dir.join("created/by/kubelet").is_dir());

    mgr.teardown("pod-hostpath-subpath-1").expect("teardown");
    assert!(host_dir.exists(), "hostPath sources are never removed");
    std::fs::remove_dir_all(&root).ok();
}

/// Astra R1 P1 (rule 3): on a volume root prepared as `02770` every created
/// nested `subPath` component keeps `setgid` (and the root's group), so
/// group inheritance survives the whole chain.
#[test]
fn nested_writable_sub_path_creation_preserves_setgid() {
    use std::os::unix::fs::MetadataExt;

    use rk_kubelet::runtime::{Mount, sub_path_dir_mode};
    use rk_kubelet::volumes::{VolumeKind, VolumePlan};

    assert_eq!(sub_path_dir_mode(0o42770), 0o2770);
    assert_eq!(sub_path_dir_mode(0o40777), 0o777);
    // Sticky (a `/tmp` hostPath root) survives; setuid never does.
    assert_eq!(sub_path_dir_mode(0o41777), 0o1777);
    assert_eq!(sub_path_dir_mode(0o44755), 0o755);
    assert_eq!(sub_path_dir_mode(0o42000), 0o750);
    assert_eq!(sub_path_dir_mode(0o40000), 0o750);
    assert_eq!(sub_path_dir_mode(0o41000), 0o750);

    let root = scratch("setgid-subpath");
    let mgr = HostVolumeManager::new(&root, false);
    let plans = vec![VolumePlan {
        name: "data".to_owned(),
        kind: VolumeKind::EmptyDir {
            memory: false,
            size_limit: None,
            mode: None,
            fs_group: None,
        },
    }];
    let vols = mgr.setup("pod-setgid-1", &plans).expect("setup");
    let dir = vols.paths.get("data").cloned().expect("path");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o2770)).expect("chmod 02770");
    let root_meta = std::fs::metadata(&dir).expect("stat root");
    assert_eq!(root_meta.mode() & 0o7777, 0o2770, "setgid root prepared");
    let m = Mount {
        host_path: dir.clone(),
        root: vols.handles.get("data").cloned(),
        sub_path: "a/b/c".to_owned(),
        container_path: "/data".to_owned(),
        read_only: false,
        non_recursive_read_only: false,
        atomic_writer: false,
        kubelet_managed: true,
        create_missing_sub_path: true,
        is_host_path: false,
        propagation: Default::default(),
    };
    m.open_source().expect("nested subPath auto-mkdir");
    for p in ["a", "a/b", "a/b/c"] {
        let md = std::fs::metadata(dir.join(p)).expect("stat");
        assert!(md.is_dir(), "{p}");
        assert_ne!(md.mode() & 0o2000, 0, "{p}: setgid lost ({:o})", md.mode());
        assert_eq!(md.mode() & 0o7777, 0o2770, "{p}: mode {:o}", md.mode());
        assert_eq!(md.gid(), root_meta.gid(), "{p}: group inherited");
    }
    mgr.teardown("pod-setgid-1").expect("teardown");
    std::fs::remove_dir_all(&root).ok();
}

/// `Mount::pin_source` resolves `subPath` once via `open_source` and returns a
/// `Mount` rooted at that resolved `O_PATH` fd (`sub_path == ""`,
/// `atomic_writer == false`, `create_missing_sub_path == false`), folding the
/// resolved path into `host_path` (recovering the concrete symlink-free target
/// beneath `host_path` for `atomic_writer` volumes).
#[test]
fn mount_pin_source_reroots_plain_and_atomic_writer_sub_paths() {
    use std::os::unix::fs::MetadataExt;

    use rk_kubelet::ErrorKind;
    use rk_kubelet::runtime::Mount;
    use rk_kubelet::volumes::{VolumeKind, VolumePlan};

    let root = scratch("pin-source");
    let mgr = HostVolumeManager::new(&root, false);
    let plans = vec![
        VolumePlan {
            name: "data".to_owned(),
            kind: VolumeKind::EmptyDir {
                memory: false,
                size_limit: None,
                mode: None,
                fs_group: None,
            },
        },
        VolumePlan {
            name: "cfg".to_owned(),
            kind: VolumeKind::EmptyDir {
                memory: false,
                size_limit: None,
                mode: None,
                fs_group: None,
            },
        },
    ];
    let vols = mgr.setup("pod-pin-1", &plans).expect("setup");
    let data_dir = vols.paths.get("data").cloned().expect("data path");
    let data_handle = vols.handles.get("data").cloned();
    std::fs::write(data_dir.join("file.txt"), b"hello").expect("write file");
    std::os::unix::fs::symlink(data_dir.join("file.txt"), data_dir.join("in-tree-link"))
        .expect("symlink");

    // 1. Existing file subPath: re-rooted on the file inode, flags cleared.
    let file_mount = Mount {
        host_path: data_dir.clone(),
        root: data_handle.clone(),
        sub_path: "file.txt".to_owned(),
        container_path: "/etc/file.txt".to_owned(),
        read_only: true,
        non_recursive_read_only: false,
        atomic_writer: false,
        kubelet_managed: true,
        create_missing_sub_path: true,
        is_host_path: false,
        propagation: Default::default(),
    };
    let pinned_file = file_mount.pin_source().expect("pin existing file");
    assert!(pinned_file.sub_path.is_empty());
    assert!(!pinned_file.atomic_writer);
    assert!(!pinned_file.create_missing_sub_path);
    assert_eq!(pinned_file.host_path, data_dir.join("file.txt"));
    let file_md = std::fs::metadata(data_dir.join("file.txt")).expect("stat file");
    assert_eq!(
        pinned_file.pinned_id(),
        Some((file_md.dev(), file_md.ino()))
    );
    pinned_file
        .verify_host_path()
        .expect("pinned file verify_host_path");

    // 2. Missing writable subPath: created once and pinned to the new dir inode.
    let rw_missing = Mount {
        host_path: data_dir.clone(),
        root: data_handle,
        sub_path: "made/nested".to_owned(),
        container_path: "/work".to_owned(),
        read_only: false,
        non_recursive_read_only: false,
        atomic_writer: false,
        kubelet_managed: true,
        create_missing_sub_path: true,
        is_host_path: false,
        propagation: Default::default(),
    };
    let pinned_dir = rw_missing.pin_source().expect("pin created dir");
    assert!(pinned_dir.sub_path.is_empty());
    assert!(!pinned_dir.create_missing_sub_path);
    assert_eq!(pinned_dir.host_path, data_dir.join("made/nested"));
    let dir_md = std::fs::metadata(data_dir.join("made/nested")).expect("stat dir");
    assert_eq!(pinned_dir.pinned_id(), Some((dir_md.dev(), dir_md.ino())));
    pinned_dir
        .verify_host_path()
        .expect("pinned dir verify_host_path");

    // 3. Read-only missing subPath: refused and creates nothing.
    let ro_missing = Mount {
        sub_path: "never/created".to_owned(),
        read_only: true,
        create_missing_sub_path: true,
        ..rw_missing.clone()
    };
    let e = ro_missing.pin_source().expect_err("ro missing refused");
    assert_eq!(e.kind(), ErrorKind::Config, "{e}");
    assert!(!data_dir.join("never").exists());

    // 4. Symlink / escape subPath on non-atomic-writer: refused.
    for bad in ["../escape", "in-tree-link"] {
        let m = Mount {
            sub_path: bad.to_owned(),
            ..file_mount.clone()
        };
        let e = m.pin_source().expect_err(bad);
        assert_eq!(e.kind(), ErrorKind::Config, "{bad}: {e}");
    }

    // 5. Empty subPath: host_path preserved, flags cleared, pinned to volume root.
    let whole = Mount {
        sub_path: String::new(),
        atomic_writer: true,
        create_missing_sub_path: true,
        ..file_mount.clone()
    };
    let pinned_whole = whole.pin_source().expect("pin whole root");
    assert!(pinned_whole.sub_path.is_empty());
    assert!(!pinned_whole.atomic_writer);
    assert!(!pinned_whole.create_missing_sub_path);
    assert_eq!(pinned_whole.host_path, data_dir);
    let root_md = std::fs::metadata(&data_dir).expect("stat root");
    assert_eq!(
        pinned_whole.pinned_id(),
        Some((root_md.dev(), root_md.ino()))
    );

    // 6. Atomic-writer subPath (ConfigMap/Secret `..data` symlink layout):
    //    recovers the concrete symlink-free target beneath host_path.
    let cfg_dir = vols.paths.get("cfg").cloned().expect("cfg path");
    let cfg_handle = vols.handles.get("cfg").cloned();
    let gen_dir = cfg_dir.join("..2026_12_15_00_00_00.1");
    std::fs::create_dir(&gen_dir).expect("gen dir");
    let concrete = gen_dir.join("app.conf");
    std::fs::write(&concrete, b"k=v\n").expect("write conf");
    std::os::unix::fs::symlink("..2026_12_15_00_00_00.1", cfg_dir.join("..data"))
        .expect("..data symlink");
    std::os::unix::fs::symlink("..data/app.conf", cfg_dir.join("app.conf")).expect("key symlink");
    let aw = Mount {
        host_path: cfg_dir,
        root: cfg_handle,
        sub_path: "app.conf".to_owned(),
        container_path: "/etc/app.conf".to_owned(),
        read_only: true,
        non_recursive_read_only: false,
        atomic_writer: true,
        kubelet_managed: true,
        create_missing_sub_path: false,
        is_host_path: false,
        propagation: Default::default(),
    };
    let pinned_aw = aw.pin_source().expect("pin atomic_writer");
    assert!(pinned_aw.sub_path.is_empty());
    assert!(!pinned_aw.atomic_writer);
    assert!(!pinned_aw.create_missing_sub_path);
    assert_eq!(pinned_aw.host_path, concrete);
    let conf_md = std::fs::metadata(&concrete).expect("stat conf");
    assert_eq!(pinned_aw.pinned_id(), Some((conf_md.dev(), conf_md.ino())));
    pinned_aw
        .verify_host_path()
        .expect("concrete atomic_writer path is symlink-free");

    drop((
        pinned_file,
        pinned_dir,
        pinned_whole,
        pinned_aw,
        file_mount,
        rw_missing,
        ro_missing,
        whole,
        aw,
        vols,
    ));
    mgr.teardown("pod-pin-1").expect("teardown");
    std::fs::remove_dir_all(&root).ok();
}

/// A recording [`CsiVolumeHost`] publishing every volume as a directory
/// under `root/<uid>/<name>`.
struct RecordingCsi {
    root: PathBuf,
    calls: std::sync::Mutex<Vec<String>>,
}

impl rk_kubelet::volumes::CsiVolumeHost for RecordingCsi {
    fn publish(
        &self,
        pod_uid: &str,
        volumes: &[(&str, &rk_kubelet::volumes::CsiVolume)],
    ) -> rk_kubelet::Result<BTreeMap<String, PathBuf>> {
        let mut out = BTreeMap::new();
        for (name, v) in volumes {
            let p = self.root.join(pod_uid).join(name);
            std::fs::create_dir_all(&p).expect("publish dir");
            self.calls.lock().expect("calls").push(format!(
                "publish {pod_uid} {name} {}^{} ro={}",
                v.driver, v.volume_handle, v.read_only
            ));
            out.insert((*name).to_owned(), p);
        }
        Ok(out)
    }

    fn unpublish(&self, pod_uid: &str) -> rk_kubelet::Result<()> {
        self.calls
            .lock()
            .expect("calls")
            .push(format!("unpublish {pod_uid}"));
        drop(std::fs::remove_dir_all(self.root.join(pod_uid)));
        Ok(())
    }
}

#[test]
fn pvc_bound_csi_volumes_are_planned_and_published_through_the_csi_host() {
    use rk_kubelet::ErrorKind;
    use rk_kubelet::volumes::{ClaimSource, VolumeKind, VolumeSources, claim_source};

    let mut p = pod("csi-pod", vec![container("c")]);
    p.metadata.uid = "uid-csi".to_owned();
    let claim = |name: &str, ro: bool| v1::VolumeSource {
        persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
            claim_name: name.to_owned(),
            read_only: ro,
        })),
        ..v1::VolumeSource::default()
    };
    p.spec.volumes = vec![
        vol("data", claim("data-pvc", true)),
        vol(
            "cache",
            v1::VolumeSource {
                empty_dir: Some(Box::default()),
                ..v1::VolumeSource::default()
            },
        ),
    ];
    mount_all(&mut p);
    let mut pv = v1::PersistentVolume::default();
    pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: "local.csi.rustkube.io".to_owned(),
        volume_handle: "pvc-1".to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    let mut sources = VolumeSources::default();
    sources
        .claims
        .insert("data-pvc".to_owned(), claim_source("pvc-1", &pv));
    let facts = PodRuntimeFacts::default();
    let plans = plan_volumes(&p, &sources, &facts).expect("plans");
    let csi = match &plans[0].kind {
        VolumeKind::Csi(c) => Some(c.as_ref().clone()),
        _ => None,
    }
    .expect("a CSI plan");
    assert_eq!(
        (
            csi.driver.as_str(),
            csi.volume_handle.as_str(),
            csi.read_only
        ),
        ("local.csi.rustkube.io", "pvc-1", true),
        "the claim's readOnly is honoured"
    );
    // Unbound / non-CSI claims are reported, never silently skipped.
    sources.claims.insert(
        "data-pvc".to_owned(),
        ClaimSource::Pending("not bound yet".to_owned()),
    );
    let e = plan_volumes(&p, &sources, &facts).expect_err("pending");
    assert_eq!(e.kind(), ErrorKind::Volume);
    pv.spec.persistent_volume_source.csi = None;
    sources
        .claims
        .insert("data-pvc".to_owned(), claim_source("pvc-1", &pv));
    let e = plan_volumes(&p, &sources, &facts).expect_err("not csi");
    assert_eq!(e.kind(), ErrorKind::Unsupported);

    // Without a CSI host the volume fails setup explicitly.
    let root = scratch("csi");
    let bare = HostVolumeManager::new(&root.join("kubelet"), false);
    assert!(!bare.has_csi());
    assert_eq!(
        bare.setup("uid-csi", &plans).map_err(|e| e.kind()).err(),
        Some(ErrorKind::Unsupported)
    );
    // With one: local kinds are materialised, CSI ones published and
    // pinned; teardown unpublishes before the pod directory goes.
    let host = Arc::new(RecordingCsi {
        root: root.join("csi"),
        calls: std::sync::Mutex::new(Vec::new()),
    });
    let mgr = HostVolumeManager::new(&root.join("kubelet"), false).with_csi(host.clone());
    let vols = mgr.setup("uid-csi", &plans).expect("setup");
    assert_eq!(vols.paths["data"], root.join("csi/uid-csi/data"));
    assert!(vols.handles.contains_key("data") && vols.handles.contains_key("cache"));
    mgr.teardown("uid-csi").expect("teardown");
    assert_eq!(
        *host.calls.lock().expect("calls"),
        [
            "publish uid-csi data local.csi.rustkube.io^pvc-1 ro=true",
            "unpublish uid-csi"
        ]
    );
    assert!(!root.join("kubelet/pods/uid-csi").exists());
    std::fs::remove_dir_all(&root).ok();
}

/// `mountPropagation` maps `None` / `HostToContainer` / `Bidirectional`
/// onto `rprivate` / `rslave` / `rshared`; unknown spellings fail closed
/// instead of silently running with private propagation, `Bidirectional`
/// (container mounts propagate into the host) is refused for a
/// non-privileged container, and any propagating mode is refused on a
/// read-only mount or in a `hostUsers: false` pod (submounts propagated in
/// later would be neither read-only nor idmapped) — independently of API
/// admission (defense-in-depth).
#[test]
fn mount_propagation_is_mapped_and_bidirectional_is_privileged_only() {
    use rk_kubelet::ErrorKind;
    use rk_kubelet::volumes::validate_mount_propagation;
    use rk_mount::{MountPropagation as M, Propagation as P};
    let vm = |p: Option<&str>| v1::VolumeMount {
        name: "data".to_owned(),
        mount_path: "/data".to_owned(),
        mount_propagation: p.map(str::to_owned),
        ..v1::VolumeMount::default()
    };
    // (privileged, read_only, user_namespaced): every combination may use
    // `None`.
    let all = [false, true];
    for (v, want, kernel) in [
        (None, M::None, P::RPrivate),
        (Some(""), M::None, P::RPrivate),
        (Some("None"), M::None, P::RPrivate),
    ] {
        for priv_ in all {
            for ro in all {
                for userns in all {
                    let got = validate_mount_propagation(&vm(v), priv_, ro, userns)
                        .unwrap_or_else(|e| panic!("{v:?} {priv_} {ro} {userns}: {e}"));
                    assert_eq!(got, want);
                    assert_eq!(got.propagation(), kernel);
                }
            }
        }
    }
    // `HostToContainer`: allowed for both privileged and non-privileged
    // containers and on read-only mounts (upstream `kubelet_pods.go:468`),
    // disallowed only in pods with `hostUsers: false`.
    let h2c = vm(Some("HostToContainer"));
    for (priv_, ro) in [(false, false), (false, true), (true, false), (true, true)] {
        let got = validate_mount_propagation(&h2c, priv_, ro, false)
            .unwrap_or_else(|e| panic!("h2c {priv_} {ro}: {e}"));
        assert_eq!(got, M::HostToContainer);
        assert_eq!(got.propagation(), P::RSlave);
    }
    for (priv_, ro) in [(false, false), (false, true), (true, false), (true, true)] {
        let e = validate_mount_propagation(&h2c, priv_, ro, true).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config);
        assert!(
            e.to_string().contains("hostUsers: false"),
            "h2c userns {priv_} {ro}: {e}"
        );
    }
    let bidi = vm(Some("Bidirectional"));
    let got = validate_mount_propagation(&bidi, true, false, false).expect("privileged rw");
    assert_eq!(got, M::Bidirectional);
    assert_eq!(got.propagation(), P::RShared);
    for (priv_, ro, userns, why) in [
        (false, false, false, "privileged"),
        (false, true, true, "privileged"),
        (true, true, false, "read-only"),
        (true, false, true, "hostUsers: false"),
        (true, true, true, "read-only"),
    ] {
        let e = validate_mount_propagation(&bidi, priv_, ro, userns).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config);
        assert!(e.to_string().contains(why), "{priv_} {ro} {userns}: {e}");
    }
    for bad in [
        "none",
        "bidirectional",
        "rshared",
        "rslave",
        "Private",
        "HostToContainer ",
    ] {
        for priv_ in all {
            let e = validate_mount_propagation(&vm(Some(bad)), priv_, false, false).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Config);
            assert!(e.to_string().contains("not supported"), "{bad}: {e}");
        }
    }
}

/// `container_mounts` derives the `Bidirectional` gate from the container's
/// own `securityContext.privileged`, the **effective** read-only mode (a
/// kubelet-forced read-only volume counts) and the pod's `hostUsers`, and
/// carries the validated propagation on every runtime [`Mount`].
#[test]
fn container_mounts_gate_bidirectional_on_privileged_writable_host_users() {
    use rk_kubelet::ErrorKind;
    use rk_kubelet::volumes::{VolumeKind, VolumePlan, container_mounts};

    let root = scratch("propagation");
    let plans = vec![
        VolumePlan {
            name: "plugins".to_owned(),
            kind: VolumeKind::EmptyDir {
                memory: false,
                size_limit: None,
                mode: None,
                fs_group: None,
            },
        },
        VolumePlan {
            name: "host".to_owned(),
            kind: VolumeKind::EmptyDir {
                memory: false,
                size_limit: None,
                mode: None,
                fs_group: None,
            },
        },
    ];
    let mgr = HostVolumeManager::new(&root, false);
    let vols = mgr.setup("pod-propagation-1", &plans).expect("setup");
    let mk = |privileged: Option<bool>, ro: bool| v1::Container {
        name: "csi".to_owned(),
        security_context: privileged.map(|p| {
            Box::new(v1::SecurityContext {
                privileged: Some(p),
                ..v1::SecurityContext::default()
            })
        }),
        volume_mounts: vec![
            v1::VolumeMount {
                name: "plugins".to_owned(),
                mount_path: "/plugins".to_owned(),
                mount_propagation: Some("Bidirectional".to_owned()),
                read_only: ro,
                ..v1::VolumeMount::default()
            },
            v1::VolumeMount {
                name: "host".to_owned(),
                mount_path: "/host".to_owned(),
                mount_propagation: Some("HostToContainer".to_owned()),
                ..v1::VolumeMount::default()
            },
        ],
        ..v1::Container::default()
    };
    let none = std::collections::BTreeSet::new();
    let ok = container_mounts(
        &mk(Some(true), false),
        &vols,
        &none,
        false,
        true,
        &str::to_owned,
    )
    .expect("privileged Bidirectional");
    let by = |p: &str| {
        ok.iter()
            .find(|m| m.container_path == p)
            .map(|m| m.propagation)
    };
    assert_eq!(
        by("/plugins"),
        Some(rk_mount::MountPropagation::Bidirectional)
    );
    assert_eq!(
        by("/host"),
        Some(rk_mount::MountPropagation::HostToContainer)
    );
    // Upstream parity: `HostToContainer` is permitted for non-privileged and
    // read-only containers (still disallowed in `hostUsers: false` pods).
    let h2c_only = |c: v1::Container| v1::Container {
        volume_mounts: c
            .volume_mounts
            .into_iter()
            .filter(|vm| vm.name == "host")
            .collect(),
        ..c
    };
    let none_ro = std::collections::BTreeSet::new();
    let forced: std::collections::BTreeSet<String> = std::iter::once("host".to_owned()).collect();
    for (priv_, ro) in [
        (None, &none_ro),
        (None, &forced),
        (Some(true), &none_ro),
        (Some(true), &forced),
    ] {
        let h2c = container_mounts(
            &h2c_only(mk(priv_, false)),
            &vols,
            ro,
            false,
            true,
            &str::to_owned,
        )
        .expect("HostToContainer allowed outside hostUsers:false");
        assert_eq!(
            h2c.iter().map(|m| m.propagation).collect::<Vec<_>>(),
            [rk_mount::MountPropagation::HostToContainer]
        );
    }
    let e = container_mounts(
        &h2c_only(mk(Some(true), false)),
        &vols,
        &none_ro,
        true,
        true,
        &str::to_owned,
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
    assert!(
        e.to_string().contains("hostUsers: false"),
        "h2c userns: {e}"
    );
    for (c, forced, userns, why) in [
        (mk(None, false), false, false, "privileged"),
        (mk(Some(false), false), false, false, "privileged"),
        (mk(Some(true), true), false, false, "read-only"),
        (mk(Some(true), false), true, false, "read-only"),
        (mk(Some(true), false), false, true, "hostUsers: false"),
    ] {
        let ro: std::collections::BTreeSet<String> = if forced {
            std::iter::once("plugins".to_owned()).collect()
        } else {
            std::collections::BTreeSet::new()
        };
        let e = container_mounts(&c, &vols, &ro, userns, true, &str::to_owned).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config);
        assert!(e.to_string().contains(why), "{why}: {e}");
    }
    mgr.teardown("pod-propagation-1").expect("teardown");
    std::fs::remove_dir_all(&root).ok();
}

/// R1 P2: kubelet pod files are written descriptor-relative with an
/// `O_CREAT|O_EXCL|O_NOFOLLOW` temp + `renameat`; planted symlinks (temp or
/// target) are never followed, and unchanged content keeps the inode.
#[test]
fn pod_file_write_never_follows_planted_symlinks_and_keeps_unchanged_inode() {
    use std::os::unix::fs::{MetadataExt, symlink};
    let root = scratch("podfile");
    let mgr = HostVolumeManager::new(&root, false);
    let outside = root.join("outside");
    std::fs::write(&outside, b"host secret\n").unwrap();
    let pod_dir = root.join("pods/uid-1");
    std::fs::create_dir_all(&pod_dir).unwrap();
    // A planted temp symlink is unlinked, not written through.
    symlink(&outside, pod_dir.join(".etc-resolv.conf.tmp")).unwrap();
    let (path, _h) = mgr
        .write_pod_file("uid-1", "etc-resolv.conf", b"nameserver 10.96.0.10\n")
        .unwrap()
        .unwrap();
    assert_eq!(read(&outside), "host secret\n");
    assert_eq!(read(&path), "nameserver 10.96.0.10\n");
    assert_eq!(mode(&path) & 0o777, 0o644);
    let ino = std::fs::metadata(&path).unwrap().ino();
    // Unchanged content: same inode (a pinned bind source stays valid).
    mgr.write_pod_file("uid-1", "etc-resolv.conf", b"nameserver 10.96.0.10\n")
        .unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().ino(), ino);
    // Changed content: atomically replaced.
    mgr.write_pod_file("uid-1", "etc-resolv.conf", b"nameserver 10.96.0.11\n")
        .unwrap();
    assert_eq!(read(&path), "nameserver 10.96.0.11\n");
    // A target replaced by a symlink is replaced by rename, not followed.
    std::fs::remove_file(&path).unwrap();
    symlink(&outside, &path).unwrap();
    mgr.write_pod_file("uid-1", "etc-resolv.conf", b"nameserver 10.96.0.12\n")
        .unwrap();
    assert_eq!(read(&outside), "host secret\n");
    assert!(
        !std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    // A symlinked pod dir is never entered.
    let elsewhere = root.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    symlink(&elsewhere, root.join("pods/uid-2")).unwrap();
    assert!(
        mgr.write_pod_file("uid-2", "etc-resolv.conf", b"x\n")
            .is_err()
    );
    assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());
    std::fs::remove_dir_all(&root).unwrap();
}

/// Astra R1 P1-6: existing bound Rancher `local-path` (`hostPath` and `local`)
/// PVs are translated by `claim_source` into `local.csi.rustkube.io` CSI
/// volumes carrying the in-place adoption context (zero copy), while generic
/// non-local-path hostPath PVs and dirty paths remain unsupported.
#[test]
fn claim_source_adopts_rancher_local_path_hostpath_and_local_pvs() {
    use rk_kubelet::volumes::{ClaimSource, claim_source};

    let make_pv = |provisioned_by: Option<&str>,
                   class: &str,
                   host_path: Option<&str>,
                   local: Option<&str>| {
        let mut pv = v1::PersistentVolume::default();
        pv.metadata.name = "pvc-legacy-1".to_owned();
        if let Some(p) = provisioned_by {
            pv.metadata.annotations = Some(BTreeMap::from([(
                "pv.kubernetes.io/provisioned-by".to_owned(),
                p.to_owned(),
            )]));
        }
        pv.spec.storage_class_name = class.to_owned();
        pv.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
        pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        if let Some(hp) = host_path {
            pv.spec.persistent_volume_source.host_path = Some(Box::new(v1::HostPathVolumeSource {
                path: hp.to_owned(),
                type_: Some("DirectoryOrCreate".to_owned()),
            }));
        }
        if let Some(lp) = local {
            pv.spec.persistent_volume_source.local = Some(Box::new(v1::LocalVolumeSource {
                path: lp.to_owned(),
                fs_type: None,
            }));
        }
        pv
    };

    // Rancher local-path hostPath PV.
    let hp = make_pv(
        Some("rancher.io/local-path"),
        "local-path",
        Some("/opt/local-path-provisioner/pvc-legacy-1_default_data"),
        None,
    );
    let adopted_hp = match claim_source("pvc-legacy-1", &hp) {
        ClaimSource::Csi(v) => Some(v),
        _ => None,
    }
    .expect("Csi adoption for hostPath local-path PV");
    assert_eq!(adopted_hp.driver, "local.csi.rustkube.io");
    assert_eq!(adopted_hp.volume_handle, "pvc-legacy-1");
    assert_eq!(
        adopted_hp
            .volume_attributes
            .get("local.csi.rustkube.io/path")
            .map(String::as_str),
        Some("/opt/local-path-provisioner/pvc-legacy-1_default_data")
    );
    assert_eq!(
        adopted_hp
            .volume_attributes
            .get("local.csi.rustkube.io/origin")
            .map(String::as_str),
        Some("local-path")
    );
    assert!(
        !adopted_hp
            .volume_attributes
            .contains_key("local.csi.rustkube.io/ownership-handoff"),
        "ownership handoff must never be synthesized without the explicit PV annotation"
    );

    // Explicit ownership-handoff annotation propagates into volume_attributes.
    let mut handed_hp = hp;
    handed_hp
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(
            "local.csi.rustkube.io/ownership-handoff".to_owned(),
            "true".to_owned(),
        );
    let adopted_handed = match claim_source("pvc-legacy-1", &handed_hp) {
        ClaimSource::Csi(v) => Some(v),
        _ => None,
    }
    .expect("Csi adoption for handed-off hostPath local-path PV");
    assert_eq!(
        adopted_handed
            .volume_attributes
            .get("local.csi.rustkube.io/ownership-handoff")
            .map(String::as_str),
        Some("true")
    );

    // Astra R1 Blocker 1: for a native `local.csi.rustkube.io` CSI PV, a stale
    // `local.csi.rustkube.io/ownership-handoff` key persisted in
    // `spec.csi.volumeAttributes` MUST be stripped when the PV's CURRENT
    // annotation is absent or false, and forwarded ONLY when the current
    // annotation is `"true"`.
    let mut csi_pv = v1::PersistentVolume::default();
    csi_pv.metadata.name = "pvc-csi-stale".to_owned();
    csi_pv.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
    csi_pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: "local.csi.rustkube.io".to_owned(),
        volume_handle: "pvc-csi-stale".to_owned(),
        volume_attributes: Some(BTreeMap::from([
            (
                "local.csi.rustkube.io/origin".to_owned(),
                "local-path".to_owned(),
            ),
            (
                "local.csi.rustkube.io/path".to_owned(),
                "/tmp/local-path/pvc-csi-stale_default_data".to_owned(),
            ),
            (
                "local.csi.rustkube.io/ownership-handoff".to_owned(),
                "true".to_owned(),
            ),
        ])),
        ..Default::default()
    }));
    let stripped = match claim_source("pvc-csi-stale", &csi_pv) {
        ClaimSource::Csi(v) => v,
        other => panic!("expected Csi claim source, got {other:?}"),
    };
    assert!(
        !stripped
            .volume_attributes
            .contains_key("local.csi.rustkube.io/ownership-handoff"),
        "stored spec.csi.volumeAttributes consent must be stripped when annotation is absent"
    );
    csi_pv.metadata.annotations = Some(BTreeMap::from([(
        "local.csi.rustkube.io/ownership-handoff".to_owned(),
        "false".to_owned(),
    )]));
    let stripped_false = match claim_source("pvc-csi-stale", &csi_pv) {
        ClaimSource::Csi(v) => v,
        other => panic!("expected Csi claim source, got {other:?}"),
    };
    assert!(
        !stripped_false
            .volume_attributes
            .contains_key("local.csi.rustkube.io/ownership-handoff"),
        "stored spec.csi.volumeAttributes consent must be stripped when annotation is false"
    );
    csi_pv.metadata.annotations = Some(BTreeMap::from([(
        "local.csi.rustkube.io/ownership-handoff".to_owned(),
        "true".to_owned(),
    )]));
    let restored = match claim_source("pvc-csi-stale", &csi_pv) {
        ClaimSource::Csi(v) => v,
        other => panic!("expected Csi claim source, got {other:?}"),
    };
    assert_eq!(
        restored
            .volume_attributes
            .get("local.csi.rustkube.io/ownership-handoff")
            .map(String::as_str),
        Some("true"),
        "live annotation restores consent"
    );

    // Rancher local-path `spec.local` PV.
    let local = make_pv(
        None,
        "local-path",
        None,
        Some("/var/lib/rancher/k3s/storage/pvc-legacy-1_default_data"),
    );
    let adopted_local = match claim_source("pvc-legacy-1", &local) {
        ClaimSource::Csi(v) => Some(v),
        _ => None,
    }
    .expect("Csi adoption for local local-path PV");
    assert_eq!(adopted_local.driver, "local.csi.rustkube.io");
    assert_eq!(
        adopted_local
            .volume_attributes
            .get("local.csi.rustkube.io/path")
            .map(String::as_str),
        Some("/var/lib/rancher/k3s/storage/pvc-legacy-1_default_data")
    );

    // A non-local-path hostPath PV is never adopted by the CSI driver: it is
    // an upstream `hostPath` PV, bound as a host path.
    let foreign = make_pv(None, "manual", Some("/tmp/random"), None);
    assert_eq!(
        claim_source("pvc-legacy-1", &foreign),
        ClaimSource::HostPath {
            path: "/tmp/random".to_owned(),
            type_: "DirectoryOrCreate".to_owned(),
        }
    );

    // Dirty traversal path stays Unsupported.
    let traversal = make_pv(
        Some("rancher.io/local-path"),
        "local-path",
        Some("/opt/local-path-provisioner/../etc"),
        None,
    );
    assert!(matches!(
        claim_source("pvc-legacy-1", &traversal),
        ClaimSource::Unsupported(_)
    ));
}

/// B3: the exact volume shape of Sonobuoy's `systemd-logs` DaemonSet pod
/// (`sonobuoy/systemd-logs:v0.4`; `hostNetwork` / `hostPID` / `hostIPC`,
/// a privileged plugin container mounting `hostPath: {path: /}` (no
/// `type`) read-write at `/node`, the `sonobuoy-worker` sidecar on a
/// `results` `emptyDir`) plans, sets up and maps onto pinned mounts: the
/// root mount is a pinned, unmanaged handle on `/` itself (so the runtime
/// adapter stages it instead of handing over the path), the `results`
/// volume a kubelet-managed one.
#[test]
fn sonobuoy_systemd_logs_root_host_path_plans_and_pins_slash() {
    use std::os::unix::fs::MetadataExt as _;

    use rk_kubelet::volumes::{VolumeKind, VolumeSources, container_mounts};

    let mut plugin = container("systemd-logs");
    plugin.security_context = Some(Box::new(v1::SecurityContext {
        privileged: Some(true),
        ..v1::SecurityContext::default()
    }));
    plugin.volume_mounts = vec![v1::VolumeMount {
        name: "root".to_owned(),
        mount_path: "/node".to_owned(),
        read_only: false,
        ..v1::VolumeMount::default()
    }];
    let mut worker = container("sonobuoy-worker");
    worker.volume_mounts = vec![v1::VolumeMount {
        name: "results".to_owned(),
        mount_path: "/tmp/sonobuoy/results".to_owned(),
        ..v1::VolumeMount::default()
    }];
    let mut p = pod(
        "sonobuoy-systemd-logs",
        vec![plugin.clone(), worker.clone()],
    );
    p.spec.host_network = true;
    p.spec.host_pid = true;
    p.spec.host_ipc = true;
    p.spec.dns_policy = "ClusterFirstWithHostNet".to_owned();
    p.spec.volumes = vec![
        vol(
            "root",
            v1::VolumeSource {
                host_path: Some(Box::new(v1::HostPathVolumeSource {
                    path: "/".to_owned(),
                    type_: None,
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "results",
            v1::VolumeSource {
                empty_dir: Some(Box::default()),
                ..v1::VolumeSource::default()
            },
        ),
    ];

    let plans =
        plan_volumes(&p, &VolumeSources::default(), &PodRuntimeFacts::default()).expect("plans");
    let root_plan = plans
        .iter()
        .find(|pl| pl.name == "root")
        .expect("root plan");
    assert_eq!(
        root_plan.kind,
        VolumeKind::HostPath {
            path: "/".to_owned(),
            type_: String::new(),
            read_only: false,
        },
        "hostPath / is planned untyped"
    );

    let root = scratch("systemd-logs");
    let mgr = HostVolumeManager::new(&root.join("kubelet"), false);
    let vols = mgr
        .setup("pod-systemd-logs-1", &plans)
        .expect("setup of hostPath / never fails");
    assert!(!vols.kubelet_managed.contains("root"));
    assert!(vols.kubelet_managed.contains("results"));

    let none = std::collections::BTreeSet::new();
    let node = container_mounts(&plugin, &vols, &none, false, true, &str::to_owned)
        .expect("plugin mounts");
    let [node] = node.as_slice() else {
        panic!("one /node mount: {node:?}");
    };
    assert_eq!(node.host_path, PathBuf::from("/"));
    assert_eq!(node.container_path, "/node");
    assert!(node.sub_path.is_empty() && !node.read_only && !node.kubelet_managed);
    node.verify_host_path()
        .expect("the pinned root still names /");
    let slash = std::fs::metadata("/").expect("stat /");
    assert_eq!(node.pinned_id(), Some((slash.dev(), slash.ino())));
    drop(node.open_source().expect("whole-volume bind source"));

    let results = container_mounts(&worker, &vols, &none, false, true, &str::to_owned)
        .expect("worker mounts");
    let [results] = results.as_slice() else {
        panic!("one results mount: {results:?}");
    };
    assert!(results.kubelet_managed);
    assert!(
        results
            .host_path
            .starts_with(root.join("kubelet").join("pods")),
        "{:?}",
        results.host_path
    );

    mgr.teardown("pod-systemd-logs-1").expect("teardown");
    assert!(
        std::path::Path::new("/").is_dir(),
        "teardown never touches the hostPath root"
    );
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn csi_claim_waits_for_volume_attachment_and_forwards_attachment_metadata() {
    use rk_api_storage::{
        CSIDriver, CSIDriverSpec, VolumeAttachment, VolumeAttachmentSource, VolumeAttachmentSpec,
        VolumeAttachmentStatus,
    };
    use rk_kubelet::volumes::ClaimSource;

    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ctx = RequestContext::new(Identity::node("n1").expect("node identity"));
    let driver = "attacher.csi.example.com";
    let handle = "vol-meta-1";

    let mut pvc = v1::PersistentVolumeClaim::default();
    pvc.metadata.namespace = "default".to_owned();
    pvc.metadata.name = "data".to_owned();
    pvc.spec.volume_name = "pv-1".to_owned();
    let mut pvc = api.create(&pvc).expect("create pvc");
    pvc.status.phase = "Bound".to_owned();
    let pvc = api.force_update_status(&pvc).expect("bind pvc");

    let mut pv = v1::PersistentVolume::default();
    pv.metadata.name = "pv-1".to_owned();
    pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: "default".to_owned(),
        name: "data".to_owned(),
        uid: pvc.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: driver.to_owned(),
        volume_handle: handle.to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    api.create(&pv).expect("create pv");

    let mut p = pod("app", vec![container("c")]);
    p.spec.node_name = "n1".to_owned();
    p.spec.volumes = vec![vol(
        "data",
        v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: "data".to_owned(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    )];
    mount_all(&mut p);

    // Missing CSIDriver defaults attachRequired=true: missing VolumeAttachment => Pending.
    let src = fetch_volume_sources(&api, &ctx, &p, None, std::time::SystemTime::now())
        .await
        .expect("fetch missing va");
    assert!(matches!(
        src.claims.get("data"),
        Some(ClaimSource::Pending(_))
    ));

    // VolumeAttachment present but attached=false => still Pending.
    let va_name = rk_volume_binding::volume_attachment_name(handle, driver, "n1");
    let va = VolumeAttachment {
        metadata: rk_api_meta::ObjectMeta {
            name: va_name,
            ..rk_api_meta::ObjectMeta::default()
        },
        spec: VolumeAttachmentSpec {
            attacher: driver.to_owned(),
            node_name: "n1".to_owned(),
            source: VolumeAttachmentSource {
                persistent_volume_name: Some("pv-1".to_owned()),
                inline_volume_spec: None,
            },
        },
        status: VolumeAttachmentStatus::default(),
        ..VolumeAttachment::default()
    };
    let mut va = api.create(&va).expect("create va");
    let src = fetch_volume_sources(&api, &ctx, &p, None, std::time::SystemTime::now())
        .await
        .expect("fetch unattached va");
    assert!(matches!(
        src.claims.get("data"),
        Some(ClaimSource::Pending(_))
    ));

    // Once external attacher marks attached=true with attachmentMetadata,
    // kubelet resolves the CSI volume with publish_context populated.
    va.status.attached = true;
    va.status.attachment_metadata = Some(BTreeMap::from([
        ("devicePath".to_owned(), "/dev/vdb".to_owned()),
        ("lun".to_owned(), "7".to_owned()),
    ]));
    api.force_update_status(&va).expect("attach va");
    let src = fetch_volume_sources(&api, &ctx, &p, None, std::time::SystemTime::now())
        .await
        .expect("fetch attached va");
    let csi = match src.claims.get("data") {
        Some(ClaimSource::Csi(csi)) => Some(csi),
        _ => None,
    }
    .expect("Csi with publish_context");
    assert_eq!(
        csi.publish_context.get("devicePath").map(String::as_str),
        Some("/dev/vdb")
    );
    assert_eq!(
        csi.publish_context.get("lun").map(String::as_str),
        Some("7")
    );

    // CSIDriver with attachRequired=false bypasses VolumeAttachment lookup.
    let no_attach_driver = "local.csi.example.com";
    api.create(&CSIDriver {
        metadata: rk_api_meta::ObjectMeta {
            name: no_attach_driver.to_owned(),
            ..rk_api_meta::ObjectMeta::default()
        },
        spec: CSIDriverSpec {
            attach_required: Some(false),
            ..CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    })
    .expect("create csidriver");
    let mut pv2 = v1::PersistentVolume::default();
    pv2.metadata.name = "pv-2".to_owned();
    pv2.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    let mut pvc2 = v1::PersistentVolumeClaim::default();
    pvc2.metadata.namespace = "default".to_owned();
    pvc2.metadata.name = "local-data".to_owned();
    pvc2.spec.volume_name = "pv-2".to_owned();
    let mut pvc2 = api.create(&pvc2).expect("create pvc2");
    pvc2.status.phase = "Bound".to_owned();
    let pvc2 = api.force_update_status(&pvc2).expect("bind pvc2");
    pv2.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: "default".to_owned(),
        name: "local-data".to_owned(),
        uid: pvc2.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv2.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: no_attach_driver.to_owned(),
        volume_handle: "local-h".to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    api.create(&pv2).expect("create pv2");
    let mut p2 = pod("local-app", vec![container("c")]);
    p2.spec.node_name = "n1".to_owned();
    p2.spec.volumes = vec![vol(
        "local",
        v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: "local-data".to_owned(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    )];
    mount_all(&mut p2);
    let src2 = fetch_volume_sources(&api, &ctx, &p2, None, std::time::SystemTime::now())
        .await
        .expect("fetch no-attach csi");
    assert!(matches!(
        src2.claims.get("local-data"),
        Some(ClaimSource::Csi(c)) if c.publish_context.is_empty()
    ));
}

/// `MutableCSINodeAllocatableCount`: a `VolumeAttachment` rejected with
/// `RESOURCE_EXHAUSTED` (`attachError.errorCode == 8`) on a driver whose
/// `CSIDriver` sets `nodeAllocatableUpdatePeriodSeconds` resolves to
/// [`ClaimSource::AttachLimitExceeded`]; without the period or for another
/// error code the claim stays pending/retrying.
#[tokio::test]
async fn csi_claim_attach_limit_exceeded_requires_period_and_resource_exhausted_code() {
    use rk_api_storage::{
        CSIDriver, CSIDriverSpec, VolumeAttachment, VolumeAttachmentSource, VolumeAttachmentSpec,
        VolumeAttachmentStatus, VolumeError,
    };
    use rk_kubelet::volumes::ClaimSource;

    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ctx = RequestContext::new(Identity::node("n1").expect("node identity"));
    let driver = "limits.csi.example.com";
    let handle = "vol-limits-1";

    let mut pvc = v1::PersistentVolumeClaim::default();
    pvc.metadata.namespace = "default".to_owned();
    pvc.metadata.name = "data".to_owned();
    pvc.spec.volume_name = "pv-limits".to_owned();
    let mut pvc = api.create(&pvc).expect("create pvc");
    pvc.status.phase = "Bound".to_owned();
    let pvc = api.force_update_status(&pvc).expect("bind pvc");
    let mut pv = v1::PersistentVolume::default();
    pv.metadata.name = "pv-limits".to_owned();
    pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: "default".to_owned(),
        name: "data".to_owned(),
        uid: pvc.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: driver.to_owned(),
        volume_handle: handle.to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    api.create(&pv).expect("create pv");
    let mut p = pod("app", vec![container("c")]);
    p.spec.node_name = "n1".to_owned();
    p.spec.volumes = vec![vol(
        "data",
        v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: "data".to_owned(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    )];
    mount_all(&mut p);
    let va_name = rk_volume_binding::volume_attachment_name(handle, driver, "n1");
    let va = VolumeAttachment {
        metadata: rk_api_meta::ObjectMeta {
            name: va_name.clone(),
            ..rk_api_meta::ObjectMeta::default()
        },
        spec: VolumeAttachmentSpec {
            attacher: driver.to_owned(),
            node_name: "n1".to_owned(),
            source: VolumeAttachmentSource {
                persistent_volume_name: Some("pv-limits".to_owned()),
                inline_volume_spec: None,
            },
        },
        status: VolumeAttachmentStatus {
            attached: false,
            attach_error: Some(Box::new(VolumeError {
                message: "max volumes reached".to_owned(),
                error_code: Some(8),
                ..VolumeError::default()
            })),
            ..VolumeAttachmentStatus::default()
        },
        ..VolumeAttachment::default()
    };
    let mut va = api.create(&va).expect("create va");

    // No CSIDriver period: stays pending (retried).
    let src = fetch_volume_sources(&api, &ctx, &p, None, std::time::SystemTime::now())
        .await
        .expect("fetch without driver");
    assert!(matches!(
        src.claims.get("data"),
        Some(ClaimSource::Pending(_))
    ));

    // Period configured: RESOURCE_EXHAUSTED rejects with AttachLimitExceeded.
    let mut drv = CSIDriver {
        metadata: rk_api_meta::ObjectMeta {
            name: driver.to_owned(),
            ..rk_api_meta::ObjectMeta::default()
        },
        spec: CSIDriverSpec {
            attach_required: Some(true),
            node_allocatable_update_period_seconds: Some(10),
            ..CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    };
    drv = api.create(&drv).expect("create csidriver");
    let src = fetch_volume_sources(&api, &ctx, &p, None, std::time::SystemTime::now())
        .await
        .expect("fetch period");
    match src.claims.get("data") {
        Some(ClaimSource::AttachLimitExceeded(msg)) => {
            assert!(
                msg.contains("Node has reached its volume attachment limit"),
                "{msg}"
            );
            assert!(msg.contains(&va_name), "{msg}");
        }
        other => panic!("expected AttachLimitExceeded, got {other:?}"),
    }

    // Another error code stays pending.
    va.status.attach_error = Some(Box::new(VolumeError {
        message: "transient".to_owned(),
        error_code: Some(16),
        ..VolumeError::default()
    }));
    let mut va = api.force_update_status(&va).expect("update va code");
    let src = fetch_volume_sources(&api, &ctx, &p, None, std::time::SystemTime::now())
        .await
        .expect("fetch other code");
    assert!(matches!(
        src.claims.get("data"),
        Some(ClaimSource::Pending(_))
    ));

    // Clearing the period stops the rejection as well.
    va.status.attach_error = Some(Box::new(VolumeError {
        message: "max volumes reached".to_owned(),
        error_code: Some(8),
        ..VolumeError::default()
    }));
    api.force_update_status(&va).expect("restore code 8");
    drv.spec.node_allocatable_update_period_seconds = None;
    api.force_update(&drv).expect("clear period");
    let src = fetch_volume_sources(&api, &ctx, &p, None, std::time::SystemTime::now())
        .await
        .expect("fetch cleared period");
    assert!(matches!(
        src.claims.get("data"),
        Some(ClaimSource::Pending(_))
    ));
}

/// `MutableCSINodeAllocatableCount`: a pod whose CSI volume attachment hit
/// the node limit (`attachError.errorCode == 8`) transitions to `Failed`
/// with reason `VolumeAttachmentLimitExceeded` when the driver opts into
/// periodic allocatable refresh.
#[tokio::test]
async fn csi_attach_limit_exceeded_rejects_pod_as_failed() {
    use rk_api_storage::{
        CSIDriver, CSIDriverSpec, VolumeAttachment, VolumeAttachmentSource, VolumeAttachmentSpec,
        VolumeAttachmentStatus, VolumeError,
    };

    let h = Harness::start().await;
    let driver = "limit-pod.csi.example.com";
    h.api
        .create(&CSIDriver {
            metadata: rk_api_meta::ObjectMeta {
                name: driver.to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: CSIDriverSpec {
                attach_required: Some(true),
                node_allocatable_update_period_seconds: Some(10),
                ..CSIDriverSpec::default()
            },
            ..CSIDriver::default()
        })
        .expect("create csidriver");
    let handle = "limit-handle-1";
    bound_csi_claim(&h, "limited", None, driver, handle);
    let va_name = rk_volume_binding::volume_attachment_name(handle, driver, crate::harness::NODE);
    h.api
        .create(&VolumeAttachment {
            metadata: rk_api_meta::ObjectMeta {
                name: va_name,
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: VolumeAttachmentSpec {
                attacher: driver.to_owned(),
                node_name: crate::harness::NODE.to_owned(),
                source: VolumeAttachmentSource {
                    persistent_volume_name: Some("pv-limited".to_owned()),
                    inline_volume_spec: None,
                },
            },
            status: VolumeAttachmentStatus {
                attached: false,
                attach_error: Some(Box::new(VolumeError {
                    message: "max volumes reached".to_owned(),
                    error_code: Some(8),
                    ..VolumeError::default()
                })),
                ..VolumeAttachmentStatus::default()
            },
            ..VolumeAttachment::default()
        })
        .expect("create va");
    h.create_pod(&claim_pod("limited-pod", "limited", false));
    wait_until("pod rejected as Failed", Duration::from_secs(60), || {
        h.pod("limited-pod").is_some_and(|p| {
            p.status.phase == "Failed" && p.status.reason == "VolumeAttachmentLimitExceeded"
        })
    })
    .await;
    assert!(
        h.vols
            .plans(&h.pod("limited-pod").unwrap().metadata.uid)
            .is_none()
    );
    h.kubelet.shutdown().await;
}

#[test]
fn plan_projected_cluster_trust_bundle_and_pod_certificate_semantics() {
    use rk_api_core::core_v1 as v1;
    use rk_api_meta::LabelSelector;
    use rk_kubelet::downward::PodRuntimeFacts;
    use rk_kubelet::volumes::{
        ClusterTrustBundleEntry, PodCertState, VolumeKind, VolumeSources, plan_volumes,
    };

    let cert_a = "-----BEGIN CERTIFICATE-----\nQUFBQQ==\n-----END CERTIFICATE-----\n";
    let cert_b = "-----BEGIN CERTIFICATE-----\nQkJCQg==\n-----END CERTIFICATE-----\n";

    // 1. By signerName + empty {} selector combines all matching CTBs (including >100).
    let mut entries = Vec::new();
    for i in 0..105 {
        entries.push(ClusterTrustBundleEntry {
            name: format!("example.com:s:b-{i}"),
            signer_name: "example.com/s".to_owned(),
            labels: BTreeMap::from([("idx".to_owned(), i.to_string())]),
            trust_bundle: if i % 2 == 0 {
                cert_a.to_owned()
            } else {
                cert_b.to_owned()
            },
        });
    }
    let sources = VolumeSources {
        cluster_trust_bundles_by_name: BTreeMap::from([(
            "named".to_owned(),
            Some(cert_a.to_owned()),
        )]),
        cluster_trust_bundles_list: Some(entries),
        pod_certificates: BTreeMap::from([(
            ("creds".to_owned(), 0),
            PodCertState {
                pcr_name: "pcr-1".to_owned(),
                key_pem: "-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----\n"
                    .to_owned(),
                certificate_chain: Some(cert_a.to_owned()),
                refresh_at: None,
                pending: None,
            },
        )]),
        ..VolumeSources::default()
    };

    let mut pod = v1::Pod::default();
    pod.metadata.name = "p".to_owned();
    pod.metadata.namespace = "default".to_owned();
    pod.spec.volumes = vec![
        v1::Volume {
            name: "ctb-all".to_owned(),
            volume_source: v1::VolumeSource {
                projected: Some(Box::new(v1::ProjectedVolumeSource {
                    sources: Some(vec![
                        v1::VolumeProjection {
                            cluster_trust_bundle: Some(Box::new(
                                v1::ClusterTrustBundleProjection {
                                    signer_name: Some("example.com/s".to_owned()),
                                    label_selector: Some(Box::new(LabelSelector::default())),
                                    path: "all.pem".to_owned(),
                                    ..v1::ClusterTrustBundleProjection::default()
                                },
                            )),
                            ..v1::VolumeProjection::default()
                        },
                        v1::VolumeProjection {
                            cluster_trust_bundle: Some(Box::new(
                                v1::ClusterTrustBundleProjection {
                                    name: Some("named".to_owned()),
                                    path: "single.pem".to_owned(),
                                    ..v1::ClusterTrustBundleProjection::default()
                                },
                            )),
                            ..v1::VolumeProjection::default()
                        },
                        // Nil labelSelector + optional=true matches nothing and writes empty file.
                        v1::VolumeProjection {
                            cluster_trust_bundle: Some(Box::new(
                                v1::ClusterTrustBundleProjection {
                                    signer_name: Some("example.com/s".to_owned()),
                                    label_selector: None,
                                    optional: Some(true),
                                    path: "empty.pem".to_owned(),
                                    ..v1::ClusterTrustBundleProjection::default()
                                },
                            )),
                            ..v1::VolumeProjection::default()
                        },
                    ]),
                    ..v1::ProjectedVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        },
        v1::Volume {
            name: "creds".to_owned(),
            volume_source: v1::VolumeSource {
                projected: Some(Box::new(v1::ProjectedVolumeSource {
                    sources: Some(vec![v1::VolumeProjection {
                        pod_certificate: Some(Box::new(v1::PodCertificateProjection {
                            signer_name: "example.com/s".to_owned(),
                            key_type: "ECDSAP256".to_owned(),
                            credential_bundle_path: "cred.pem".to_owned(),
                            ..v1::PodCertificateProjection::default()
                        })),
                        ..v1::VolumeProjection::default()
                    }]),
                    ..v1::ProjectedVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        },
    ];

    let plans = plan_volumes(&pod, &sources, &PodRuntimeFacts::default()).expect("plan");
    let VolumeKind::Payload { payload, .. } = &plans[0].kind else {
        panic!("expected projected payload");
    };
    let all_pem = std::str::from_utf8(&payload["all.pem"].data).unwrap();
    assert_eq!(all_pem.matches("BEGIN CERTIFICATE").count(), 2);
    assert!(
        std::str::from_utf8(&payload["single.pem"].data)
            .unwrap()
            .contains("QUFBQQ==")
    );
    assert!(payload["empty.pem"].data.is_empty());

    let VolumeKind::Payload { payload: cp, .. } = &plans[1].kind else {
        panic!("expected podCertificate payload");
    };
    let cred = std::str::from_utf8(&cp["cred.pem"].data).unwrap();
    assert!(cred.contains("BEGIN PRIVATE KEY"));
    assert!(cred.contains("BEGIN CERTIFICATE"));

    // 2. Nil labelSelector + optional=false MUST fail so the pod does not start.
    let mut pod_fail = v1::Pod::default();
    pod_fail.spec.volumes = vec![v1::Volume {
        name: "ctb-req".to_owned(),
        volume_source: v1::VolumeSource {
            projected: Some(Box::new(v1::ProjectedVolumeSource {
                sources: Some(vec![v1::VolumeProjection {
                    cluster_trust_bundle: Some(Box::new(v1::ClusterTrustBundleProjection {
                        signer_name: Some("example.com/s".to_owned()),
                        label_selector: None,
                        optional: Some(false),
                        path: "req.pem".to_owned(),
                        ..v1::ClusterTrustBundleProjection::default()
                    })),
                    ..v1::VolumeProjection::default()
                }]),
                ..v1::ProjectedVolumeSource::default()
            })),
            ..v1::VolumeSource::default()
        },
    }];
    assert!(plan_volumes(&pod_fail, &sources, &PodRuntimeFacts::default()).is_err());
}

/// P1: adopted Rancher `local-path` `hostPath` and `local` PVs are
/// non-attachable volume plugins and must NEVER wait for a `VolumeAttachment`,
/// even when the cluster-wide `local.csi.rustkube.io` `CSIDriver` object is
/// absent (deleted while the node plugin stays registered).
#[tokio::test]
async fn adopted_local_path_hostpath_and_local_pvs_never_require_volume_attachment() {
    use rk_kubelet::volumes::ClaimSource;

    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ctx = RequestContext::new(Identity::node("n1").expect("node identity"));

    // Deliberately create NO `CSIDriver` and NO `VolumeAttachment` objects.
    let mut pvc_hp = v1::PersistentVolumeClaim::default();
    pvc_hp.metadata.namespace = "default".to_owned();
    pvc_hp.metadata.name = "claim-hp".to_owned();
    pvc_hp.spec.volume_name = "pv-adopted-hp".to_owned();
    let mut pvc_hp = api.create(&pvc_hp).expect("create pvc_hp");
    pvc_hp.status.phase = "Bound".to_owned();
    let pvc_hp = api.force_update_status(&pvc_hp).expect("bind pvc_hp");

    let mut pv_hp = v1::PersistentVolume::default();
    pv_hp.metadata.name = "pv-adopted-hp".to_owned();
    pv_hp.metadata.annotations = Some(BTreeMap::from([(
        "pv.kubernetes.io/provisioned-by".to_owned(),
        "rancher.io/local-path".to_owned(),
    )]));
    pv_hp.spec.storage_class_name = "local-path".to_owned();
    // Upstream API defaulting sets Retain on static PVs; the D-7b guard requires it.
    pv_hp.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
    pv_hp.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv_hp.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: "default".to_owned(),
        name: "claim-hp".to_owned(),
        uid: pvc_hp.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv_hp.spec.persistent_volume_source.host_path = Some(Box::new(v1::HostPathVolumeSource {
        path: "/tmp/rk-test-adopted-hp".to_owned(),
        type_: Some("DirectoryOrCreate".to_owned()),
    }));
    api.create(&pv_hp).expect("create pv_hp");

    let mut pvc_loc = v1::PersistentVolumeClaim::default();
    pvc_loc.metadata.namespace = "default".to_owned();
    pvc_loc.metadata.name = "claim-loc".to_owned();
    pvc_loc.spec.volume_name = "pv-adopted-loc".to_owned();
    let mut pvc_loc = api.create(&pvc_loc).expect("create pvc_loc");
    pvc_loc.status.phase = "Bound".to_owned();
    let pvc_loc = api.force_update_status(&pvc_loc).expect("bind pvc_loc");

    let mut pv_loc = v1::PersistentVolume::default();
    pv_loc.metadata.name = "pv-adopted-loc".to_owned();
    pv_loc.metadata.annotations = Some(BTreeMap::from([(
        "pv.kubernetes.io/provisioned-by".to_owned(),
        "rancher.io/local-path".to_owned(),
    )]));
    pv_loc.spec.storage_class_name = "local-path".to_owned();
    // Upstream API defaulting sets Retain on static PVs; the D-7b guard requires it.
    pv_loc.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
    pv_loc.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv_loc.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: "default".to_owned(),
        name: "claim-loc".to_owned(),
        uid: pvc_loc.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv_loc.spec.persistent_volume_source.local = Some(Box::new(v1::LocalVolumeSource {
        path: "/tmp/rk-test-adopted-loc".to_owned(),
        fs_type: None,
    }));
    api.create(&pv_loc).expect("create pv_loc");

    let mut p = pod("adopted-app", vec![container("c")]);
    p.spec.node_name = "n1".to_owned();
    p.spec.volumes = vec![
        vol(
            "v-hp",
            v1::VolumeSource {
                persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                    claim_name: "claim-hp".to_owned(),
                    read_only: false,
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "v-loc",
            v1::VolumeSource {
                persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                    claim_name: "claim-loc".to_owned(),
                    read_only: false,
                })),
                ..v1::VolumeSource::default()
            },
        ),
    ];
    mount_all(&mut p);

    let src = fetch_volume_sources(&api, &ctx, &p, None, std::time::SystemTime::now())
        .await
        .expect("fetch adopted local-path volumes");
    assert!(
        matches!(
            src.claims.get("claim-hp"),
            Some(ClaimSource::Csi(c))
                if c.driver == "local.csi.rustkube.io" && c.publish_context.is_empty()
        ),
        "adopted hostPath PV must resolve directly without VolumeAttachment, got: {:?}",
        src.claims.get("claim-hp")
    );
    assert!(
        matches!(
            src.claims.get("claim-loc"),
            Some(ClaimSource::Csi(c))
                if c.driver == "local.csi.rustkube.io" && c.publish_context.is_empty()
        ),
        "adopted local PV must resolve directly without VolumeAttachment, got: {:?}",
        src.claims.get("claim-loc")
    );
}

fn image_vol(name: &str, reference: &str, policy: &str) -> v1::Volume {
    vol(
        name,
        v1::VolumeSource {
            image: Some(Box::new(v1::ImageVolumeSource {
                reference: reference.to_owned(),
                pull_policy: policy.to_owned(),
            })),
            ..v1::VolumeSource::default()
        },
    )
}

fn mount_at(name: &str, path: &str, sub: &str) -> v1::VolumeMount {
    v1::VolumeMount {
        name: name.to_owned(),
        mount_path: path.to_owned(),
        sub_path: sub.to_owned(),
        // Omitted `readOnly` (like the conformance pod): forced anyway.
        read_only: false,
        ..v1::VolumeMount::default()
    }
}

/// Conformance `[sig-node] ImageVolume should succeed with pod and pull
/// policy of Always`: the `image` volume is pulled through the kubelet's
/// image service (`Always` re-pulls even a present image; an omitted policy
/// on a tagged reference defaults to `IfNotPresent` and reuses it), planned
/// as [`VolumeKind::Image`] with the pulled layers, and every bind of it —
/// whole volume or `subPath` — is read-only, never atomic-writer (no
/// symlink-following `subPath`) and never propagating. Deleting the pod
/// tears its volumes down.
#[tokio::test(start_paused = true)]
async fn image_volumes_are_pulled_per_policy_and_bound_read_only() {
    use rk_kubelet::fake::FakeImages;
    use rk_kubelet::volumes::VolumeKind;

    const KITTEN: &str = "registry.local/e2e-test-images/kitten:1.8";
    const CACHED: &str = "registry.local/cached-vol:1.0";
    let h = Harness::start().await;
    h.images.preload(KITTEN);
    h.images.preload(CACHED);
    let mut c = container("test-container");
    c.volume_mounts = vec![
        mount_at("volume", "/volume", ""),
        mount_at("volume", "/sub", "dir"),
        mount_at("cached", "/cached", ""),
    ];
    let mut p = pod("test-pod", vec![c]);
    p.spec.volumes = vec![
        image_vol("volume", KITTEN, "Always"),
        image_vol("cached", CACHED, ""),
    ];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("running", Duration::from_secs(30), || {
        h.pod("test-pod")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let pulls = h.images.pulls();
    assert_eq!(
        pulls.iter().filter(|i| *i == KITTEN).count(),
        1,
        "{pulls:?}"
    );
    assert!(
        !pulls.iter().any(|i| i == CACHED),
        "IfNotPresent reused: {pulls:?}"
    );
    assert!(h.has_event("Pulling", &format!("Pulling image \"{KITTEN}\"")));
    assert!(h.has_event(
        "Pulled",
        &format!("Container image \"{CACHED}\" already present on machine")
    ));

    let plans = h.vols.plans(&uid).expect("planned");
    let want = FakeImages::image_ref(KITTEN);
    let iv = plans
        .iter()
        .find_map(|p| match &p.kind {
            VolumeKind::Image(iv) if p.name == "volume" => Some(iv.as_ref().clone()),
            _ => None,
        })
        .expect("image plan");
    assert_eq!(
        (iv.reference.as_str(), &iv.image_id, &iv.layers),
        (KITTEN, &want.image_id, &want.layers)
    );

    let info = h
        .containers_named(&uid, "test-container")
        .pop()
        .expect("container");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    for path in ["/volume", "/sub", "/cached"] {
        let m = cfg
            .mounts
            .iter()
            .find(|m| m.container_path == path)
            .expect("image mount");
        assert!(m.read_only, "{path} forced read-only");
        assert!(!m.atomic_writer && !m.create_missing_sub_path, "{path}");
        assert_eq!(m.propagation, rk_kubelet::runtime::MountPropagation::None);
    }

    h.api
        .delete::<v1::Pod>("default", "test-pod", Some(1))
        .expect("delete");
    wait_until("deleted", Duration::from_secs(30), || {
        h.pod("test-pod").is_none()
    })
    .await;
    assert!(h.vols.teardowns().contains(&uid));
    h.kubelet.shutdown().await;
}

/// Image-volume pull failures surface like container-image ones: a
/// `FailedMount` event naming the volume and `ErrImagePull` →
/// `ImagePullBackOff` as the waiting state of every container mounting it;
/// the pull is retried after the back-off and the pod then starts.
/// `pullPolicy: Never` with an absent image is `ErrImageNeverPull` (never
/// pulled), and a propagating `mountPropagation` on an image volume is
/// refused (read-only mounts never propagate).
#[tokio::test(start_paused = true)]
async fn image_volume_pull_failures_report_and_recover() {
    const FLAKY: &str = "registry.local/flaky-vol:1.0";
    const ABSENT: &str = "registry.local/absent-vol:1.0";
    let h = Harness::start().await;
    h.images.fail_pulls(FLAKY, 2);
    let mut c = container("app");
    c.volume_mounts = vec![mount_at("volume", "/volume", "")];
    let mut sidecar_free = container("other");
    sidecar_free.volume_mounts = Vec::new();
    let mut p = pod("flaky", vec![c, sidecar_free]);
    p.spec.volumes = vec![image_vol("volume", FLAKY, "Always")];
    h.create_pod(&p);

    let mut c = container("app");
    c.volume_mounts = vec![mount_at("volume", "/volume", "")];
    let mut never = pod("never", vec![c]);
    never.spec.volumes = vec![image_vol("volume", ABSENT, "Never")];
    h.create_pod(&never);

    wait_until("ErrImageNeverPull", Duration::from_secs(10), || {
        h.pod("never")
            .is_some_and(|p| waiting_reason(&p, "app").as_deref() == Some("ErrImageNeverPull"))
    })
    .await;
    assert!(h.has_event("FailedMount", "for volume \"volume\" : ErrImageNeverPull"));
    assert!(!h.images.pulls().iter().any(|i| i == ABSENT));

    wait_until("flaky running", Duration::from_secs(120), || {
        h.pod("flaky").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let mut seen: Vec<String> = Vec::new();
    for r in h
        .api
        .history::<v1::Pod>("default", "flaky")
        .iter()
        .filter_map(|p| waiting_reason(p, "app"))
    {
        if seen.last() != Some(&r) {
            seen.push(r);
        }
    }
    let pos = |r: &str| seen.iter().position(|s| s == r);
    assert!(
        pos("ErrImagePull").is_some_and(|a| pos("ImagePullBackOff").is_some_and(|b| a < b)),
        "ErrImagePull then ImagePullBackOff: {seen:?}"
    );
    assert!(
        h.api
            .history::<v1::Pod>("default", "flaky")
            .iter()
            .all(|p| waiting_reason(p, "other").as_deref() != Some("ErrImagePull")),
        "a container not mounting the volume never reports its pull"
    );
    assert_eq!(h.images.pulls().iter().filter(|i| *i == FLAKY).count(), 3);
    assert!(h.has_event("FailedMount", "for volume \"volume\" : ErrImagePull"));
    assert!(h.has_event("Failed", &format!("Failed to pull image \"{FLAKY}\"")));

    let mut c = container("app");
    c.volume_mounts = vec![v1::VolumeMount {
        mount_propagation: Some("Bidirectional".to_owned()),
        ..mount_at("volume", "/volume", "")
    }];
    h.images.preload(ABSENT);
    let mut prop = pod("prop", vec![c]);
    prop.spec.volumes = vec![image_vol("volume", ABSENT, "IfNotPresent")];
    h.create_pod(&prop);
    wait_until("propagation refused", Duration::from_secs(10), || {
        h.pod("prop").is_some_and(|p| {
            waiting_reason(&p, "app").as_deref() == Some("CreateContainerConfigError")
        })
    })
    .await;
    h.kubelet.shutdown().await;
}

/// `plan_volumes` only plans an `image` volume once its image is resolved
/// (for the very reference in the spec), and `forced_read_only` always
/// lists it.
#[test]
fn image_volumes_plan_only_resolved_images_and_are_forced_read_only() {
    use rk_kubelet::volumes::{ImageVolume, VolumeKind, VolumeSources, forced_read_only};
    let mut p = pod("p", vec![container("app")]);
    p.spec.volumes = vec![image_vol("volume", "registry.local/img:1", "")];
    let facts = PodRuntimeFacts::default();
    let e = plan_volumes(&p, &VolumeSources::default(), &facts).expect_err("unresolved");
    assert!(e.to_string().contains("not pulled yet"), "{e}");
    let resolved = |reference: &str, layers: Vec<PathBuf>| VolumeSources {
        images: BTreeMap::from([(
            "volume".to_owned(),
            ImageVolume {
                reference: reference.to_owned(),
                image_id: "registry.local/img@sha256:00".to_owned(),
                layers,
            },
        )]),
        ..VolumeSources::default()
    };
    let layers = vec![PathBuf::from("/var/lib/oci/layers/a")];
    let plans = plan_volumes(
        &p,
        &resolved("registry.local/img:1", layers.clone()),
        &facts,
    )
    .expect("plan");
    assert!(matches!(
        &plans[0].kind,
        VolumeKind::Image(iv) if iv.layers == layers
    ));
    assert!(
        plan_volumes(&p, &resolved("registry.local/other:1", layers), &facts).is_err(),
        "an image resolved for another reference is never mounted"
    );
    assert!(
        plan_volumes(&p, &resolved("registry.local/img:1", Vec::new()), &facts).is_err(),
        "an image without layers is never mounted"
    );
    assert!(forced_read_only(&p).contains("volume"));

    // Fail closed: a volume the manager reports as an image volume is bound
    // read-only (and strict) even when the caller's forced set misses it.
    let mut vols = rk_kubelet::volumes::PodVolumes::default();
    vols.paths
        .insert("volume".to_owned(), PathBuf::from("/fake/volume"));
    vols.images.insert("volume".to_owned());
    let mut c = container("app");
    c.volume_mounts = vec![
        mount_at("volume", "/v", ""),
        mount_at("volume", "/s", "dir"),
    ];
    let none = std::collections::BTreeSet::new();
    let mounts =
        rk_kubelet::volumes::container_mounts(&c, &vols, &none, false, true, &str::to_owned)
            .expect("mounts");
    assert!(
        mounts
            .iter()
            .all(|m| m.read_only && !m.atomic_writer && !m.create_missing_sub_path)
    );
}

/// D-7b Item 5 (R1 B3): kubelet `claim_source` must refuse to adopt any
/// `rancher.io/local-path` PV (hostPath, local, or migrated `spec.csi` with
/// `origin=local-path`) whose `persistentVolumeReclaimPolicy != Retain`, while
/// accepting `Retain` local-path PVs and non-adopted provisioned CSI PVs with
/// `Delete`, and rejecting classless `spec.local` PVs without class/provisioner
/// annotation.
#[test]
fn claim_source_refuses_non_retain_local_path_pv_and_migrated_csi_pv() {
    use rk_kubelet::volumes::{ClaimSource, claim_source};

    let mut hp_delete = v1::PersistentVolume::default();
    hp_delete.metadata.name = "pvc-del-hp".to_owned();
    hp_delete.spec.storage_class_name = "local-path".to_owned();
    hp_delete.spec.persistent_volume_reclaim_policy = "Delete".to_owned();
    hp_delete.spec.persistent_volume_source.host_path = Some(Box::new(v1::HostPathVolumeSource {
        path: "/var/lib/rancher/k3s/storage/pvc-del-hp_default_db".to_owned(),
        type_: Some("DirectoryOrCreate".to_owned()),
    }));
    match claim_source("pvc-del-hp", &hp_delete) {
        ClaimSource::Unsupported(why) => {
            assert!(why.contains("Retain"), "expected Retain refusal: {why}");
        }
        other => panic!("Delete local-path hostPath PV must be refused, got {other:?}"),
    }

    let mut local_unset = v1::PersistentVolume::default();
    local_unset.metadata.name = "pvc-unset-local".to_owned();
    local_unset.metadata.annotations = Some(BTreeMap::from([(
        "pv.kubernetes.io/provisioned-by".to_owned(),
        "rancher.io/local-path".to_owned(),
    )]));
    local_unset.spec.persistent_volume_source.local = Some(Box::new(v1::LocalVolumeSource {
        path: "/var/lib/rancher/k3s/storage/pvc-unset-local_default_db".to_owned(),
        fs_type: None,
    }));
    match claim_source("pvc-unset-local", &local_unset) {
        ClaimSource::Unsupported(why) => {
            assert!(why.contains("Retain"), "expected Retain refusal: {why}");
        }
        other => panic!("unset-reclaim local-path PV must be refused, got {other:?}"),
    }

    // Migrated `spec.csi` PV carrying `local.csi.rustkube.io/origin=local-path`
    // with `Delete` must also be refused.
    let mut csi_adopted_del = v1::PersistentVolume::default();
    csi_adopted_del.metadata.name = "pvc-csi-del".to_owned();
    csi_adopted_del.spec.persistent_volume_reclaim_policy = "Delete".to_owned();
    csi_adopted_del.spec.persistent_volume_source.csi =
        Some(Box::new(v1::CSIPersistentVolumeSource {
            driver: "local.csi.rustkube.io".to_owned(),
            volume_handle: "pvc-csi-del".to_owned(),
            volume_attributes: Some(BTreeMap::from([
                (
                    "local.csi.rustkube.io/origin".to_owned(),
                    "local-path".to_owned(),
                ),
                (
                    "local.csi.rustkube.io/path".to_owned(),
                    "/var/lib/rancher/k3s/storage/pvc-csi-del_default_db".to_owned(),
                ),
            ])),
            ..v1::CSIPersistentVolumeSource::default()
        }));
    match claim_source("pvc-csi-del", &csi_adopted_del) {
        ClaimSource::Unsupported(why) => {
            assert!(why.contains("Retain"), "expected Retain refusal: {why}");
        }
        other => panic!("Delete adopted CSI PV must be refused, got {other:?}"),
    }

    // Normal dynamically-provisioned `local.csi.rustkube.io` PV with `Delete`
    // remains accepted.
    let mut csi_prov_del = csi_adopted_del;
    csi_prov_del
        .spec
        .persistent_volume_source
        .csi
        .as_mut()
        .unwrap()
        .volume_attributes
        .as_mut()
        .unwrap()
        .insert(
            "local.csi.rustkube.io/origin".to_owned(),
            "provisioned".to_owned(),
        );
    assert!(
        matches!(
            claim_source("pvc-csi-prov", &csi_prov_del),
            ClaimSource::Csi(_)
        ),
        "provisioned Delete CSI PV must still be accepted"
    );

    // Classless `spec.local` PV with Retain (no class, no provisioner
    // annotation) is not adoptable by local.csi.rustkube.io: it is an
    // upstream `local` PV, bound as an existing host directory.
    let mut classless_local = v1::PersistentVolume::default();
    classless_local.metadata.name = "pv-classless".to_owned();
    classless_local.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
    classless_local.spec.persistent_volume_source.local = Some(Box::new(v1::LocalVolumeSource {
        path: "/mnt/nvme/static-1".to_owned(),
        fs_type: None,
    }));
    assert_eq!(
        claim_source("pv-classless", &classless_local),
        ClaimSource::Local {
            pv_name: "pv-classless".to_owned(),
            path: "/mnt/nvme/static-1".to_owned(),
            fs_type: String::new(),
            block: false,
        },
        "classless spec.local PV is a local volume, never a CSI adoption"
    );
}

#[tokio::test(start_paused = true)]
async fn volume_source_cache_deduplicates_across_pods_caches_immutable_and_skips_static_pvcs() {
    use rk_api_storage::{
        CSIDriver, CSIDriverSpec, VolumeAttachment, VolumeAttachmentSource, VolumeAttachmentSpec,
    };
    use rk_kubelet::fake::FakeVerb;
    use rk_kubelet::volumes::{VolumeKind, VolumeSourceCache, fetch_volume_sources_cached};
    use rk_kubelet::{ManualClock, SharedClock};

    use crate::harness::{NODE, base_wall};

    // Part 1: Multi-pod end-to-end deduplication, immutable permanent caching,
    // and watch-backed updates for mutable ConfigMaps with 0 periodic polling GETs.
    let h = Harness::start().await;

    let mut imm_cm = config_map("imm-cm", &[("k", "fixed-cm")]);
    imm_cm.immutable = Some(true);
    h.api.create(&imm_cm).expect("imm-cm");

    let mut imm_sec = v1::Secret::default();
    imm_sec.metadata.name = "imm-sec".to_owned();
    imm_sec.metadata.namespace = NS.to_owned();
    imm_sec.immutable = Some(true);
    imm_sec.data = Some(BTreeMap::from([(
        "tok".to_owned(),
        Some(b"fixed-secret".to_vec()),
    )]));
    h.api.create(&imm_sec).expect("imm-sec");

    let mut mut_cm = config_map("mut-cm", &[("mode", "v1")]);
    h.api.create(&mut_cm).expect("mut-cm");

    let make_pod = |name: &str| {
        let mut p = pod(name, vec![container("app")]);
        p.spec.volumes = vec![
            v1::Volume {
                name: "v-imm-cm".to_owned(),
                volume_source: v1::VolumeSource {
                    config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                        local_object_reference: v1::LocalObjectReference {
                            name: "imm-cm".to_owned(),
                        },
                        ..v1::ConfigMapVolumeSource::default()
                    })),
                    ..v1::VolumeSource::default()
                },
            },
            v1::Volume {
                name: "v-imm-sec".to_owned(),
                volume_source: v1::VolumeSource {
                    secret: Some(Box::new(v1::SecretVolumeSource {
                        secret_name: "imm-sec".to_owned(),
                        ..v1::SecretVolumeSource::default()
                    })),
                    ..v1::VolumeSource::default()
                },
            },
            v1::Volume {
                name: "v-mut-cm".to_owned(),
                volume_source: v1::VolumeSource {
                    config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                        local_object_reference: v1::LocalObjectReference {
                            name: "mut-cm".to_owned(),
                        },
                        ..v1::ConfigMapVolumeSource::default()
                    })),
                    ..v1::VolumeSource::default()
                },
            },
        ];
        p
    };

    let mut uids = Vec::new();
    for i in 0..5 {
        let created = h.create_pod(&make_pod(&format!("shared-{i}")));
        uids.push(created.metadata.uid);
    }
    wait_until("all 5 pods running", Duration::from_secs(30), || {
        (0..5).all(|i| {
            h.pod(&format!("shared-{i}"))
                .is_some_and(|p| p.status.phase == "Running")
        })
    })
    .await;

    // 5 pods referencing 2 ConfigMaps + 1 Secret deduplicated to 2 CM GETs + 1 Secret GET!
    assert_eq!(h.api.count(FakeVerb::Get, "configmaps"), 2);
    assert_eq!(h.api.count(FakeVerb::Get, "secrets"), 1);

    // Advance across 3 full VOLUME_REFRESH cycles (180s = 15 pod-refreshes): 0 extra GETs!
    tokio::time::sleep(Duration::from_secs(185)).await;
    assert_eq!(
        h.api.count(FakeVerb::Get, "configmaps"),
        2,
        "immutable + watched mutable ConfigMaps must require 0 polling GETs"
    );
    assert_eq!(
        h.api.count(FakeVerb::Get, "secrets"),
        1,
        "immutable Secrets must require 0 polling GETs"
    );

    // Updating the mutable ConfigMap propagates via the shared watch to all 5 pods with 0 GETs!
    mut_cm = h.api.get::<v1::ConfigMap>(NS, "mut-cm").expect("mut-cm");
    mut_cm.data = Some(BTreeMap::from([("mode".to_owned(), "v2".to_owned())]));
    h.api.force_update(&mut_cm).expect("update mut-cm");
    wait_until("all 5 pods re-project v2", Duration::from_secs(120), || {
        uids.iter().all(|uid| {
            h.vols.plans(uid).is_some_and(|ps| {
                ps.iter().any(|p| match &p.kind {
                    VolumeKind::Payload { payload, .. } => {
                        payload.values().any(|f| f.data == b"v2")
                    }
                    _ => false,
                })
            })
        })
    })
    .await;
    assert_eq!(h.api.count(FakeVerb::Get, "configmaps"), 2);
    h.kubelet.shutdown().await;

    // Part 2: Direct `fetch_volume_sources_cached` verifies:
    // - immutable ConfigMap/Secret stay cached even after TTL expires (0 GETs)
    // - periodic refresh (`prev.is_some()`) skips PVC / PV / CSIDriver / VolumeAttachment GETs.
    let clock: SharedClock = Arc::new(ManualClock::new(base_wall()));
    let api = Arc::new(FakeApiServer::new(Arc::clone(&clock)));
    let ctx = RequestContext::new(Identity::node(NODE).expect("id"));
    let cache = VolumeSourceCache::with_ttl(Duration::from_secs(5));

    api.create(&imm_cm).expect("imm-cm");
    api.create(&imm_sec).expect("imm-sec");

    let mut driver = CSIDriver::default();
    driver.metadata.name = "csi.example.com".to_owned();
    driver.spec = CSIDriverSpec {
        attach_required: Some(true),
        ..CSIDriverSpec::default()
    };
    api.create(&driver).expect("csidriver");

    let mut pvc = v1::PersistentVolumeClaim::default();
    pvc.metadata.name = "data".to_owned();
    pvc.metadata.namespace = NS.to_owned();
    pvc.spec.volume_name = "pv-data".to_owned();
    let mut pvc = api.create(&pvc).expect("pvc");
    pvc.status.phase = "Bound".to_owned();
    let pvc = api.force_update_status(&pvc).expect("bind pvc");

    let mut pv = v1::PersistentVolume::default();
    pv.metadata.name = "pv-data".to_owned();
    pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: NS.to_owned(),
        name: "data".to_owned(),
        uid: pvc.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: "csi.example.com".to_owned(),
        volume_handle: "vol-handle-1".to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    api.create(&pv).expect("pv");

    let va_name =
        rk_volume_binding::volume_attachment_name("vol-handle-1", "csi.example.com", NODE);
    let mut va = VolumeAttachment::default();
    va.metadata.name = va_name;
    va.spec = VolumeAttachmentSpec {
        attacher: "csi.example.com".to_owned(),
        node_name: NODE.to_owned(),
        source: VolumeAttachmentSource {
            persistent_volume_name: Some("pv-data".to_owned()),
            inline_volume_spec: None,
        },
    };
    let mut va = api.create(&va).expect("va");
    va.status.attached = true;
    api.force_update_status(&va).expect("attach va");

    let mut p = make_pod("csi-pod");
    p.spec.volumes.retain(|v| v.name != "v-mut-cm");
    p.spec.volumes.push(v1::Volume {
        name: "v-pvc".to_owned(),
        volume_source: v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: "data".to_owned(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    });

    // Only referenced claims are resolved. Declaring a volume without
    // mounting it must not create a CSI lookup or a cached claim.
    let unused = fetch_volume_sources_cached(&api, &ctx, &p, None, clock.now(), true, &cache)
        .await
        .expect("unreferenced PVC");
    assert!(unused.claims.is_empty());
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumeclaims"), 0);
    p.spec
        .containers
        .as_mut()
        .and_then(|list| list.first_mut())
        .expect("app")
        .volume_mounts
        .push(mount_at("v-pvc", "/data", ""));
    let first = fetch_volume_sources_cached(&api, &ctx, &p, None, clock.now(), true, &cache)
        .await
        .expect("initial fetch");
    assert_eq!(api.count(FakeVerb::Get, "configmaps"), 1);
    assert_eq!(api.count(FakeVerb::Get, "secrets"), 1);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumeclaims"), 1);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumes"), 1);
    assert_eq!(api.count(FakeVerb::Get, "csidrivers"), 1);
    assert_eq!(api.count(FakeVerb::Get, "volumeattachments"), 1);

    // Advance well past the 5s TTL and refresh with `prev = Some(&first)`: ZERO GETs!
    tokio::time::sleep(Duration::from_secs(60)).await;
    let second =
        fetch_volume_sources_cached(&api, &ctx, &p, Some(&first), clock.now(), true, &cache)
            .await
            .expect("refresh fetch");
    assert_eq!(second.claims.len(), 1);
    for sample in [&first, &second] {
        assert!(matches!(sample.claims.get("data"),
            Some(rk_kubelet::volumes::ClaimSource::Csi(v)) if v.volume_handle == "vol-handle-1" && !v.requires_republish));
    }
    assert_eq!(api.count(FakeVerb::Get, "configmaps"), 1);
    assert_eq!(api.count(FakeVerb::Get, "secrets"), 1);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumeclaims"), 1);
    assert_eq!(api.count(FakeVerb::Get, "persistentvolumes"), 1);
    assert_eq!(api.count(FakeVerb::Get, "csidrivers"), 1);
    assert_eq!(api.count(FakeVerb::Get, "volumeattachments"), 1);
}

#[tokio::test(start_paused = true)]
async fn volume_source_cache_refreshes_by_ttl_when_watch_is_forbidden() {
    use rk_api_meta::Status;
    use rk_client_api::ClientError;
    use rk_kubelet::fake::FakeVerb;
    use rk_kubelet::volumes::VolumeKind;

    let h = Harness::start().await;
    let mut cm = config_map("mut-cm", &[("mode", "v1")]);
    h.api.create(&cm).expect("mut-cm");
    let mut sec = v1::Secret::default();
    sec.metadata.name = "mut-sec".to_owned();
    sec.metadata.namespace = NS.to_owned();
    sec.data = Some(BTreeMap::from([("tok".to_owned(), Some(b"s1".to_vec()))]));
    h.api.create(&sec).expect("mut-sec");

    // NodeAuthorizer allows `get` only on configmaps/secrets.
    let forbidden = || {
        ClientError::from_status(Status::failure(
            403,
            "Forbidden",
            "can only get individual resources of this type",
        ))
    };
    h.api
        .inject_fault(FakeVerb::Watch, "configmaps", forbidden());
    h.api.inject_fault(FakeVerb::Watch, "secrets", forbidden());

    let mut p = pod("ttl-pod", vec![container("app")]);
    p.spec.volumes = vec![
        v1::Volume {
            name: "v-cm".to_owned(),
            volume_source: v1::VolumeSource {
                config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                    local_object_reference: v1::LocalObjectReference {
                        name: "mut-cm".to_owned(),
                    },
                    ..v1::ConfigMapVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        },
        v1::Volume {
            name: "v-sec".to_owned(),
            volume_source: v1::VolumeSource {
                secret: Some(Box::new(v1::SecretVolumeSource {
                    secret_name: "mut-sec".to_owned(),
                    ..v1::SecretVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        },
    ];
    let created = h.create_pod(&p);
    let uid = created.metadata.uid;
    wait_until("pod running", Duration::from_secs(30), || {
        h.pod("ttl-pod")
            .is_some_and(|pod| pod.status.phase == "Running")
    })
    .await;

    // Advance across multiple VOLUME_REFRESH cycles and verify WATCH stays at 1 per kind.
    tokio::time::sleep(Duration::from_secs(185)).await;
    assert_eq!(h.api.count(FakeVerb::Watch, "configmaps"), 1);
    assert_eq!(h.api.count(FakeVerb::Watch, "secrets"), 1);

    // Updating both sources still propagates via TTL-bounded GETs with no new WATCHes.
    cm = h.api.get::<v1::ConfigMap>(NS, "mut-cm").expect("mut-cm");
    cm.data = Some(BTreeMap::from([("mode".to_owned(), "v2".to_owned())]));
    h.api.force_update(&cm).expect("update mut-cm");
    sec = h.api.get::<v1::Secret>(NS, "mut-sec").expect("mut-sec");
    sec.data = Some(BTreeMap::from([("tok".to_owned(), Some(b"s2".to_vec()))]));
    h.api.force_update(&sec).expect("update mut-sec");

    wait_until(
        "pod re-projects v2 and s2 via TTL GET",
        Duration::from_secs(120),
        || {
            h.vols.plans(&uid).is_some_and(|ps| {
                let has_v2 = ps.iter().any(|pl| match &pl.kind {
                    VolumeKind::Payload { payload, .. } => {
                        payload.values().any(|f| f.data == b"v2")
                    }
                    _ => false,
                });
                let has_s2 = ps.iter().any(|pl| match &pl.kind {
                    VolumeKind::Payload { payload, .. } => {
                        payload.values().any(|f| f.data == b"s2")
                    }
                    _ => false,
                });
                has_v2 && has_s2
            })
        },
    )
    .await;
    assert_eq!(h.api.count(FakeVerb::Watch, "configmaps"), 1);
    assert_eq!(h.api.count(FakeVerb::Watch, "secrets"), 1);
    h.kubelet.shutdown().await;
}

/// `local.csi`-style driver without attach (no `VolumeAttachment` wait).
fn no_attach_driver(h: &Harness, driver: &str) {
    use rk_api_storage::{CSIDriver, CSIDriverSpec};
    h.api
        .create(&CSIDriver {
            metadata: rk_api_meta::ObjectMeta {
                name: driver.to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: CSIDriverSpec {
                attach_required: Some(false),
                ..CSIDriverSpec::default()
            },
            ..CSIDriver::default()
        })
        .expect("create csidriver");
}

/// Creates the PVC `name` (controlled by `owner_uid` when given), binds it
/// and creates its CSI PV `pv-<name>` with volume handle `handle`.
fn bound_csi_claim(h: &Harness, name: &str, owner_uid: Option<&str>, driver: &str, handle: &str) {
    bound_csi_claim_with(h, name, owner_uid, driver, handle, |_| {});
}

/// [`bound_csi_claim`] whose PV is adjusted by `f` before it is created.
fn bound_csi_claim_with(
    h: &Harness,
    name: &str,
    owner_uid: Option<&str>,
    driver: &str,
    handle: &str,
    f: impl FnOnce(&mut v1::PersistentVolume),
) {
    let pv_name = format!("pv-{name}");
    let mut pvc = v1::PersistentVolumeClaim::default();
    NS.clone_into(&mut pvc.metadata.namespace);
    name.clone_into(&mut pvc.metadata.name);
    if let Some(uid) = owner_uid {
        pvc.metadata.owner_references = vec![rk_api_meta::OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            name: "owner".to_owned(),
            uid: uid.to_owned(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        }];
    }
    pvc.spec.volume_name.clone_from(&pv_name);
    let mut pvc = h.api.create(&pvc).expect("create pvc");
    "Bound".clone_into(&mut pvc.status.phase);
    let pvc = h.api.force_update_status(&pvc).expect("bind pvc");
    let mut pv = v1::PersistentVolume::default();
    pv.metadata.name = pv_name;
    pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: NS.to_owned(),
        name: name.to_owned(),
        uid: pvc.metadata.uid,
        ..v1::ObjectReference::default()
    }));
    pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: driver.to_owned(),
        volume_handle: handle.to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    f(&mut pv);
    h.api.create(&pv).expect("create pv");
}

/// A pod whose container mounts the generic ephemeral volume `scratch`.
fn ephemeral_pod(name: &str) -> v1::Pod {
    let mut c = container("app");
    c.volume_mounts = vec![v1::VolumeMount {
        name: "scratch".to_owned(),
        mount_path: "/scratch".to_owned(),
        ..v1::VolumeMount::default()
    }];
    let mut p = pod(name, vec![c]);
    p.spec.volumes = vec![vol(
        "scratch",
        v1::VolumeSource {
            ephemeral: Some(Box::new(v1::EphemeralVolumeSource {
                volume_claim_template: Some(Box::default()),
            })),
            ..v1::VolumeSource::default()
        },
    )];
    p
}

/// RC6-EPHEMERAL: the kubelet resolves a generic ephemeral volume through
/// its derived `<pod>-<volume>` claim (upstream `ephemeral.VolumeClaimName`)
/// and mounts the bound CSI PV, so the pod runs with the volume mounted.
#[tokio::test(start_paused = true)]
async fn generic_ephemeral_volume_mounts_the_pods_own_claim() {
    let h = Harness::start().await;
    let driver = "eph.csi.example.com";
    no_attach_driver(&h, driver);
    let created = h.create_pod(&ephemeral_pod("eph"));
    let uid = created.metadata.uid.clone();
    bound_csi_claim(&h, "eph-scratch", Some(&uid), driver, "eph-handle");
    wait_until("running", Duration::from_secs(120), || {
        h.pod("eph").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let plans = h.vols.plans(&uid).expect("volumes set up");
    let csi = plans
        .iter()
        .find_map(|p| match &p.kind {
            rk_kubelet::volumes::VolumeKind::Csi(v) if p.name == "scratch" => Some(v.clone()),
            _ => None,
        })
        .expect("ephemeral volume planned as the claim's CSI PV");
    assert_eq!(csi.volume_handle, "eph-handle");
    assert_eq!(csi.pv_name, "pv-eph-scratch");
    assert!(!csi.read_only);
    let info = h.containers_named(&uid, "app").pop().expect("container");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    let m = cfg
        .mounts
        .iter()
        .find(|m| m.container_path == "/scratch")
        .expect("scratch mount");
    assert_eq!(
        m.host_path,
        PathBuf::from(format!("/fake/pods/{uid}/volumes/scratch"))
    );
    assert!(!m.read_only);
    h.kubelet.shutdown().await;
}

/// Upstream `VolumeIsForPod`: a PVC that merely has the derived name but is
/// not controlled by the pod is never mounted (`FailedMount`, no sandbox).
#[tokio::test(start_paused = true)]
async fn generic_ephemeral_volume_refuses_a_foreign_claim_of_the_same_name() {
    let h = Harness::start().await;
    let driver = "eph.csi.example.com";
    no_attach_driver(&h, driver);
    bound_csi_claim(&h, "intruder-scratch", None, driver, "foreign-handle");
    bound_csi_claim(
        &h,
        "other-scratch",
        Some("someone-else"),
        driver,
        "other-handle",
    );
    let a = h.create_pod(&ephemeral_pod("intruder")).metadata.uid;
    let b = h.create_pod(&ephemeral_pod("other")).metadata.uid;
    wait_until("FailedMount (not owner)", Duration::from_secs(20), || {
        h.has_event(
            "FailedMount",
            "PVC default/intruder-scratch was not created for pod default/intruder (pod is not owner)",
        ) && h.has_event(
            "FailedMount",
            "PVC default/other-scratch was not created for pod default/other (pod is not owner)",
        )
    })
    .await;
    // Keep retrying for a while: still never mounted.
    tokio::time::sleep(Duration::from_secs(30)).await;
    for (name, uid) in [("intruder", &a), ("other", &b)] {
        assert!(h.vols.plans(uid).is_none(), "{name}: foreign claim mounted");
        assert_eq!(h.vols.setup_count(uid), 0, "{name}: volume setup ran");
        assert!(
            !h.rt.sandbox_uids().contains(uid),
            "{name}: sandbox started"
        );
        let p = h.pod(name).expect("pod");
        assert_ne!(p.status.phase, "Running");
        assert_eq!(
            waiting_reason(&p, "app").as_deref(),
            Some("ContainerCreating")
        );
    }
    h.kubelet.shutdown().await;
}

/// A pod whose container mounts an emptyDir read-only with
/// `recursiveReadOnly: rro` (upstream node e2e `mount_rro_linux_test.go`).
fn rro_pod(name: &str, rro: &str) -> v1::Pod {
    let mut c = container("busybox");
    c.volume_mounts = vec![v1::VolumeMount {
        name: "mnt".to_owned(),
        mount_path: "/mnt".to_owned(),
        read_only: true,
        recursive_read_only: Some(rro.to_owned()),
        ..v1::VolumeMount::default()
    }];
    let mut p = pod(name, vec![c]);
    p.spec.volumes = vec![vol(
        "mnt",
        v1::VolumeSource {
            empty_dir: Some(Box::default()),
            ..v1::VolumeSource::default()
        },
    )];
    p
}

/// F-287 (upstream `resolveRecursiveReadOnly`, node e2e "Mount recursive
/// read-only ... when the runtime does not support recursive read-only
/// mounts should reject recursive read-only mounts"): on a runtime handler
/// without recursively read-only binds, `recursiveReadOnly: Enabled` is
/// refused with `CreateContainerConfigError` and upstream's message, the
/// pod stays `Pending` and no container is created; it is never run with a
/// plain `ro` bind whose submounts stay writable. `IfPossible` falls back to
/// a plain read-only bind and runs.
#[tokio::test(start_paused = true)]
async fn recursive_read_only_enabled_is_refused_without_runtime_support() {
    let h = Harness::start().await;
    h.create_pod(&rro_pod("rro", "Enabled"));
    h.create_pod(&rro_pod("rro-if-possible", "IfPossible"));
    let want = "failed to resolve recursive read-only mode: volume \"mnt\" requested recursive \
                read-only mode, but it is not supported by the runtime";
    wait_until(
        "CreateContainerConfigError",
        Duration::from_secs(30),
        || {
            h.pod("rro").is_some_and(|p| {
                crate::harness::status_of(&p, "busybox")
                    .and_then(|s| s.state.waiting.as_ref())
                    .is_some_and(|w| w.reason == "CreateContainerConfigError" && w.message == want)
            })
        },
    )
    .await;
    wait_until("IfPossible runs", Duration::from_secs(30), || {
        h.pod("rro-if-possible")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let p = h.pod("rro").expect("pod");
    assert_eq!(p.status.phase, "Pending");
    assert!(h.has_event("Failed", &format!("Error: {want}")));
    assert!(
        h.containers_named(&p.metadata.uid, "busybox").is_empty(),
        "never created with a plain read-only bind"
    );
    h.kubelet.shutdown().await;
}

/// F-287: on a handler that binds read-only mounts recursively (the native
/// runtime), `recursiveReadOnly: Enabled` runs.
#[tokio::test(start_paused = true)]
async fn recursive_read_only_enabled_runs_with_runtime_support() {
    let h = Harness::start().await;
    h.rt.set_recursive_read_only(true);
    h.create_pod(&rro_pod("rro", "Enabled"));
    wait_until("Running", Duration::from_secs(30), || {
        h.pod("rro").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    h.kubelet.shutdown().await;
}

/// The upstream node e2e "supports" pod's test container
/// (`mount_rro_linux_test.go`): one emptyDir per mode.
fn rro_modes_pod(name: &str) -> v1::Pod {
    let vm = |name: &str, ro: bool, rro: Option<&str>| v1::VolumeMount {
        name: name.to_owned(),
        mount_path: format!("/mnt-{name}"),
        read_only: ro,
        recursive_read_only: rro.map(str::to_owned),
        ..v1::VolumeMount::default()
    };
    let mut c = container("busybox");
    c.volume_mounts = vec![
        vm("rro", true, Some("Enabled")),
        vm("rro-if-possible", true, Some("IfPossible")),
        vm("rro-disabled", true, Some("Disabled")),
        vm("ro", true, None),
        vm("rw", false, None),
    ];
    let mut p = pod(name, vec![c]);
    p.spec.volumes = ["rro", "rro-if-possible", "rro-disabled", "ro", "rw"]
        .iter()
        .map(|n| {
            vol(
                n,
                v1::VolumeSource {
                    empty_dir: Some(Box::default()),
                    ..v1::VolumeSource::default()
                },
            )
        })
        .collect();
    p
}

/// `(name, mountPath, readOnly, recursiveReadOnly)` of a container status.
fn volume_mount_status(
    p: &v1::Pod,
    container: &str,
) -> Vec<(String, String, bool, Option<String>)> {
    crate::harness::status_of(p, container)
        .map(|s| {
            s.volume_mounts
                .iter()
                .map(|m| {
                    (
                        m.name.clone(),
                        m.mount_path.clone(),
                        m.read_only,
                        m.recursive_read_only.clone(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// F-292 (upstream node e2e "Mount recursive read-only ... should support
/// recursive read-only mounts" status check): `containerStatuses[]
/// .volumeMounts[]` reports every mount, with `recursiveReadOnly: Enabled`
/// for `Enabled` / `IfPossible` on a runtime with recursive read-only
/// support, `Disabled` for `Disabled` / plain `readOnly`, and none for a
/// writable mount.
#[tokio::test(start_paused = true)]
async fn container_status_reports_the_resolved_recursive_read_only_mode() {
    let h = Harness::start().await;
    h.rt.set_recursive_read_only(true);
    h.create_pod(&rro_modes_pod("rro-modes"));
    wait_until("Running", Duration::from_secs(30), || {
        h.pod("rro-modes")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let p = h.pod("rro-modes").expect("pod");
    let m = |name: &str, ro: bool, rro: Option<&str>| {
        (
            name.to_owned(),
            format!("/mnt-{name}"),
            ro,
            rro.map(str::to_owned),
        )
    };
    assert_eq!(
        volume_mount_status(&p, "busybox"),
        [
            m("rro", true, Some("Enabled")),
            m("rro-if-possible", true, Some("Enabled")),
            m("rro-disabled", true, Some("Disabled")),
            m("ro", true, Some("Disabled")),
            m("rw", false, None),
        ]
    );
    let cids = h.containers_named(&p.metadata.uid, "busybox");
    assert_eq!(cids.len(), 1);
    let cfg =
        h.rt.container_config(&cids[0].id)
            .expect("container config");
    let rt_mounts: Vec<(&str, bool, bool)> = cfg
        .mounts
        .iter()
        .filter(|m| m.container_path.starts_with("/mnt-"))
        .map(|m| {
            (
                m.container_path.as_str(),
                m.read_only,
                m.non_recursive_read_only,
            )
        })
        .collect();
    assert_eq!(
        rt_mounts,
        [
            ("/mnt-rro", true, false),
            ("/mnt-rro-if-possible", true, false),
            ("/mnt-rro-disabled", true, true),
            ("/mnt-ro", true, true),
            ("/mnt-rw", false, false),
        ]
    );
    h.kubelet.shutdown().await;
}

/// F-287 + PR4: `PodWorker` preserves recursive RO (`non_recursive_read_only = false`)
/// on forced-RO volumes (`configMap`/`secret`) even when mounted `readOnly: true`
/// with `recursiveReadOnly: Disabled` or unset, while ordinary `emptyDir`
/// `IfPossible` falls back to `non_recursive_read_only = true` when the runtime
/// does not support RRO.
#[tokio::test(start_paused = true)]
async fn pod_worker_preserves_forced_ro_recursive_and_falls_back_if_possible() {
    let h = Harness::start().await;
    h.api.create(&config_map("cm", &[("k", "v")])).expect("cm");
    let mut c = container("busybox");
    c.volume_mounts = vec![
        v1::VolumeMount {
            name: "empty".to_owned(),
            mount_path: "/mnt-ifp".to_owned(),
            read_only: true,
            recursive_read_only: Some("IfPossible".to_owned()),
            ..v1::VolumeMount::default()
        },
        v1::VolumeMount {
            name: "cfg".to_owned(),
            mount_path: "/mnt-cfg-dis".to_owned(),
            read_only: true,
            recursive_read_only: Some("Disabled".to_owned()),
            ..v1::VolumeMount::default()
        },
        v1::VolumeMount {
            name: "cfg".to_owned(),
            mount_path: "/mnt-cfg-none".to_owned(),
            read_only: true,
            ..v1::VolumeMount::default()
        },
    ];
    let mut p = pod("rro-forced", vec![c]);
    p.spec.volumes = vec![
        vol(
            "empty",
            v1::VolumeSource {
                empty_dir: Some(Box::default()),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "cfg",
            v1::VolumeSource {
                config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                    local_object_reference: cm_source("cm"),
                    ..v1::ConfigMapVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
    ];
    // Runtime without RRO support (`supports_rro = false`, default on fake).
    h.create_pod(&p);
    wait_until("Running", Duration::from_secs(30), || {
        h.pod("rro-forced")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let p = h.pod("rro-forced").expect("pod");
    let cids = h.containers_named(&p.metadata.uid, "busybox");
    assert_eq!(cids.len(), 1);
    let cfg =
        h.rt.container_config(&cids[0].id)
            .expect("container config");
    let rt_mounts: Vec<(&str, bool, bool)> = cfg
        .mounts
        .iter()
        .filter(|m| m.container_path.starts_with("/mnt-"))
        .map(|m| {
            (
                m.container_path.as_str(),
                m.read_only,
                m.non_recursive_read_only,
            )
        })
        .collect();
    assert_eq!(
        rt_mounts,
        [
            ("/mnt-ifp", true, true),
            ("/mnt-cfg-dis", true, false),
            ("/mnt-cfg-none", true, false),
        ]
    );
    h.kubelet.shutdown().await;
}

/// F-292: the status resolution without runtime support (`IfPossible`
/// falls back to `Disabled`; an `Enabled` mount that cannot be resolved,
/// whose container is never created, reports `Disabled` like upstream).
#[test]
fn volume_mount_statuses_resolve_like_upstream() {
    use rk_kubelet::status::volume_mount_statuses;
    let p = rro_modes_pod("rro-modes");
    let c = p
        .spec
        .containers
        .as_deref()
        .and_then(<[_]>::first)
        .expect("container");
    let modes = |supported: bool| {
        volume_mount_statuses(c, supported)
            .into_iter()
            .map(|m| m.recursive_read_only)
            .collect::<Vec<_>>()
    };
    let s = |v: &str| Some(v.to_owned());
    assert_eq!(
        modes(true),
        [
            s("Enabled"),
            s("Enabled"),
            s("Disabled"),
            s("Disabled"),
            None
        ]
    );
    assert_eq!(
        modes(false),
        [
            s("Disabled"),
            s("Disabled"),
            s("Disabled"),
            s("Disabled"),
            None
        ]
    );
}

/// Upstream `TestResolveRecursiveReadOnly`'s cases, with upstream's messages.
#[test]
fn recursive_read_only_resolves_like_upstream() {
    use rk_kubelet::volumes::resolve_recursive_read_only as resolve;
    let vm = |ro: bool, rro: Option<&str>, prop: Option<&str>| v1::VolumeMount {
        name: "mnt".to_owned(),
        mount_path: "/mnt".to_owned(),
        read_only: ro,
        recursive_read_only: rro.map(str::to_owned),
        mount_propagation: prop.map(str::to_owned),
        ..v1::VolumeMount::default()
    };
    let p = "failed to resolve recursive read-only mode: volume \"mnt\" requested recursive read-only mode, but it";
    for (m, supported, want) in [
        (vm(false, None, None), false, Ok(false)),
        (vm(true, None, None), true, Ok(false)),
        (vm(true, Some("Disabled"), None), true, Ok(false)),
        (vm(true, Some("IfPossible"), None), false, Ok(false)),
        (vm(true, Some("IfPossible"), Some("None")), true, Ok(true)),
        (vm(true, Some("Enabled"), None), true, Ok(true)),
        (
            vm(true, Some("Enabled"), None),
            false,
            Err(format!("{p} is not supported by the runtime")),
        ),
        (
            vm(false, Some("Enabled"), None),
            true,
            Err(format!("{p} is not read-only")),
        ),
        (
            vm(true, Some("IfPossible"), Some("HostToContainer")),
            true,
            Err(format!(
                "{p} is not compatible with propagation \"HostToContainer\""
            )),
        ),
        (
            vm(true, Some("Bogus"), None),
            true,
            Err("failed to resolve recursive read-only mode: unknown recursive read-only mode \"Bogus\"".to_owned()),
        ),
    ] {
        let got = resolve(&m, supported).map_err(|e| e.detail().to_owned());
        assert_eq!(got, want, "{m:?} supported={supported}");
    }
}

#[tokio::test]
async fn csi_pod_info_on_mount_and_token_requests_persistent_volume() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec, TokenRequest as CsiTokenRequest};
    use rk_client_api::{CreateOptions, NamespaceScope, RkClient, UpdateOptions};
    use rk_kubelet::api::{CsiDriverObj, Typed};
    use rk_kubelet::volumes::{
        CSI_ATTR_EPHEMERAL, CSI_ATTR_POD_NAME, CSI_ATTR_POD_NAMESPACE, CSI_ATTR_POD_UID,
        CSI_ATTR_SERVICE_ACCOUNT_NAME, CSI_ATTR_SERVICE_ACCOUNT_TOKENS, ClaimSource,
        fetch_volume_sources_with,
    };

    // The fake API server stamps token expiry from its own clock: the same
    // pinned `now` the fetches use, so a cached token is reused (against the
    // wall clock, before `now`, every token would look expired).
    let now = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let api = FakeApiServer::new(Arc::new(rk_kubelet::ManualClock::new(now)));
    let ctx = RequestContext::new(Identity::new("system:node:n1"));
    let driver_name = "mock.csi.example.com";

    // Seed CSIDriver with attachRequired=false, podInfoOnMount=false initially.
    let mut csi_drv = CSIDriver::default();
    csi_drv.metadata.name = driver_name.to_owned();
    csi_drv.spec = CSIDriverSpec {
        attach_required: Some(false),
        pod_info_on_mount: Some(false),
        ..CSIDriverSpec::default()
    };
    api.create_typed(&ctx, &Typed(csi_drv), &CreateOptions::default())
        .await
        .unwrap();

    // Seed bound PVC + PV (including a spoofed serviceAccount.tokens attr to ensure stripping).
    let mut pvc = v1::PersistentVolumeClaim::default();
    pvc.metadata.name = "claim-1".to_owned();
    pvc.metadata.namespace = NS.to_owned();
    pvc.spec.volume_name = "pv-1".to_owned();
    pvc.status.phase = "Bound".to_owned();
    let created_pvc = api
        .create_typed(&ctx, &Typed(pvc), &CreateOptions::default())
        .await
        .unwrap();

    let mut pv = v1::PersistentVolume::default();
    pv.metadata.name = "pv-1".to_owned();
    pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: NS.to_owned(),
        name: "claim-1".to_owned(),
        uid: created_pvc.0.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: driver_name.to_owned(),
        volume_handle: "handle-1".to_owned(),
        volume_attributes: Some(BTreeMap::from([
            ("user-key".to_owned(), "user-val".to_owned()),
            (CSI_ATTR_POD_NAME.to_owned(), "spoofed-pv-pod".to_owned()),
            (
                CSI_ATTR_SERVICE_ACCOUNT_TOKENS.to_owned(),
                "spoofed".to_owned(),
            ),
        ])),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    api.create_typed(&ctx, &Typed(pv), &CreateOptions::default())
        .await
        .unwrap();

    let mut p = pod("csi-workload-pod", vec![container("app")]);
    p.metadata.uid = "pod-uid-42".to_owned();
    p.spec.service_account_name = "my-sa".to_owned();
    p.spec.volumes = vec![vol(
        "data",
        v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: "claim-1".to_owned(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    )];

    // The kubelet resolves only claims some container uses (rc17 audit2
    // RC16FC-05-B).
    mount_all(&mut p);

    let src0 = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    let csi0 = match src0.claims.get("claim-1") {
        Some(ClaimSource::Csi(c)) => c,
        other => panic!("expected Csi claim, got {other:?}"),
    };
    assert_eq!(
        csi0.volume_attributes.get("user-key").map(String::as_str),
        Some("user-val")
    );
    assert!(
        !csi0.volume_attributes.contains_key(CSI_ATTR_POD_NAME),
        "spoofed pod.name on PV must be stripped when podInfoOnMount=false"
    );
    assert!(
        !csi0.publish_attributes.contains_key(CSI_ATTR_POD_NAME),
        "podInfoOnMount=false must not inject pod.name"
    );
    assert!(
        !csi0
            .volume_attributes
            .contains_key(CSI_ATTR_SERVICE_ACCOUNT_TOKENS),
        "spoofed token attribute must be stripped"
    );

    // Update CSIDriver: podInfoOnMount=true, tokenRequests, requiresRepublish=true.
    let mut updated: CsiDriverObj = api
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            driver_name,
            &rk_client_api::GetOptions::default(),
        )
        .await
        .unwrap();
    updated.0.spec.pod_info_on_mount = Some(true);
    updated.0.spec.requires_republish = Some(true);
    updated.0.spec.token_requests = vec![
        CsiTokenRequest {
            audience: "vault".to_owned(),
            expiration_seconds: Some(1800),
        },
        CsiTokenRequest {
            audience: String::new(),
            expiration_seconds: None,
        },
    ];
    api.update_typed(&ctx, &updated, &UpdateOptions::default())
        .await
        .unwrap();

    // Fresh pod mount picks up updated CSIDriver (podInfoOnMount false -> true).
    let src1 = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    let csi1 = match src1.claims.get("claim-1") {
        Some(ClaimSource::Csi(c)) => c,
        other => panic!("expected Csi claim, got {other:?}"),
    };
    assert!(csi1.requires_republish);
    assert_eq!(csi1.republish_generation, 0);
    // Pod info & tokens live in publish_attributes, NEVER in volume_attributes
    // (which feeds global NodeStageVolume).
    assert!(
        !csi1.volume_attributes.contains_key(CSI_ATTR_POD_NAME),
        "podInfoOnMount must not leak into stage volume_attributes"
    );
    assert!(
        !csi1
            .volume_attributes
            .contains_key(CSI_ATTR_SERVICE_ACCOUNT_TOKENS),
        "tokens must not leak into stage volume_attributes"
    );
    assert_eq!(
        csi1.publish_attributes
            .get(CSI_ATTR_POD_NAME)
            .map(String::as_str),
        Some("csi-workload-pod")
    );
    assert_eq!(
        csi1.publish_attributes
            .get(CSI_ATTR_POD_NAMESPACE)
            .map(String::as_str),
        Some(NS)
    );
    assert_eq!(
        csi1.publish_attributes
            .get(CSI_ATTR_POD_UID)
            .map(String::as_str),
        Some("pod-uid-42")
    );
    assert_eq!(
        csi1.publish_attributes
            .get(CSI_ATTR_SERVICE_ACCOUNT_NAME)
            .map(String::as_str),
        Some("my-sa")
    );
    assert_eq!(
        csi1.publish_attributes
            .get(CSI_ATTR_EPHEMERAL)
            .map(String::as_str),
        Some("false")
    );
    let tokens_json = csi1
        .publish_attributes
        .get(CSI_ATTR_SERVICE_ACCOUNT_TOKENS)
        .expect("tokenRequests JSON");
    assert!(
        tokens_json.contains("\"vault\":{\"token\":\""),
        "{tokens_json}"
    );
    assert!(tokens_json.contains("\"\":{\"token\":\""), "{tokens_json}");
    assert!(
        tokens_json.contains("\"expirationTimestamp\":\""),
        "{tokens_json}"
    );
    // Token cache populated & refresh scheduled at 80% TTL.
    assert!(src1.next_token_refresh().is_some());
    // Debug redacts tokens on both CsiVolume and VolumeSources.
    let dbg = format!("{csi1:?}");
    assert!(dbg.contains("[REDACTED]"), "{dbg}");
    let src_dbg = format!("{src1:?}");
    assert!(src_dbg.contains("tokens_len: 2"), "{src_dbg}");

    // Periodic refresh increments republish_generation for requiresRepublish=true
    // even when cached tokens have not rotated.
    let src_repub = fetch_volume_sources_with(&api, &ctx, &p, Some(&src1), now, true)
        .await
        .unwrap();
    let csi_repub = match src_repub.claims.get("claim-1") {
        Some(ClaimSource::Csi(c)) => c,
        other => panic!("expected Csi claim, got {other:?}"),
    };
    assert_eq!(csi_repub.republish_generation, 1);

    // Switching serviceAccountTokenInSecrets=true moves tokens to publish_secrets.
    let mut secret_mode: CsiDriverObj = api
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            driver_name,
            &rk_client_api::GetOptions::default(),
        )
        .await
        .unwrap();
    secret_mode.0.spec.service_account_token_in_secrets = Some(true);
    api.update_typed(&ctx, &secret_mode, &UpdateOptions::default())
        .await
        .unwrap();

    let src2 = fetch_volume_sources_with(&api, &ctx, &p, Some(&src_repub), now, true)
        .await
        .unwrap();
    let csi2 = match src2.claims.get("claim-1") {
        Some(ClaimSource::Csi(c)) => c,
        other => panic!("expected Csi claim, got {other:?}"),
    };
    assert!(
        !csi2
            .publish_attributes
            .contains_key(CSI_ATTR_SERVICE_ACCOUNT_TOKENS),
        "tokens must not remain in publish_attributes when serviceAccountTokenInSecrets=true"
    );
    assert_eq!(
        csi2.publish_secrets
            .get(CSI_ATTR_SERVICE_ACCOUNT_TOKENS)
            .map(String::as_str),
        Some(tokens_json.as_str()),
        "cached tokens reused cleanly into publish_secrets"
    );

    // Ephemeral-only CSIDriver rejects Persistent PV volumes.
    let mut eph_only = CSIDriver::default();
    eph_only.metadata.name = "ephem-only.csi.example.com".to_owned();
    eph_only.spec = CSIDriverSpec {
        attach_required: Some(false),
        volume_lifecycle_modes: vec!["Ephemeral".to_owned()],
        ..CSIDriverSpec::default()
    };
    api.create_typed(&ctx, &Typed(eph_only), &CreateOptions::default())
        .await
        .unwrap();
    let mut pvc_ep = v1::PersistentVolumeClaim::default();
    pvc_ep.metadata.name = "claim-ep-only".to_owned();
    pvc_ep.metadata.namespace = NS.to_owned();
    pvc_ep.spec.volume_name = "pv-ep-only".to_owned();
    pvc_ep.status.phase = "Bound".to_owned();
    let created_pvc_ep = api
        .create_typed(&ctx, &Typed(pvc_ep), &CreateOptions::default())
        .await
        .unwrap();
    let mut pv_ep = v1::PersistentVolume::default();
    pv_ep.metadata.name = "pv-ep-only".to_owned();
    pv_ep.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: NS.to_owned(),
        name: "claim-ep-only".to_owned(),
        uid: created_pvc_ep.0.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv_ep.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: "ephem-only.csi.example.com".to_owned(),
        volume_handle: "h-ep".to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    api.create_typed(&ctx, &Typed(pv_ep), &CreateOptions::default())
        .await
        .unwrap();
    let mut p_ep = pod("ep-only-pv-pod", vec![container("app")]);
    p_ep.metadata.uid = "pod-uid-ep-only".to_owned();
    p_ep.spec.volumes = vec![vol(
        "bad-pv",
        v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: "claim-ep-only".to_owned(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    )];
    mount_all(&mut p_ep);
    let src_ep = fetch_volume_sources_with(&api, &ctx, &p_ep, None, now, true)
        .await
        .unwrap();
    assert!(matches!(
        src_ep.claims.get("claim-ep-only"),
        Some(ClaimSource::Pending(m)) if m.contains("Persistent")
    ));
}

#[tokio::test]
async fn inline_csi_ephemeral_volumes_validate_driver_secrets_and_readonly() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec};
    use rk_client_api::{CreateOptions, DeleteOptions, NamespaceScope, RkClient};
    use rk_kubelet::api::{SecretObj, Typed};
    use rk_kubelet::volumes::{
        CSI_ATTR_EPHEMERAL, CSI_ATTR_POD_NAME, InlineCsiSource, VolumeKind,
        fetch_volume_sources_with, forced_read_only, inline_csi_volume_handle,
    };

    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ctx = RequestContext::new(Identity::new("system:node:n1"));
    let persistent_only_driver = "persist-only.csi.example.com";
    let ephemeral_driver = "inline.csi.example.com";

    let mut c = container("app");
    c.volume_mounts.push(v1::VolumeMount {
        name: "ephem".to_owned(),
        mount_path: "/mnt/ephem".to_owned(),
        ..v1::VolumeMount::default()
    });
    let mut p = pod("inline-pod", vec![c]);
    p.metadata.uid = "pod-inline-uid".to_owned();
    p.spec.volumes = vec![
        vol(
            "ephem",
            v1::VolumeSource {
                csi: Some(Box::new(v1::CSIVolumeSource {
                    driver: ephemeral_driver.to_owned(),
                    read_only: Some(true),
                    fs_type: Some("ext4".to_owned()),
                    volume_attributes: Some(BTreeMap::from([
                        ("size".to_owned(), "10Mi".to_owned()),
                        (CSI_ATTR_POD_NAME.to_owned(), "spoofed-pod".to_owned()),
                    ])),
                    node_publish_secret_ref: Some(Box::new(v1::LocalObjectReference {
                        name: "csi-pub-secret".to_owned(),
                    })),
                })),
                ..v1::VolumeSource::default()
            },
        ),
        // Unused inline CSI volume referencing a missing driver must be skipped.
        vol(
            "unused-ephem",
            v1::VolumeSource {
                csi: Some(Box::new(v1::CSIVolumeSource {
                    driver: "missing.unused.csi.example.com".to_owned(),
                    ..v1::CSIVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
    ];

    // forced_read_only honors inline CSI readOnly: true.
    assert!(forced_read_only(&p).contains("ephem"));

    let now = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    // 1. Missing CSIDriver -> Pending (and unused volume is not resolved).
    let s0 = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    assert!(matches!(
        s0.inline_csi.get("ephem"),
        Some(InlineCsiSource::Pending(m)) if m.contains("not found")
    ));
    assert!(!s0.inline_csi.contains_key("unused-ephem"));

    // 2. Separate CSIDriver with Persistent only -> Pending.
    let mut drv_p = CSIDriver::default();
    drv_p.metadata.name = persistent_only_driver.to_owned();
    drv_p.spec = CSIDriverSpec {
        volume_lifecycle_modes: vec!["Persistent".to_owned()],
        pod_info_on_mount: Some(true),
        ..CSIDriverSpec::default()
    };
    api.create_typed(&ctx, &Typed(drv_p), &CreateOptions::default())
        .await
        .unwrap();
    let mut p_persist = p.clone();
    p_persist.spec.volumes[0]
        .volume_source
        .csi
        .as_mut()
        .unwrap()
        .driver = persistent_only_driver.to_owned();
    let s1 = fetch_volume_sources_with(&api, &ctx, &p_persist, None, now, true)
        .await
        .unwrap();
    assert!(matches!(
        s1.inline_csi.get("ephem"),
        Some(InlineCsiSource::Pending(m)) if m.contains("Ephemeral")
    ));

    // 3. CSIDriver with Ephemeral mode, secret still missing -> Pending on secret.
    let mut drv_ep = CSIDriver::default();
    drv_ep.metadata.name = ephemeral_driver.to_owned();
    drv_ep.spec = CSIDriverSpec {
        volume_lifecycle_modes: vec!["Persistent".to_owned(), "Ephemeral".to_owned()],
        pod_info_on_mount: Some(true),
        ..CSIDriverSpec::default()
    };
    api.create_typed(&ctx, &Typed(drv_ep), &CreateOptions::default())
        .await
        .unwrap();
    let s2 = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    assert!(matches!(
        s2.inline_csi.get("ephem"),
        Some(InlineCsiSource::Pending(m)) if m.contains("csi-pub-secret")
    ));

    // 3b. Explicitly empty nodePublishSecretRef.name -> Pending.
    let mut p_empty_sec = p.clone();
    p_empty_sec.spec.volumes[0]
        .volume_source
        .csi
        .as_mut()
        .unwrap()
        .node_publish_secret_ref = Some(Box::new(v1::LocalObjectReference {
        name: String::new(),
    }));
    let s_empty = fetch_volume_sources_with(&api, &ctx, &p_empty_sec, None, now, true)
        .await
        .unwrap();
    assert!(matches!(
        s_empty.inline_csi.get("ephem"),
        Some(InlineCsiSource::Pending(m)) if m.contains("empty secret name")
    ));

    // 4. Seed nodePublishSecretRef Secret -> Ready & planned as VolumeKind::Csi.
    let mut sec = v1::Secret::default();
    sec.metadata.name = "csi-pub-secret".to_owned();
    sec.metadata.namespace = NS.to_owned();
    sec.string_data = Some(BTreeMap::from([("apiKey".to_owned(), "s3cr3t".to_owned())]));
    api.create_typed(&ctx, &Typed(sec), &CreateOptions::default())
        .await
        .unwrap();

    let s3 = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    let plans = plan_volumes(&p, &s3, &PodRuntimeFacts::default()).unwrap();
    assert_eq!(
        plans.len(),
        1,
        "unused inline CSI volume must not be planned"
    );
    let VolumeKind::Csi(v) = &plans[0].kind else {
        panic!("expected VolumeKind::Csi, got {:?}", plans[0].kind);
    };
    assert!(v.ephemeral);
    assert!(v.pv_name.is_empty());
    assert!(v.read_only);
    assert_eq!(v.fs_type, "ext4");
    assert_eq!(
        v.volume_handle,
        inline_csi_volume_handle("pod-inline-uid", "ephem")
    );
    assert_eq!(
        v.volume_attributes.get("size").map(String::as_str),
        Some("10Mi")
    );
    assert!(
        !v.volume_attributes.contains_key(CSI_ATTR_POD_NAME),
        "spoofed pod.name must be stripped from volume_attributes"
    );
    assert_eq!(
        v.publish_attributes
            .get(CSI_ATTR_EPHEMERAL)
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        v.publish_attributes
            .get(CSI_ATTR_POD_NAME)
            .map(String::as_str),
        Some("inline-pod"),
        "kubelet-authoritative pod.name must be injected into publish_attributes"
    );
    assert_eq!(
        v.publish_secrets.get("apiKey").map(String::as_str),
        Some("s3cr3t")
    );

    // 5. Deleting the one-shot publish Secret after mount must not break
    // subsequent periodic refreshes for a non-republishing inline CSI volume.
    api.delete_typed::<SecretObj>(
        &ctx,
        NamespaceScope::namespaced(NS),
        "csi-pub-secret",
        &DeleteOptions::default(),
    )
    .await
    .unwrap();
    let s4 = fetch_volume_sources_with(&api, &ctx, &p, Some(&s3), now, true)
        .await
        .unwrap();
    assert!(
        matches!(s4.inline_csi.get("ephem"), Some(InlineCsiSource::Ready(_))),
        "non-republishing inline CSI volume must stay Ready across periodic refreshes"
    );
    assert!(plan_volumes(&p, &s4, &PodRuntimeFacts::default()).is_ok());
}

/// Mounts every declared volume into the pod's first container (the
/// kubelet sets up only volumes some container uses).
fn mount_all(p: &mut v1::Pod) {
    let mounts: Vec<v1::VolumeMount> = p
        .spec
        .volumes
        .iter()
        .map(|v| v1::VolumeMount {
            name: v.name.clone(),
            mount_path: format!("/mnt/{}", v.name),
            ..v1::VolumeMount::default()
        })
        .collect();
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.volume_mounts = mounts;
    }
}

/// A pod whose container uses claim `claim` as volume `data` (through
/// `volumeDevices` when `device`).
fn claim_pod(name: &str, claim: &str, device: bool) -> v1::Pod {
    let mut c = container("app");
    if device {
        c.volume_devices = vec![v1::VolumeDevice {
            name: "data".to_owned(),
            device_path: "/dev/xvda".to_owned(),
        }];
    } else {
        c.volume_mounts = vec![v1::VolumeMount {
            name: "data".to_owned(),
            mount_path: "/data".to_owned(),
            ..v1::VolumeMount::default()
        }];
    }
    let mut p = pod(name, vec![c]);
    p.spec.volumes = vec![vol(
        "data",
        v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: claim.to_owned(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    )];
    p
}

/// A changed CSIDriver is independent of the ConfigMap/Secret revisions.
/// An idle worker must see requiresRepublish turn on while the pod is running.
#[tokio::test(start_paused = true)]
async fn a_running_worker_rechecks_the_driver_despite_an_unchanged_projection_stamp() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec};
    use rk_kubelet::volumes::VolumeKind;

    let h = Harness::start().await;
    let driver = "policy.csi.example.com";
    let mut policy = h
        .api
        .create(&CSIDriver {
            metadata: rk_api_meta::ObjectMeta {
                name: driver.to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: CSIDriverSpec {
                attach_required: Some(false),
                requires_republish: Some(false),
                ..CSIDriverSpec::default()
            },
            ..CSIDriver::default()
        })
        .unwrap();
    bound_csi_claim(&h, "policy-claim", None, driver, "h-policy");
    let uid = h
        .create_pod(&claim_pod("policy-pod", "policy-claim", false))
        .metadata
        .uid;
    wait_until("policy pod running", Duration::from_secs(60), || {
        h.pod("policy-pod")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let generation = || {
        h.vols.plans(&uid)?.into_iter().find_map(|p| match p.kind {
            VolumeKind::Csi(c) if c.volume_handle == "h-policy" && c.driver == driver => {
                Some((c.requires_republish, c.republish_generation))
            }
            _ => None,
        })
    };
    let setups = h.vols.setup_count(&uid);
    let starts = h.ops_matching("start ").len();
    let interval = h.config.volume_refresh_interval;
    assert_eq!(generation(), Some((false, 0)));
    tokio::time::sleep(2 * interval).await;
    assert_eq!(h.vols.setup_count(&uid), setups, "unchanged policy skipped");

    policy.spec.requires_republish = Some(true);
    h.api.force_update(&policy).unwrap();
    wait_until(
        "the running worker sees requiresRepublish",
        3 * interval,
        || generation().is_some_and(|(required, n)| required && n > 0),
    )
    .await;
    let first = generation().unwrap().1;
    wait_until("the next publication generation", 3 * interval, || {
        generation().is_some_and(|(required, n)| required && n > first)
    })
    .await;
    assert_eq!(h.ops_matching("start ").len(), starts);
    h.kubelet.shutdown().await;
}

/// A host directory has no CSI policy to recheck. Cached projection ticks
/// alone must never turn a healthy local binding into a pending one.
#[tokio::test(start_paused = true)]
async fn unchanged_worker_skips_local_claim_reads_between_source_changes() {
    let h = Harness::start().await;
    let dir = tempfile::tempdir().unwrap();
    bound_csi_claim_with(&h, "local-data", None, "unused", "local", |pv| {
        into_local_pv(pv, dir.path());
        pv.spec.node_affinity = required_hostname(crate::harness::NODE);
    });
    let uid = h
        .create_pod(&claim_pod("local-only", "local-data", false))
        .metadata
        .uid;
    wait_until("local running", Duration::from_secs(60), || {
        h.pod("local-only")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let reads = || {
        (
            h.api.count(FakeVerb::Get, "persistentvolumeclaims"),
            h.api.count(FakeVerb::Get, "persistentvolumes"),
        )
    };
    let before = reads();
    assert!(before.0 > 0 && before.1 > 0);
    let setups = h.vols.setup_count(&uid);
    h.api.inject_fault(
        FakeVerb::Get,
        "persistentvolumeclaims",
        rk_client_api::ClientError::transport("an unchanged local claim must not be fetched"),
    );
    tokio::time::sleep(3 * h.config.volume_refresh_interval).await;
    assert_eq!(
        reads(),
        before,
        "the local directory needs no driver lookup"
    );
    assert_eq!(
        h.api.faults_taken(FakeVerb::Get, "persistentvolumeclaims"),
        0
    );
    assert_eq!(h.vols.setup_count(&uid), setups);
    assert!(
        h.pod("local-only")
            .is_some_and(|p| p.status.phase == "Running")
    );
    h.kubelet.shutdown().await;
}

/// The worker still owns the original pin when the host loses this target.
/// A normal periodic tick must repair the publication, then go idle again.
#[tokio::test(start_paused = true)]
async fn unchanged_worker_repairs_a_missing_static_publication() {
    let h = Harness::start().await;
    let driver = "static.csi.example.com";
    h.api
        .create(&rk_api_storage::CSIDriver {
            metadata: rk_api_meta::ObjectMeta {
                name: driver.to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: rk_api_storage::CSIDriverSpec {
                attach_required: Some(false),
                requires_republish: Some(false),
                ..rk_api_storage::CSIDriverSpec::default()
            },
            ..rk_api_storage::CSIDriver::default()
        })
        .unwrap();
    bound_csi_claim(&h, "stable-data", None, driver, "unchanged");
    let uid = h
        .create_pod(&claim_pod("static-csi", "stable-data", false))
        .metadata
        .uid;
    wait_until("static CSI running", Duration::from_secs(60), || {
        h.pod("static-csi")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let setups = || h.vols.setup_count(&uid);
    let starts = h.ops_matching("start ").len();
    let before = setups();
    let interval = h.config.volume_refresh_interval;
    tokio::time::sleep(2 * interval).await;
    assert_eq!(setups(), before);
    h.vols.lose_csi_publication(&uid, "data");
    wait_until("host lost a static publication", 3 * interval, || {
        setups() > before
    })
    .await;
    let plan = h
        .vols
        .plans(&uid)
        .unwrap()
        .into_iter()
        .find(|p| p.name == "data")
        .unwrap();
    let rk_kubelet::volumes::VolumeKind::Csi(volume) = plan.kind else {
        panic!("expected the original CSI volume")
    };
    assert_eq!(
        (volume.driver.as_str(), volume.volume_handle.as_str()),
        (driver, "unchanged")
    );
    assert!(h.vols.csi_published(&uid, "data", &volume));
    tokio::time::sleep(2 * interval).await;
    assert_eq!(setups(), before + 1, "one repair should suffice");
    assert_eq!(h.ops_matching("start ").len(), starts);
    h.kubelet.shutdown().await;
}

fn required_hostname(host: &str) -> Option<Box<v1::VolumeNodeAffinity>> {
    Some(Box::new(v1::VolumeNodeAffinity {
        required: Some(Box::new(v1::NodeSelector {
            node_selector_terms: Some(vec![v1::NodeSelectorTerm {
                match_expressions: vec![v1::NodeSelectorRequirement {
                    key: "kubernetes.io/hostname".to_owned(),
                    operator: "In".to_owned(),
                    values: vec![host.to_owned()],
                }],
                match_fields: Vec::new(),
            }]),
        })),
    }))
}

/// Asserts that pod `name` never set up volumes or started a sandbox.
fn assert_held(h: &Harness, name: &str, uid: &str) {
    assert_eq!(h.vols.setup_count(uid), 0, "{name}: volume setup ran");
    assert!(
        !h.rt.sandbox_uids().iter().any(|u| u == uid),
        "{name}: sandbox started"
    );
    let p = h.pod(name).expect("pod");
    assert_ne!(p.status.phase, "Running", "{name}");
}

/// Turns a bound test PV into a plain (non-adopted) `local` PV over `dir`:
/// a `hostPath`-kind claim, whose node affinity the kubelet checks while
/// planning (CSI claims are checked by the CSI host per operation).
fn into_local_pv(pv: &mut v1::PersistentVolume, dir: &std::path::Path) {
    pv.spec.persistent_volume_source.csi = None;
    pv.spec.persistent_volume_source.local = Some(Box::new(v1::LocalVolumeSource {
        path: dir.to_str().expect("utf-8").to_owned(),
        fs_type: None,
    }));
}

fn required_label(key: &str, value: &str) -> Option<Box<v1::VolumeNodeAffinity>> {
    let mut a = required_hostname("unused");
    if let Some(term) = a
        .as_deref_mut()
        .and_then(|a| a.required.as_deref_mut())
        .and_then(|r| r.node_selector_terms.as_mut())
        .and_then(|t| t.first_mut())
    {
        term.match_expressions = vec![v1::NodeSelectorRequirement {
            key: key.to_owned(),
            operator: "In".to_owned(),
            values: vec![value.to_owned()],
        }];
    }
    a
}

fn set_node_label(h: &Harness, key: &str, value: &str) {
    let mut n = h
        .api
        .get::<v1::Node>("", crate::harness::NODE)
        .expect("node");
    n.metadata
        .labels
        .get_or_insert_with(Default::default)
        .insert(key.to_owned(), value.to_owned());
    h.api.force_update(&n).expect("label node");
}

/// rc16 RC16FC-02 through the kubelet's pod worker: a `local` PV whose
/// required nodeAffinity does not admit this node (the pod was bound by
/// `nodeName`, never scheduled) is never set up; a matching PV runs.
#[tokio::test(start_paused = true)]
async fn pv_node_affinity_is_checked_against_this_node_at_mount_time() {
    let h = Harness::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    bound_csi_claim_with(&h, "far", None, "unused", "far-handle", |pv| {
        into_local_pv(pv, dir.path());
        pv.spec.node_affinity = required_hostname("some-other-node");
    });
    bound_csi_claim_with(&h, "near", None, "unused", "near-handle", |pv| {
        into_local_pv(pv, dir.path());
        pv.spec.node_affinity = required_hostname(crate::harness::NODE);
    });
    let far = h.create_pod(&claim_pod("far", "far", false)).metadata.uid;
    let near = h.create_pod(&claim_pod("near", "near", false)).metadata.uid;
    wait_until(
        "near running, far FailedMount",
        Duration::from_secs(60),
        || {
            h.pod("near").is_some_and(|p| p.status.phase == "Running")
                && h.has_event("FailedMount", "volume node affinity check failed")
        },
    )
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_held(&h, "far", &far);
    assert!(h.vols.setup_count(&near) > 0);
    h.kubelet.shutdown().await;
}

/// rc17 audit2 RC16FC-02-B: node affinity gates only NEW mounts (upstream
/// `checkNodeAffinity` runs in the mount operation). A running pod whose
/// node loses the PV's label keeps its claim untouched (never re-planned)
/// instead of failing every refresh until the label returns; its other
/// volumes keep refreshing (see
/// `pv_node_affinity_drift_still_refreshes_projections_across_a_restart`).
#[tokio::test(start_paused = true)]
async fn pv_node_affinity_drift_never_stalls_a_running_pods_volume_refresh() {
    const ZONE: &str = "topology.example.com/zone";
    let h = Harness::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    set_node_label(&h, ZONE, "a");
    bound_csi_claim_with(&h, "drift", None, "unused", "drift-handle", |pv| {
        into_local_pv(pv, dir.path());
        pv.spec.node_affinity = required_label(ZONE, "a");
    });
    let uid = h
        .create_pod(&claim_pod("drift", "drift", false))
        .metadata
        .uid;
    wait_until("drift running", Duration::from_secs(60), || {
        h.pod("drift").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    set_node_label(&h, ZONE, "b");
    let before = h.vols.setup_count(&uid);
    tokio::time::sleep(Duration::from_secs(5 * 60)).await;
    assert!(
        !h.has_event("FailedMount", "node affinity"),
        "a refresh of the running pod failed on the drifted label: {:?}",
        h.events()
            .iter()
            .map(|e| e.message.clone())
            .collect::<Vec<_>>()
    );
    // Round 4: the claim (its pod's only volume) waits; it is never
    // re-planned from a stale path (which would re-open or create it).
    assert_eq!(
        h.vols.setup_count(&uid),
        before,
        "the waiting claim was set up again"
    );
    assert_eq!(h.pod("drift").expect("pod").status.phase, "Running");
    h.kubelet.shutdown().await;
}

/// The `drift-r4` pod: claim `data` plus a projected service-account token
/// (`token`) and a ConfigMap (`cfg`), all mounted by its one container.
fn drift_pod_with_projections(name: &str, claim: &str) -> v1::Pod {
    let mut p = claim_pod(name, claim, false);
    "default".clone_into(&mut p.spec.service_account_name);
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        for (vol, path) in [("token", "/var/run/token"), ("cfg", "/etc/cfg")] {
            c.volume_mounts.push(v1::VolumeMount {
                name: vol.to_owned(),
                mount_path: path.to_owned(),
                ..v1::VolumeMount::default()
            });
        }
    }
    p.spec.volumes.push(vol(
        "token",
        v1::VolumeSource {
            projected: Some(Box::new(v1::ProjectedVolumeSource {
                sources: Some(vec![v1::VolumeProjection {
                    service_account_token: Some(Box::new(v1::ServiceAccountTokenProjection {
                        audience: "api".to_owned(),
                        expiration_seconds: Some(600),
                        path: "token".to_owned(),
                        user: None,
                    })),
                    ..v1::VolumeProjection::default()
                }]),
                ..v1::ProjectedVolumeSource::default()
            })),
            ..v1::VolumeSource::default()
        },
    ));
    p.spec.volumes.push(vol(
        "cfg",
        v1::VolumeSource {
            config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                local_object_reference: cm_source("drift-cfg"),
                ..v1::ConfigMapVolumeSource::default()
            })),
            ..v1::VolumeSource::default()
        },
    ));
    p
}

/// File `file` of payload volume `vol` in `plans` (`None`: not planned).
fn planned_file(
    plans: &[rk_kubelet::volumes::VolumePlan],
    vol: &str,
    file: &str,
) -> Option<Vec<u8>> {
    plans
        .iter()
        .find(|p| p.name == vol)
        .and_then(|p| match &p.kind {
            rk_kubelet::volumes::VolumeKind::Payload { payload, .. } => {
                payload.get(file).map(|f| f.data.clone())
            }
            _ => None,
        })
}

/// rc17 audit2 RC16FC-02-B (round 4): a claim that must wait (its PV's
/// node affinity no longer admits the node) never stalls the INDEPENDENT
/// projections of a verified running pod, not even across a kubelet
/// restart (a fresh worker has no previous claim to keep): its token is
/// re-issued before it expires and a rotated ConfigMap is projected, while
/// the claim itself is never re-planned (no `hostPath` re-open or create)
/// and the wait is reported as `FailedMount`. Its sandbox and containers
/// are left alone, and a new pod of the claim on the drifted node gets no
/// setup at all.
#[tokio::test(start_paused = true)]
async fn pv_node_affinity_drift_still_refreshes_projections_across_a_restart() {
    const ZONE: &str = "topology.example.com/zone";
    let mut h = Harness::start().await;
    h.api.cap_token_ttl(600);
    let dir = tempfile::tempdir().expect("tempdir");
    set_node_label(&h, ZONE, "a");
    bound_csi_claim_with(&h, "drift-r4", None, "unused", "drift-r4-handle", |pv| {
        into_local_pv(pv, dir.path());
        pv.spec.node_affinity = required_label(ZONE, "a");
    });
    h.api
        .create(&config_map("drift-cfg", &[("mode", "v1")]))
        .expect("configmap");
    let uid = h
        .create_pod(&drift_pod_with_projections("drift-r4", "drift-r4"))
        .metadata
        .uid;
    wait_until("drift-r4 running", Duration::from_secs(60), || {
        h.pod("drift-r4")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let setups = h.vols.setup_count(&uid);
    let starts = h.ops_matching("start ").len();
    let sandboxes = h.ops_matching("create_sandbox").len();

    set_node_label(&h, ZONE, "b");
    h.restart_kubelet().await;
    let mut cm = config_map("drift-cfg", &[("mode", "v2")]);
    cm.metadata.resource_version = String::new();
    h.api.force_update(&cm).expect("rotate configmap");
    let tokens = h.api.count(FakeVerb::CreateSubresource, "serviceaccounts");
    // Past the token's expiry (600 s): it must have been re-issued.
    tokio::time::sleep(Duration::from_secs(15 * 60)).await;
    let after = h.api.count(FakeVerb::CreateSubresource, "serviceaccounts");
    assert!(
        after > tokens,
        "no token was issued after the restart under the drifted label ({tokens} -> {after})"
    );
    let plans = h.vols.plans(&uid).expect("plans");
    // The fake token's bytes are deterministic: the refresh shows as a
    // payload-only setup after the restart that projects it again.
    assert!(
        h.vols.setup_count(&uid) > setups,
        "the projections were never set up after the restart"
    );
    assert!(
        planned_file(&plans, "token", "token").is_some(),
        "the token is not projected"
    );
    assert!(
        !plans.iter().any(|p| p.name == "data"),
        "the waiting claim was re-planned"
    );
    assert_eq!(
        planned_file(&plans, "cfg", "mode").as_deref(),
        Some(&b"v2"[..]),
        "the rotated ConfigMap was never projected"
    );
    assert!(
        h.has_event("FailedMount", "node affinity"),
        "the claim's wait is reported: {:?}",
        h.events()
            .iter()
            .map(|e| e.message.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        h.ops_matching("start ").len(),
        starts,
        "a container restarted"
    );
    assert_eq!(
        h.ops_matching("create_sandbox").len(),
        sandboxes,
        "the sandbox was recreated"
    );

    // A new pod of the claim on the drifted node: nothing is set up.
    let q = h
        .create_pod(&claim_pod("drift-r4-new", "drift-r4", false))
        .metadata
        .uid;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_held(&h, "drift-r4-new", &q);
    h.kubelet.shutdown().await;
}

/// rc16 RC16FC-03 through the pod worker: a raw block CSI claim used
/// through `volumeDevices` is planned and published as a block volume.
#[tokio::test(start_paused = true)]
async fn raw_block_claims_publish_for_volume_devices() {
    use rk_kubelet::volumes::VolumeKind;

    let h = Harness::start().await;
    let driver = "blk.csi.example.com";
    no_attach_driver(&h, driver);
    bound_csi_claim_with(&h, "raw", None, driver, "raw-handle", |pv| {
        pv.spec.volume_mode = Some("Block".to_owned());
    });
    let uid = h.create_pod(&claim_pod("raw", "raw", true)).metadata.uid;
    wait_until("raw block pod running", Duration::from_secs(60), || {
        h.pod("raw").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let plans = h.vols.plans(&uid).expect("raw block plans");
    assert!(
        plans
            .iter()
            .any(|p| p.name == "data" && matches!(&p.kind, VolumeKind::Csi(v) if v.block)),
        "{plans:?}"
    );
    assert!(!h.has_event("FailedMount", "volumeMode Block"));
    h.kubelet.shutdown().await;
}

/// rc16 RC16FC-05 / -06 through the pod worker: the CSIDriver
/// fsGroupPolicy plus the pod's fsGroup / fsGroupChangePolicy reach the
/// planned CSI volume handed to the CSI host. Node stage / publish Secrets
/// are resolved by the CSI host per operation (audit2 RC16FC-06-A), never
/// at planning: a missing one does not hold planning or the periodic
/// refresh (projected tokens), and no value is ever planned.
#[tokio::test(start_paused = true)]
async fn csi_node_secrets_and_fs_group_reach_the_csi_volume_plan() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec};
    let h = Harness::start().await;
    let driver = "sec.csi.example.com";
    h.api
        .create(&CSIDriver {
            metadata: rk_api_meta::ObjectMeta {
                name: driver.to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: CSIDriverSpec {
                attach_required: Some(false),
                fs_group_policy: Some("File".to_owned()),
                ..CSIDriverSpec::default()
            },
            ..CSIDriver::default()
        })
        .expect("create csidriver");
    let sref = |name: &str| {
        Some(Box::new(v1::SecretReference {
            name: name.to_owned(),
            namespace: NS.to_owned(),
        }))
    };
    bound_csi_claim_with(&h, "sec", None, driver, "sec-handle", |pv| {
        let csi = pv.spec.persistent_volume_source.csi.as_mut().expect("csi");
        csi.node_stage_secret_ref = sref("stage-creds");
        csi.node_publish_secret_ref = sref("publish-creds");
    });
    let mut p = claim_pod("sec", "sec", false);
    p.spec.security_context = Some(Box::new(v1::PodSecurityContext {
        fs_group: Some(2345),
        fs_group_change_policy: Some("OnRootMismatch".to_owned()),
        ..v1::PodSecurityContext::default()
    }));
    let uid = h.create_pod(&p).metadata.uid;
    // Neither Secret exists: planning is not held by them.
    wait_until("running", Duration::from_secs(120), || {
        h.pod("sec").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert!(
        !h.has_event("FailedMount", "stage-creds"),
        "planning must not wait on node Secrets"
    );
    let csi = h
        .vols
        .plans(&uid)
        .expect("volumes set up")
        .iter()
        .find_map(|p| match &p.kind {
            rk_kubelet::volumes::VolumeKind::Csi(v) if p.name == "data" => Some(v.clone()),
            _ => None,
        })
        .expect("CSI plan");
    assert_eq!(csi.fs_group_policy, "File");
    assert_eq!(csi.fs_group, Some(2345));
    assert_eq!(csi.fs_group_change_policy, "OnRootMismatch");
    let shown = format!("{csi:?}");
    assert!(
        shown.contains("stage-creds") && shown.contains("publish-creds"),
        "{shown}"
    );
    h.kubelet.shutdown().await;
}

/// rc17 audit2 RC16FC-02-B (round 5): a waiting claim's sandbox back-off
/// (fast retries, then 10 s doubling to 5 min) never paces the pod's
/// projections. Across a kubelet restart, with the sandbox in back-off,
/// the 600 s token is re-issued before each expiry, rotation after
/// rotation (upstream refreshes at 80 % of the TTL), while the waiting
/// claim is never planned and the running containers are left alone.
#[tokio::test(start_paused = true)]
async fn a_waiting_claims_backoff_never_lets_a_token_expire_across_a_restart() {
    const ZONE: &str = "topology.example.com/zone";
    const TTL: Duration = Duration::from_secs(600);
    let mut h = Harness::start().await;
    h.api.cap_token_ttl(600);
    let dir = tempfile::tempdir().expect("tempdir");
    set_node_label(&h, ZONE, "a");
    bound_csi_claim_with(&h, "rot-r5", None, "unused", "rot-r5-handle", |pv| {
        into_local_pv(pv, dir.path());
        pv.spec.node_affinity = required_label(ZONE, "a");
    });
    h.api
        .create(&config_map("drift-cfg", &[("mode", "v1")]))
        .expect("configmap");
    let uid = h
        .create_pod(&drift_pod_with_projections("rot-r5", "rot-r5"))
        .metadata
        .uid;
    wait_until("rot-r5 running", Duration::from_secs(60), || {
        h.pod("rot-r5").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let starts = h.ops_matching("start ").len();
    let sandboxes = h.ops_matching("create_sandbox").len();

    set_node_label(&h, ZONE, "b");
    let issued = |h: &Harness| h.api.count(FakeVerb::CreateSubresource, "serviceaccounts");
    // Counted before the restart: the fresh worker may issue right away.
    let before = issued(&h);
    h.restart_kubelet().await;
    wait_until(
        "a token issued after the restart",
        Duration::from_secs(60),
        || issued(&h) > before,
    )
    .await;
    let mut last = issued(&h);
    let mut last_at = tokio::time::Instant::now();
    let mut rotations = 0;
    let end = last_at + Duration::from_secs(45 * 60);
    while tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let now = tokio::time::Instant::now();
        if issued(&h) > last {
            last = issued(&h);
            last_at = now;
            rotations += 1;
        }
        assert!(
            now - last_at < TTL,
            "the token issued {:?} ago expired before it was re-issued \
             (after {rotations} rotations)",
            now - last_at
        );
    }
    assert!(rotations >= 4, "only {rotations} rotations in 45 min");
    let plans = h.vols.plans(&uid).expect("plans");
    assert!(
        !plans.iter().any(|p| p.name == "data"),
        "the waiting claim was planned"
    );
    assert_eq!(
        h.ops_matching("start ").len(),
        starts,
        "a container restarted"
    );
    assert_eq!(
        h.ops_matching("create_sandbox").len(),
        sandboxes,
        "the sandbox was recreated"
    );
    h.kubelet.shutdown().await;
}

/// rc17 audit2 RC16FC-02-B (release evidence): after a kubelet restart a
/// running pod's CSI claim is held by the CSI host (its recovered
/// publication cannot be verified: every setup naming it fails). The
/// pod's projections (the 600 s token, the ConfigMap) are still
/// materialised before each token expiry, rotation after rotation, while
/// the held claim is retried and the running containers are left alone.
#[tokio::test(start_paused = true)]
async fn a_held_csi_claim_never_stops_token_refresh_after_a_restart() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec};
    const TTL: Duration = Duration::from_secs(600);
    let mut h = Harness::start().await;
    h.api.cap_token_ttl(600);
    let driver = "held.csi.example.com";
    h.api
        .create(&CSIDriver {
            metadata: rk_api_meta::ObjectMeta {
                name: driver.to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: CSIDriverSpec {
                attach_required: Some(false),
                ..CSIDriverSpec::default()
            },
            ..CSIDriver::default()
        })
        .expect("create csidriver");
    bound_csi_claim(&h, "held", None, driver, "held-handle");
    h.api
        .create(&config_map("drift-cfg", &[("mode", "v1")]))
        .expect("configmap");
    let uid = h
        .create_pod(&drift_pod_with_projections("held-app", "held"))
        .metadata
        .uid;
    wait_until("held-app running", Duration::from_secs(60), || {
        h.pod("held-app")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let starts = h.ops_matching("start ").len();
    let sandboxes = h.ops_matching("create_sandbox").len();

    h.vols.fail_csi_setups(true);
    let issued = |h: &Harness| h.api.count(FakeVerb::CreateSubresource, "serviceaccounts");
    let mut last_issued = issued(&h);
    h.restart_kubelet().await;
    // A token counts once a successful setup (any setup naming the held
    // claim fails: these are projection refreshes) followed its issue.
    let mut last_setup = h.vols.setup_count(&uid);
    let mut issued_at = None;
    let mut projected_at = tokio::time::Instant::now();
    let mut rotations = 0;
    let end = projected_at + Duration::from_secs(45 * 60);
    while tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let now = tokio::time::Instant::now();
        if issued(&h) > last_issued {
            last_issued = issued(&h);
            issued_at = Some(now);
        }
        let n = h.vols.setup_count(&uid);
        if n > last_setup {
            last_setup = n;
            let plans = h.vols.plans(&uid).expect("plans");
            assert!(
                planned_file(&plans, "token", "token").is_some(),
                "a refresh without the token"
            );
            assert!(
                !plans.iter().any(|p| p.name == "data"),
                "the held claim was set up"
            );
            if let Some(at) = issued_at.take() {
                projected_at = at;
                rotations += 1;
            }
        }
        assert!(
            now - projected_at < TTL,
            "the token projected {:?} ago expired before a new one was projected \
             (after {rotations} rotations)",
            now - projected_at
        );
    }
    assert!(rotations >= 4, "only {rotations} rotations in 45 min");
    assert_eq!(
        h.ops_matching("start ").len(),
        starts,
        "a container restarted"
    );
    assert_eq!(
        h.ops_matching("create_sandbox").len(),
        sandboxes,
        "the sandbox was recreated"
    );
    h.vols.fail_csi_setups(false);
    h.kubelet.shutdown().await;
}

/// rc17 audit2 RC16FC-06-D: a pod with a waiting local claim (its PV's
/// node affinity no longer admits the node) and a healthy external CSI
/// claim (`requiresRepublish`): the healthy claim's existing publication
/// keeps being refreshed (where the CSI host republishes it with rotated
/// Secrets), before and after a kubelet restart, while the waiting claim
/// is never handed to the CSI host and nothing new is mounted.
#[tokio::test(start_paused = true)]
async fn a_waiting_claim_never_stops_a_healthy_csi_claims_refresh_across_a_restart() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec};
    use rk_kubelet::volumes::VolumeKind;
    const ZONE: &str = "topology.example.com/zone";
    let mut h = Harness::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let driver = "rpb.csi.example.com";
    h.api
        .create(&CSIDriver {
            metadata: rk_api_meta::ObjectMeta {
                name: driver.to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: CSIDriverSpec {
                attach_required: Some(false),
                requires_republish: Some(true),
                ..CSIDriverSpec::default()
            },
            ..CSIDriver::default()
        })
        .expect("create csidriver");
    set_node_label(&h, ZONE, "a");
    bound_csi_claim_with(&h, "mix-local", None, "unused", "mix-local-handle", |pv| {
        into_local_pv(pv, dir.path());
        pv.spec.node_affinity = required_label(ZONE, "a");
    });
    bound_csi_claim(&h, "mix-ext", None, driver, "mix-ext-handle");
    let mut p = claim_pod("mixed", "mix-local", false);
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.volume_mounts.push(v1::VolumeMount {
            name: "ext".to_owned(),
            mount_path: "/ext".to_owned(),
            ..v1::VolumeMount::default()
        });
    }
    p.spec.volumes.push(vol(
        "ext",
        v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: "mix-ext".to_owned(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    ));
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("mixed running", Duration::from_secs(60), || {
        h.pod("mixed").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let starts = h.ops_matching("start ").len();
    let sandboxes = h.ops_matching("create_sandbox").len();
    let setups = h.vols.setup_count(&uid);
    let only_ext = |calls: &[Vec<rk_kubelet::volumes::VolumePlan>]| {
        calls.iter().all(|plans| {
            plans.len() == 1
                && plans.iter().all(|p| {
                    p.name == "ext"
                        && matches!(&p.kind, VolumeKind::Csi(v)
                            if v.driver == driver
                                && v.requires_republish
                                && v.runtime_use == rk_kubelet::volumes::RuntimeUse::InUse)
                })
        })
    };

    set_node_label(&h, ZONE, "b");
    tokio::time::sleep(Duration::from_secs(5 * 60)).await;
    let running = h.vols.csi_refreshes(&uid);
    assert!(
        !running.is_empty(),
        "the healthy CSI claim was never refreshed while the other claim waits"
    );
    assert!(only_ext(&running), "{running:?}");

    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(5 * 60)).await;
    let after = h.vols.csi_refreshes(&uid);
    assert!(
        after.len() > running.len(),
        "the healthy CSI claim was never refreshed after the restart"
    );
    assert!(only_ext(&after), "{after:?}");
    assert_eq!(
        h.vols.setup_count(&uid),
        setups,
        "a volume (the waiting claim) was set up again"
    );
    assert_eq!(
        h.ops_matching("start ").len(),
        starts,
        "a container restarted"
    );
    assert_eq!(
        h.ops_matching("create_sandbox").len(),
        sandboxes,
        "the sandbox was recreated"
    );
    h.kubelet.shutdown().await;
}

/// `p` with a second claim, `ext`, bound to PVC `claim`.
fn with_ext_claim(mut p: v1::Pod, claim: &str) -> v1::Pod {
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.volume_mounts.push(v1::VolumeMount {
            name: "ext".to_owned(),
            mount_path: "/ext".to_owned(),
            ..v1::VolumeMount::default()
        });
    }
    p.spec.volumes.push(vol(
        "ext",
        v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: claim.to_owned(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    ));
    p
}

/// Watches a running pod's projected token for `window`: a rotation counts
/// once a successful setup (never one naming the claim `data`) projects
/// token bytes different from the last projected ones; no projected token
/// may reach its 600 s expiry (from its issue) before new bytes replace
/// it. Returns the rotations seen.
async fn watch_token_projection(h: &Harness, uid: &str, window: Duration) -> usize {
    const TTL: Duration = Duration::from_secs(600);
    let issued = |h: &Harness| h.api.count(FakeVerb::CreateSubresource, "serviceaccounts");
    let mut last_issued = issued(h);
    let mut last_setup = h.vols.setup_count(uid);
    let mut last_token = h
        .vols
        .plans(uid)
        .and_then(|plans| planned_file(&plans, "token", "token"));
    let mut issued_at = None;
    let mut projected_at = tokio::time::Instant::now();
    let mut rotations = 0;
    let end = projected_at + window;
    while tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let now = tokio::time::Instant::now();
        if issued(h) > last_issued {
            last_issued = issued(h);
            issued_at.get_or_insert(now);
        }
        let n = h.vols.setup_count(uid);
        if n > last_setup {
            last_setup = n;
            let plans = h.vols.plans(uid).expect("plans");
            let token = planned_file(&plans, "token", "token");
            assert!(token.is_some(), "a refresh without the token");
            assert!(
                !plans.iter().any(|p| p.name == "data"),
                "the failing claim was set up"
            );
            if token != last_token {
                last_token = token;
                projected_at = issued_at.take().unwrap_or(now);
                rotations += 1;
            }
        }
        assert!(
            now - projected_at < TTL,
            "the token projected {:?} ago expired before new token bytes were projected \
             (after {rotations} rotations)",
            now - projected_at
        );
    }
    rotations
}

/// rc17 audit2 RC16FC-02-B (round 6; release evidence: a waiting claim's
/// pod kept its original token bytes long past the 80 % refresh point): a
/// running pod whose claim must wait (its PV's node affinity no longer
/// admits the node) across a kubelet restart gets NEW token bytes
/// projected before each 600 s token expires, rotation after rotation,
/// counted by content (not by token requests), while the waiting claim is
/// never set up and the running containers are left alone.
#[tokio::test(start_paused = true)]
async fn a_waiting_claims_token_content_rotates_before_expiry_across_a_restart() {
    const ZONE: &str = "topology.example.com/zone";
    let mut h = Harness::start().await;
    h.api.cap_token_ttl(600);
    let dir = tempfile::tempdir().expect("tempdir");
    set_node_label(&h, ZONE, "a");
    bound_csi_claim_with(&h, "tc-claim", None, "unused", "tc-claim-handle", |pv| {
        into_local_pv(pv, dir.path());
        pv.spec.node_affinity = required_label(ZONE, "a");
    });
    h.api
        .create(&config_map("drift-cfg", &[("mode", "v1")]))
        .expect("configmap");
    let uid = h
        .create_pod(&drift_pod_with_projections("tc", "tc-claim"))
        .metadata
        .uid;
    wait_until("tc running", Duration::from_secs(60), || {
        h.pod("tc").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let starts = h.ops_matching("start ").len();
    let sandboxes = h.ops_matching("create_sandbox").len();
    set_node_label(&h, ZONE, "b");
    h.restart_kubelet().await;
    let rotations = watch_token_projection(&h, &uid, Duration::from_secs(45 * 60)).await;
    assert!(rotations >= 5, "only {rotations} token contents in 45 min");
    let plans = h.vols.plans(&uid).expect("plans");
    assert!(
        !plans.iter().any(|p| p.name == "data"),
        "the claim did not wait across the restart: {plans:?}"
    );
    assert_eq!(
        h.ops_matching("start ").len(),
        starts,
        "a container restarted"
    );
    assert_eq!(
        h.ops_matching("create_sandbox").len(),
        sandboxes,
        "the sandbox was recreated"
    );
    h.kubelet.shutdown().await;
}

/// A renewed token can be written even when a later claim setup fails.
/// Unchanged source revisions must only skip *successful* full refreshes.
#[tokio::test(start_paused = true)]
async fn a_delivered_token_does_not_suppress_the_next_full_setup_retry() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec};
    use rk_kubelet::volumes::VolumeKind;

    let h = Harness::start().await;
    h.api.cap_token_ttl(600);
    let dir = tempfile::tempdir().unwrap();
    let driver = "retry.csi.example.com";
    h.api
        .create(&CSIDriver {
            metadata: rk_api_meta::ObjectMeta {
                name: driver.to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: CSIDriverSpec {
                attach_required: Some(false),
                requires_republish: Some(false),
                ..CSIDriverSpec::default()
            },
            ..CSIDriver::default()
        })
        .unwrap();
    bound_csi_claim_with(&h, "retry-local", None, "unused", "local", |pv| {
        into_local_pv(pv, dir.path());
    });
    bound_csi_claim(&h, "retry-ext", None, driver, "ext");
    let mut cfg = config_map("drift-cfg", &[("mode", "unchanged")]);
    cfg.immutable = Some(true);
    h.api.create(&cfg).unwrap();
    let uid = h
        .create_pod(&with_ext_claim(
            drift_pod_with_projections("retry", "retry-local"),
            "retry-ext",
        ))
        .metadata
        .uid;
    wait_until("running", Duration::from_secs(60), || {
        h.pod("retry").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let issued = || h.api.count(FakeVerb::CreateSubresource, "serviceaccounts");
    let token = || planned_file(&h.vols.plans(&uid).unwrap(), "token", "token").unwrap();
    let original = token();
    let starts = h.ops_matching("start ").len();
    let refresh = h.config.volume_refresh_interval;
    let setups = h.vols.setup_count(&uid);
    tokio::time::sleep(2 * refresh).await;
    assert_eq!(h.vols.setup_count(&uid), setups, "steady state is cached");
    assert!(h.vols.csi_refreshes(&uid).is_empty());

    h.vols.fail_host_path_setups(true);
    wait_until(
        "new token delivered despite missing local source",
        Duration::from_secs(490),
        || {
            !h.vols.csi_refreshes(&uid).is_empty()
                && h.has_event("FailedMount", "source directory missing")
        },
    )
    .await;
    let rotated = token();
    assert_ne!(rotated, original);
    let requests = issued();
    let first = h.vols.csi_refreshes(&uid).len();
    wait_until(
        "full setup retried before the next token is due",
        2 * refresh,
        || h.vols.csi_refreshes(&uid).len() > first,
    )
    .await;
    for plans in h.vols.csi_refreshes(&uid) {
        assert!(matches!(plans.as_slice(), [plan] if plan.name == "ext"
            && matches!(&plan.kind, VolumeKind::Csi(c) if !c.requires_republish)));
    }
    assert_eq!(token(), rotated);
    h.vols.fail_host_path_setups(false);
    wait_until("restored local source is mounted", 2 * refresh, || {
        h.vols.plans(&uid).unwrap().iter().any(|p| p.name == "data")
    })
    .await;
    let recovered = h.vols.setup_count(&uid);
    tokio::time::sleep(2 * refresh).await;
    assert_eq!(
        h.vols.setup_count(&uid),
        recovered,
        "successful refresh is cached again"
    );
    assert_eq!(issued(), requests, "no extra token requested");
    assert_eq!(token(), rotated);
    assert_eq!(h.ops_matching("start ").len(), starts);
    h.kubelet.shutdown().await;
}

/// rc17 audit2 RC16FC-02-B (round 6), the running worker: a running pod
/// with a `local` claim (not adopted), a projected 600 s token and an
/// external `requiresRepublish` CSI claim. The local claim's source
/// directory goes missing while the container keeps its bind: the claim
/// still resolves and its node affinity still matches (nothing waits), but
/// every full setup now fails. The worker still projects each token before
/// the previous one expires, rotation after rotation, and keeps refreshing
/// the healthy CSI claim's existing publication. Then every claim read
/// fails (not 404): token delivery goes on. The running containers are
/// left alone throughout.
#[tokio::test(start_paused = true)]
async fn a_failing_claim_never_stops_token_or_csi_refresh_in_a_running_worker() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec};
    use rk_client_api::ClientError;
    use rk_kubelet::volumes::VolumeKind;
    let h = Harness::start().await;
    h.api.cap_token_ttl(600);
    let dir = tempfile::tempdir().expect("tempdir");
    let driver = "rpb.csi.example.com";
    h.api
        .create(&CSIDriver {
            metadata: rk_api_meta::ObjectMeta {
                name: driver.to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: CSIDriverSpec {
                attach_required: Some(false),
                requires_republish: Some(true),
                ..CSIDriverSpec::default()
            },
            ..CSIDriver::default()
        })
        .expect("create csidriver");
    bound_csi_claim_with(&h, "lf-local", None, "unused", "lf-local-handle", |pv| {
        into_local_pv(pv, dir.path());
    });
    bound_csi_claim(&h, "lf-ext", None, driver, "lf-ext-handle");
    h.api
        .create(&config_map("drift-cfg", &[("mode", "v1")]))
        .expect("configmap");
    let uid = h
        .create_pod(&with_ext_claim(
            drift_pod_with_projections("lf", "lf-local"),
            "lf-ext",
        ))
        .metadata
        .uid;
    wait_until("lf running", Duration::from_secs(60), || {
        h.pod("lf").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let starts = h.ops_matching("start ").len();
    let sandboxes = h.ops_matching("create_sandbox").len();

    // The local source directory is gone: every full setup fails.
    h.vols.fail_host_path_setups(true);
    let refreshed = h.vols.csi_refreshes(&uid).len();
    let rotations = watch_token_projection(&h, &uid, Duration::from_secs(45 * 60)).await;
    assert!(rotations >= 4, "only {rotations} rotations in 45 min");
    let refreshes = h.vols.csi_refreshes(&uid);
    assert!(
        refreshes.len() >= refreshed + 4,
        "the healthy CSI claim was refreshed {} times in 45 min",
        refreshes.len() - refreshed
    );
    assert!(
        refreshes
            .iter()
            .skip(refreshed)
            .all(|plans| plans
                .iter()
                .all(|p| p.name == "ext"
                    && matches!(&p.kind, VolumeKind::Csi(v) if v.driver == driver))),
        "{refreshes:?}"
    );

    // Every claim read now fails: the tokens still come.
    for _ in 0..5_000 {
        h.api.inject_fault(
            FakeVerb::Get,
            "persistentvolumeclaims",
            ClientError::transport("apiserver unavailable"),
        );
    }
    let rotations = watch_token_projection(&h, &uid, Duration::from_secs(25 * 60)).await;
    assert!(
        rotations >= 2,
        "only {rotations} rotations in 25 min of claim read errors"
    );
    assert_eq!(
        h.ops_matching("start ").len(),
        starts,
        "a container restarted"
    );
    assert_eq!(
        h.ops_matching("create_sandbox").len(),
        sandboxes,
        "the sandbox was recreated"
    );
    h.vols.fail_host_path_setups(false);
    h.kubelet.shutdown().await;
}

/// [PR52-A2-02] A declared PVC volume that is not mounted by any container
/// (`containers`, `initContainers`, `ephemeralContainers` via `volumeMounts` or
/// `volumeDevices`) must not be resolved, must not trigger pod-bound token
/// delivery, and must not appear in `plan_volumes`; once an `initContainer`
/// mounts it, resolution, token minting, and planning proceed.
#[tokio::test]
async fn pr52_a2_02_unused_pvc_skips_token_delivery_and_planning() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec, TokenRequest as CsiTokenRequest};
    use rk_client_api::{CreateOptions, RkClient};
    use rk_kubelet::api::Typed;
    use rk_kubelet::fake::FakeVerb;
    use rk_kubelet::volumes::{
        CSI_ATTR_SERVICE_ACCOUNT_TOKENS, ClaimSource, VolumeKind, fetch_volume_sources_with,
    };

    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ctx = RequestContext::new(Identity::new("system:node:n1"));
    let driver_name = "unused-pvc.csi.example.com";

    let mut drv = CSIDriver::default();
    drv.metadata.name = driver_name.to_owned();
    drv.spec = CSIDriverSpec {
        attach_required: Some(false),
        token_requests: vec![CsiTokenRequest {
            audience: "unused-aud".to_owned(),
            expiration_seconds: Some(600),
        }],
        ..CSIDriverSpec::default()
    };
    api.create_typed(&ctx, &Typed(drv), &CreateOptions::default())
        .await
        .unwrap();

    let mut pvc = v1::PersistentVolumeClaim::default();
    pvc.metadata.name = "claim-unused".to_owned();
    pvc.metadata.namespace = NS.to_owned();
    pvc.spec.volume_name = "pv-unused".to_owned();
    pvc.status.phase = "Bound".to_owned();
    let created_pvc = api
        .create_typed(&ctx, &Typed(pvc), &CreateOptions::default())
        .await
        .unwrap();

    let mut pv = v1::PersistentVolume::default();
    pv.metadata.name = "pv-unused".to_owned();
    pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: NS.to_owned(),
        name: "claim-unused".to_owned(),
        uid: created_pvc.0.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: driver_name.to_owned(),
        volume_handle: "handle-unused".to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    api.create_typed(&ctx, &Typed(pv), &CreateOptions::default())
        .await
        .unwrap();

    let mut p = pod("unused-pvc-pod", vec![container("app")]);
    p.metadata.uid = "pod-unused-pvc-uid".to_owned();
    p.spec.service_account_name = "default".to_owned();
    p.spec.volumes = vec![vol(
        "unused-data",
        v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: "claim-unused".to_owned(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    )];

    let now = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let src_unused = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    assert_eq!(
        api.count(FakeVerb::CreateSubresource, "serviceaccounts"),
        0,
        "unused PVC must not trigger TokenRequest"
    );
    assert!(
        src_unused.claims.is_empty(),
        "unused PVC must not be resolved: {:?}",
        src_unused.claims
    );
    assert!(src_unused.tokens.is_empty());
    let plans_unused = plan_volumes(&p, &src_unused, &PodRuntimeFacts::default()).unwrap();
    assert!(
        plans_unused.is_empty(),
        "unused PVC must not be planned: {plans_unused:?}"
    );

    // Mounting the PVC from an initContainer activates claim resolution,
    // token issuance, and CSI planning.
    let mut init_c = container("init-mount");
    init_c.volume_mounts.push(v1::VolumeMount {
        name: "unused-data".to_owned(),
        mount_path: "/mnt/init-data".to_owned(),
        ..v1::VolumeMount::default()
    });
    p.spec.init_containers.push(init_c);

    let src_used = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    assert_eq!(
        api.count(FakeVerb::CreateSubresource, "serviceaccounts"),
        1,
        "mounted PVC must mint its requested token"
    );
    let Some(ClaimSource::Csi(csi)) = src_used.claims.get("claim-unused") else {
        panic!(
            "expected resolved ClaimSource::Csi, got {:?}",
            src_used.claims
        );
    };
    assert!(
        csi.publish_attributes
            .contains_key(CSI_ATTR_SERVICE_ACCOUNT_TOKENS)
    );
    let plans_used = plan_volumes(&p, &src_used, &PodRuntimeFacts::default()).unwrap();
    assert_eq!(plans_used.len(), 1);
    assert!(matches!(plans_used[0].kind, VolumeKind::Csi(_)));
}

/// [PR52-A2-04] Deleting the `nodePublishSecretRef` of a running pod's
/// `requiresRepublish: true` inline CSI volume must not block unrelated
/// projected service-account token rotation on disk; the established CSI
/// publication stays intact, a `FailedMount` warning is recorded, and
/// recreating the Secret restores CSI republishing.
#[tokio::test(start_paused = true)]
async fn pr52_a2_04_missing_csi_dependency_does_not_block_projected_token_rotation() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec};
    use rk_kubelet::fake::FakeVerb;
    use rk_kubelet::volumes::VolumeKind;

    let h = Harness::start().await;
    let driver_name = "repub-inline.csi.example.com";

    let mut drv = CSIDriver::default();
    drv.metadata.name = driver_name.to_owned();
    drv.spec = CSIDriverSpec {
        volume_lifecycle_modes: vec!["Persistent".to_owned(), "Ephemeral".to_owned()],
        requires_republish: Some(true),
        ..CSIDriverSpec::default()
    };
    h.api.create(&drv).unwrap();

    let mut sec = v1::Secret::default();
    sec.metadata.name = "csi-inline-sec".to_owned();
    sec.metadata.namespace = NS.to_owned();
    sec.string_data = Some(BTreeMap::from([("k".to_owned(), "v1".to_owned())]));
    h.api.create(&sec).unwrap();

    let mut c = container("app");
    c.volume_mounts = vec![
        v1::VolumeMount {
            name: "ephem".to_owned(),
            mount_path: "/mnt/ephem".to_owned(),
            ..v1::VolumeMount::default()
        },
        v1::VolumeMount {
            name: "proj-tok".to_owned(),
            mount_path: "/var/run/token".to_owned(),
            ..v1::VolumeMount::default()
        },
    ];
    let mut p = pod("a2-04-pod", vec![c]);
    p.spec.service_account_name = "default".to_owned();
    p.spec.volumes = vec![
        vol(
            "ephem",
            v1::VolumeSource {
                csi: Some(Box::new(v1::CSIVolumeSource {
                    driver: driver_name.to_owned(),
                    node_publish_secret_ref: Some(Box::new(v1::LocalObjectReference {
                        name: "csi-inline-sec".to_owned(),
                    })),
                    ..v1::CSIVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "proj-tok",
            v1::VolumeSource {
                projected: Some(Box::new(v1::ProjectedVolumeSource {
                    sources: Some(vec![v1::VolumeProjection {
                        service_account_token: Some(Box::new(v1::ServiceAccountTokenProjection {
                            audience: "api".to_owned(),
                            expiration_seconds: Some(600),
                            path: "token".to_owned(),
                            user: None,
                        })),
                        ..v1::VolumeProjection::default()
                    }]),
                    ..v1::ProjectedVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
    ];

    let uid = h.create_pod(&p).metadata.uid;
    wait_until("running", Duration::from_secs(10), || {
        h.api
            .get::<v1::Pod>(NS, "a2-04-pod")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;

    let projected_token_bytes = || -> Option<Vec<u8>> {
        h.vols.plans(&uid)?.into_iter().find_map(|pl| {
            if pl.name == "proj-tok" {
                if let VolumeKind::Payload { payload, .. } = pl.kind {
                    return payload.get("token").map(|f| f.data.clone());
                }
            }
            None
        })
    };
    let csi_gen_and_secret = || -> Option<(u64, Option<String>)> {
        h.vols.plans(&uid)?.into_iter().find_map(|pl| {
            if pl.name == "ephem" {
                if let VolumeKind::Csi(c) = pl.kind {
                    return Some((c.republish_generation, c.publish_secrets.get("k").cloned()));
                }
            }
            None
        })
    };

    let tok1 = projected_token_bytes().expect("initial projected token");
    assert_eq!(csi_gen_and_secret(), Some((0, Some("v1".to_owned()))));
    assert_eq!(
        h.api.count(FakeVerb::CreateSubresource, "serviceaccounts"),
        1
    );

    // Delete the CSI publish Secret, shorten the server's granted TTL so the
    // rotated token bytes are distinguishable, and advance past 80 % (480 s)
    // and 100 % (600 s) of the projected token lifetime: the projected token
    // MUST rotate and materialize while the established CSI mount stays pinned.
    h.api
        .delete::<v1::Secret>(NS, "csi-inline-sec", None)
        .unwrap();
    h.api.cap_token_ttl(300);
    tokio::time::sleep(Duration::from_secs(650)).await;
    wait_until(
        "projected token rotated despite missing CSI secret",
        Duration::from_secs(30),
        || projected_token_bytes().is_some_and(|t| t != tok1),
    )
    .await;
    assert!(
        h.api.count(FakeVerb::CreateSubresource, "serviceaccounts") >= 2,
        "projected token must rotate while CSI publish secret is missing"
    );
    assert_eq!(
        csi_gen_and_secret(),
        Some((0, Some("v1".to_owned()))),
        "established CSI publication must stay pinned while secret is missing"
    );
    assert!(
        h.has_event("FailedMount", "csi-inline-sec"),
        "missing CSI dependency should emit a FailedMount warning"
    );

    // Recreate the Secret with updated content -> CSI republish recovers.
    let mut sec2 = v1::Secret::default();
    sec2.metadata.name = "csi-inline-sec".to_owned();
    sec2.metadata.namespace = NS.to_owned();
    sec2.string_data = Some(BTreeMap::from([("k".to_owned(), "v2".to_owned())]));
    h.api.create(&sec2).unwrap();
    wait_until(
        "CSI republish recovers after secret recreation",
        Duration::from_secs(120),
        || csi_gen_and_secret().is_some_and(|(g, v)| g > 0 && v.as_deref() == Some("v2")),
    )
    .await;
    h.kubelet.shutdown().await;
}

/// [PR52-A2-05] Updating `CSIDriver.spec.requiresRepublish` from `false` to
/// `true` (and adding `tokenRequests` / `podInfoOnMount`) on a running pod
/// must take effect on the next refresh (`Some(&prev)`) for both persistent
/// PVCs and inline ephemeral CSI volumes.
#[tokio::test]
async fn pr52_a2_05_enabling_requires_republish_on_running_driver_takes_effect() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec, TokenRequest as CsiTokenRequest};
    use rk_client_api::{CreateOptions, NamespaceScope, RkClient, UpdateOptions};
    use rk_kubelet::api::{CsiDriverObj, Typed};
    use rk_kubelet::volumes::{
        CSI_ATTR_POD_NAME, CSI_ATTR_SERVICE_ACCOUNT_TOKENS, ClaimSource, InlineCsiSource,
        fetch_volume_sources_with,
    };

    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ctx = RequestContext::new(Identity::new("system:node:n1"));
    let driver_name = "live-update.csi.example.com";

    let mut drv = CSIDriver::default();
    drv.metadata.name = driver_name.to_owned();
    drv.spec = CSIDriverSpec {
        attach_required: Some(false),
        volume_lifecycle_modes: vec!["Persistent".to_owned(), "Ephemeral".to_owned()],
        pod_info_on_mount: Some(false),
        requires_republish: Some(false),
        ..CSIDriverSpec::default()
    };
    api.create_typed(&ctx, &Typed(drv), &CreateOptions::default())
        .await
        .unwrap();

    let mut pvc = v1::PersistentVolumeClaim::default();
    pvc.metadata.name = "claim-live".to_owned();
    pvc.metadata.namespace = NS.to_owned();
    pvc.spec.volume_name = "pv-live".to_owned();
    pvc.status.phase = "Bound".to_owned();
    let created_pvc = api
        .create_typed(&ctx, &Typed(pvc), &CreateOptions::default())
        .await
        .unwrap();

    let mut pv = v1::PersistentVolume::default();
    pv.metadata.name = "pv-live".to_owned();
    pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: NS.to_owned(),
        name: "claim-live".to_owned(),
        uid: created_pvc.0.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: driver_name.to_owned(),
        volume_handle: "handle-live".to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    api.create_typed(&ctx, &Typed(pv), &CreateOptions::default())
        .await
        .unwrap();

    let mut c = container("app");
    c.volume_mounts = vec![
        v1::VolumeMount {
            name: "pvc-vol".to_owned(),
            mount_path: "/mnt/pvc".to_owned(),
            ..v1::VolumeMount::default()
        },
        v1::VolumeMount {
            name: "inline-vol".to_owned(),
            mount_path: "/mnt/inline".to_owned(),
            ..v1::VolumeMount::default()
        },
    ];
    let mut p = pod("a2-05-pod", vec![c]);
    p.metadata.uid = "pod-a2-05-uid".to_owned();
    p.spec.service_account_name = "default".to_owned();
    p.spec.volumes = vec![
        vol(
            "pvc-vol",
            v1::VolumeSource {
                persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                    claim_name: "claim-live".to_owned(),
                    read_only: false,
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "inline-vol",
            v1::VolumeSource {
                csi: Some(Box::new(v1::CSIVolumeSource {
                    driver: driver_name.to_owned(),
                    ..v1::CSIVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
    ];

    let now = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let src0 = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    let Some(ClaimSource::Csi(pvc0)) = src0.claims.get("claim-live") else {
        panic!("expected initial PVC Csi, got {:?}", src0.claims);
    };
    let Some(InlineCsiSource::Ready(inl0)) = src0.inline_csi.get("inline-vol") else {
        panic!("expected initial inline Csi, got {:?}", src0.inline_csi);
    };
    assert!(!pvc0.requires_republish && pvc0.republish_generation == 0);
    assert!(!inl0.requires_republish && inl0.republish_generation == 0);

    // Enable requiresRepublish, podInfoOnMount, and tokenRequests on the live driver.
    let mut updated: CsiDriverObj = api
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            driver_name,
            &rk_client_api::GetOptions::default(),
        )
        .await
        .unwrap();
    updated.0.spec.requires_republish = Some(true);
    updated.0.spec.pod_info_on_mount = Some(true);
    updated.0.spec.token_requests = vec![CsiTokenRequest {
        audience: "live-aud".to_owned(),
        expiration_seconds: Some(1800),
    }];
    api.update_typed(&ctx, &updated, &UpdateOptions::default())
        .await
        .unwrap();

    // Next refresh passing Some(&src0) must pick up the mutable policy update!
    let src1 = fetch_volume_sources_with(&api, &ctx, &p, Some(&src0), now, true)
        .await
        .unwrap();
    let Some(ClaimSource::Csi(pvc1)) = src1.claims.get("claim-live") else {
        panic!("expected refreshed PVC Csi, got {:?}", src1.claims);
    };
    let Some(InlineCsiSource::Ready(inl1)) = src1.inline_csi.get("inline-vol") else {
        panic!("expected refreshed inline Csi, got {:?}", src1.inline_csi);
    };
    for (label, csi) in [("pvc", pvc1), ("inline", inl1)] {
        assert!(
            csi.requires_republish,
            "{label}: requiresRepublish=true must take effect on refresh"
        );
        assert_eq!(
            csi.republish_generation, 1,
            "{label}: refresh must advance republish_generation"
        );
        assert_eq!(
            csi.publish_attributes
                .get(CSI_ATTR_POD_NAME)
                .map(String::as_str),
            Some("a2-05-pod"),
            "{label}: podInfoOnMount must be applied on refresh"
        );
        assert!(
            csi.publish_attributes
                .get(CSI_ATTR_SERVICE_ACCOUNT_TOKENS)
                .is_some_and(|t| t.contains("\"live-aud\"")),
            "{label}: tokenRequests must be delivered on refresh: {:?}",
            csi.publish_attributes
        );
    }
}

/// [PR52-A2-06] Inline CSI requests must omit `csi.storage.k8s.io/ephemeral`
/// (and all other pod-info keys) when `CSIDriver.spec.podInfoOnMount` is
/// disabled, and inject all five pod-info keys when `podInfoOnMount` is true.
#[tokio::test]
async fn pr52_a2_06_inline_csi_omits_ephemeral_attr_when_pod_info_on_mount_disabled() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec};
    use rk_client_api::{CreateOptions, NamespaceScope, RkClient, UpdateOptions};
    use rk_kubelet::api::{CsiDriverObj, Typed};
    use rk_kubelet::volumes::{
        CSI_ATTR_EPHEMERAL, CSI_ATTR_POD_NAME, CSI_ATTR_POD_NAMESPACE, CSI_ATTR_POD_UID,
        CSI_ATTR_SERVICE_ACCOUNT_NAME, VolumeKind, fetch_volume_sources_with,
    };

    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ctx = RequestContext::new(Identity::new("system:node:n1"));
    let driver_name = "no-podinfo-ephem.csi.example.com";

    let mut drv = CSIDriver::default();
    drv.metadata.name = driver_name.to_owned();
    drv.spec = CSIDriverSpec {
        volume_lifecycle_modes: vec!["Ephemeral".to_owned()],
        pod_info_on_mount: Some(false),
        ..CSIDriverSpec::default()
    };
    api.create_typed(&ctx, &Typed(drv), &CreateOptions::default())
        .await
        .unwrap();

    let mut c = container("app");
    c.volume_mounts.push(v1::VolumeMount {
        name: "ephem".to_owned(),
        mount_path: "/mnt/ephem".to_owned(),
        ..v1::VolumeMount::default()
    });
    let mut p = pod("a2-06-pod", vec![c]);
    p.metadata.uid = "pod-a2-06-uid".to_owned();
    p.spec.service_account_name = "my-sa".to_owned();
    p.spec.volumes = vec![vol(
        "ephem",
        v1::VolumeSource {
            csi: Some(Box::new(v1::CSIVolumeSource {
                driver: driver_name.to_owned(),
                ..v1::CSIVolumeSource::default()
            })),
            ..v1::VolumeSource::default()
        },
    )];

    let now = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let src_off = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    let plans_off = plan_volumes(&p, &src_off, &PodRuntimeFacts::default()).unwrap();
    let VolumeKind::Csi(v_off) = &plans_off[0].kind else {
        panic!("expected VolumeKind::Csi");
    };
    assert!(v_off.ephemeral);
    assert!(
        v_off.volume_attributes.is_empty(),
        "empty inline volumeAttributes must remain empty: {:?}",
        v_off.volume_attributes
    );
    assert!(
        v_off.publish_attributes.is_empty(),
        "podInfoOnMount=false must emit empty publish_attributes (no csi.storage.k8s.io/ephemeral): {:?}",
        v_off.publish_attributes
    );

    // Enabling podInfoOnMount=true injects all five pod-info keys.
    let mut updated: CsiDriverObj = api
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            driver_name,
            &rk_client_api::GetOptions::default(),
        )
        .await
        .unwrap();
    updated.0.spec.pod_info_on_mount = Some(true);
    api.update_typed(&ctx, &updated, &UpdateOptions::default())
        .await
        .unwrap();

    let src_on = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    let plans_on = plan_volumes(&p, &src_on, &PodRuntimeFacts::default()).unwrap();
    let VolumeKind::Csi(v_on) = &plans_on[0].kind else {
        panic!("expected VolumeKind::Csi");
    };
    assert_eq!(
        v_on.publish_attributes
            .get(CSI_ATTR_POD_NAME)
            .map(String::as_str),
        Some("a2-06-pod")
    );
    assert_eq!(
        v_on.publish_attributes
            .get(CSI_ATTR_POD_NAMESPACE)
            .map(String::as_str),
        Some(NS)
    );
    assert_eq!(
        v_on.publish_attributes
            .get(CSI_ATTR_POD_UID)
            .map(String::as_str),
        Some("pod-a2-06-uid")
    );
    assert_eq!(
        v_on.publish_attributes
            .get(CSI_ATTR_SERVICE_ACCOUNT_NAME)
            .map(String::as_str),
        Some("my-sa")
    );
    assert_eq!(
        v_on.publish_attributes
            .get(CSI_ATTR_EPHEMERAL)
            .map(String::as_str),
        Some("true")
    );
}

/// [PR52-A2-04-R2-01] First use of a previously unused inline CSI volume by a
/// late `ephemeralContainer` must neither block unrelated projected SA token
/// rotation when its Secret is missing nor first-publish from an unpublished
/// `sources(false)` cache entry if its Secret disappears before first setup.
#[tokio::test(start_paused = true)]
async fn pr52_a2_04_r2_01_late_ephemeral_container_isolates_and_never_uses_stale_cache() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec};
    use rk_client_api::{CreateOptions, DeleteOptions, NamespaceScope, RkClient};
    use rk_kubelet::api::{SecretObj, Typed};
    use rk_kubelet::volumes::{
        CsiMaterialization, InlineCsiSource, VolumeKind, fetch_volume_sources_for_pod,
        plan_independent_volumes, plan_resolved_csi_volumes, waiting_claims,
    };
    use std::collections::BTreeSet;

    let h = Harness::start().await;
    let driver_name = "late-ephem.csi.example.com";

    let mut drv = CSIDriver::default();
    drv.metadata.name = driver_name.to_owned();
    drv.spec = CSIDriverSpec {
        volume_lifecycle_modes: vec!["Persistent".to_owned(), "Ephemeral".to_owned()],
        requires_republish: Some(true),
        ..CSIDriverSpec::default()
    };
    h.api.create(&drv).unwrap();

    // Case 1: Pod starts with only `proj-tok` mounted; `ephem` is declared but
    // unused and its Secret does not exist.
    let mut c = container("app");
    c.volume_mounts.push(v1::VolumeMount {
        name: "proj-tok".to_owned(),
        mount_path: "/var/run/token".to_owned(),
        ..v1::VolumeMount::default()
    });
    let mut p = pod("a2-04-r2-01-pod", vec![c]);
    p.spec.service_account_name = "default".to_owned();
    p.spec.volumes = vec![
        vol(
            "ephem",
            v1::VolumeSource {
                csi: Some(Box::new(v1::CSIVolumeSource {
                    driver: driver_name.to_owned(),
                    node_publish_secret_ref: Some(Box::new(v1::LocalObjectReference {
                        name: "csi-late-sec".to_owned(),
                    })),
                    ..v1::CSIVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "proj-tok",
            v1::VolumeSource {
                projected: Some(Box::new(v1::ProjectedVolumeSource {
                    sources: Some(vec![v1::VolumeProjection {
                        service_account_token: Some(Box::new(v1::ServiceAccountTokenProjection {
                            audience: "api".to_owned(),
                            expiration_seconds: Some(600),
                            path: "token".to_owned(),
                            user: None,
                        })),
                        ..v1::VolumeProjection::default()
                    }]),
                    ..v1::ProjectedVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
    ];

    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_until("running", Duration::from_secs(10), || {
        h.api
            .get::<v1::Pod>(NS, "a2-04-r2-01-pod")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;

    let projected_token_bytes = || -> Option<Vec<u8>> {
        h.vols.plans(&uid)?.into_iter().find_map(|pl| {
            if pl.name == "proj-tok" {
                if let VolumeKind::Payload { payload, .. } = pl.kind {
                    return payload.get("token").map(|f| f.data.clone());
                }
            }
            None
        })
    };
    let tok1 = projected_token_bytes().expect("initial projected token");
    assert!(
        !h.vols
            .plans(&uid)
            .unwrap()
            .iter()
            .any(|pl| pl.name == "ephem"),
        "unused inline CSI volume must not be published initially"
    );

    // Append an ephemeral container mounting `ephem` while its Secret is missing.
    let mut updated_pod = h.api.get::<v1::Pod>(NS, "a2-04-r2-01-pod").unwrap();
    updated_pod
        .spec
        .ephemeral_containers
        .push(v1::EphemeralContainer {
            ephemeral_container_common: v1::EphemeralContainerCommon {
                name: "debug".to_owned(),
                image: "registry.local/debug:1".to_owned(),
                volume_mounts: vec![v1::VolumeMount {
                    name: "ephem".to_owned(),
                    mount_path: "/mnt/ephem".to_owned(),
                    ..v1::VolumeMount::default()
                }],
                ..v1::EphemeralContainerCommon::default()
            },
            target_container_name: String::new(),
        });
    h.api.force_update(&updated_pod).unwrap();
    h.api.cap_token_ttl(300);

    tokio::time::sleep(Duration::from_secs(650)).await;
    wait_until(
        "projected token rotated despite unresolved late ephemeral CSI volume",
        Duration::from_secs(30),
        || projected_token_bytes().is_some_and(|t| t != tok1),
    )
    .await;
    assert!(
        !h.vols
            .plans(&uid)
            .unwrap()
            .iter()
            .any(|pl| pl.name == "ephem"),
        "unresolved late ephemeral CSI volume must never be first-published"
    );
    h.kubelet.shutdown().await;

    // Case 2: `sources(false)` resolves `ephem` while its Secret exists BEFORE
    // `ephem` is materialized, then the Secret is deleted before refresh:
    // refresh must NOT reuse the unpublished cached plan for first publish.
    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ctx = RequestContext::new(Identity::new("system:node:n1"));
    api.create_typed(&ctx, &Typed(drv), &CreateOptions::default())
        .await
        .unwrap();
    let mut sec = v1::Secret::default();
    sec.metadata.name = "csi-late-sec".to_owned();
    sec.metadata.namespace = NS.to_owned();
    sec.string_data = Some(BTreeMap::from([("k".to_owned(), "stale-val".to_owned())]));
    api.create_typed(&ctx, &Typed(sec), &CreateOptions::default())
        .await
        .unwrap();

    let now = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let mounted_only_proj_set =
        CsiMaterialization::Mounted(BTreeSet::from(["proj-tok".to_owned()]));
    let mounted_only_proj =
        fetch_volume_sources_for_pod(&api, &ctx, &p, None, now, true, &mounted_only_proj_set)
            .await
            .unwrap();

    // Simulate `sources(false)` after ephemeralContainer appended, before setup.
    let cached = fetch_volume_sources_for_pod(
        &api,
        &ctx,
        &updated_pod,
        Some(&mounted_only_proj),
        now,
        false,
        &mounted_only_proj_set,
    )
    .await
    .unwrap();
    assert!(matches!(
        cached.inline_csi.get("ephem"),
        Some(InlineCsiSource::Ready(_))
    ));

    // Delete the Secret before first setup of `ephem`, then refresh.
    api.delete_typed::<SecretObj>(
        &ctx,
        NamespaceScope::namespaced(NS),
        "csi-late-sec",
        &DeleteOptions::default(),
    )
    .await
    .unwrap();
    let refreshed = fetch_volume_sources_for_pod(
        &api,
        &ctx,
        &updated_pod,
        Some(&cached),
        now,
        true,
        &mounted_only_proj_set,
    )
    .await
    .unwrap();
    assert!(
        matches!(
            refreshed.inline_csi.get("ephem"),
            Some(InlineCsiSource::Pending(m)) if m.contains("csi-late-sec")
        ),
        "unpublished cached CSI plan must never be reused after Secret deletion: {:?}",
        refreshed.inline_csi
    );
    let waiting = waiting_claims(&updated_pod, &refreshed);
    assert!(
        waiting.iter().any(|(name, _)| name == "ephem"),
        "waiting_claims must report pending late inline CSI volume: {waiting:?}"
    );
    let csi_plans =
        plan_resolved_csi_volumes(&updated_pod, &refreshed, &PodRuntimeFacts::default()).unwrap();
    assert!(
        !csi_plans.iter().any(|pl| pl.name == "ephem"),
        "must not emit a first-publish CSI plan from stale cache: {csi_plans:?}"
    );
    let ind_plans =
        plan_independent_volumes(&updated_pod, &refreshed, &PodRuntimeFacts::default()).unwrap();
    assert!(
        ind_plans.iter().any(|pl| pl.name == "proj-tok"),
        "independent projected volume must still be planned"
    );
}

/// [PR52-A2-04-R2-02] When a CSI refresh retry fails with an unrelated API
/// error (e.g. ConfigMap GET), `csi_refresh_retry` must advance its deadline
/// with backoff rather than spinning in a zero-delay retry loop.
#[tokio::test(start_paused = true)]
async fn pr52_a2_04_r2_02_failed_refresh_advances_csi_retry_deadline() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec};
    use rk_client_api::ClientError;
    use rk_kubelet::fake::FakeVerb;

    let h = Harness::start().await;
    let driver_name = "retry-backoff.csi.example.com";

    let mut drv = CSIDriver::default();
    drv.metadata.name = driver_name.to_owned();
    drv.spec = CSIDriverSpec {
        volume_lifecycle_modes: vec!["Persistent".to_owned(), "Ephemeral".to_owned()],
        requires_republish: Some(true),
        ..CSIDriverSpec::default()
    };
    h.api.create(&drv).unwrap();

    let mut sec = v1::Secret::default();
    sec.metadata.name = "csi-retry-sec".to_owned();
    sec.metadata.namespace = NS.to_owned();
    sec.string_data = Some(BTreeMap::from([("k".to_owned(), "v1".to_owned())]));
    h.api.create(&sec).unwrap();

    let mut cm = v1::ConfigMap::default();
    cm.metadata.name = "app-cm".to_owned();
    cm.metadata.namespace = NS.to_owned();
    cm.data = Some(BTreeMap::from([("k".to_owned(), "v1".to_owned())]));
    h.api.create(&cm).unwrap();

    let mut c = container("app");
    c.volume_mounts = vec![
        v1::VolumeMount {
            name: "ephem".to_owned(),
            mount_path: "/mnt/ephem".to_owned(),
            ..v1::VolumeMount::default()
        },
        v1::VolumeMount {
            name: "cfg".to_owned(),
            mount_path: "/etc/cfg".to_owned(),
            ..v1::VolumeMount::default()
        },
    ];
    let mut p = pod("a2-04-r2-02-pod", vec![c]);
    p.spec.volumes = vec![
        vol(
            "ephem",
            v1::VolumeSource {
                csi: Some(Box::new(v1::CSIVolumeSource {
                    driver: driver_name.to_owned(),
                    node_publish_secret_ref: Some(Box::new(v1::LocalObjectReference {
                        name: "csi-retry-sec".to_owned(),
                    })),
                    ..v1::CSIVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "cfg",
            v1::VolumeSource {
                config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                    local_object_reference: v1::LocalObjectReference {
                        name: "app-cm".to_owned(),
                    },
                    ..v1::ConfigMapVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
    ];

    h.create_pod(&p);
    wait_until("running", Duration::from_secs(10), || {
        h.api
            .get::<v1::Pod>(NS, "a2-04-r2-02-pod")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;

    // Delete CSI Secret and wait for the first isolated FailedMount (arms 1s
    // `csi_refresh_retry` deadline).
    h.api
        .delete::<v1::Secret>(NS, "csi-retry-sec", None)
        .unwrap();
    wait_until(
        "first isolated FailedMount",
        Duration::from_secs(120),
        || h.has_event("FailedMount", "csi-retry-sec"),
    )
    .await;

    // Delete the watched ConfigMap so the next refresh must perform a
    // live read even with a warm, watch-backed cache. The Pod keeps
    // its previously materialised files through the transport outage.
    assert!(h.api.count(FakeVerb::Watch, "configmaps") > 0);
    h.api.delete::<v1::ConfigMap>(NS, "app-cm", None).unwrap();
    // Inject continuous ConfigMap GET errors right before the 1s retry fires.
    for _ in 0..32 {
        h.api.inject_fault(
            FakeVerb::Get,
            "configmaps",
            ClientError::transport("injected cm outage"),
        );
    }
    let before = h.api.count(FakeVerb::Get, "configmaps");
    // Over the next 1.5s, the 1s due retry fires ONCE and advances its backoff
    // to +2s; a zero-delay loop would consume dozens of faults immediately.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let delta = h.api.count(FakeVerb::Get, "configmaps") - before;
    assert!(
        (1..=2).contains(&delta),
        "expected 1 retry followed by backoff (no zero-delay spin), got {delta} ConfigMap GETs"
    );
    assert!(h.has_event("FailedMount", "injected cm outage"));
    let consumed = || h.api.faults_taken(FakeVerb::Get, "configmaps");
    assert_eq!(consumed(), delta);
    // The next attempt belongs at roughly +3s, even though the
    // ConfigMap transport failure cut the previous attempt short.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(consumed(), delta, "the second retry arrived too early");
    wait_until(
        "the CSI retry remained armed",
        Duration::from_millis(1500),
        || consumed() > delta,
    )
    .await;
    assert_eq!(consumed(), delta + 1);
    h.kubelet.shutdown().await;
}

/// [PR52-A2-05-R2-01] If a same-name PVC/PV pair is deleted and replaced with
/// new UIDs / handle (or different driver / hostPath) while `requiresRepublish`
/// is enabled on the original driver, refresh must isolate the identity change,
/// mint zero replacement tokens, and retain the original CSI publication.
#[tokio::test]
async fn pr52_a2_05_r2_01_replacement_claim_identity_change_is_isolated() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec, TokenRequest as CsiTokenRequest};
    use rk_client_api::{CreateOptions, DeleteOptions, NamespaceScope, RkClient, UpdateOptions};
    use rk_kubelet::api::{CsiDriverObj, PvObj, PvcObj, Typed};
    use rk_kubelet::fake::FakeVerb;
    use rk_kubelet::volumes::{ClaimSource, fetch_volume_sources_with};

    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ctx = RequestContext::new(Identity::new("system:node:n1"));
    let driver_name = "id-guard.csi.example.com";

    let mut drv = CSIDriver::default();
    drv.metadata.name = driver_name.to_owned();
    drv.spec = CSIDriverSpec {
        attach_required: Some(false),
        pod_info_on_mount: Some(false),
        requires_republish: Some(false),
        ..CSIDriverSpec::default()
    };
    api.create_typed(&ctx, &Typed(drv), &CreateOptions::default())
        .await
        .unwrap();

    let mut pvc1 = v1::PersistentVolumeClaim::default();
    pvc1.metadata.name = "claim-id".to_owned();
    pvc1.metadata.namespace = NS.to_owned();
    pvc1.spec.volume_name = "pv-id-1".to_owned();
    pvc1.status.phase = "Bound".to_owned();
    let created_pvc1 = api
        .create_typed(&ctx, &Typed(pvc1), &CreateOptions::default())
        .await
        .unwrap();

    let mut pv1 = v1::PersistentVolume::default();
    pv1.metadata.name = "pv-id-1".to_owned();
    pv1.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv1.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: NS.to_owned(),
        name: "claim-id".to_owned(),
        uid: created_pvc1.0.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv1.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: driver_name.to_owned(),
        volume_handle: "handle-orig".to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    let created_pv1 = api
        .create_typed(&ctx, &Typed(pv1), &CreateOptions::default())
        .await
        .unwrap();

    let mut c = container("app");
    c.volume_mounts.push(v1::VolumeMount {
        name: "data".to_owned(),
        mount_path: "/mnt/data".to_owned(),
        ..v1::VolumeMount::default()
    });
    let mut p = pod("a2-05-r2-01-pod", vec![c]);
    p.metadata.uid = "pod-a2-05-r2-01-uid".to_owned();
    p.spec.service_account_name = "default".to_owned();
    p.spec.volumes = vec![vol(
        "data",
        v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: "claim-id".to_owned(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    )];

    let now = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let src0 = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    let Some(ClaimSource::Csi(orig)) = src0.claims.get("claim-id") else {
        panic!("expected initial Csi claim");
    };
    assert_eq!(orig.volume_handle, "handle-orig");
    assert_eq!(orig.pvc_uid, created_pvc1.0.metadata.uid);
    assert_eq!(orig.pv_uid, created_pv1.0.metadata.uid);

    // Replace same-name claim + PV with mutually bound new UIDs and a new handle.
    api.delete_typed::<PvcObj>(
        &ctx,
        NamespaceScope::namespaced(NS),
        "claim-id",
        &DeleteOptions::default(),
    )
    .await
    .unwrap();
    api.delete_typed::<PvObj>(
        &ctx,
        NamespaceScope::Cluster,
        "pv-id-1",
        &DeleteOptions::default(),
    )
    .await
    .unwrap();

    let mut pvc2 = v1::PersistentVolumeClaim::default();
    pvc2.metadata.name = "claim-id".to_owned();
    pvc2.metadata.namespace = NS.to_owned();
    pvc2.spec.volume_name = "pv-id-2".to_owned();
    pvc2.status.phase = "Bound".to_owned();
    let created_pvc2 = api
        .create_typed(&ctx, &Typed(pvc2), &CreateOptions::default())
        .await
        .unwrap();

    let mut pv2 = v1::PersistentVolume::default();
    pv2.metadata.name = "pv-id-2".to_owned();
    pv2.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv2.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: NS.to_owned(),
        name: "claim-id".to_owned(),
        uid: created_pvc2.0.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv2.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: driver_name.to_owned(),
        volume_handle: "handle-replacement".to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    api.create_typed(&ctx, &Typed(pv2), &CreateOptions::default())
        .await
        .unwrap();

    // Enable requiresRepublish + tokenRequests on the original driver.
    let mut updated_drv: CsiDriverObj = api
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            driver_name,
            &rk_client_api::GetOptions::default(),
        )
        .await
        .unwrap();
    updated_drv.0.spec.requires_republish = Some(true);
    updated_drv.0.spec.token_requests = vec![CsiTokenRequest {
        audience: "repub-aud".to_owned(),
        expiration_seconds: Some(600),
    }];
    api.update_typed(&ctx, &updated_drv, &UpdateOptions::default())
        .await
        .unwrap();

    // Refresh must keep original identity, isolate error, and mint 0 tokens.
    let src1 = fetch_volume_sources_with(&api, &ctx, &p, Some(&src0), now, true)
        .await
        .unwrap();
    let Some(ClaimSource::Csi(kept)) = src1.claims.get("claim-id") else {
        panic!("expected original Csi claim to be retained");
    };
    assert_eq!(
        kept.volume_handle, "handle-orig",
        "replacement claim must not retarget running pod to handle-replacement"
    );
    assert_eq!(kept.pv_name, "pv-id-1");
    assert_eq!(kept.pvc_uid, created_pvc1.0.metadata.uid);
    assert_eq!(kept.pv_uid, created_pv1.0.metadata.uid);
    assert!(
        src1.csi_refresh_errors
            .values()
            .any(|e| e.contains("refusing to retarget")),
        "expected isolated identity-change error: {:?}",
        src1.csi_refresh_errors
    );
    assert_eq!(
        api.count(FakeVerb::CreateSubresource, "serviceaccounts"),
        0,
        "must not mint replacement credentials for a replaced claim"
    );
}

/// [PR52-A2-05-R4-01] When a running pod with an existing `st.volumes` adds
/// an ephemeral container referencing two previously unused CSI claims A and B,
/// and A publishes on the host while B keeps the aggregate setup from
/// succeeding, the worker must union `st.volumes` with `csi_published` so A's
/// original identity guard survives: replacing A's PVC/PV and enabling
/// `requiresRepublish` + `tokenRequests` mints zero replacement tokens and
/// keeps A pinned to `handle-orig` even after B recovers.
#[tokio::test(start_paused = true)]
async fn pr52_a2_05_r4_01_partial_late_setup_retains_published_pvc_identity_guard() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec, TokenRequest as CsiTokenRequest};
    use rk_kubelet::fake::FakeVerb;
    use rk_kubelet::volumes::VolumeKind;

    // Finish the first setup before repeated debug-container errors can
    // exhaust the event recorder's burst allowance.
    let mut cfg = crate::harness::config();
    cfg.volume_refresh_interval = Duration::from_secs(1);
    let h = Harness::start_with(cfg).await;
    let driver_name = "partial-late.csi.example.com";

    let mut drv = CSIDriver::default();
    drv.metadata.name = driver_name.to_owned();
    drv.spec = CSIDriverSpec {
        attach_required: Some(false),
        requires_republish: Some(false),
        volume_lifecycle_modes: vec!["Persistent".to_owned()],
        ..CSIDriverSpec::default()
    };
    h.api.create(&drv).unwrap();
    // Only A acquires a token policy. A request by a healthy sibling
    // would otherwise be indistinguishable in the API request counter.
    let sibling = "partial-sibling.csi.example.com";
    drv.metadata.name = sibling.to_owned();
    h.api.create(&drv).unwrap();

    let create_bound_pair = |claim: &str, pv_name: &str, handle: &str| {
        let mut pvc = v1::PersistentVolumeClaim::default();
        pvc.metadata.name = claim.to_owned();
        pvc.metadata.namespace = NS.to_owned();
        pvc.spec.volume_name = pv_name.to_owned();
        let mut created_pvc = h.api.create(&pvc).unwrap();
        // As on the real API, create drops status. Complete the binding
        // before making either volume visible to the running worker.
        created_pvc.status.phase = "Bound".to_owned();
        let created_pvc = h.api.force_update_status(&created_pvc).unwrap();
        assert_eq!(created_pvc.status.phase, "Bound");

        let mut pv = v1::PersistentVolume::default();
        pv.metadata.name = pv_name.to_owned();
        pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
            namespace: NS.to_owned(),
            name: claim.to_owned(),
            uid: created_pvc.metadata.uid.clone(),
            ..v1::ObjectReference::default()
        }));
        pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
            driver: if claim == "claim-b" {
                sibling
            } else {
                driver_name
            }
            .to_owned(),
            volume_handle: handle.to_owned(),
            ..v1::CSIPersistentVolumeSource::default()
        }));
        let created_pv = h.api.create(&pv).unwrap();
        (created_pvc, created_pv)
    };

    let (pvc_a1, pv_a1) = create_bound_pair("claim-a", "pv-a-1", "handle-orig");
    let _ = create_bound_pair("claim-b", "pv-b-1", "handle-b");

    let mut c = container("app");
    c.volume_mounts.push(v1::VolumeMount {
        name: "proj-tok".to_owned(),
        mount_path: "/var/run/token".to_owned(),
        ..v1::VolumeMount::default()
    });
    let mut p = pod("a2-05-r4-01-pod", vec![c]);
    p.spec.service_account_name = "default".to_owned();
    p.spec.volumes = vec![
        vol(
            "proj-tok",
            v1::VolumeSource {
                projected: Some(Box::new(v1::ProjectedVolumeSource {
                    sources: Some(vec![v1::VolumeProjection {
                        service_account_token: Some(Box::new(v1::ServiceAccountTokenProjection {
                            audience: "api".to_owned(),
                            expiration_seconds: Some(3600),
                            path: "token".to_owned(),
                            user: None,
                        })),
                        ..v1::VolumeProjection::default()
                    }]),
                    ..v1::ProjectedVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "vol-a",
            v1::VolumeSource {
                persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                    claim_name: "claim-a".to_owned(),
                    read_only: false,
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "vol-b",
            v1::VolumeSource {
                persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                    claim_name: "claim-b".to_owned(),
                    read_only: false,
                })),
                ..v1::VolumeSource::default()
            },
        ),
    ];

    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_until("running", Duration::from_secs(10), || {
        h.api
            .get::<v1::Pod>(NS, "a2-05-r4-01-pod")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;

    // Simulate aggregate CSI setup failing (B times out) after the host has
    // already published A (`handle-orig`), while `st.volumes` still holds only
    // `proj-tok`.
    h.vols.fail_csi_setups(true);
    let mut updated_pod = h.api.get::<v1::Pod>(NS, "a2-05-r4-01-pod").unwrap();
    updated_pod
        .spec
        .ephemeral_containers
        .push(v1::EphemeralContainer {
            ephemeral_container_common: v1::EphemeralContainerCommon {
                name: "debug".to_owned(),
                image: "registry.local/debug:1".to_owned(),
                volume_mounts: vec![
                    v1::VolumeMount {
                        name: "vol-a".to_owned(),
                        mount_path: "/mnt/a".to_owned(),
                        ..v1::VolumeMount::default()
                    },
                    v1::VolumeMount {
                        name: "vol-b".to_owned(),
                        mount_path: "/mnt/b".to_owned(),
                        ..v1::VolumeMount::default()
                    },
                ],
                ..v1::EphemeralContainerCommon::default()
            },
            target_container_name: String::new(),
        });
    h.api.force_update(&updated_pod).unwrap();

    // Let one periodic refresh run so the worker fetches A (handle-orig) + B
    // and hits the injected CSI setup failure (leaving `st.volumes` without A).
    wait_until(
        "first partial setup failure observed",
        Duration::from_secs(20),
        || h.has_event("FailedMount", "injected CSI publication hold"),
    )
    .await;
    h.vols.mark_csi_published(&uid, "vol-a");

    // Replace claim-a + pv-a-1 with a mutually bound new pair and enable
    // requiresRepublish + a unique token audience on the driver.
    h.api
        .delete::<v1::PersistentVolumeClaim>(NS, "claim-a", None)
        .unwrap();
    h.api
        .delete::<v1::PersistentVolume>("", "pv-a-1", None)
        .unwrap();
    let _ = create_bound_pair("claim-a", "pv-a-2", "handle-replacement");
    let mut updated_drv = h.api.get::<CSIDriver>("", driver_name).unwrap();
    updated_drv.spec.requires_republish = Some(true);
    updated_drv.spec.token_requests = vec![CsiTokenRequest {
        audience: "r4-01-replacement-aud".to_owned(),
        expiration_seconds: Some(600),
    }];
    h.api.force_update(&updated_drv).unwrap();

    let tokens_before = h.api.count(FakeVerb::CreateSubresource, "serviceaccounts");
    wait_until(
        "identity guard rejects replacement for host-published vol-a",
        Duration::from_secs(30),
        || h.has_event("FailedMount", "refusing to retarget"),
    )
    .await;
    assert_eq!(
        h.api.count(FakeVerb::CreateSubresource, "serviceaccounts"),
        tokens_before,
        "must not mint replacement tokens for partially published vol-a"
    );
    assert!(
        h.vols
            .csi_held_targets(&uid)
            .iter()
            .any(|s| s.contains("vol-a")),
        "vol-a must be explicitly held after identity mismatch"
    );

    // Restore B so aggregate setup succeeds: vol-a must remain pinned to
    // handle-orig / pv-a-1 / original UIDs and stay refresh_held.
    h.vols.fail_csi_setups(false);
    wait_until(
        "aggregate setup completes once B recovers",
        Duration::from_secs(30),
        || {
            h.vols
                .plans(&uid)
                .is_some_and(|pls| pls.iter().any(|pl| pl.name == "vol-b"))
        },
    )
    .await;
    let plans = h.vols.plans(&uid).unwrap();
    let vol_a = plans
        .iter()
        .find_map(|pl| match &pl.kind {
            VolumeKind::Csi(v) if pl.name == "vol-a" => Some(v.as_ref()),
            _ => None,
        })
        .expect("vol-a plan present");
    assert_eq!(vol_a.volume_handle, "handle-orig");
    assert_eq!(vol_a.pv_name, "pv-a-1");
    assert_eq!(vol_a.pvc_uid, pvc_a1.metadata.uid);
    assert_eq!(vol_a.pv_uid, pv_a1.metadata.uid);
    assert!(vol_a.refresh_held, "vol-a must remain refresh_held");
    h.kubelet.shutdown().await;
}

/// [PR52-A2-05-R4-02] Refreshing an unchanged Retain adopted `local-path` PV
/// after enabling `requiresRepublish` + `tokenRequests` on
/// `local.csi.rustkube.io` must not report a source-kind change, must mint
/// zero tokens, and must preserve local semantics, while true native CSI ->
/// hostPath drift must still be held.
#[tokio::test]
async fn pr52_a2_05_r4_02_adopted_local_pv_ignores_builtin_republish_while_native_drift_held() {
    use rk_api_storage::{CSIDriver, CSIDriverSpec, TokenRequest as CsiTokenRequest};
    use rk_client_api::{
        CreateOptions, DeleteOptions, Identity, NamespaceScope, RequestContext, RkClient,
        UpdateOptions,
    };
    use rk_kubelet::api::{CsiDriverObj, PvObj, Typed};
    use rk_kubelet::clock::SystemClock;
    use rk_kubelet::fake::{FakeApiServer, FakeVerb};
    use rk_kubelet::volumes::{ClaimSource, fetch_volume_sources_with};

    const BUILTIN_DRIVER: &str = "local.csi.rustkube.io";

    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ctx = RequestContext::new(Identity::new("system:node:n1"));

    let mut drv = CSIDriver::default();
    drv.metadata.name = BUILTIN_DRIVER.to_owned();
    drv.spec = CSIDriverSpec {
        attach_required: Some(false),
        requires_republish: Some(false),
        volume_lifecycle_modes: vec!["Persistent".to_owned()],
        ..CSIDriverSpec::default()
    };
    api.create_typed(&ctx, &Typed(drv), &CreateOptions::default())
        .await
        .unwrap();

    // 1. Adopted Retain rancher.io/local-path local PV (lacks spec.csi).
    let mut pvc_adopt = v1::PersistentVolumeClaim::default();
    pvc_adopt.metadata.name = "claim-adopt".to_owned();
    pvc_adopt.metadata.namespace = NS.to_owned();
    pvc_adopt.spec.volume_name = "pvc-adopt-1".to_owned();
    pvc_adopt.status.phase = "Bound".to_owned();
    let created_pvc_adopt = api
        .create_typed(&ctx, &Typed(pvc_adopt), &CreateOptions::default())
        .await
        .unwrap();

    let mut pv_adopt = v1::PersistentVolume::default();
    pv_adopt.metadata.name = "pvc-adopt-1".to_owned();
    pv_adopt.metadata.annotations = Some(BTreeMap::from([(
        "pv.kubernetes.io/provisioned-by".to_owned(),
        "rancher.io/local-path".to_owned(),
    )]));
    pv_adopt.spec.storage_class_name = "local-path".to_owned();
    pv_adopt.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
    pv_adopt.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv_adopt.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: NS.to_owned(),
        name: "claim-adopt".to_owned(),
        uid: created_pvc_adopt.0.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv_adopt.spec.persistent_volume_source.local = Some(Box::new(v1::LocalVolumeSource {
        path: "/opt/local-path-provisioner/pvc-adopt-1_default_data".to_owned(),
        fs_type: None,
    }));
    api.create_typed(&ctx, &Typed(pv_adopt), &CreateOptions::default())
        .await
        .unwrap();

    // 2. Native CSI PV on the same built-in driver.
    let mut pvc_native = v1::PersistentVolumeClaim::default();
    pvc_native.metadata.name = "claim-native".to_owned();
    pvc_native.metadata.namespace = NS.to_owned();
    pvc_native.spec.volume_name = "pv-native-1".to_owned();
    pvc_native.status.phase = "Bound".to_owned();
    let created_pvc_native = api
        .create_typed(&ctx, &Typed(pvc_native), &CreateOptions::default())
        .await
        .unwrap();

    let mut pv_native = v1::PersistentVolume::default();
    pv_native.metadata.name = "pv-native-1".to_owned();
    pv_native.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv_native.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: NS.to_owned(),
        name: "claim-native".to_owned(),
        uid: created_pvc_native.0.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv_native.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: BUILTIN_DRIVER.to_owned(),
        volume_handle: "native-handle-1".to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    api.create_typed(&ctx, &Typed(pv_native), &CreateOptions::default())
        .await
        .unwrap();

    let mut c = container("app");
    c.volume_mounts = vec![
        v1::VolumeMount {
            name: "adopted".to_owned(),
            mount_path: "/mnt/adopted".to_owned(),
            ..v1::VolumeMount::default()
        },
        v1::VolumeMount {
            name: "native".to_owned(),
            mount_path: "/mnt/native".to_owned(),
            ..v1::VolumeMount::default()
        },
    ];
    let mut p = pod("a2-05-r4-02-pod", vec![c]);
    p.spec.service_account_name = "default".to_owned();
    p.spec.volumes = vec![
        vol(
            "adopted",
            v1::VolumeSource {
                persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                    claim_name: "claim-adopt".to_owned(),
                    read_only: false,
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "native",
            v1::VolumeSource {
                persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                    claim_name: "claim-native".to_owned(),
                    read_only: false,
                })),
                ..v1::VolumeSource::default()
            },
        ),
    ];

    let now = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let src0 = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    let Some(ClaimSource::Csi(orig_adopt)) = src0.claims.get("claim-adopt") else {
        panic!("expected adopted local-path PV to resolve as Csi");
    };
    assert!(orig_adopt.adopted_local);
    assert!(!orig_adopt.requires_republish);
    let Some(ClaimSource::Csi(orig_native)) = src0.claims.get("claim-native") else {
        panic!("expected native CSI PV to resolve as Csi");
    };
    assert!(!orig_native.adopted_local);

    // Enable requiresRepublish + tokenRequests on local.csi.rustkube.io and
    // mutate ONLY the native PV into a hostPath PV (adopted PV stays unchanged).
    let mut updated_drv: CsiDriverObj = api
        .get_typed(
            &ctx,
            NamespaceScope::Cluster,
            BUILTIN_DRIVER,
            &rk_client_api::GetOptions::default(),
        )
        .await
        .unwrap();
    updated_drv.0.spec.requires_republish = Some(true);
    updated_drv.0.spec.token_requests = vec![CsiTokenRequest {
        audience: "local-repub-aud".to_owned(),
        expiration_seconds: Some(600),
    }];
    api.update_typed(&ctx, &updated_drv, &UpdateOptions::default())
        .await
        .unwrap();

    api.delete_typed::<PvObj>(
        &ctx,
        NamespaceScope::Cluster,
        "pv-native-1",
        &DeleteOptions::default(),
    )
    .await
    .unwrap();
    let mut pv_hp = v1::PersistentVolume::default();
    pv_hp.metadata.name = "pv-native-1".to_owned();
    pv_hp.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv_hp.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: NS.to_owned(),
        name: "claim-native".to_owned(),
        uid: created_pvc_native.0.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv_hp.spec.persistent_volume_source.host_path = Some(Box::new(v1::HostPathVolumeSource {
        path: "/var/tmp/hijack".to_owned(),
        type_: Some("DirectoryOrCreate".to_owned()),
    }));
    api.create_typed(&ctx, &Typed(pv_hp), &CreateOptions::default())
        .await
        .unwrap();

    let src1 = fetch_volume_sources_with(&api, &ctx, &p, Some(&src0), now, true)
        .await
        .unwrap();

    // Adopted PV: ZERO identity-change warning, ZERO tokens, unchanged local semantics.
    assert!(
        !src1.csi_refresh_errors.contains_key("claim/claim-adopt"),
        "unchanged adopted local-path PV must not report identity change: {:?}",
        src1.csi_refresh_errors
    );
    let Some(ClaimSource::Csi(kept_adopt)) = src1.claims.get("claim-adopt") else {
        panic!("expected adopted PV retained");
    };
    assert!(kept_adopt.adopted_local);
    assert!(!kept_adopt.refresh_held);
    assert!(!kept_adopt.requires_republish);
    assert_eq!(kept_adopt.fs_group_policy, orig_adopt.fs_group_policy);

    // Native CSI -> hostPath drift: MUST still be held with error and zero tokens.
    let native_err = src1
        .csi_refresh_errors
        .get("claim/claim-native")
        .expect("native CSI -> hostPath drift must record refresh error");
    assert!(
        native_err.contains("refusing to retarget"),
        "unexpected error: {native_err}"
    );
    let Some(ClaimSource::Csi(kept_native)) = src1.claims.get("claim-native") else {
        panic!("expected original native CSI PV retained");
    };
    assert_eq!(kept_native.volume_handle, "native-handle-1");
    assert!(kept_native.refresh_held);
    assert_eq!(
        api.count(FakeVerb::CreateSubresource, "serviceaccounts"),
        0,
        "neither unchanged adopted PV nor held native drift may mint tokens"
    );
}

async fn published_inline(cfg: rk_kubelet::KubeletConfig) -> (Harness, String) {
    use rk_api_storage::{CSIDriver, CSIDriverSpec};
    let h = Harness::start_with(cfg).await;
    let driver_name = "inline-holds-kubelet.csi.example.com";

    let mut drv = CSIDriver::default();
    driver_name.clone_into(&mut drv.metadata.name);
    drv.spec = CSIDriverSpec {
        volume_lifecycle_modes: vec!["Persistent".to_owned(), "Ephemeral".to_owned()],
        requires_republish: Some(true),
        ..CSIDriverSpec::default()
    };
    h.api.create(&drv).expect("register inline driver");

    let mut sec = v1::Secret::default();
    "r4-inline-sec".clone_into(&mut sec.metadata.name);
    NS.clone_into(&mut sec.metadata.namespace);
    sec.string_data = Some(BTreeMap::from([("k".to_owned(), "v1".to_owned())]));
    h.api
        .create(&sec)
        .expect("create initial inline dependency");

    let mut c = container("app");
    c.volume_mounts = vec![
        v1::VolumeMount {
            name: "ephem".to_owned(),
            mount_path: "/mnt/ephem".to_owned(),
            ..v1::VolumeMount::default()
        },
        v1::VolumeMount {
            name: "proj-tok".to_owned(),
            mount_path: "/var/run/token".to_owned(),
            ..v1::VolumeMount::default()
        },
    ];
    let mut p = pod("a2-04-r4-kubelet-pod", vec![c]);
    "default".clone_into(&mut p.spec.service_account_name);
    p.spec.volumes = vec![
        vol(
            "ephem",
            v1::VolumeSource {
                csi: Some(Box::new(v1::CSIVolumeSource {
                    driver: driver_name.to_owned(),
                    node_publish_secret_ref: Some(Box::new(v1::LocalObjectReference {
                        name: "r4-inline-sec".to_owned(),
                    })),
                    ..v1::CSIVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
        vol(
            "proj-tok",
            v1::VolumeSource {
                projected: Some(Box::new(v1::ProjectedVolumeSource {
                    sources: Some(vec![v1::VolumeProjection {
                        service_account_token: Some(Box::new(v1::ServiceAccountTokenProjection {
                            audience: "api".to_owned(),
                            expiration_seconds: Some(600),
                            path: "token".to_owned(),
                            user: None,
                        })),
                        ..v1::VolumeProjection::default()
                    }]),
                    ..v1::ProjectedVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
    ];

    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_until("running", Duration::from_secs(10), || {
        h.api
            .get::<v1::Pod>(NS, "a2-04-r4-kubelet-pod")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;

    assert!(h.vols.csi_held_targets(&uid).is_empty());
    (h, uid)
}

/// [PR52-A2-04-R4-01/02] Kubelet propagates explicit per-target CSI holds via
/// `hold_csi_targets` and marks retained established plans `refresh_held` when
/// an inline CSI Secret disappears, while rotating independent projections and
/// clearing `refresh_held` once v2 is restored.
#[tokio::test(start_paused = true)]
async fn pr52_a2_04_r4_01_and_02_kubelet_emits_explicit_per_target_holds_and_rotates_projection() {
    use rk_kubelet::volumes::VolumeKind;

    let (h, uid) = published_inline(crate::harness::config()).await;
    let ephem_state = || -> Option<(bool, Option<String>)> {
        h.vols.plans(&uid)?.into_iter().find_map(|pl| {
            if pl.name == "ephem" {
                if let VolumeKind::Csi(v) = pl.kind {
                    return Some((v.refresh_held, v.publish_secrets.get("k").cloned()));
                }
            }
            None
        })
    };
    let projected_token = || -> Option<Vec<u8>> {
        h.vols.plans(&uid)?.into_iter().find_map(|pl| {
            if pl.name == "proj-tok" {
                if let VolumeKind::Payload { payload, .. } = pl.kind {
                    return payload.get("token").map(|f| f.data.clone());
                }
            }
            None
        })
    };
    let tok1 = projected_token().expect("initial token");
    assert_eq!(ephem_state(), Some((false, Some("v1".to_owned()))));

    // Delete Secret: worker must emit hold_csi_targets({"ephem"}), mark the
    // retained plan refresh_held == true, and still rotate proj-tok.
    h.api
        .delete::<v1::Secret>(NS, "r4-inline-sec", None)
        .unwrap();
    h.api.cap_token_ttl(300);
    tokio::time::sleep(Duration::from_secs(650)).await;
    wait_until(
        "hold emitted and projected token rotated",
        Duration::from_secs(30),
        || {
            projected_token().is_some_and(|t| t != tok1)
                && h.vols
                    .csi_held_targets(&uid)
                    .iter()
                    .any(|s| s.contains("ephem"))
                && ephem_state() == Some((true, Some("v1".to_owned())))
        },
    )
    .await;

    // Restore Secret with v2: plan clears refresh_held and delivers v2.
    let mut sec2 = v1::Secret::default();
    sec2.metadata.name = "r4-inline-sec".to_owned();
    sec2.metadata.namespace = NS.to_owned();
    sec2.string_data = Some(BTreeMap::from([("k".to_owned(), "v2".to_owned())]));
    h.api.create(&sec2).unwrap();
    wait_until("ephem resumes with v2", Duration::from_secs(120), || {
        ephem_state() == Some((false, Some("v2".to_owned())))
    })
    .await;
    h.kubelet.shutdown().await;
}

fn add_config_debug(h: &Harness, pod_name: &str, debug_name: &str) {
    let mut p = h
        .api
        .get::<v1::Pod>(NS, pod_name)
        .expect("update debug pod");
    p.spec.ephemeral_containers.push(v1::EphemeralContainer {
        ephemeral_container_common: v1::EphemeralContainerCommon {
            name: debug_name.to_owned(),
            image: "registry.local/debug:1".to_owned(),
            env_from: vec![v1::EnvFromSource {
                config_map_ref: Some(Box::new(v1::ConfigMapEnvSource {
                    local_object_reference: v1::LocalObjectReference {
                        name: "debug-config".to_owned(),
                    },
                    ..v1::ConfigMapEnvSource::default()
                })),
                ..v1::EnvFromSource::default()
            }],
            ..v1::EphemeralContainerCommon::default()
        },
        target_container_name: String::new(),
    });
    h.api.force_update(&p).expect("update debug pod");
}

/// A cache miss for an unrelated environment variable must not prevent an
/// already published inline volume from pausing its independent retries.
#[tokio::test(start_paused = true)]
async fn pr52_a2_04_config_read_failure_still_pauses_inline_target() {
    let mut cfg = crate::harness::config();
    cfg.volume_refresh_interval = Duration::from_secs(3600);
    let (h, uid) = published_inline(cfg).await;
    h.api
        .delete::<v1::Secret>(NS, "r4-inline-sec", None)
        .unwrap();
    for _ in 0..64 {
        h.api.inject_fault(
            FakeVerb::Get,
            "configmaps",
            rk_client_api::ClientError::transport("debug config unavailable"),
        );
    }
    add_config_debug(&h, "a2-04-r4-kubelet-pod", "debug");
    wait_until("configuration read failed", Duration::from_secs(20), || {
        h.api.faults_taken(FakeVerb::Get, "configmaps") > 0
    })
    .await;
    assert!(
        h.vols
            .csi_held_targets(&uid)
            .iter()
            .any(|set| set.contains("ephem")),
        "a ConfigMap error prevented inline hold discovery"
    );
    assert!(h.has_event("FailedMount", "inline/ephem"));
    h.kubelet.shutdown().await;
}

/// Re-reading a binding while building a container environment can park a
/// mounted volume even though there is no regular republish deadline. Only
/// a fresh setup with the resolved binding can remove the manager's hold.
#[tokio::test(start_paused = true)]
async fn pr52_a2_04_container_hold_retries_fresh_setup_before_periodic_tick() {
    let mut cfg = crate::harness::config();
    cfg.volume_refresh_interval = Duration::from_secs(3600);
    let h = Harness::start_with(cfg).await;
    let dir = tempfile::tempdir().unwrap();
    bound_csi_claim_with(&h, "kept-data", None, "unused", "local", |pv| {
        into_local_pv(pv, dir.path());
        pv.spec.storage_class_name = "local-path".to_owned();
        pv.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
        pv.spec.node_affinity = required_hostname(crate::harness::NODE);
    });
    let mut cm = v1::ConfigMap::default();
    cm.metadata.name = "debug-config".to_owned();
    cm.metadata.namespace = NS.to_owned();
    cm.data = Some(BTreeMap::from([("MODE".to_owned(), "debug".to_owned())]));
    h.api.create(&cm).unwrap();
    let uid = h
        .create_pod(&claim_pod("local-retry", "kept-data", false))
        .metadata
        .uid;
    wait_until("local running", Duration::from_secs(60), || {
        h.pod("local-retry")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let setups = h.vols.setup_count(&uid);
    let reads = h.api.count(FakeVerb::Get, "persistentvolumeclaims");
    h.api.inject_fault(
        FakeVerb::Get,
        "persistentvolumeclaims",
        rk_client_api::ClientError::transport("temporary binding read failure"),
    );
    add_config_debug(&h, "local-retry", "debug");
    wait_until("manager observed the hold", Duration::from_secs(20), || {
        h.vols
            .csi_held_targets(&uid)
            .iter()
            .any(|set| set.contains("data"))
    })
    .await;
    wait_until("fresh setup releases the hold", Duration::from_secs(15), || {
        h.vols.setup_count(&uid) > setups && h.vols.plans(&uid).is_some_and(|plans|
            plans.iter().any(|p| p.name == "data" &&
                matches!(&p.kind, rk_kubelet::volumes::VolumeKind::Csi(v) if v.adopted_local && !v.refresh_held)))
    }).await;
    assert!(h.api.count(FakeVerb::Get, "persistentvolumeclaims") >= reads + 2);
    assert_eq!(h.pod("local-retry").unwrap().metadata.uid, uid);
    h.kubelet.shutdown().await;
}

/// Container environment lookups can observe a missing inline dependency
/// before the first periodic refresh or token rotation.
#[tokio::test(start_paused = true)]
async fn pr52_a2_04_container_source_read_pauses_republish() {
    let mut cfg = crate::harness::config();
    cfg.volume_refresh_interval = Duration::from_secs(3600);
    let (h, uid) = published_inline(cfg).await;
    let mut cm = v1::ConfigMap::default();
    cm.metadata.name = "debug-config".to_owned();
    cm.metadata.namespace = NS.to_owned();
    cm.data = Some(BTreeMap::from([("MODE".to_owned(), "debug".to_owned())]));
    h.api.create(&cm).unwrap();
    h.api
        .delete::<v1::Secret>(NS, "r4-inline-sec", None)
        .unwrap();
    let reads = h.api.count(FakeVerb::Get, "secrets");
    add_config_debug(&h, "a2-04-r4-kubelet-pod", "debug");
    wait_until("debug container started", Duration::from_secs(20), || {
        h.api
            .get::<v1::Pod>(NS, "a2-04-r4-kubelet-pod")
            .is_some_and(|pod| {
                pod.status
                    .ephemeral_container_statuses
                    .iter()
                    .any(|c| c.name == "debug" && c.state.running.is_some())
            })
    })
    .await;
    assert!(h.api.count(FakeVerb::Get, "secrets") > reads);
    assert!(
        h.vols
            .csi_held_targets(&uid)
            .iter()
            .any(|set| set.contains("ephem")),
        "container config read lost the CSI hold"
    );
    h.kubelet.shutdown().await;
}

/// An unrelated projection error may abort setup, but the missing dependency
/// seen during the same read must still stop an independently scheduled retry.
#[tokio::test(start_paused = true)]
async fn pr52_a2_04_projected_token_failure_preserves_inline_hold() {
    let mut cfg = crate::harness::config();
    cfg.volume_refresh_interval = Duration::from_secs(3600);
    let (h, uid) = published_inline(cfg).await;
    let before = h.vols.plans(&uid).unwrap();
    let reads = h.api.count(FakeVerb::Get, "secrets");
    h.api
        .delete::<v1::Secret>(NS, "r4-inline-sec", None)
        .unwrap();
    for _ in 0..16 {
        h.api.inject_fault(
            FakeVerb::CreateSubresource,
            "serviceaccounts",
            rk_client_api::ClientError::transport("projection temporarily unavailable"),
        );
    }
    tokio::time::sleep(Duration::from_secs(485)).await;
    wait_until("renewal failed", Duration::from_secs(20), || {
        h.api
            .faults_taken(FakeVerb::CreateSubresource, "serviceaccounts")
            > 0
    })
    .await;
    assert!(h.api.count(FakeVerb::Get, "secrets") > reads);
    assert_eq!(before, h.vols.plans(&uid).unwrap());
    assert!(
        h.vols
            .csi_held_targets(&uid)
            .iter()
            .any(|set| set.contains("ephem")),
        "a failed projection discarded the CSI hold"
    );
    assert!(
        h.has_event("FailedMount", "inline/ephem"),
        "a failed projection hid the CSI error"
    );
    h.kubelet.shutdown().await;
}

/// A retained local directory has a stable handle derived from the PV name.
/// Driver policy, path identity and ownership consent are independent.
#[tokio::test]
async fn pr52_a2_05_adopted_local_refresh_rechecks_binding_and_directory() {
    use rk_kubelet::volumes::{ClaimSource, fetch_volume_sources_with};
    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ctx = RequestContext::new(Identity::new("system:node:n1"));
    let mut claim = v1::PersistentVolumeClaim::default();
    claim.metadata.name = "bound".to_owned();
    claim.metadata.namespace = NS.to_owned();
    claim.spec.volume_name = "local-volume".to_owned();
    claim.status.phase = "Bound".to_owned();
    let claim = api.create(&claim).unwrap();
    let mut pv = v1::PersistentVolume::default();
    pv.metadata.name = claim.spec.volume_name.clone();
    pv.spec.storage_class_name = "local-path".to_owned();
    pv.spec.persistent_volume_reclaim_policy = "Retain".into();
    pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: NS.to_owned(),
        name: claim.metadata.name.clone(),
        uid: claim.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    let path = "/opt/local-path-provisioner/retained";
    pv.spec.persistent_volume_source.local = Some(Box::new(v1::LocalVolumeSource {
        path: path.into(),
        fs_type: None,
    }));
    let original = api.create(&pv).unwrap();
    let mut app = container("app");
    app.volume_mounts = vec![v1::VolumeMount {
        name: "dir".into(),
        mount_path: "/mnt/data".into(),
        ..v1::VolumeMount::default()
    }];
    let mut p = pod("directory", vec![app]);
    p.spec.volumes = vec![vol(
        "dir",
        v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: claim.metadata.name.clone(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    )];
    let now = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let first = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    let Some(ClaimSource::Csi(initial)) = first.claims.get("bound") else {
        panic!("expected adopted publication")
    };
    assert!(initial.adopted_local);
    let mut changed_path = original.clone();
    changed_path
        .spec
        .persistent_volume_source
        .local
        .as_mut()
        .unwrap()
        .path
        .push_str("-new");
    let mut changed_kind = original.clone();
    changed_kind.spec.persistent_volume_source.local = None;
    changed_kind.spec.persistent_volume_source.host_path =
        Some(Box::new(v1::HostPathVolumeSource {
            path: path.into(),
            type_: None,
        }));
    let mut changed_policy = original.clone();
    changed_policy.spec.persistent_volume_reclaim_policy = "Delete".into();
    let mut changed_consent = original.clone();
    changed_consent.metadata.annotations = Some(BTreeMap::from([(
        "local.csi.rustkube.io/ownership-handoff".into(),
        "true".into(),
    )]));
    let mut native = original.clone();
    native.spec.persistent_volume_source.local = None;
    native.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: initial.driver.clone(),
        volume_handle: initial.volume_handle.clone(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    for (reason, mutated) in [
        ("path", changed_path),
        ("kind", changed_kind),
        ("policy", changed_policy),
        ("handoff", changed_consent),
        ("native", native),
    ] {
        api.force_update(&mutated).unwrap();
        let pending = fetch_volume_sources_with(&api, &ctx, &p, Some(&first), now, true)
            .await
            .unwrap();
        assert!(
            pending.csi_refresh_errors.contains_key("claim/bound"),
            "accepted adopted {reason} drift"
        );
        let Some(ClaimSource::Csi(held)) = pending.claims.get("bound") else {
            panic!("lost publication")
        };
        let mut expected = initial.clone();
        expected.refresh_held = true;
        assert_eq!(held, &expected);
        api.force_update(&original).unwrap();
        let resumed = fetch_volume_sources_with(&api, &ctx, &p, Some(&pending), now, true)
            .await
            .unwrap();
        assert!(resumed.csi_refresh_errors.is_empty());
        assert_eq!(resumed.claims, first.claims);
    }
    api.delete::<v1::PersistentVolume>("", &pv.metadata.name, None)
        .unwrap();
    let replaced = api.create(&pv).unwrap();
    assert_ne!(replaced.metadata.uid, original.metadata.uid);
    let pending = fetch_volume_sources_with(&api, &ctx, &p, Some(&first), now, true)
        .await
        .unwrap();
    assert!(
        pending
            .csi_refresh_errors
            .get("claim/bound")
            .is_some_and(|why| why.contains("UID changed"))
    );
    assert_eq!(api.count(FakeVerb::Get, "csidrivers"), 0);
    assert_eq!(api.count(FakeVerb::CreateSubresource, "serviceaccounts"), 0);
}

#[test]
fn nfs_volumes_plan_mount_options_read_only_and_subpath() {
    use rk_kubelet::volumes::{
        NfsVolume, VolumeKind, VolumeSources, claim_source, container_mounts,
    };

    let mut pv_rw = v1::PersistentVolume::default();
    pv_rw.spec.mount_options = vec!["vers=3".to_owned(), "hard".to_owned()];
    pv_rw.spec.persistent_volume_source.nfs = Some(Box::new(v1::NFSVolumeSource {
        server: "10.244.1.10".to_owned(),
        path: "/exports/rw".to_owned(),
        read_only: false,
    }));

    let mut pv_opt_ro = v1::PersistentVolume::default();
    pv_opt_ro.spec.mount_options = vec!["vers=3".to_owned(), "ro".to_owned()];
    pv_opt_ro.spec.persistent_volume_source.nfs = Some(Box::new(v1::NFSVolumeSource {
        server: "10.244.1.10".to_owned(),
        path: "/exports/opt-ro".to_owned(),
        read_only: false,
    }));

    let mut pv_src_ro = v1::PersistentVolume::default();
    pv_src_ro.spec.persistent_volume_source.nfs = Some(Box::new(v1::NFSVolumeSource {
        server: "2001:db8::5".to_owned(),
        path: "/exports/src-ro".to_owned(),
        read_only: true,
    }));

    let claim = |name: &str, ro: bool| v1::VolumeSource {
        persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
            claim_name: name.to_owned(),
            read_only: ro,
        })),
        ..v1::VolumeSource::default()
    };
    let inline = |path: &str, ro: bool| v1::VolumeSource {
        nfs: Some(Box::new(v1::NFSVolumeSource {
            server: "nfs.default.svc".to_owned(),
            path: path.to_owned(),
            read_only: ro,
        })),
        ..v1::VolumeSource::default()
    };

    let mut c = container("app");
    let vm = |name: &str, path: &str, sub: &str, ro: bool| v1::VolumeMount {
        name: name.to_owned(),
        mount_path: path.to_owned(),
        sub_path: sub.to_owned(),
        read_only: ro,
        ..v1::VolumeMount::default()
    };
    c.volume_mounts = vec![
        vm("pvc-rw", "/rw", "sub", false),
        vm("pvc-ro-claim", "/ro-claim", "sub", false),
        vm("pvc-opt-ro", "/opt-ro", "sub", false),
        vm("pvc-src-ro", "/src-ro", "", false),
        vm("inline-rw", "/inline-rw", "dir", false),
        vm("inline-ro", "/inline-ro", "dir", false),
    ];

    let mut p = pod("nfs-pod", vec![c]);
    p.metadata.uid = "uid-nfs-pod".to_owned();
    p.spec.volumes = vec![
        vol("pvc-rw", claim("c-rw", false)),
        vol("pvc-ro-claim", claim("c-rw", true)),
        vol("pvc-opt-ro", claim("c-opt-ro", false)),
        vol("pvc-src-ro", claim("c-src-ro", false)),
        vol("pvc-unused", claim("c-rw", false)),
        vol("inline-rw", inline("/in/rw", false)),
        vol("inline-ro", inline("/in/ro", true)),
        vol("inline-unused", inline("/in/unused", false)),
    ];

    let mut sources = VolumeSources::default();
    sources
        .claims
        .insert("c-rw".to_owned(), claim_source("pv-rw", &pv_rw));
    sources
        .claims
        .insert("c-opt-ro".to_owned(), claim_source("pv-opt-ro", &pv_opt_ro));
    sources
        .claims
        .insert("c-src-ro".to_owned(), claim_source("pv-src-ro", &pv_src_ro));

    assert!(rk_kubelet::volume_expansion::claim_volumes(&p, &sources).is_empty());

    let plans = plan_volumes(&p, &sources, &PodRuntimeFacts::default()).expect("plans");
    let names: Vec<&str> = plans.iter().map(|pl| pl.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "pvc-rw",
            "pvc-ro-claim",
            "pvc-opt-ro",
            "pvc-src-ro",
            "inline-rw",
            "inline-ro",
        ],
        "unused NFS volumes (claim and inline) must not be planned"
    );
    let plan_of = |name: &str| -> &NfsVolume {
        let pl = plans.iter().find(|pl| pl.name == name).expect("plan");
        assert!(pl.kubelet_managed());
        let VolumeKind::Nfs(nv) = &pl.kind else {
            panic!("expected VolumeKind::Nfs for {name}, got {:?}", pl.kind);
        };
        nv
    };
    assert!(!plan_of("pvc-rw").read_only);
    assert_eq!(plan_of("pvc-rw").mount_options, vec!["vers=3", "hard"]);
    assert!(plan_of("pvc-ro-claim").read_only);
    assert!(plan_of("pvc-opt-ro").read_only);
    assert!(plan_of("pvc-src-ro").read_only);
    assert!(!plan_of("inline-rw").read_only);
    assert!(plan_of("inline-rw").pv_name.is_empty());
    assert!(plan_of("inline-ro").read_only);

    let fake_vols = rk_kubelet::fake::FakeVolumes::default();
    let vols = fake_vols.setup("uid-nfs-pod", &plans).expect("fake setup");
    let app = &p.spec.containers.as_ref().expect("containers")[0];
    let mounts = container_mounts(
        app,
        &vols,
        &std::collections::BTreeSet::new(),
        false,
        true,
        &str::to_owned,
    )
    .expect("container_mounts");
    let by_path = |mp: &str| {
        mounts
            .iter()
            .find(|m| m.container_path == mp)
            .expect("mount")
    };
    assert!(!by_path("/rw").read_only);
    assert!(by_path("/rw").create_missing_sub_path);
    assert!(by_path("/ro-claim").read_only);
    assert!(!by_path("/ro-claim").create_missing_sub_path);
    assert!(by_path("/opt-ro").read_only);
    assert!(!by_path("/opt-ro").create_missing_sub_path);
    assert!(by_path("/src-ro").read_only);
    assert!(!by_path("/inline-rw").read_only);
    assert!(by_path("/inline-rw").create_missing_sub_path);
    assert!(by_path("/inline-ro").read_only);
    assert!(!by_path("/inline-ro").create_missing_sub_path);

    // Raw block `volumeDevices` must be rejected for both inline and PVC NFS.
    let mut blk_c = container("blk");
    blk_c.volume_devices = vec![v1::VolumeDevice {
        name: "inline-rw".to_owned(),
        device_path: "/dev/xvda".to_owned(),
    }];
    let mut blk_pod = pod("nfs-blk", vec![blk_c]);
    blk_pod.spec.volumes = vec![vol("inline-rw", inline("/in/rw", false))];
    assert_eq!(
        plan_volumes(&blk_pod, &sources, &PodRuntimeFacts::default())
            .unwrap_err()
            .kind(),
        rk_kubelet::ErrorKind::Unsupported
    );
}

#[tokio::test(start_paused = true)]
async fn pv_volume_gid_annotation_is_merged_into_supplemental_groups() {
    use rk_kubelet::volumes::{VOLUME_GID_ANNOTATION, pv_volume_gid};

    let pv_with = |val: Option<&str>| {
        let mut pv = v1::PersistentVolume::default();
        if let Some(v) = val {
            pv.metadata.annotations = Some(BTreeMap::from([(
                VOLUME_GID_ANNOTATION.to_owned(),
                v.to_owned(),
            )]));
        }
        pv
    };
    assert_eq!(pv_volume_gid(&pv_with(None)), None);
    assert_eq!(pv_volume_gid(&pv_with(Some("777"))), Some(777));
    assert_eq!(pv_volume_gid(&pv_with(Some("0"))), Some(0));
    assert_eq!(pv_volume_gid(&pv_with(Some("-1"))), None);
    assert_eq!(pv_volume_gid(&pv_with(Some("not-a-gid"))), None);
    assert_eq!(pv_volume_gid(&pv_with(Some("999999999999"))), None);

    let h = Harness::start().await;
    let driver = "gid.csi.example.com";
    no_attach_driver(&h, driver);
    bound_csi_claim_with(&h, "gid777", None, driver, "h-777", |pv| {
        pv.metadata.annotations = Some(BTreeMap::from([(
            VOLUME_GID_ANNOTATION.to_owned(),
            "777".to_owned(),
        )]));
    });
    let mut p = claim_pod("gid-pod", "gid777", false);
    p.spec.security_context = Some(Box::new(v1::PodSecurityContext {
        supplemental_groups: Some(vec![10, 777]),
        ..v1::PodSecurityContext::default()
    }));
    h.create_pod(&p);
    wait_until("gid pod running", Duration::from_secs(60), || {
        h.pod("gid-pod")
            .is_some_and(|pod| pod.status.phase == "Running")
    })
    .await;
    let running = h.pod("gid-pod").expect("running pod");
    let groups: Vec<i64> = running
        .status
        .container_statuses
        .first()
        .and_then(|s| s.user.as_deref())
        .and_then(|u| u.linux.as_deref())
        .map(|l| l.supplemental_groups.clone())
        .unwrap_or_default();
    assert!(groups.contains(&777), "expected gid 777 in {groups:?}");
    assert_eq!(
        groups.iter().filter(|&&g| g == 777).count(),
        1,
        "gid 777 must not be duplicated in {groups:?}"
    );
    assert!(groups.contains(&10), "expected gid 10 in {groups:?}");

    // Also verify when pod.spec.securityContext has no supplementalGroups.
    bound_csi_claim_with(&h, "gid888", None, driver, "h-888", |pv| {
        pv.metadata.annotations = Some(BTreeMap::from([(
            VOLUME_GID_ANNOTATION.to_owned(),
            "888".to_owned(),
        )]));
    });
    h.create_pod(&claim_pod("gid-pod-2", "gid888", false));
    wait_until("gid pod 2 running", Duration::from_secs(60), || {
        h.pod("gid-pod-2")
            .is_some_and(|pod| pod.status.phase == "Running")
    })
    .await;
    let running2 = h.pod("gid-pod-2").expect("running pod 2");
    let groups2: Vec<i64> = running2
        .status
        .container_statuses
        .first()
        .and_then(|s| s.user.as_deref())
        .and_then(|u| u.linux.as_deref())
        .map(|l| l.supplemental_groups.clone())
        .unwrap_or_default();
    assert!(groups2.contains(&888), "expected gid 888 in {groups2:?}");

    h.kubelet.shutdown().await;
}

/// When `CSIDriver.spec.attachRequired` flips `true -> false` on an already
/// established CSI claim (with `requiresRepublish: false`), kubelet's periodic
/// source refresh monotonically propagates `attachable = Some(false)` so
/// `rk-volume-manager` drops the volume from `Node.status.volumesInUse`
/// (upstream PR #141522 / `MarkVolumeAttachability(_, false)`).
#[tokio::test]
async fn attach_required_flip_true_to_false_updates_established_claim_attachable() {
    use rk_api_storage::{
        CSIDriver, CSIDriverSpec, VolumeAttachment, VolumeAttachmentSource, VolumeAttachmentSpec,
        VolumeAttachmentStatus,
    };
    use rk_client_api::{CreateOptions, DeleteOptions, NamespaceScope, RkClient};
    use rk_kubelet::api::{CsiDriverObj, Typed};
    use rk_kubelet::volumes::{ClaimSource, fetch_volume_sources_with};

    let api = FakeApiServer::new(Arc::new(SystemClock));
    let ctx = RequestContext::new(Identity::new("system:node:n1"));
    let driver_name = "attach-flip.csi.example.com";
    let handle = "handle-attach-flip";

    let mut drv = CSIDriver::default();
    drv.metadata.name = driver_name.to_owned();
    drv.spec = CSIDriverSpec {
        attach_required: Some(true),
        volume_lifecycle_modes: vec!["Persistent".to_owned()],
        requires_republish: Some(false),
        ..CSIDriverSpec::default()
    };
    api.create_typed(&ctx, &Typed(drv), &CreateOptions::default())
        .await
        .unwrap();

    let mut pvc = v1::PersistentVolumeClaim::default();
    pvc.metadata.name = "claim-attach-flip".to_owned();
    pvc.metadata.namespace = NS.to_owned();
    pvc.spec.volume_name = "pv-attach-flip".to_owned();
    pvc.status.phase = "Bound".to_owned();
    let created_pvc = api
        .create_typed(&ctx, &Typed(pvc), &CreateOptions::default())
        .await
        .unwrap();

    let mut pv = v1::PersistentVolume::default();
    pv.metadata.name = "pv-attach-flip".to_owned();
    pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv.spec.claim_ref = Some(Box::new(v1::ObjectReference {
        namespace: NS.to_owned(),
        name: "claim-attach-flip".to_owned(),
        uid: created_pvc.0.metadata.uid.clone(),
        ..v1::ObjectReference::default()
    }));
    pv.spec.persistent_volume_source.csi = Some(Box::new(v1::CSIPersistentVolumeSource {
        driver: driver_name.to_owned(),
        volume_handle: handle.to_owned(),
        ..v1::CSIPersistentVolumeSource::default()
    }));
    api.create_typed(&ctx, &Typed(pv), &CreateOptions::default())
        .await
        .unwrap();

    let va_name = rk_volume_binding::volume_attachment_name(handle, driver_name, "n1");
    let mut va = VolumeAttachment::default();
    va.metadata.name = va_name;
    va.spec = VolumeAttachmentSpec {
        attacher: driver_name.to_owned(),
        node_name: "n1".to_owned(),
        source: VolumeAttachmentSource {
            persistent_volume_name: Some("pv-attach-flip".to_owned()),
            inline_volume_spec: None,
        },
    };
    va.status = VolumeAttachmentStatus {
        attached: true,
        ..VolumeAttachmentStatus::default()
    };
    api.create_typed(&ctx, &Typed(va), &CreateOptions::default())
        .await
        .unwrap();

    let mut c = container("app");
    c.volume_mounts = vec![v1::VolumeMount {
        name: "data".to_owned(),
        mount_path: "/data".to_owned(),
        ..v1::VolumeMount::default()
    }];
    let mut p = pod("attach-flip-pod", vec![c]);
    p.metadata.uid = "pod-attach-flip-uid".to_owned();
    p.spec.node_name = "n1".to_owned();
    p.spec.volumes = vec![vol(
        "data",
        v1::VolumeSource {
            persistent_volume_claim: Some(Box::new(v1::PersistentVolumeClaimVolumeSource {
                claim_name: "claim-attach-flip".to_owned(),
                read_only: false,
            })),
            ..v1::VolumeSource::default()
        },
    )];

    let now = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let src0 = fetch_volume_sources_with(&api, &ctx, &p, None, now, true)
        .await
        .unwrap();
    let Some(ClaimSource::Csi(csi0)) = src0.claims.get("claim-attach-flip") else {
        panic!("expected initial Csi claim, got {:?}", src0.claims);
    };
    assert_eq!(csi0.attachable, Some(true));
    assert!(!csi0.requires_republish);

    // Delete + recreate CSIDriver with attachRequired=false (requiresRepublish stays false).
    api.delete_typed::<CsiDriverObj>(
        &ctx,
        NamespaceScope::Cluster,
        driver_name,
        &DeleteOptions::default(),
    )
    .await
    .unwrap();
    let mut drv_false = CSIDriver::default();
    drv_false.metadata.name = driver_name.to_owned();
    drv_false.spec = CSIDriverSpec {
        attach_required: Some(false),
        volume_lifecycle_modes: vec!["Persistent".to_owned()],
        requires_republish: Some(false),
        ..CSIDriverSpec::default()
    };
    api.create_typed(&ctx, &Typed(drv_false), &CreateOptions::default())
        .await
        .unwrap();

    // Refreshing an established claim must propagate attachable=Some(false)
    // without enabling requires_republish or forcing re-attachment.
    let src1 = fetch_volume_sources_with(&api, &ctx, &p, Some(&src0), now, true)
        .await
        .unwrap();
    let Some(ClaimSource::Csi(csi1)) = src1.claims.get("claim-attach-flip") else {
        panic!("expected refreshed Csi claim, got {:?}", src1.claims);
    };
    assert_eq!(
        csi1.attachable,
        Some(false),
        "attachRequired=false must propagate to established CSI claim"
    );
    assert!(!csi1.requires_republish);
    assert_ne!(src0.claims, src1.claims);

    // Monotonicity: if CSIDriver is subsequently deleted (default attachRequired=true),
    // the already non-attachable established claim remains Some(false).
    api.delete_typed::<CsiDriverObj>(
        &ctx,
        NamespaceScope::Cluster,
        driver_name,
        &DeleteOptions::default(),
    )
    .await
    .unwrap();
    let src2 = fetch_volume_sources_with(&api, &ctx, &p, Some(&src1), now, true)
        .await
        .unwrap();
    let Some(ClaimSource::Csi(csi2)) = src2.claims.get("claim-attach-flip") else {
        panic!(
            "expected refreshed Csi claim after delete, got {:?}",
            src2.claims
        );
    };
    assert_eq!(csi2.attachable, Some(false));
}
