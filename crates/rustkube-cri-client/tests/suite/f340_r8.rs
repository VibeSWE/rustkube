//! A real kubelet over the in-process CRI service and a private test volume.
use super::{
    BUSYBOX_ID, BUSYBOX_TAG, Container, ContainerStatus, CriPodRuntime, MockServer, TempDir,
    container, pinned_volume, runtime_config, sandbox, volume_dir,
};
use rk_api_core::core_v1 as v1;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::container_journal::Phase;
use rk_kubelet::fake::{FakeApiServer, FakeImages, FakeNetwork};
use rk_kubelet::prior_checkpoint::PriorCheckpoint;
use rk_kubelet::runtime::{ContainerRunState, PodRuntime};
use rk_kubelet::volumes::{PodVolumes, VolumeManager, VolumePlan};
use rk_kubelet::{Deps, ErrorKind, Kubelet, KubeletConfig, KubeletEnv, SharedClock, SystemClock};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn f340_r7_5_adapter_preserves_created_until_worker_cleanup() {
    let mut srv = MockServer::start("refusal").await;
    let logs = TempDir::new("logs");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let rt = CriPodRuntime::connect(srv.endpoint(), runtime_config(logs.path())).expect("connect");
    rt.create_sandbox(&sandbox("u", rt.handler()))
        .await
        .expect("sandbox");
    let cfg = container("u", "debugger", logs.path());
    rt.create_container(&cfg).await.expect("created");
    let dir = volume_dir(logs.path(), "u", "debugger");
    std::fs::rename(&dir, logs.path().join("saved")).expect("rename");
    std::fs::create_dir(&dir).expect("replacement");
    let refusal = rt.start_container(&cfg.id).await.expect_err("refused");
    assert_eq!(refusal.kind(), ErrorKind::Volume);
    assert_eq!(srv.mock.count("StartContainer"), 0);
    let list = rt.list_containers(Some("u")).await.expect("list");
    assert!(
        list.iter()
            .any(|c| c.id == cfg.id && c.state == ContainerRunState::Created),
        "CRI erased definite nonexecution"
    );
    assert_eq!(srv.mock.count("RemoveContainer"), 0);
    rt.remove_container(&cfg.id).await.expect("worker cleanup");
    assert_eq!(srv.mock.count("RemoveContainer"), 1);
    srv.stop().await;
}

struct Volumes(PathBuf);
impl VolumeManager for Volumes {
    fn setup(&self, _uid: &str, _plans: &[VolumePlan]) -> rk_kubelet::Result<PodVolumes> {
        let mut v = PodVolumes::default();
        v.paths.insert("data".to_owned(), self.0.clone());
        v.handles.insert("data".to_owned(), pinned_volume(&self.0));
        v.managed.insert("data".to_owned());
        v.kubelet_managed.insert("data".to_owned());
        Ok(v)
    }
    fn teardown(&self, _uid: &str) -> rk_kubelet::Result<()> {
        Ok(())
    }
    fn list_pods(&self) -> rk_kubelet::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

struct Env;
impl KubeletEnv for Env {
    type Client = FakeApiServer;
    type Runtime = CriPodRuntime;
    type Volumes = Volumes;
    type Network = FakeNetwork;
    type Images = FakeImages;
}

pub(super) struct Recovery {
    uid: String,
    store: Arc<CheckpointDir>,
    dir: PathBuf,
    orphan: Option<String>,
    lose_reply: bool,
    refused: bool,
    saved_before_removal: Option<bool>,
    launches: usize,
}

impl Recovery {
    pub(super) fn created(&mut self, c: &Container, s: &ContainerStatus) {
        if self.lose_reply
            || self.refused
            || c.metadata.as_ref().is_none_or(|m| m.name != "debugger")
        {
            return;
        }
        assert!(
            s.mounts
                .iter()
                .any(|m| m.container_path == "/data"
                    && std::path::Path::new(&m.host_path) == self.dir)
        );
        std::fs::rename(&self.dir, self.dir.with_extension("old")).expect("swap before Start");
        std::fs::create_dir(&self.dir).expect("substitute directory");
        self.orphan = Some(c.id.clone());
        self.refused = true;
    }
    pub(super) fn removing(&mut self, id: &str) {
        if self.orphan.as_deref() != Some(id) {
            return;
        }
        let journal = PriorCheckpoint::new(Arc::clone(&self.store)).journal(&self.uid);
        self.saved_before_removal = Some(journal.iter().any(|e| {
            e.name == "debugger"
                && e.current.phase == Phase::Intent
                && e.unstarted
                && !e.current.synthetic
        }));
        std::fs::remove_dir(&self.dir).expect("remove substitute");
        std::fs::rename(self.dir.with_extension("old"), &self.dir).expect("restore pin");
        self.orphan = None;
    }
    pub(super) fn started(&mut self) -> bool {
        self.launches += 1;
        core::mem::take(&mut self.lose_reply)
    }
}

async fn until(api: &FakeApiServer, srv: &MockServer, what: &str, predicate: impl Fn() -> bool) {
    for _ in 0..400 {
        if predicate() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let status = api.get::<v1::Pod>("default", "web").map(|p| p.status);
    assert!(
        predicate(),
        "waiting for {what}, status={status:?}, calls={:?}",
        srv.mock.calls()
    );
}

async fn recover(lost: bool) {
    let mut srv = MockServer::start("worker").await;
    let logs = TempDir::new("work");
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let clock: SharedClock = Arc::new(SystemClock);
    let api = Arc::new(FakeApiServer::new(Arc::clone(&clock)));
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut cfg = KubeletConfig::new("node-1");
    cfg.internal_ips = vec!["192.0.2.1".to_owned()];
    cfg.log_root = logs.path().join("logs");
    std::fs::create_dir(&cfg.log_root).expect("log root");
    cfg.checkpoints = Some(Arc::clone(&store));
    let images = Arc::new(FakeImages::default());
    let mut image = FakeImages::image_ref(BUSYBOX_TAG);
    BUSYBOX_ID.clone_into(&mut image.image_id);
    images.preload_ref(image);
    let dir = logs.path().join("volume");
    let mut runtime_cfg = runtime_config(logs.path());
    runtime_cfg.log_root = cfg.log_root.clone();
    let deps = Deps::<Env> {
        client: Arc::clone(&api),
        clock,
        images,
        runtime: Arc::new(
            CriPodRuntime::connect(srv.endpoint(), runtime_cfg)
                .expect("runtime")
                .serving_default(),
        ),
        network: Arc::new(FakeNetwork::default()),
        volumes: Arc::new(Volumes(dir.clone())),
    };
    let first = Kubelet::new(deps.clone(), cfg.clone()).expect("kubelet");
    first.start().await.expect("start");
    let mut pod = v1::Pod::default();
    "web".clone_into(&mut pod.metadata.name);
    "default".clone_into(&mut pod.metadata.namespace);
    "node-1".clone_into(&mut pod.spec.node_name);
    pod.spec.containers = Some(vec![v1::Container {
        name: "app".to_owned(),
        image: BUSYBOX_TAG.to_owned(),
        image_pull_policy: "IfNotPresent".to_owned(),
        ..v1::Container::default()
    }]);
    pod.spec.volumes = vec![v1::Volume {
        name: "data".to_owned(),
        volume_source: v1::VolumeSource {
            empty_dir: Some(Box::default()),
            ..v1::VolumeSource::default()
        },
    }];
    let uid = api.create(&pod).expect("create").metadata.uid;
    let current = || api.get::<v1::Pod>("default", "web").expect("pod");
    until(&api, &srv, "ready target", || {
        current().status.container_statuses.iter().any(|s| s.ready)
    })
    .await;
    srv.mock.st().recovery = Some(Recovery {
        uid: uid.clone(),
        store: Arc::clone(&store),
        dir,
        orphan: None,
        refused: false,
        saved_before_removal: None,
        launches: 0,
        lose_reply: lost,
    });
    let before = srv.mock.count("StartContainer");
    let mut p = current();
    p.spec.ephemeral_containers.push(v1::EphemeralContainer {
        target_container_name: "app".to_owned(),
        ephemeral_container_common: v1::EphemeralContainerCommon {
            name: "debugger".to_owned(),
            image: BUSYBOX_TAG.to_owned(),
            image_pull_policy: "IfNotPresent".to_owned(),
            volume_mounts: vec![v1::VolumeMount {
                name: "data".to_owned(),
                mount_path: "/data".to_owned(),
                read_only: true,
                ..v1::VolumeMount::default()
            }],
            ..v1::EphemeralContainerCommon::default()
        },
    });
    p.metadata.generation += 1;
    api.force_update(&p).expect("debugger");
    until(&api, &srv, "first attempt", || {
        let st = srv.mock.st();
        let r = st.recovery.as_ref().expect("probe");
        if lost {
            r.launches == 1
        } else {
            r.saved_before_removal.is_some()
        }
    })
    .await;
    first.shutdown().await;
    assert_eq!(srv.mock.count("StartContainer") - before, usize::from(lost));
    let saved = srv
        .mock
        .st()
        .recovery
        .as_ref()
        .expect("probe")
        .saved_before_removal;
    let observed = PriorCheckpoint::new(Arc::clone(&store)).journal(&uid);
    if lost {
        assert!(
            observed
                .iter()
                .any(|e| e.name == "debugger" && !e.unstarted && e.current.synthetic)
        );
    }
    let mut p = current();
    p.metadata.generation += 1;
    api.force_update(&p).expect("resync");
    let second = Kubelet::new(deps, cfg).expect("restart");
    second.start().await.expect("start again");
    until(&api, &srv, "reconciled after restart", || {
        current().status.observed_generation == p.metadata.generation
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    second.shutdown().await;
    let launches = srv.mock.st().recovery.as_ref().expect("probe").launches;
    let history = api.history::<v1::Pod>("default", "web");
    let ran = history.iter().any(|p| {
        p.status
            .ephemeral_container_statuses
            .iter()
            .any(|s| s.name == "debugger" && s.state.running.is_some())
    });
    if lost {
        assert_eq!(saved, None);
        assert!(!ran);
    } else {
        assert!(
            saved == Some(true) && ran && launches == 1,
            "refusal lost first launch, saved={saved:?} ran={ran} launches={launches}"
        );
    }
    assert_eq!(launches, 1);
    assert_eq!(srv.mock.count("StartContainer") - before, 1);
    srv.stop().await;
}

#[tokio::test]
async fn f340_r7_5_worker_retries_only_local_refusal() {
    recover(true).await;
    recover(false).await;
}
