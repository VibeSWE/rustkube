//! End-to-end kubelet DRA integration tests: `NodePrepareResources` -> CDI
//! spec resolution -> container env/device/mount injection -> pod deletion
//! `NodeUnprepareResources` -> delayed `ResourceSlice` cleanup on deregister.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use rk_api_core::core_v1 as v1;
use rk_api_meta::ObjectMeta;
use rk_api_resource::{
    AllocationResult, DeviceAllocationResult, DeviceRequestAllocationResult, ResourceClaim,
    ResourceClaimSpec, ResourceClaimStatus, ResourcePool, ResourceSlice, ResourceSliceSpec,
};
use rk_csi_node::dra_health::{
    DeviceHealth, DeviceIdentifier, DraHealthVersion, HEALTH_HEALTHY, HEALTH_UNHEALTHY,
    NodeWatchResourcesResponse,
};
use rk_csi_node::mock::{GrpcHandler, serve_uds};
use rk_csi_node::proto::Message;
use rk_csi_node::server::MessageStream;
use rk_csi_node::{
    Code, DraApiVersion, DraDevice, DraPluginClient, DraPluginRegistry,
    NodePrepareResourceResponse, NodePrepareResourcesRequest, NodePrepareResourcesResponse,
    NodeUnprepareResourceResponse, NodeUnprepareResourcesRequest, NodeUnprepareResourcesResponse,
    RegisteredDraPlugin, Status,
};

use tokio::sync::watch;

use crate::harness::{Harness, NODE, NS, config, container, status_of, wait_until};

struct TestDraServer {
    cdi_id: String,
    /// Fails every `NodeUnprepareResources` while set.
    fail_unprepare: Arc<AtomicBool>,
    /// Health report streamed to the kubelet, and again on every change.
    health: watch::Sender<NodeWatchResourcesResponse>,
    prepared: Arc<Mutex<Vec<String>>>,
    unprepared: Arc<Mutex<Vec<String>>>,
}

impl GrpcHandler for TestDraServer {
    async fn call(&self, path: &str, body: Bytes) -> Result<Vec<u8>, Status> {
        if path == rk_csi_node::dra::DRA_V1_PREPARE {
            let req = NodePrepareResourcesRequest::decode(body.as_ref())
                .map_err(|e| Status::new(Code::InvalidArgument, e.to_string()))?;
            let mut resp = NodePrepareResourcesResponse::default();
            for c in req.claims {
                self.prepared.lock().expect("lock").push(c.uid.clone());
                resp.claims.insert(
                    c.uid,
                    NodePrepareResourceResponse {
                        devices: vec![DraDevice {
                            request_names: vec!["req-gpu".to_owned()],
                            pool_name: NODE.to_owned(),
                            device_name: "gpu0".to_owned(),
                            cdi_device_ids: vec![self.cdi_id.clone()],
                            share_id: String::new(),
                        }],
                        error: String::new(),
                    },
                );
            }
            return Ok(resp.encode_to_vec());
        }
        if path == rk_csi_node::dra::DRA_V1_UNPREPARE {
            let req = NodeUnprepareResourcesRequest::decode(body.as_ref())
                .map_err(|e| Status::new(Code::InvalidArgument, e.to_string()))?;
            if self.fail_unprepare.load(Ordering::SeqCst) {
                return Err(Status::new(Code::Internal, "injected unprepare failure"));
            }
            let mut resp = NodeUnprepareResourcesResponse::default();
            for c in req.claims {
                self.unprepared.lock().expect("lock").push(c.uid.clone());
                resp.claims.insert(
                    c.uid,
                    NodeUnprepareResourceResponse {
                        error: String::new(),
                    },
                );
            }
            return Ok(resp.encode_to_vec());
        }
        Err(Status::new(Code::Unimplemented, path.to_owned()))
    }

    fn is_streaming(&self, method: &str) -> bool {
        method == DraHealthVersion::V1.watch_method()
    }

    async fn call_streaming(&self, _: &str, _: Bytes) -> Result<MessageStream, Status> {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let mut health = self.health.subscribe();
        tokio::spawn(async move {
            loop {
                let report = health.borrow_and_update().encode_to_vec();
                if tx.send(Ok(report)).await.is_err() || health.changed().await.is_err() {
                    return;
                }
            }
        });
        Ok(rx)
    }
}

fn reg_plugin(
    driver: &str,
    reg_sock: std::path::PathBuf,
    sock: std::path::PathBuf,
) -> RegisteredDraPlugin {
    RegisteredDraPlugin {
        name: driver.to_owned(),
        client: DraPluginClient::new(&sock, DraApiVersion::V1, Duration::from_secs(5)),
        endpoint: sock,
        registration_socket: reg_sock,
        api_version: DraApiVersion::V1,
        supported_versions: vec![
            rk_csi_node::dra::DRA_V1_SERVICE.to_owned(),
            rk_csi_node::dra_health::DRA_HEALTH_V1_SERVICE.to_owned(),
        ],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dra_claim_prepares_resolves_cdi_and_unprepares_on_pod_delete() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sock = tmp.path().join("dra.sock");
    let cdi_dir = tmp.path().join("cdi");
    std::fs::create_dir_all(&cdi_dir).expect("cdi dir");

    std::fs::write(
        cdi_dir.join("gpu.json"),
        r#"{
  "cdiVersion": "0.6.0",
  "kind": "test.example.com/gpu",
  "containerEdits": {
    "env": ["DRA_DRIVER=test-example"]
  },
  "devices": [
    {
      "name": "gpu0",
      "containerEdits": {
        "env": ["GPU_ID=gpu0"],
        "deviceNodes": [{"path": "/dev/gpu0", "hostPath": "/dev/null", "permissions": "rw"}],
        "mounts": [{"hostPath": "/tmp", "containerPath": "/var/run/dra-meta", "options": ["ro", "bind"]}]
      }
    }
  ]
}"#,
    )
    .expect("write cdi spec");

    let prepared = Arc::new(Mutex::new(Vec::new()));
    let unprepared = Arc::new(Mutex::new(Vec::new()));
    let _srv = serve_uds(
        &sock,
        Arc::new(TestDraServer {
            cdi_id: "test.example.com/gpu=gpu0".to_owned(),
            fail_unprepare: Arc::default(),
            health: watch::Sender::default(),
            prepared: Arc::clone(&prepared),
            unprepared: Arc::clone(&unprepared),
        }),
    )
    .expect("serve dra");

    let dra_reg = DraPluginRegistry::new();
    dra_reg.register(reg_plugin(
        "test.example.com",
        tmp.path().join("reg.sock"),
        sock.clone(),
    ));

    let mut cfg = config();
    cfg.dra_plugins = Some(dra_reg.clone());
    cfg.cdi_spec_dirs = Some(vec![cdi_dir]);
    let h = Harness::start_with(cfg).await;

    let claim = ResourceClaim {
        metadata: ObjectMeta {
            name: "my-gpu-claim".to_owned(),
            namespace: NS.to_owned(),
            uid: "claim-uid-42".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ResourceClaimSpec::default(),
        status: ResourceClaimStatus {
            allocation: Some(Box::new(AllocationResult {
                devices: DeviceAllocationResult {
                    results: vec![DeviceRequestAllocationResult {
                        request: "req-gpu".to_owned(),
                        driver: "test.example.com".to_owned(),
                        pool: NODE.to_owned(),
                        device: "gpu0".to_owned(),
                        ..DeviceRequestAllocationResult::default()
                    }],
                    ..DeviceAllocationResult::default()
                },
                ..AllocationResult::default()
            })),
            ..ResourceClaimStatus::default()
        },
        ..ResourceClaim::default()
    };
    let created_claim = h.api.create(&claim).expect("create ResourceClaim");
    let claim_uid = created_claim.metadata.uid.clone();

    let mut c = container("app");
    c.resources.claims = Some(vec![v1::ResourceClaim {
        name: "gpu-claim".to_owned(),
        request: "req-gpu".to_owned(),
    }]);
    let pod = v1::Pod {
        metadata: ObjectMeta {
            name: "dra-pod".to_owned(),
            namespace: NS.to_owned(),
            ..ObjectMeta::default()
        },
        spec: v1::PodSpec {
            node_name: NODE.to_owned(),
            containers: Some(vec![c]),
            resource_claims: vec![v1::PodResourceClaim {
                name: "gpu-claim".to_owned(),
                resource_claim_name: Some("my-gpu-claim".to_owned()),
                resource_claim_template_name: None,
            }],
            ..v1::PodSpec::default()
        },
        ..v1::Pod::default()
    };
    let created_pod = h.create_pod(&pod);

    wait_until("dra-pod running", Duration::from_secs(5), || {
        h.pod("dra-pod")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;

    assert_eq!(*prepared.lock().expect("lock"), vec![claim_uid.clone()]);
    let ctrs = h.containers_named(&created_pod.metadata.uid, "app");
    let ctr_id = &ctrs.first().expect("app container").id;
    let cfg_app = h.rt.container_config(ctr_id).expect("app container config");
    assert!(
        cfg_app
            .env
            .iter()
            .any(|(k, v)| k == "DRA_DRIVER" && v == "test-example"),
        "expected CDI global env, got {:?}",
        cfg_app.env
    );
    assert!(
        cfg_app
            .env
            .iter()
            .any(|(k, v)| k == "GPU_ID" && v == "gpu0"),
        "expected CDI device env, got {:?}",
        cfg_app.env
    );
    assert!(
        cfg_app
            .devices
            .iter()
            .any(|d| d.container_path == "/dev/gpu0" && d.host_path == "/dev/null"),
        "expected CDI device node, got {:?}",
        cfg_app.devices
    );
    assert!(
        cfg_app
            .mounts
            .iter()
            .any(|m| m.container_path == "/var/run/dra-meta" && m.read_only),
        "expected CDI ro mount, got {:?}",
        cfg_app.mounts
    );

    // Deleting the pod must invoke NodeUnprepareResources on the DRA driver.
    h.api
        .delete::<v1::Pod>(NS, "dra-pod", Some(0))
        .expect("delete pod");
    wait_until("dra claim unprepared", Duration::from_secs(5), || {
        unprepared.lock().expect("lock").contains(&claim_uid)
    })
    .await;

    h.kubelet.shutdown().await;
}

/// A kubelet with one registered DRA driver serving device `gpu0`.
struct DraEnv {
    h: Harness,
    registry: DraPluginRegistry,
    prepared: Arc<Mutex<Vec<String>>>,
    fail_unprepare: Arc<AtomicBool>,
    health: watch::Sender<NodeWatchResourcesResponse>,
    _server: rk_csi_node::server::GrpcServerHandle,
    _tmp: tempfile::TempDir,
}

const DRIVER: &str = "test.example.com";

impl DraEnv {
    async fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cdi_dir = tmp.path().join("cdi");
        std::fs::create_dir_all(&cdi_dir).expect("cdi dir");
        std::fs::write(
            cdi_dir.join("gpu.json"),
            r#"{"cdiVersion": "0.6.0", "kind": "test.example.com/gpu",
                "devices": [{"name": "gpu0", "containerEdits": {"env": ["GPU_ID=gpu0"]}}]}"#,
        )
        .expect("write cdi spec");
        let sock = tmp.path().join("dra.sock");
        let prepared = Arc::new(Mutex::new(Vec::new()));
        let fail_unprepare = Arc::new(AtomicBool::new(false));
        let health = watch::Sender::default();
        let server = serve_uds(
            &sock,
            Arc::new(TestDraServer {
                cdi_id: "test.example.com/gpu=gpu0".to_owned(),
                fail_unprepare: Arc::clone(&fail_unprepare),
                health: health.clone(),
                prepared: Arc::clone(&prepared),
                unprepared: Arc::default(),
            }),
        )
        .expect("serve dra");
        let registry = DraPluginRegistry::new();
        registry.register(reg_plugin(DRIVER, tmp.path().join("reg.sock"), sock));
        let mut cfg = config();
        cfg.dra_plugins = Some(registry.clone());
        cfg.cdi_spec_dirs = Some(vec![cdi_dir]);
        Self {
            h: Harness::start_with(cfg).await,
            registry,
            prepared,
            fail_unprepare,
            health,
            _server: server,
            _tmp: tmp,
        }
    }

    /// Creates claim `gpu` and pod `user`, whose container `app` uses it.
    /// Returns the claim's UID.
    fn create_claim_and_pod(&self) -> String {
        let claim = ResourceClaim {
            metadata: ObjectMeta {
                name: "gpu".to_owned(),
                namespace: NS.to_owned(),
                ..ObjectMeta::default()
            },
            status: ResourceClaimStatus {
                allocation: Some(Box::new(AllocationResult {
                    devices: DeviceAllocationResult {
                        results: vec![DeviceRequestAllocationResult {
                            request: "req-gpu".to_owned(),
                            driver: DRIVER.to_owned(),
                            pool: NODE.to_owned(),
                            device: "gpu0".to_owned(),
                            ..DeviceRequestAllocationResult::default()
                        }],
                        ..DeviceAllocationResult::default()
                    },
                    ..AllocationResult::default()
                })),
                ..ResourceClaimStatus::default()
            },
            ..ResourceClaim::default()
        };
        let uid = self.h.api.create(&claim).expect("claim").metadata.uid;
        let mut app = container("app");
        app.resources.claims = Some(vec![v1::ResourceClaim {
            name: "slot".to_owned(),
            request: String::new(),
        }]);
        let mut pod = crate::harness::pod("user", vec![app]);
        pod.spec.resource_claims = vec![v1::PodResourceClaim {
            name: "slot".to_owned(),
            resource_claim_name: Some("gpu".to_owned()),
            resource_claim_template_name: None,
        }];
        self.h.create_pod(&pod);
        uid
    }

    async fn wait_running(&self) {
        wait_until("pod running", Duration::from_secs(40), || {
            self.h
                .pod("user")
                .is_some_and(|p| p.status.phase == "Running")
        })
        .await;
    }

    fn prepared(&self) -> Vec<String> {
        self.prepared.lock().expect("lock").clone()
    }
}

/// Upstream e2e "blocks new pod after force-delete": claim and pod are
/// force-deleted and re-created under the same names while the driver cannot
/// unprepare the old claim. The new pod says what it waits for, and starts
/// with the new claim once the old one is unprepared.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recreated_pod_reports_the_claim_its_predecessor_still_holds() {
    let env = DraEnv::start().await;
    let old = env.create_claim_and_pod();
    env.wait_running().await;
    assert_eq!(env.prepared(), std::slice::from_ref(&old));

    env.fail_unprepare.store(true, Ordering::SeqCst);
    let api = &env.h.api;
    api.delete::<v1::Pod>(NS, "user", Some(0)).expect("pod");
    api.delete::<ResourceClaim>(NS, "gpu", Some(0))
        .expect("claim");
    let new = env.create_claim_and_pod();
    assert_ne!(old, new);

    let why = format!(
        "Failed to prepare dynamic resources: old ResourceClaim with same name gpu and \
         different UID {old} still exists"
    );
    wait_until("conflict reported", Duration::from_secs(30), || {
        env.h.has_event("FailedPrepareDynamicResources", &why)
    })
    .await;
    assert_eq!(
        env.prepared(),
        std::slice::from_ref(&old),
        "the new claim has to wait"
    );

    env.fail_unprepare.store(false, Ordering::SeqCst);
    env.wait_running().await;
    assert_eq!(env.prepared(), [old, new]);
    env.h.kubelet.shutdown().await;
}

/// Upstream e2e "should report device health with custom messages".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn driver_health_reports_reach_the_container_status() {
    let env = DraEnv::start().await;
    env.create_claim_and_pod();
    env.wait_running().await;

    let reported = |health: &str, message: Option<&str>| {
        vec![v1::ResourceStatus {
            name: "claim:slot".to_owned(),
            resources: vec![v1::ResourceHealth {
                resource_id: "test.example.com/gpu=gpu0".to_owned(),
                health: health.to_owned(),
                message: message.map(str::to_owned),
            }],
        }]
    };
    let status = || {
        let pod = env.h.pod("user").expect("pod");
        let app = status_of(&pod, "app").expect("status");
        app.allocated_resources_status.clone()
    };
    assert_eq!(status(), reported("Unknown", None));

    for (health, name, message) in [
        (HEALTH_HEALTHY, "Healthy", "temperature: 45\u{b0}C"),
        (HEALTH_UNHEALTHY, "Unhealthy", "ECC error count exceeded"),
        (HEALTH_UNHEALTHY, "Unhealthy", "memory corruption detected"),
    ] {
        env.health.send_replace(NodeWatchResourcesResponse {
            devices: vec![DeviceHealth {
                device: Some(DeviceIdentifier {
                    pool_name: NODE.to_owned(),
                    device_name: "gpu0".to_owned(),
                }),
                health,
                message: message.to_owned(),
                ..DeviceHealth::default()
            }],
        });
        let want = reported(name, Some(message));
        wait_until(message, Duration::from_secs(5), || status() == want).await;
    }

    // Nobody vouches for the device once its driver is gone.
    assert!(env.registry.deregister(DRIVER, None));
    let want = reported("Unknown", None);
    wait_until("driver gone", Duration::from_secs(5), || status() == want).await;
    env.h.kubelet.shutdown().await;
}

fn slice(name: &str, driver: &str, node: &str) -> ResourceSlice {
    ResourceSlice {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: ResourceSliceSpec {
            driver: driver.to_owned(),
            node_name: Some(node.to_owned()),
            pool: ResourcePool {
                name: node.to_owned(),
                generation: 1,
                resource_slice_count: 1,
            },
            ..ResourceSliceSpec::default()
        },
        ..ResourceSlice::default()
    }
}

fn fake_api() -> Arc<rk_kubelet::fake::FakeApiServer> {
    Arc::new(rk_kubelet::fake::FakeApiServer::new(Arc::new(
        rk_kubelet::TokioClock::new(crate::harness::base_wall()),
    )))
}

fn node_ctx() -> rk_client_api::RequestContext {
    rk_client_api::RequestContext::new(rk_client_api::Identity::node(NODE).expect("identity"))
}

fn has_slice(api: &rk_kubelet::fake::FakeApiServer, name: &str) -> bool {
    api.get::<ResourceSlice>("", name).is_some()
}

fn register_fake(reg: &DraPluginRegistry, driver: &str) -> std::path::PathBuf {
    let sock = std::path::PathBuf::from(format!("/tmp/{driver}-reg.sock"));
    reg.register(reg_plugin(
        driver,
        sock.clone(),
        std::path::PathBuf::from(format!("/tmp/{driver}.sock")),
    ));
    sock
}

/// Waits for the cleaner's startup reconciliation (its first `DeleteCollection`).
async fn wait_startup_wipe(api: &rk_kubelet::fake::FakeApiServer) {
    wait_until("startup ResourceSlice wipe", Duration::from_secs(3), || {
        api.count(rk_kubelet::fake::FakeVerb::Delete, "resourceslices") >= 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dra_deregistration_cleans_up_node_resource_slices() {
    let api = fake_api();
    for s in [
        slice("slice-node-1", "clean.example.com", NODE),
        slice("slice-node-2", "clean.example.com", "node-2"),
        slice("slice-other-driver", "other.example.com", NODE),
    ] {
        api.create(&s).expect("create slice");
    }

    let reg = DraPluginRegistry::new();
    let reg_sock = register_fake(&reg, "clean.example.com");
    // A live driver on the same node keeps its slices throughout.
    let _other = register_fake(&reg, "other.example.com");

    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mgr = rk_kubelet::dra::DraManager::new(reg.clone());
    let cleaner = mgr.spawn_resource_slice_cleaner(
        Arc::clone(&api),
        node_ctx(),
        NODE.to_owned(),
        Duration::from_millis(50),
        stop_rx,
    );
    wait_startup_wipe(&api).await;
    assert!(
        has_slice(&api, "slice-node-1"),
        "registered driver kept at startup"
    );

    reg.deregister("clean.example.com", Some(&reg_sock));
    wait_until("node slice deleted", Duration::from_secs(3), || {
        !has_slice(&api, "slice-node-1")
    })
    .await;
    assert!(
        has_slice(&api, "slice-node-2"),
        "must not delete another node's ResourceSlice"
    );
    assert!(
        has_slice(&api, "slice-other-driver"),
        "must not delete another driver's ResourceSlice on the same node"
    );
    cleaner.abort();
}

/// M1: at startup the slices of drivers that are not registered (gone while
/// the kubelet was offline) are deleted; registered drivers and other nodes
/// keep theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dra_startup_reconciliation_wipes_slices_of_unregistered_drivers() {
    let api = fake_api();
    for s in [
        slice("stale-a", "gone-a.example.com", NODE),
        slice("stale-b", "gone-b.example.com", NODE),
        slice("live", "live.example.com", NODE),
        slice("foreign", "gone-a.example.com", "node-2"),
    ] {
        api.create(&s).expect("create slice");
    }
    let reg = DraPluginRegistry::new();
    let _live = register_fake(&reg, "live.example.com");
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let cleaner = rk_kubelet::dra::DraManager::new(reg.clone()).spawn_resource_slice_cleaner(
        Arc::clone(&api),
        node_ctx(),
        NODE.to_owned(),
        Duration::from_secs(3600),
        stop_rx,
    );
    wait_until("stale slices wiped", Duration::from_secs(3), || {
        !has_slice(&api, "stale-a") && !has_slice(&api, "stale-b")
    })
    .await;
    assert!(has_slice(&api, "live"), "registered driver's slice kept");
    assert!(has_slice(&api, "foreign"), "other node's slice kept");
    cleaner.abort();
}

/// M1: a failed `DeleteCollection` is retried with backoff, and a driver that
/// re-registers within the wipe delay keeps its slices.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dra_slice_wipe_retries_failures_and_reregistration_cancels_it() {
    let api = fake_api();
    for s in [
        slice("flaky", "flaky.example.com", NODE),
        slice("back", "back.example.com", NODE),
    ] {
        api.create(&s).expect("create slice");
    }
    let reg = DraPluginRegistry::new();
    let flaky = register_fake(&reg, "flaky.example.com");
    let back = register_fake(&reg, "back.example.com");
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let cleaner = rk_kubelet::dra::DraManager::new(reg.clone()).spawn_resource_slice_cleaner(
        Arc::clone(&api),
        node_ctx(),
        NODE.to_owned(),
        Duration::from_millis(200),
        stop_rx,
    );
    wait_startup_wipe(&api).await;

    // Re-registration inside the delay cancels the pending wipe.
    reg.deregister("back.example.com", Some(&back));
    let _back = register_fake(&reg, "back.example.com");

    // The first wipe attempt for the flaky driver fails transiently.
    api.inject_fault(
        rk_kubelet::fake::FakeVerb::Delete,
        "resourceslices",
        rk_client_api::ClientError::from_status(rk_api_meta::Status::service_unavailable(
            "apiserver restarting",
        )),
    );
    reg.deregister("flaky.example.com", Some(&flaky));
    wait_until(
        "flaky slice deleted after retry",
        Duration::from_secs(5),
        || !has_slice(&api, "flaky"),
    )
    .await;
    assert_eq!(
        api.faults_taken(rk_kubelet::fake::FakeVerb::Delete, "resourceslices"),
        1,
        "the failed attempt was retried"
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        has_slice(&api, "back"),
        "re-registered driver keeps its slice"
    );
    cleaner.abort();
}

/// M1: a deregistration lost to a lagged registry event stream is recovered
/// by resynchronizing from the registry.
#[tokio::test(flavor = "current_thread")]
async fn dra_slice_cleaner_resyncs_after_lagged_events() {
    let api = fake_api();
    for s in [
        slice("lost", "lost.example.com", NODE),
        slice("noisy", "noisy.example.com", NODE),
    ] {
        api.create(&s).expect("create slice");
    }
    let reg = DraPluginRegistry::new();
    let lost = register_fake(&reg, "lost.example.com");
    let noisy = register_fake(&reg, "noisy.example.com");
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let cleaner = rk_kubelet::dra::DraManager::new(reg.clone()).spawn_resource_slice_cleaner(
        Arc::clone(&api),
        node_ctx(),
        NODE.to_owned(),
        Duration::from_millis(50),
        stop_rx,
    );
    wait_startup_wipe(&api).await;
    assert!(has_slice(&api, "lost") && has_slice(&api, "noisy"));

    // Without yielding to the cleaner (single-threaded runtime): the
    // deregistration of `lost` is followed by 80 events of another driver,
    // overflowing the 64-slot broadcast channel so it is dropped.
    reg.deregister("lost.example.com", Some(&lost));
    for _ in 0..40 {
        reg.deregister("noisy.example.com", Some(&noisy));
        let _noisy = register_fake(&reg, "noisy.example.com");
    }
    wait_until(
        "lost driver's slice wiped after resync",
        Duration::from_secs(3),
        || !has_slice(&api, "lost"),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        has_slice(&api, "noisy"),
        "registered driver keeps its slice"
    );
    cleaner.abort();
}
