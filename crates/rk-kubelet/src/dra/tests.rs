use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rk_api_meta::ObjectMeta;
use rk_api_resource::{
    AllocationResult, DeviceAllocationResult, DeviceRequestAllocationResult, ResourceClaimSpec,
    ResourceClaimStatus,
};
use rk_csi_node::proto::Message;
use rk_csi_node::server::{GrpcHandler, GrpcServerHandle, serve_uds};
use rk_csi_node::{
    Code, DraApiVersion, DraPluginClient, NodePrepareResourceResponse, NodePrepareResourcesRequest,
    NodePrepareResourcesResponse, NodeUnprepareResourceResponse, NodeUnprepareResourcesRequest,
    NodeUnprepareResourcesResponse, RegisteredDraPlugin, Status,
};
use tokio::sync::Notify;

use super::*;

const SLOT: &str = "my-inline-claim";
const NS: &str = "dra-1";

/// Upstream DRA e2e "runs a pod without a generated resource claim": a
/// template-backed slot whose container uses it; `status` is the slot's
/// `resourceClaimStatuses` entry (`None`: no entry yet).
fn template_pod(status: Option<Option<&str>>) -> v1::Pod {
    let mut pod = v1::Pod::default();
    pod.metadata.namespace = NS.to_owned();
    pod.metadata.name = "tester-1".to_owned();
    pod.metadata.uid = "pod-uid".to_owned();
    pod.spec.resource_claims = vec![v1::PodResourceClaim {
        name: SLOT.to_owned(),
        resource_claim_name: None,
        resource_claim_template_name: Some("tmpl".to_owned()),
    }];
    pod.spec.containers = Some(vec![claim_container(SLOT)]);
    if let Some(name) = status {
        pod.status.resource_claim_statuses = vec![v1::PodResourceClaimStatus {
            name: SLOT.to_owned(),
            resource_claim_name: name.map(str::to_owned),
        }];
    }
    pod
}

fn claim_container(claim: &str) -> v1::Container {
    v1::Container {
        name: "c0".to_owned(),
        resources: v1::ResourceRequirements {
            claims: Some(vec![v1::ResourceClaim {
                name: claim.to_owned(),
                request: String::new(),
            }]),
            ..v1::ResourceRequirements::default()
        },
        ..v1::Container::default()
    }
}

/// A pod `name` (UID `uid`) whose container `c0` uses claim `claim` via slot `rc`.
fn claim_pod(name: &str, uid: &str, claim: &str) -> v1::Pod {
    let mut pod = v1::Pod::default();
    pod.metadata.namespace = NS.to_owned();
    pod.metadata.name = name.to_owned();
    pod.metadata.uid = uid.to_owned();
    pod.spec.resource_claims = vec![v1::PodResourceClaim {
        name: "rc".to_owned(),
        resource_claim_name: Some(claim.to_owned()),
        resource_claim_template_name: None,
    }];
    pod.spec.containers = Some(vec![claim_container("rc")]);
    pod
}

fn result(driver: &str, device: &str, skips: &[&str]) -> DeviceRequestAllocationResult {
    DeviceRequestAllocationResult {
        request: "req".to_owned(),
        driver: driver.to_owned(),
        pool: "p".to_owned(),
        device: device.to_owned(),
        skip_node_operations: skips.iter().map(|s| (*s).to_owned()).collect(),
        ..DeviceRequestAllocationResult::default()
    }
}

fn claim(name: &str, uid: &str, results: Vec<DeviceRequestAllocationResult>) -> ResourceClaim {
    ResourceClaim {
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: NS.to_owned(),
            uid: uid.to_owned(),
            ..ObjectMeta::default()
        },
        spec: ResourceClaimSpec::default(),
        status: ResourceClaimStatus {
            allocation: Some(Box::new(AllocationResult {
                devices: DeviceAllocationResult {
                    results,
                    ..DeviceAllocationResult::default()
                },
                ..AllocationResult::default()
            })),
            ..ResourceClaimStatus::default()
        },
        ..ResourceClaim::default()
    }
}

/// Scripted behaviour of one mock DRA driver.
#[derive(Default)]
struct Script {
    prepares: AtomicUsize,
    unprepares: AtomicUsize,
    /// Per-claim prepare error to return (once per entry).
    prepare_errors: Mutex<Vec<String>>,
    /// Per-claim unprepare error to return (once per entry).
    unprepare_errors: Mutex<Vec<String>>,
    /// gRPC status to fail the next unprepare with.
    unprepare_status: Mutex<Option<Status>>,
    /// Answer the next unprepare without the requested claim.
    omit_unprepare: Mutex<bool>,
    /// `(started, release)`: the next unprepare signals `started` and waits
    /// for `release` before answering.
    unprepare_gate: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
}

struct MockDriver {
    name: String,
    script: Arc<Script>,
}

fn invalid(e: &impl ToString) -> Status {
    Status::new(Code::InvalidArgument, e.to_string())
}

impl GrpcHandler for MockDriver {
    async fn call(&self, method: &str, body: Bytes) -> std::result::Result<Vec<u8>, Status> {
        let s = &self.script;
        if method == rk_csi_node::dra::DRA_V1_PREPARE {
            let req =
                NodePrepareResourcesRequest::decode(body.as_ref()).map_err(|e| invalid(&e))?;
            s.prepares.fetch_add(1, Ordering::SeqCst);
            let error = lock(&s.prepare_errors).pop().unwrap_or_default();
            let mut resp = NodePrepareResourcesResponse::default();
            for c in req.claims {
                let devices = vec![DraDevice {
                    request_names: Vec::new(),
                    pool_name: "p".to_owned(),
                    device_name: format!("{}-dev", self.name),
                    cdi_device_ids: vec![format!("{}/dev={}", self.name, c.uid)],
                    share_id: String::new(),
                }];
                resp.claims.insert(
                    c.uid,
                    NodePrepareResourceResponse {
                        devices,
                        error: error.clone(),
                    },
                );
            }
            return Ok(resp.encode_to_vec());
        }
        if method == rk_csi_node::dra::DRA_V1_UNPREPARE {
            let req =
                NodeUnprepareResourcesRequest::decode(body.as_ref()).map_err(|e| invalid(&e))?;
            let gate = lock(&s.unprepare_gate).take();
            if let Some((started, release)) = gate {
                started.notify_one();
                release.notified().await;
            }
            s.unprepares.fetch_add(1, Ordering::SeqCst);
            if let Some(status) = lock(&s.unprepare_status).take() {
                return Err(status);
            }
            let omit = core::mem::take(&mut *lock(&s.omit_unprepare));
            let error = lock(&s.unprepare_errors).pop().unwrap_or_default();
            let mut resp = NodeUnprepareResourcesResponse::default();
            for c in req.claims {
                if !omit {
                    resp.claims.insert(
                        c.uid,
                        NodeUnprepareResourceResponse {
                            error: error.clone(),
                        },
                    );
                }
            }
            return Ok(resp.encode_to_vec());
        }
        Err(Status::new(Code::Unimplemented, method.to_owned()))
    }
}

/// A fake API server, a registry, and mock drivers serving on temp sockets.
struct Env {
    dir: tempfile::TempDir,
    api: crate::fake::FakeApiServer,
    ctx: RequestContext,
    registry: DraPluginRegistry,
    servers: Vec<GrpcServerHandle>,
}

impl Env {
    fn new() -> Self {
        let clock: crate::clock::SharedClock = Arc::new(crate::clock::SystemClock);
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
            api: crate::fake::FakeApiServer::new(clock),
            ctx: RequestContext::new(rk_client_api::Identity::node("n1").expect("id")),
            registry: DraPluginRegistry::new(),
            servers: Vec::new(),
        }
    }

    fn driver(&mut self, name: &str) -> Arc<Script> {
        let script = Arc::new(Script::default());
        let sock = self.dir.path().join(format!("{name}.sock"));
        let srv = serve_uds(
            &sock,
            Arc::new(MockDriver {
                name: name.to_owned(),
                script: Arc::clone(&script),
            }),
        )
        .expect("serve mock driver");
        self.servers.push(srv);
        self.register(name);
        script
    }

    fn register(&self, name: &str) {
        let sock = self.dir.path().join(format!("{name}.sock"));
        self.registry.register(RegisteredDraPlugin {
            name: name.to_owned(),
            client: DraPluginClient::new(&sock, DraApiVersion::V1, Duration::from_secs(5)),
            endpoint: sock.clone(),
            registration_socket: sock,
            api_version: DraApiVersion::V1,
            supported_versions: vec![rk_csi_node::dra::DRA_V1_SERVICE.to_owned()],
        });
    }

    /// Creates `c` keeping its UID (the fake API would assign its own).
    fn create_claim(
        &self,
        c: &ResourceClaim,
    ) -> std::result::Result<(), rk_client_api::ClientError> {
        self.api.force_next_uid("resourceclaims", &c.metadata.uid);
        self.api.create(c).map(drop)
    }

    fn deregister(&self, name: &str) {
        assert!(self.registry.deregister(name, None));
    }

    fn manager(&self) -> DraManager {
        DraManager::new(self.registry.clone())
    }
}

fn phase(mgr: &DraManager, uid: &str) -> Option<ClaimPhase> {
    lock(&mgr.state).claims.get(uid).map(|c| c.phase)
}

fn cdi_ids(mgr: &DraManager, pod: &v1::Pod) -> Vec<String> {
    let c = &pod.spec.containers.as_ref().expect("containers")[0];
    mgr.collect_container_cdi_ids(pod, c).expect("cdi ids")
}

#[test]
fn resolve_pod_claim_names_follows_upstream_resourceclaim_name() {
    let names = |status| resolve_pod_claim_names(&template_pod(status));
    // No status entry yet: the claim controller has not run.
    let e = names(None).unwrap_err().to_string();
    assert!(e.contains("not created yet"), "{e}");
    // Entry without a name: the claim is not needed (waived).
    assert_eq!(names(Some(None)).unwrap(), Vec::new());
    // An empty name is not a claim.
    assert!(names(Some(Some(""))).is_err());
    assert_eq!(
        names(Some(Some("tester-1-my-inline-claim-x"))).unwrap(),
        [(SLOT.to_owned(), "tester-1-my-inline-claim-x".to_owned())]
    );
    assert!(pod_claim_waived(&template_pod(Some(None)), SLOT));
    assert!(!pod_claim_waived(&template_pod(None), SLOT));
    assert!(!pod_claim_waived(&template_pod(Some(Some("c"))), SLOT));
}

#[tokio::test]
async fn pod_with_waived_template_claim_prepares_and_runs_without_it() {
    let env = Env::new();
    let mgr = env.manager();

    let waived = template_pod(Some(None));
    assert!(DraManager::pod_has_claims(&waived));
    mgr.prepare_pod(&env.api, &env.ctx, &waived)
        .await
        .expect("prepare");
    assert!(env.api.calls().is_empty(), "{:?}", env.api.calls());
    let c = &waived.spec.containers.as_ref().expect("containers")[0];
    let opts = mgr.run_options(&waived, c).await.expect("run_options");
    assert_eq!(opts, DeviceRunOptions::default());
    assert!(mgr.container_dynamic_resources(&waived, c).is_empty());

    // Not created yet: still an error, retried by the pod worker.
    let pending = template_pod(None);
    let e = mgr
        .prepare_pod(&env.api, &env.ctx, &pending)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("not created yet"), "{e}");
    // A container claim that is neither prepared nor waived fails.
    let other = claim_container("other");
    let e = mgr.run_options(&waived, &other).await.unwrap_err();
    assert!(e.contains("is not prepared"), "{e}");
}

fn prepared_claim(drivers: BTreeMap<String, Vec<DraDevice>>) -> PreparedClaim {
    PreparedClaim {
        namespace: "default".to_owned(),
        name: "c1".to_owned(),
        uid: "uid-1".to_owned(),
        drivers: drivers
            .into_iter()
            .map(|(d, devs)| {
                let st = DriverState {
                    devices: Some(devs),
                    ..DriverState::default()
                };
                (d, st)
            })
            .collect(),
        pods: BTreeSet::new(),
        phase: ClaimPhase::Prepared,
    }
}

fn dev(req: &[&str], name: &str, cdi: &str) -> DraDevice {
    DraDevice {
        request_names: req.iter().map(|s| (*s).to_owned()).collect(),
        pool_name: "p".to_owned(),
        device_name: name.to_owned(),
        cdi_device_ids: vec![cdi.to_owned()],
        share_id: String::new(),
    }
}

#[test]
fn collect_matching_cdi_filters_by_request_name() {
    let prepared = prepared_claim(BTreeMap::from([(
        "test.dra.io".to_owned(),
        vec![
            dev(&["req-a"], "d0", "test.dra.io/dev=d0"),
            dev(&["req-b"], "d1", "test.dra.io/dev=d1"),
            dev(&[], "d-all", "test.dra.io/dev=all"),
        ],
    )]));
    let mut only_a = Vec::new();
    collect_matching_cdi(&prepared, &["req-a".to_owned()], &mut only_a);
    assert_eq!(only_a, vec!["test.dra.io/dev=d0", "test.dra.io/dev=all"]);

    let mut all = Vec::new();
    collect_matching_cdi(&prepared, &[String::new()], &mut all);
    assert_eq!(
        all,
        vec![
            "test.dra.io/dev=d0",
            "test.dra.io/dev=d1",
            "test.dra.io/dev=all"
        ]
    );
}

#[tokio::test]
async fn cdi_mounts_remap_kubelet_plugin_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("meta.json"),
        r#"{
          "cdiVersion": "0.6.0",
          "kind": "dra.example.com/meta",
          "devices": [{
            "name": "d0",
            "containerEdits": {
              "mounts": [
                {
                  "hostPath": "/var/lib/kubelet/plugins/dra.example.com/dra-device-metadata/c/r/metadata.json",
                  "containerPath": "/var/run/kubernetes.io/dra-device-attributes/metadata.json",
                  "options": ["ro", "bind"]
                },
                {
                  "hostPath": "/tmp/custom-host-file",
                  "containerPath": "/custom"
                }
              ]
            }
          }]
        }"#,
    )
    .expect("write cdi");

    let kubelet_root = PathBuf::from("/var/lib/rustkube/node-1/kubelet");
    let mgr = DraManager::with_cdi_dirs(DraPluginRegistry::new(), vec![dir.path().to_owned()])
        .with_kubelet_root(kubelet_root.clone());
    {
        let mut st = lock(&mgr.state);
        let mut c = prepared_claim(BTreeMap::from([(
            "dra.example.com".to_owned(),
            vec![dev(&["req0"], "d0", "dra.example.com/meta=d0")],
        )]));
        c.uid = "claim-uid".to_owned();
        c.pods.insert("pod-uid".to_owned());
        st.claims.insert("claim-uid".to_owned(), c);
        st.pod_claims.insert(
            "pod-uid".to_owned(),
            BTreeMap::from([("rc".to_owned(), "claim-uid".to_owned())]),
        );
    }
    let mut pod = v1::Pod::default();
    pod.metadata.uid = "pod-uid".to_owned();
    let mut container = claim_container("rc");
    container.resources.claims = Some(vec![v1::ResourceClaim {
        name: "rc".to_owned(),
        request: "req0".to_owned(),
    }]);

    let opts = mgr
        .run_options(&pod, &container)
        .await
        .expect("run_options");
    assert_eq!(opts.mounts.len(), 2);
    assert_eq!(
        opts.mounts[0].host_path,
        kubelet_root
            .join("csi/plugins/dra.example.com/dra-device-metadata/c/r/metadata.json")
            .to_string_lossy()
    );
    assert_eq!(opts.mounts[1].host_path, "/tmp/custom-host-file");
}

/// H1: Pod A's unprepare of the shared claim is in flight (barrier inside
/// `NodeUnprepareResources`) when Pod B prepares the same claim. B must not
/// attach to the claim being torn down: it waits for A's cleanup and then
/// prepares the claim afresh, ending with live devices.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_unprepare_and_prepare_of_shared_claim_never_attach_to_dead_claim() {
    let mut env = Env::new();
    let gpu = env.driver("gpu.example.com");
    env.create_claim(&claim(
        "shared",
        "claim-1",
        vec![result("gpu.example.com", "g0", &[])],
    ))
    .expect("claim");
    let mgr = env.manager();
    let pod_a = claim_pod("a", "pod-a", "shared");
    let pod_b = claim_pod("b", "pod-b", "shared");
    mgr.prepare_pod(&env.api, &env.ctx, &pod_a)
        .await
        .expect("prepare A");
    assert_eq!(gpu.prepares.load(Ordering::SeqCst), 1);

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    *lock(&gpu.unprepare_gate) = Some((Arc::clone(&started), Arc::clone(&release)));

    let unprep_a = tokio::spawn({
        let mgr = mgr.clone();
        async move { mgr.unprepare_pod("pod-a").await }
    });
    started.notified().await;
    // A's unprepare is inside the RPC: the claim is Unpreparing.
    assert_eq!(phase(&mgr, "claim-1"), Some(ClaimPhase::Unpreparing));

    let prep_b = tokio::spawn({
        let mgr = mgr.clone();
        let api = env.api.clone();
        let ctx = env.ctx.clone();
        let pod_b = pod_b.clone();
        async move { mgr.prepare_pod(&api, &ctx, &pod_b).await }
    });
    // B is serialized behind A's claim lock: it cannot finish (nor attach).
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !prep_b.is_finished(),
        "B attached to a claim being unprepared"
    );
    assert!(
        !lock(&mgr.state).claims["claim-1"].pods.contains("pod-b"),
        "B recorded a reference to a claim being unprepared"
    );

    release.notify_one();
    unprep_a.await.expect("join A").expect("unprepare A");
    prep_b.await.expect("join B").expect("prepare B");

    // B re-prepared the claim after A's cleanup finished: live devices.
    assert_eq!(gpu.unprepares.load(Ordering::SeqCst), 1);
    assert_eq!(gpu.prepares.load(Ordering::SeqCst), 2);
    assert_eq!(phase(&mgr, "claim-1"), Some(ClaimPhase::Prepared));
    assert_eq!(
        lock(&mgr.state).claims["claim-1"].pods,
        BTreeSet::from(["pod-b".to_owned()])
    );
    assert_eq!(cdi_ids(&mgr, &pod_b), ["gpu.example.com/dev=claim-1"]);
}

/// H1: a failed unprepare leaves the claim `Unpreparing`; a new pod is refused
/// (upstream "is being unprepared") until the cleanup retry succeeds. A shared
/// claim is only unprepared by its last user.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_unprepare_blocks_attach_until_cleanup_retry_succeeds() {
    let mut env = Env::new();
    let gpu = env.driver("gpu.example.com");
    env.create_claim(&claim(
        "shared",
        "claim-1",
        vec![result("gpu.example.com", "g0", &[])],
    ))
    .expect("claim");
    let mgr = env.manager();
    let (a, b, c) = (
        claim_pod("a", "pod-a", "shared"),
        claim_pod("b", "pod-b", "shared"),
        claim_pod("c", "pod-c", "shared"),
    );
    mgr.prepare_pod(&env.api, &env.ctx, &a).await.expect("A");
    mgr.prepare_pod(&env.api, &env.ctx, &b).await.expect("B");
    assert_eq!(
        gpu.prepares.load(Ordering::SeqCst),
        1,
        "shared claim prepared once"
    );

    // A is not the last user: no RPC.
    mgr.unprepare_pod("pod-a").await.expect("unprepare A");
    assert_eq!(gpu.unprepares.load(Ordering::SeqCst), 0);

    lock(&gpu.unprepare_errors).push("device busy".to_owned());
    let e = mgr.unprepare_pod("pod-b").await.unwrap_err();
    assert!(e.to_string().contains("device busy"), "{e}");
    assert_eq!(phase(&mgr, "claim-1"), Some(ClaimPhase::Unpreparing));
    assert!(
        mgr.pod_uids().contains(&"pod-b".to_owned()),
        "state kept for retry"
    );

    let e = mgr.prepare_pod(&env.api, &env.ctx, &c).await.unwrap_err();
    assert!(e.to_string().contains("is being unprepared"), "{e}");

    mgr.unprepare_pod("pod-b").await.expect("retry unprepare B");
    assert_eq!(gpu.unprepares.load(Ordering::SeqCst), 2);
    assert_eq!(phase(&mgr, "claim-1"), None);
    mgr.prepare_pod(&env.api, &env.ctx, &c).await.expect("C");
    assert_eq!(phase(&mgr, "claim-1"), Some(ClaimPhase::Prepared));
}

/// H2: a multi-driver prepare keeps driver A's success when driver B fails
/// (the retry only calls B); unprepare keeps the state while a driver is
/// unregistered, fails on transport errors and incomplete responses, and
/// only forgets the claim once every driver acknowledged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_prepare_and_failed_unprepare_keep_recovery_state() {
    let mut env = Env::new();
    let a = env.driver("a.example.com");
    let b = env.driver("b.example.com");
    env.create_claim(&claim(
        "multi",
        "claim-m",
        vec![
            result("a.example.com", "a0", &[]),
            result("b.example.com", "b0", &[]),
        ],
    ))
    .expect("claim");
    let store = Arc::new(CheckpointDir::in_memory());
    let mgr = env.manager().with_checkpoints(Arc::clone(&store));
    let pod = claim_pod("p", "pod-p", "multi");

    lock(&b.prepare_errors).push("b not ready".to_owned());
    let e = mgr.prepare_pod(&env.api, &env.ctx, &pod).await.unwrap_err();
    assert!(e.to_string().contains("b not ready"), "{e}");
    {
        let st = lock(&mgr.state);
        let c = &st.claims["claim-m"];
        assert_eq!(c.phase, ClaimPhase::Preparing);
        assert!(
            c.pods.contains("pod-p"),
            "obligation recorded before the RPCs"
        );
        assert!(
            c.drivers["a.example.com"].devices.is_some(),
            "A's success kept"
        );
        assert!(c.drivers["b.example.com"].devices.is_none());
    }
    // The checkpoint carries the partial success too.
    let saved = checkpoint::decode(&store.load(DRA_CHECKPOINT_FILE).unwrap().unwrap()).unwrap();
    assert_eq!(saved, *lock(&mgr.state));

    mgr.prepare_pod(&env.api, &env.ctx, &pod)
        .await
        .expect("retry");
    assert_eq!(a.prepares.load(Ordering::SeqCst), 1, "A not re-prepared");
    assert_eq!(b.prepares.load(Ordering::SeqCst), 2);
    assert_eq!(phase(&mgr, "claim-m"), Some(ClaimPhase::Prepared));

    // B unregistered during teardown: A is cleaned up, B kept for the retry.
    env.deregister("b.example.com");
    let e = mgr.unprepare_pod("pod-p").await.unwrap_err();
    assert!(e.to_string().contains("not registered"), "{e}");
    {
        let st = lock(&mgr.state);
        let c = &st.claims["claim-m"];
        assert_eq!(c.phase, ClaimPhase::Unpreparing);
        assert_eq!(c.drivers.keys().collect::<Vec<_>>(), ["b.example.com"]);
    }
    assert_eq!(a.unprepares.load(Ordering::SeqCst), 1);

    // Back, but failing at the transport level, then answering without the claim.
    env.register("b.example.com");
    *lock(&b.unprepare_status) = Some(Status::new(Code::Unavailable, "restarting"));
    let e = mgr.unprepare_pod("pod-p").await.unwrap_err();
    assert!(e.to_string().contains("restarting"), "{e}");
    *lock(&b.omit_unprepare) = true;
    let e = mgr.unprepare_pod("pod-p").await.unwrap_err();
    assert!(e.to_string().contains("omitted claim UID"), "{e}");
    assert!(phase(&mgr, "claim-m").is_some());

    mgr.unprepare_pod("pod-p").await.expect("final retry");
    assert_eq!(phase(&mgr, "claim-m"), None);
    assert!(mgr.pod_uids().is_empty());
    assert_eq!(
        a.unprepares.load(Ordering::SeqCst),
        1,
        "A not unprepared twice"
    );
    let saved = checkpoint::decode(&store.load(DRA_CHECKPOINT_FILE).unwrap().unwrap()).unwrap();
    assert_eq!(saved, DraState::default());
}

/// H3: the claim state survives a kubelet restart: a new manager on the same
/// checkpoint store knows the pods, injects the same CDI devices without a new
/// prepare, and unprepares a pod that vanished while the kubelet was down.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claim_state_is_restored_from_the_checkpoint() {
    let mut env = Env::new();
    let gpu = env.driver("gpu.example.com");
    env.create_claim(&claim(
        "c",
        "claim-r",
        vec![result("gpu.example.com", "g0", &[])],
    ))
    .expect("claim");
    let store = Arc::new(CheckpointDir::in_memory());
    let pod = claim_pod("p", "pod-r", "c");
    {
        let before = env.manager().with_checkpoints(Arc::clone(&store));
        before
            .prepare_pod(&env.api, &env.ctx, &pod)
            .await
            .expect("prepare");
    }

    let after = env.manager().with_checkpoints(Arc::clone(&store));
    assert!(after.load_error().is_none());
    assert_eq!(after.pod_uids(), ["pod-r"]);
    assert_eq!(cdi_ids(&after, &pod), ["gpu.example.com/dev=claim-r"]);
    // The worker's periodic re-sync of a prepared pod needs neither the API
    // nor the driver (which may be re-registering after the restart).
    env.deregister("gpu.example.com");
    let gets = env.api.calls().len();
    after
        .prepare_pod(&env.api, &env.ctx, &pod)
        .await
        .expect("re-sync");
    assert_eq!(
        env.api.calls().len(),
        gets,
        "no API call for a prepared pod"
    );
    env.register("gpu.example.com");
    assert_eq!(
        gpu.prepares.load(Ordering::SeqCst),
        1,
        "restored, not re-prepared"
    );

    after.unprepare_pod("pod-r").await.expect("orphan cleanup");
    assert_eq!(gpu.unprepares.load(Ordering::SeqCst), 1);
    let fresh = env.manager().with_checkpoints(Arc::clone(&store));
    assert!(fresh.pod_uids().is_empty());

    // A corrupt checkpoint is reported, not half-applied.
    store
        .store("dra_manager_state", b"v1\nX\tjunk\n")
        .expect("store");
    let broken = env.manager().with_checkpoints(Arc::clone(&store));
    assert!(broken.load_error().is_some_and(|e| e.contains("malformed")));
    assert!(broken.pod_uids().is_empty());
}

#[test]
fn checkpoint_round_trips_every_field() {
    let mut st = DraState::default();
    let mut c = prepared_claim(BTreeMap::from([(
        "d\t1".to_owned(),
        vec![dev(&["r"], "x", "v/c=x")],
    )]));
    c.drivers.insert(
        "skipper".to_owned(),
        DriverState {
            skip_prepare: true,
            skip_unprepare: false,
            devices: None,
        },
    );
    c.pods.insert("pod\n1".to_owned());
    c.phase = ClaimPhase::Unpreparing;
    st.claims.insert(c.uid.clone(), c);
    st.pod_claims.insert(
        "pod\n1".to_owned(),
        BTreeMap::from([("slot".to_owned(), "uid-1".to_owned())]),
    );
    let enc = checkpoint::encode(&st);
    assert_eq!(checkpoint::decode(enc.as_bytes()).unwrap(), st);
    assert!(checkpoint::decode(b"v2\n").is_err());
    assert!(
        checkpoint::decode(b"v1\nP\t00\t00\n").is_err(),
        "pod of unknown claim"
    );
}

/// M8: upstream `computeDriverStates` aggregation of `skipNodeOperations`.
#[test]
fn skip_node_operations_aggregate_per_driver() {
    let c = claim(
        "c",
        "u",
        vec![
            result("all.io", "a0", &["*"]),
            result("all.io", "a1", &["*"]),
            result("mixed.io", "m0", &["*"]),
            result("mixed.io", "m1", &["NodePrepareResources"]),
            result("partial.io", "p0", &["NodeUnprepareResources"]),
            result("partial.io", "p1", &[]),
            result("none.io", "n0", &[]),
        ],
    );
    let st = driver_states(&c, NS, "c").expect("allocated");
    let flags = |d: &str| (st[d].skip_prepare, st[d].skip_unprepare);
    assert_eq!(flags("all.io"), (true, true));
    // `*` on one result + prepare-skip on the other: prepare skipped only.
    assert_eq!(flags("mixed.io"), (true, false));
    // Only one of two results skips unprepare: nothing skipped.
    assert_eq!(flags("partial.io"), (false, false));
    assert_eq!(flags("none.io"), (false, false));
}

/// M8: a driver skipping both operations needs no plugin and gets no RPC; a
/// driver skipping only prepare is still unprepared.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skipped_node_operations_omit_rpcs() {
    let mut env = Env::new();
    let unprep_only = env.driver("unprep.example.com");
    env.create_claim(&claim(
        "s",
        "claim-s",
        vec![
            result("ghost.example.com", "g0", &["*"]),
            result("unprep.example.com", "u0", &["NodePrepareResources"]),
        ],
    ))
    .expect("claim");
    let mgr = env.manager();
    let pod = claim_pod("p", "pod-s", "s");
    mgr.prepare_pod(&env.api, &env.ctx, &pod)
        .await
        .expect("prepare without the ghost driver registered");
    assert_eq!(unprep_only.prepares.load(Ordering::SeqCst), 0);
    assert_eq!(phase(&mgr, "claim-s"), Some(ClaimPhase::Prepared));
    assert!(cdi_ids(&mgr, &pod).is_empty());

    mgr.unprepare_pod("pod-s").await.expect("unprepare");
    assert_eq!(unprep_only.unprepares.load(Ordering::SeqCst), 1);
    assert_eq!(phase(&mgr, "claim-s"), None);
}

/// M4: the extended-resource claim mapped to a container is reported by
/// `PodResourcesLister` exactly as it is injected through CDI.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extended_resource_claim_is_reported_like_it_is_injected() {
    let mut env = Env::new();
    let _gpu = env.driver("gpu.example.com");
    env.create_claim(&claim(
        "ext",
        "claim-x",
        vec![result("gpu.example.com", "g0", &[])],
    ))
    .expect("claim");
    let mgr = env.manager();
    let mut pod = v1::Pod::default();
    pod.metadata.namespace = NS.to_owned();
    pod.metadata.name = "p".to_owned();
    pod.metadata.uid = "pod-x".to_owned();
    pod.spec.containers = Some(vec![
        v1::Container {
            name: "gpu-user".to_owned(),
            ..v1::Container::default()
        },
        v1::Container {
            name: "other".to_owned(),
            ..v1::Container::default()
        },
    ]);
    pod.status.extended_resource_claim_status =
        Some(Box::new(v1::PodExtendedResourceClaimStatus {
            resource_claim_name: "ext".to_owned(),
            request_mappings: Some(vec![v1::ContainerExtendedResourceRequest {
                container_name: "gpu-user".to_owned(),
                resource_name: "example.com/gpu".to_owned(),
                request_name: "req".to_owned(),
            }]),
        }));
    mgr.prepare_pod(&env.api, &env.ctx, &pod)
        .await
        .expect("prepare");
    let containers = pod.spec.containers.as_ref().expect("containers");
    let user = &containers[0];
    let other = &containers[1];
    assert_eq!(
        mgr.collect_container_cdi_ids(&pod, user).expect("ids"),
        ["gpu.example.com/dev=claim-x"]
    );
    let reported = mgr.container_dynamic_resources(&pod, user);
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].claim_name, "ext");
    assert_eq!(
        reported[0].claim_resources[0].cdi_devices,
        ["gpu.example.com/dev=claim-x"]
    );
    assert!(mgr.container_dynamic_resources(&pod, other).is_empty());
    assert!(
        mgr.collect_container_cdi_ids(&pod, other)
            .expect("ids")
            .is_empty()
    );
}

/// Upstream `TestUpdateAllocatedResourcesStatus` "deterministic ordering"
/// (v1.38): claims by name and devices by ID, however the container and the
/// drivers order them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_health_is_reported_in_a_stable_order() {
    let env = Env::new();
    let mgr = env.manager();
    let pod_uid = "pod-h";
    let device = |cdi: &str| dev(&[], cdi, cdi);
    {
        let mut st = lock(&mgr.state);
        let prepared = |ids: [&str; 2]| {
            prepared_claim(BTreeMap::from([(
                "gpu.example.com".to_owned(),
                ids.map(device).to_vec(),
            )]))
        };
        st.claims
            .insert("claim-1".to_owned(), prepared(["d/x=2", "d/x=1"]));
        st.claims
            .insert("claim-2".to_owned(), prepared(["d/x=4", "d/x=3"]));
        st.pod_claims.insert(
            pod_uid.to_owned(),
            BTreeMap::from([
                ("zeta".to_owned(), "claim-1".to_owned()),
                ("alpha".to_owned(), "claim-2".to_owned()),
            ]),
        );
    }
    let mut pod = v1::Pod::default();
    pod.metadata.uid = pod_uid.to_owned();
    let mut container = claim_container("zeta");
    if let Some(claims) = container.resources.claims.as_mut() {
        claims.push(v1::ResourceClaim {
            name: "alpha".to_owned(),
            request: String::new(),
        });
    }

    let reported: Vec<(String, Vec<String>)> = mgr
        .resource_health(&pod, &container)
        .into_iter()
        .map(|s| {
            let ids = s.resources.into_iter().map(|r| r.resource_id);
            (s.name, ids.collect())
        })
        .collect();
    let want = |name: &str, ids: [&str; 2]| (name.to_owned(), ids.map(str::to_owned).to_vec());
    assert_eq!(
        reported,
        [
            want("claim:alpha", ["d/x=3", "d/x=4"]),
            want("claim:zeta", ["d/x=1", "d/x=2"]),
        ]
    );
}
