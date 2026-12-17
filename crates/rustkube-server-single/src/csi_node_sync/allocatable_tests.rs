//! MutableCSINodeAllocatableCount end-to-end: CSIDriver watch/lifecycle,
//! periodic `NodeGetInfo` refresh into `CSINode.spec.drivers[].allocatable`,
//! immediate trigger and timer cancellation.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use rk_api_core::Node;
use rk_api_meta::ObjectMeta;
use rk_api_storage::{CSIDriver, CSIDriverSpec, CSINode};
use rk_client_api::{
    DeleteOptions, GetOptions, Identity, NamespaceScope, RequestContext, RkClient, UpdateOptions,
};
use rk_client_remote::RemoteClient;
use rk_controller_manager::Kube;
use rk_csi_node::mock::{MockCsiConfig, MockCsiDriver};
use rk_csi_node::{CsiNodeClient, CsiPluginRegistry, NodeCapabilities, RegisteredCsiDriver};
use tempfile::TempDir;

use crate::csi_node_sync::reconcile::CsiNodeSync;
use crate::{ServerConfig, SingleNodeServer, StorageMode};

const NODE: &str = "alloc-node";
const DRIVER: &str = "alloc.csi.example.com";
const WAIT: Duration = Duration::from_secs(20);

fn admin() -> RequestContext {
    RequestContext::new(Identity::default())
}

async fn eventually<T, F, Fut>(what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn allocatable(r: &impl RkClient) -> Option<i32> {
    let csi = match r
        .get_typed::<Kube<CSINode>>(
            &admin(),
            NamespaceScope::Cluster,
            NODE,
            &GetOptions::default(),
        )
        .await
    {
        Ok(c) => c.0,
        Err(e) if e.is_not_found() => return None,
        Err(e) => panic!("get CSINode: {e}"),
    };
    csi.spec
        .drivers
        .unwrap_or_default()
        .into_iter()
        .find(|d| d.name == DRIVER)
        .and_then(|d| d.allocatable)
        .and_then(|a| a.count)
}

async fn quiesce_calls(mock: &MockCsiDriver) -> usize {
    let deadline = Instant::now() + WAIT;
    let mut last = mock.call_count(rk_csi_node::csi::NODE_GET_INFO);
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = mock.call_count(rk_csi_node::csi::NODE_GET_INFO);
        if now == last {
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "NodeGetInfo polling never stopped"
        );
        last = now;
    }
}

fn driver(endpoint: &std::path::Path, max: i64) -> RegisteredCsiDriver {
    RegisteredCsiDriver {
        name: DRIVER.to_owned(),
        endpoint: endpoint.to_path_buf(),
        registration_socket: PathBuf::from("/nonexistent/alloc-reg.sock"),
        supported_versions: vec!["1.0.0".to_owned()],
        vendor_version: String::new(),
        node_id: NODE.to_owned(),
        max_volumes_per_node: Some(max),
        topology: Default::default(),
        capabilities: NodeCapabilities::NONE,
        legacy_kubelet_paths: false,
        client: CsiNodeClient::new(endpoint, Duration::from_secs(2)),
    }
}

fn csi_driver(period: Option<i64>) -> CSIDriver {
    CSIDriver {
        metadata: ObjectMeta {
            name: DRIVER.to_owned(),
            ..ObjectMeta::default()
        },
        spec: CSIDriverSpec {
            attach_required: Some(true),
            node_allocatable_update_period_seconds: period,
            prevent_pod_scheduling_if_missing: Some(false),
            se_linux_mount: Some(false),
            ..CSIDriverSpec::default()
        },
        ..CSIDriver::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn periodic_node_get_info_refreshes_csinode_allocatable_and_stops_when_period_cleared() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().to_path_buf();
    let mut cfg = ServerConfig::for_tests(&data);
    cfg.storage = StorageMode::Ephemeral;
    cfg.k3s_storage_root = data.join("absent-k3s-storage");
    cfg.node_name = NODE.to_owned();
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let client = handle.loopback();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let node = eventually("Node registered", || async {
        remote
            .get_typed::<Kube<Node>>(
                &admin(),
                NamespaceScope::Cluster,
                NODE,
                &GetOptions::default(),
            )
            .await
            .ok()
            .map(|n| n.0)
    })
    .await;
    assert_eq!(node.metadata.name, NODE);

    let sock_dir = TempDir::new().unwrap();
    let endpoint = sock_dir.path().join("csi.sock");
    let mut mcfg = MockCsiConfig::new(DRIVER);
    mcfg.node_id = NODE.to_owned();
    mcfg.max_volumes_per_node = 5;
    let mock = MockCsiDriver::new(mcfg);
    let _server = mock.serve(&endpoint).expect("serve mock csi");

    let registry = CsiPluginRegistry::new();
    registry.mark_initial_scan_complete();
    let sync = CsiNodeSync::new(client.clone(), NODE, registry.clone())
        .unwrap()
        .with_timing(
            Duration::from_secs(2),
            Duration::from_millis(200),
            Duration::from_secs(10),
        )
        .with_allocatable_tick(Duration::from_millis(100));
    let refresh = sync.allocatable_refresh();
    let run = tokio::spawn(sync.clone().run());
    registry.register(driver(&endpoint, 5));
    let c = eventually("driver published with count 5", || async {
        allocatable(&remote).await.filter(|&n| n == 5)
    })
    .await;
    assert_eq!(c, 5);

    // CSIDriver with a 10 s minimum period schedules the periodic timer.
    remote
        .create_typed(
            &admin(),
            &Kube::new(csi_driver(Some(10))),
            &Default::default(),
        )
        .await
        .expect("create CSIDriver");

    // First tick refreshes (unchanged 5), then a changed NodeGetInfo value
    // updates CSINode.spec.drivers[].allocatable.count automatically.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(allocatable(&remote).await, Some(5));
    mock.set_max_volumes_per_node(8);
    let c = eventually("CSINode allocatable updated to 8", || async {
        allocatable(&remote).await.filter(|&n| n == 8)
    })
    .await;
    assert_eq!(c, 8);

    // Immediate trigger (the kubelet's attach-limit path) refreshes now.
    mock.set_max_volumes_per_node(11);
    sync.request_allocatable_refresh(Some(DRIVER));
    let c = eventually("immediate refresh to 11", || async {
        allocatable(&remote).await.filter(|&n| n == 11)
    })
    .await;
    assert_eq!(c, 11);

    // Clearing the period cancels the timer: no further NodeGetInfo calls.
    let mut drv = remote
        .get_typed::<Kube<CSIDriver>>(
            &admin(),
            NamespaceScope::Cluster,
            DRIVER,
            &GetOptions::default(),
        )
        .await
        .unwrap()
        .0;
    drv.spec.node_allocatable_update_period_seconds = None;
    remote
        .update_typed(&admin(), &Kube::new(drv), &UpdateOptions::default())
        .await
        .expect("clear period");
    eventually("period cleared observed", || async {
        refresh.observed_period(DRIVER).is_none().then_some(())
    })
    .await;
    let calls = quiesce_calls(&mock).await;
    mock.set_max_volumes_per_node(12);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(
        mock.call_count(rk_csi_node::csi::NODE_GET_INFO),
        calls,
        "cleared period must stop polling"
    );
    assert_eq!(allocatable(&remote).await, Some(11));

    // Deleting the CSIDriver also stops polling after the period is set again.
    let mut drv = remote
        .get_typed::<Kube<CSIDriver>>(
            &admin(),
            NamespaceScope::Cluster,
            DRIVER,
            &GetOptions::default(),
        )
        .await
        .unwrap()
        .0;
    drv.spec.node_allocatable_update_period_seconds = Some(10);
    remote
        .update_typed(&admin(), &Kube::new(drv), &UpdateOptions::default())
        .await
        .expect("restore period");
    eventually("restored period observed", || async {
        refresh.observed_period(DRIVER).is_some().then_some(())
    })
    .await;
    remote
        .delete_typed::<Kube<CSIDriver>>(
            &admin(),
            NamespaceScope::Cluster,
            DRIVER,
            &DeleteOptions::default(),
        )
        .await
        .expect("delete CSIDriver");
    eventually("deleted CSIDriver observed", || async {
        refresh.observed_period(DRIVER).is_none().then_some(())
    })
    .await;
    let calls = quiesce_calls(&mock).await;
    mock.set_max_volumes_per_node(13);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(mock.call_count(rk_csi_node::csi::NODE_GET_INFO), calls);

    // Deregistration cancels too.
    registry.register(driver(&endpoint, 5));
    mock.set_max_volumes_per_node(5);
    remote
        .create_typed(
            &admin(),
            &Kube::new(csi_driver(Some(10))),
            &Default::default(),
        )
        .await
        .expect("recreate CSIDriver");
    eventually("recreated CSIDriver observed", || async {
        refresh.observed_period(DRIVER).is_some().then_some(())
    })
    .await;
    let c = eventually("driver republished with count 5", || async {
        allocatable(&remote).await.filter(|&n| n == 5)
    })
    .await;
    assert_eq!(c, 5);
    registry.deregister(DRIVER, None);
    eventually("driver removed from CSINode", || async {
        allocatable(&remote).await.is_none().then_some(())
    })
    .await;
    let calls = quiesce_calls(&mock).await;
    mock.set_max_volumes_per_node(14);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(mock.call_count(rk_csi_node::csi::NODE_GET_INFO), calls);

    run.abort();
    handle.shutdown().await.unwrap();
}
