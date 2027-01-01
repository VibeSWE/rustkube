//! F-300 S2: the device-plugin manager against an in-process v1beta1 plugin
//! over real Unix sockets.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use rk_csi_node::grpc::UdsChannel;
use rk_csi_node::mock::MockRegistrar;
use rk_csi_node::proto::Message as _;
use rk_csi_node::registration::{DEVICE_PLUGIN_TYPE, PluginInfo};
use rk_csi_node::registry::CsiPluginRegistry;
use rk_csi_node::server::{GrpcHandler, GrpcServerHandle, MessageStream, serve_uds};
use rk_csi_node::watcher::{PluginWatcher, PluginWatcherConfig, PluginWatcherHandle};
use rk_csi_node::{Code, DevicePluginHandler as _, Status};
use rk_device_plugin::api::{
    Device, DevicePluginOptions, Empty, GET_DEVICE_PLUGIN_OPTIONS, HEALTHY, KUBELET_SOCKET,
    LIST_AND_WATCH, ListAndWatchResponse, REGISTER, RegisterRequest, UNHEALTHY, VERSION,
};
use rk_device_plugin::{
    DevicePluginConfig, DevicePluginEvent, DevicePluginManager, ResourceView, WatchedPlugins,
};
use tokio::sync::{broadcast, mpsc, watch};

const RES: &str = "example.com/dev";

/// A v1beta1 plugin: `GetDevicePluginOptions` (optionally hung) and a
/// `ListAndWatch` that sends the full list on every change.
struct Plugin {
    devices: watch::Sender<Vec<Device>>,
    hang: watch::Sender<bool>,
    open_streams: Arc<AtomicUsize>,
}

struct Handler(Arc<Plugin>);

impl GrpcHandler for Handler {
    fn call(
        &self,
        method: &str,
        _req: Bytes,
    ) -> impl Future<Output = Result<Vec<u8>, Status>> + Send {
        let plugin = Arc::clone(&self.0);
        let known = method == GET_DEVICE_PLUGIN_OPTIONS;
        async move {
            if !known {
                return Err(Status::new(Code::Unimplemented, "unknown"));
            }
            let mut hang = plugin.hang.subscribe();
            while *hang.borrow_and_update() {
                if hang.changed().await.is_err() {
                    break;
                }
            }
            let opts = DevicePluginOptions {
                pre_start_required: false,
                get_preferred_allocation_available: true,
            };
            Ok(opts.encode_to_vec())
        }
    }

    fn is_streaming(&self, method: &str) -> bool {
        method == LIST_AND_WATCH
    }

    fn call_streaming(
        &self,
        _method: &str,
        _req: Bytes,
    ) -> impl Future<Output = Result<MessageStream, Status>> + Send {
        let plugin = Arc::clone(&self.0);
        async move {
            let (tx, rx) = mpsc::channel(4);
            let mut devices = plugin.devices.subscribe();
            let open = Arc::clone(&plugin.open_streams);
            open.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                struct Open(Arc<AtomicUsize>);
                impl Drop for Open {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                let _open = Open(open);
                loop {
                    let list = ListAndWatchResponse {
                        devices: devices.borrow_and_update().clone(),
                    };
                    if tx.send(Ok(list.encode_to_vec())).await.is_err() {
                        return;
                    }
                    // Idle until the list changes or the kubelet goes away.
                    tokio::select! {
                        r = devices.changed() => if r.is_err() { return },
                        () = tx.closed() => return,
                    }
                }
            });
            Ok(rx)
        }
    }
}

fn dev(id: &str, healthy: bool) -> Device {
    Device {
        id: id.into(),
        health: if healthy { HEALTHY } else { UNHEALTHY }.into(),
        topology: None,
    }
}

fn plugin(path: &Path, devices: Vec<Device>) -> (Arc<Plugin>, GrpcServerHandle) {
    let p = Arc::new(Plugin {
        devices: watch::channel(devices).0,
        hang: watch::channel(false).0,
        open_streams: Arc::new(AtomicUsize::new(0)),
    });
    let server = serve_uds(path, Arc::new(Handler(Arc::clone(&p)))).unwrap();
    (p, server)
}

fn config(dir: &Path) -> DevicePluginConfig {
    DevicePluginConfig {
        call_timeout: Duration::from_millis(300),
        probe_interval: Duration::from_millis(100),
        grace: Duration::from_millis(600),
        sweep_interval: Duration::from_millis(50),
        ..DevicePluginConfig::new(dir)
    }
}

async fn register(
    dir: &Path,
    version: &str,
    endpoint: &str,
    resource: &str,
) -> Result<Empty, Status> {
    let req = RegisterRequest {
        version: version.into(),
        endpoint: endpoint.into(),
        resource_name: resource.into(),
        options: None,
    };
    UdsChannel::new(dir.join(KUBELET_SOCKET))
        .unary(REGISTER, &req, Duration::from_secs(5))
        .await
}

async fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn next_event(rx: &mut broadcast::Receiver<DevicePluginEvent>) -> DevicePluginEvent {
    tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .unwrap()
        .unwrap()
}

fn view(m: &DevicePluginManager) -> Option<ResourceView> {
    m.resource(RES)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registered_plugin_feeds_capacity_and_health() {
    let dir = tempfile::tempdir().unwrap();
    let m = DevicePluginManager::start(config(dir.path())).unwrap();
    let mut ev = m.subscribe();
    let (p, _srv) = plugin(
        &dir.path().join("p.sock"),
        vec![dev("d0", true), dev("d1", true)],
    );
    register(dir.path(), VERSION, "p.sock", RES).await.unwrap();
    assert_eq!(
        next_event(&mut ev).await,
        DevicePluginEvent::Registered {
            resource: RES.into(),
            endpoint: dir.path().join("p.sock")
        }
    );
    eventually("2 allocatable", || {
        view(&m).is_some_and(|v| v.allocatable() == 2)
    })
    .await;
    let v = view(&m).unwrap();
    assert!(v.options.get_preferred_allocation_available && !v.options.pre_start_required);
    assert!(m.channel(RES).is_some());
    p.devices
        .send_replace(vec![dev("d0", true), dev("d1", false)]);
    eventually("d1 unhealthy", || {
        view(&m).is_some_and(|v| v.capacity() == 2 && v.allocatable() == 1)
    })
    .await;
    assert_eq!(view(&m).unwrap().healthy_ids().collect::<Vec<_>>(), ["d0"]);
    m.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_registrations_are_refused_like_upstream() {
    let dir = tempfile::tempdir().unwrap();
    let m = DevicePluginManager::start(config(dir.path())).unwrap();
    let mut ev = m.subscribe();
    for (version, endpoint, resource, why) in [
        ("v1alpha", "p.sock", RES, "is not supported by kubelet"),
        (VERSION, "p.sock", "cpu", "is invalid"),
        (VERSION, "p.sock", "kubernetes.io/gpu", "is invalid"),
        (VERSION, "../kubelet.sock", RES, "socket name"),
        (VERSION, "sub/p.sock", RES, "socket name"),
    ] {
        let e = register(dir.path(), version, endpoint, resource)
            .await
            .unwrap_err();
        assert_eq!(e.code(), Code::Unknown, "{e}");
        assert!(e.message().contains(why), "{e}");
        assert!(matches!(
            next_event(&mut ev).await,
            DevicePluginEvent::Rejected { .. }
        ));
    }
    // Valid, but nothing listens on the endpoint: like upstream, Register
    // dials before answering, so the plugin gets the error (and retries).
    let e = register(dir.path(), VERSION, "absent.sock", RES)
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::Unknown, "{e}");
    assert!(
        e.message().contains("failed to get device plugin options"),
        "{e}"
    );
    assert!(e.message().contains("absent.sock"), "{e}");
    let DevicePluginEvent::Rejected { error, .. } = next_event(&mut ev).await else {
        panic!("expected Rejected");
    };
    assert!(error.contains("absent.sock"), "{error}");
    let e = UdsChannel::new(dir.path().join(KUBELET_SOCKET))
        .unary::<Empty, Empty>(
            "/v1beta1.Registration/Other",
            &Empty {},
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::Unimplemented);
    assert!(m.resources().is_empty());
    m.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_re_registration_replaces_the_older_session() {
    let dir = tempfile::tempdir().unwrap();
    let m = DevicePluginManager::start(config(dir.path())).unwrap();
    let (a, a_srv) = plugin(&dir.path().join("a.sock"), vec![dev("a0", true)]);
    register(dir.path(), VERSION, "a.sock", RES).await.unwrap();
    eventually("a0", || {
        view(&m).is_some_and(|v| v.devices.contains_key("a0"))
    })
    .await;
    let (_b, _b_srv) = plugin(
        &dir.path().join("b.sock"),
        vec![dev("b0", true), dev("b1", true)],
    );
    register(dir.path(), VERSION, "b.sock", RES).await.unwrap();
    eventually("b's devices", || {
        view(&m).is_some_and(|v| v.allocatable() == 2 && !v.devices.contains_key("a0"))
    })
    .await;
    assert_eq!(view(&m).unwrap().endpoint, dir.path().join("b.sock"));
    // The older session ended its stream at plugin a.
    eventually("a's stream closed", || {
        a.open_streams.load(Ordering::SeqCst) == 0
    })
    .await;
    // Plugin a dying no longer disconnects the resource.
    drop(a_srv);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let v = view(&m).unwrap();
    assert!(v.connected && v.allocatable() == 2, "{v:?}");
    m.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dead_plugin_keeps_capacity_for_the_grace_then_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let m = DevicePluginManager::start(config(dir.path())).unwrap();
    let mut ev = m.subscribe();
    let sock = dir.path().join("p.sock");
    let (_p, srv) = plugin(&sock, vec![dev("d0", true)]);
    register(dir.path(), VERSION, "p.sock", RES).await.unwrap();
    eventually("allocatable", || {
        view(&m).is_some_and(|v| v.allocatable() == 1)
    })
    .await;
    drop(srv);
    eventually("disconnected", || view(&m).is_some_and(|v| !v.connected)).await;
    let v = view(&m).unwrap();
    assert_eq!((v.capacity(), v.allocatable()), (1, 0));
    // Restarted within the grace: reconnected and kept past the grace.
    let (_p2, srv2) = plugin(&sock, vec![dev("d0", true)]);
    register(dir.path(), VERSION, "p.sock", RES).await.unwrap();
    eventually("reconnected", || {
        view(&m).is_some_and(|v| v.allocatable() == 1)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert!(view(&m).is_some_and(|v| v.connected));
    // Gone for good: removed once the grace passes.
    drop(srv2);
    eventually("removed", || view(&m).is_none()).await;
    let mut seen = Vec::new();
    while let Ok(e) = ev.try_recv() {
        seen.push(e);
    }
    assert!(
        seen.contains(&DevicePluginEvent::Removed {
            resource: RES.into()
        }),
        "{seen:?}"
    );
    assert!(
        seen.iter()
            .any(|e| matches!(e, DevicePluginEvent::Disconnected { .. })),
        "{seen:?}"
    );
    m.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_plugin_is_unusable_until_it_answers_again() {
    let dir = tempfile::tempdir().unwrap();
    let m = DevicePluginManager::start(config(dir.path())).unwrap();
    let (p, _srv) = plugin(&dir.path().join("p.sock"), vec![dev("d0", true)]);
    register(dir.path(), VERSION, "p.sock", RES).await.unwrap();
    eventually("allocatable", || {
        view(&m).is_some_and(|v| v.allocatable() == 1)
    })
    .await;
    p.hang.send_replace(true);
    eventually("unresponsive", || view(&m).is_some_and(|v| !v.responsive)).await;
    let v = view(&m).unwrap();
    assert!(
        v.connected && v.capacity() == 1 && v.allocatable() == 0,
        "{v:?}"
    );
    p.hang.send_replace(false);
    eventually("responsive again", || {
        view(&m).is_some_and(|v| v.allocatable() == 1)
    })
    .await;
    m.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_ends_live_streams_and_unlinks_the_socket() {
    let dir = tempfile::tempdir().unwrap();
    let m = DevicePluginManager::start(config(dir.path())).unwrap();
    let sock: PathBuf = m.socket_path();
    let (p, _srv) = plugin(&dir.path().join("p.sock"), vec![dev("d0", true)]);
    register(dir.path(), VERSION, "p.sock", RES).await.unwrap();
    eventually("stream open", || p.open_streams.load(Ordering::SeqCst) == 1).await;
    m.shutdown().await;
    eventually("stream closed at the plugin", || {
        p.open_streams.load(Ordering::SeqCst) == 0
    })
    .await;
    assert!(!sock.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_kubelet_socket_is_replaced_and_a_live_one_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let stale = dir.path().join(KUBELET_SOCKET);
    drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
    assert!(stale.exists());
    let m = DevicePluginManager::start(config(dir.path())).unwrap();
    let (_p, _srv) = plugin(&dir.path().join("p.sock"), vec![dev("d0", true)]);
    register(dir.path(), VERSION, "p.sock", RES).await.unwrap();
    eventually("registered", || {
        view(&m).is_some_and(|v| v.allocatable() == 1)
    })
    .await;
    let err = DevicePluginManager::start(config(dir.path())).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse, "{err}");
    m.shutdown().await;
}

/// Programmable failure-injection plugin mirroring upstream
/// `test/e2e_node/device_plugin_failures_test.go`: tracks exact RPC counts for
/// `GetDevicePluginOptions` and `ListAndWatch` and supports failing either call
/// immediately or after provisioning devices.
struct FailurePlugin {
    options_error: Option<String>,
    fail_list_immediately: Option<String>,
    devices: watch::Sender<Vec<Device>>,
    fail_stream: watch::Sender<Option<String>>,
    options_calls: AtomicUsize,
    list_and_watch_calls: AtomicUsize,
}

impl FailurePlugin {
    fn new(devices: Vec<Device>) -> Arc<Self> {
        Arc::new(Self {
            options_error: None,
            fail_list_immediately: None,
            devices: watch::channel(devices).0,
            fail_stream: watch::channel(None).0,
            options_calls: AtomicUsize::new(0),
            list_and_watch_calls: AtomicUsize::new(0),
        })
    }

    fn total_calls(&self) -> usize {
        self.options_calls.load(Ordering::SeqCst) + self.list_and_watch_calls.load(Ordering::SeqCst)
    }
}

struct FailureHandler(Arc<FailurePlugin>);

impl GrpcHandler for FailureHandler {
    fn call(
        &self,
        method: &str,
        _req: Bytes,
    ) -> impl Future<Output = Result<Vec<u8>, Status>> + Send {
        let p = Arc::clone(&self.0);
        let known = method == GET_DEVICE_PLUGIN_OPTIONS;
        async move {
            if !known {
                return Err(Status::new(Code::Unimplemented, "unknown"));
            }
            p.options_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(msg) = &p.options_error {
                return Err(Status::new(Code::Unknown, msg.clone()));
            }
            Ok(DevicePluginOptions::default().encode_to_vec())
        }
    }

    fn is_streaming(&self, method: &str) -> bool {
        method == LIST_AND_WATCH
    }

    fn call_streaming(
        &self,
        _method: &str,
        _req: Bytes,
    ) -> impl Future<Output = Result<MessageStream, Status>> + Send {
        let p = Arc::clone(&self.0);
        async move {
            p.list_and_watch_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(msg) = &p.fail_list_immediately {
                return Err(Status::new(Code::Unknown, msg.clone()));
            }
            let (tx, rx) = mpsc::channel(4);
            let mut devices = p.devices.subscribe();
            let mut fail = p.fail_stream.subscribe();
            tokio::spawn(async move {
                loop {
                    let err = fail.borrow_and_update().clone();
                    if let Some(msg) = err {
                        let _sent = tx.send(Err(Status::new(Code::Unknown, msg))).await;
                        return;
                    }
                    let list = ListAndWatchResponse {
                        devices: devices.borrow_and_update().clone(),
                    };
                    if tx.send(Ok(list.encode_to_vec())).await.is_err() {
                        return;
                    }
                    tokio::select! {
                        r = fail.changed() => {
                            if r.is_err() {
                                return;
                            }
                            let err = fail.borrow_and_update().clone();
                            if let Some(msg) = err {
                                let _sent = tx.send(Err(Status::new(Code::Unknown, msg))).await;
                                return;
                            }
                        }
                        r = devices.changed() => if r.is_err() { return },
                        () = tx.closed() => return,
                    }
                }
            });
            Ok(rx)
        }
    }
}

async fn advance_paused(total: Duration) {
    let step = Duration::from_secs(5);
    let mut elapsed = Duration::ZERO;
    while elapsed < total {
        let dt = (total - elapsed).min(step);
        tokio::time::advance(dt).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        elapsed += dt;
    }
}

/// Upstream `device_plugin_failures_test.go`: when `GetDevicePluginOptions`
/// fails, `Register` must return an error containing BOTH
/// `"failed to get device plugin options"` AND the injected error text, must
/// refuse registration before calling `ListAndWatch`, and must not send any
/// further calls over the next 65s.
#[tokio::test(flavor = "current_thread")]
async fn options_failure_returns_upstream_error_and_skips_list_and_watch() {
    let dir = tempfile::tempdir().unwrap();
    let m = DevicePluginManager::start(DevicePluginConfig::new(dir.path())).unwrap();
    let mut ev = m.subscribe();
    let p = Arc::new(FailurePlugin {
        options_error: Some("injected GetDevicePluginOptions boom".into()),
        fail_list_immediately: None,
        devices: watch::channel(vec![dev("d0", true)]).0,
        fail_stream: watch::channel(None).0,
        options_calls: AtomicUsize::new(0),
        list_and_watch_calls: AtomicUsize::new(0),
    });
    let _srv = serve_uds(
        &dir.path().join("p.sock"),
        Arc::new(FailureHandler(Arc::clone(&p))),
    )
    .unwrap();

    let err = register(dir.path(), VERSION, "p.sock", RES)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unknown, "{err}");
    assert!(
        err.message()
            .contains("failed to get device plugin options"),
        "missing upstream error wrapper: {err}"
    );
    assert!(
        err.message()
            .contains("injected GetDevicePluginOptions boom"),
        "missing injected error text: {err}"
    );
    assert!(
        matches!(
            next_event(&mut ev).await,
            DevicePluginEvent::Rejected { .. }
        ),
        "expected Rejected event"
    );
    assert!(view(&m).is_none(), "resource must not be registered");
    assert_eq!(p.options_calls.load(Ordering::SeqCst), 1);
    assert_eq!(p.list_and_watch_calls.load(Ordering::SeqCst), 0);

    tokio::time::pause();
    advance_paused(Duration::from_secs(65)).await;
    assert_eq!(p.options_calls.load(Ordering::SeqCst), 1);
    assert_eq!(p.list_and_watch_calls.load(Ordering::SeqCst), 0);
    assert!(view(&m).is_none());
    m.shutdown().await;
}

/// Upstream `device_plugin_failures_test.go`: when `ListAndWatch` fails
/// immediately, resource allocatable is 0 and kubelet neither retries
/// `ListAndWatch` nor sends extra `GetDevicePluginOptions` probes over 65s
/// (exact total call count = 2).
#[tokio::test(flavor = "current_thread")]
async fn list_and_watch_immediate_failure_does_not_retry_or_probe_for_65s() {
    let dir = tempfile::tempdir().unwrap();
    let m = DevicePluginManager::start(DevicePluginConfig::new(dir.path())).unwrap();
    let mut ev = m.subscribe();
    let p = Arc::new(FailurePlugin {
        options_error: None,
        fail_list_immediately: Some("immediate ListAndWatch failure".into()),
        devices: watch::channel(Vec::new()).0,
        fail_stream: watch::channel(None).0,
        options_calls: AtomicUsize::new(0),
        list_and_watch_calls: AtomicUsize::new(0),
    });
    let _srv = serve_uds(
        &dir.path().join("p.sock"),
        Arc::new(FailureHandler(Arc::clone(&p))),
    )
    .unwrap();

    register(dir.path(), VERSION, "p.sock", RES).await.unwrap();
    assert!(matches!(
        next_event(&mut ev).await,
        DevicePluginEvent::Registered { .. }
    ));
    assert!(matches!(
        next_event(&mut ev).await,
        DevicePluginEvent::Disconnected { .. }
    ));

    let v = view(&m).unwrap();
    assert!(
        !v.connected && v.capacity() == 0 && v.allocatable() == 0,
        "{v:?}"
    );
    assert_eq!(p.options_calls.load(Ordering::SeqCst), 1);
    assert_eq!(p.list_and_watch_calls.load(Ordering::SeqCst), 1);
    assert_eq!(p.total_calls(), 2);

    tokio::time::pause();
    advance_paused(Duration::from_secs(65)).await;
    assert_eq!(
        p.options_calls.load(Ordering::SeqCst),
        1,
        "must not send periodic GetDevicePluginOptions after ListAndWatch failed"
    );
    assert_eq!(
        p.list_and_watch_calls.load(Ordering::SeqCst),
        1,
        "must not retry ListAndWatch"
    );
    assert_eq!(p.total_calls(), 2);
    let v = view(&m).unwrap();
    assert_eq!((v.connected, v.capacity(), v.allocatable()), (false, 0, 0));
    m.shutdown().await;
}

/// Upstream `device_plugin_failures_test.go`: when `ListAndWatch` fails after
/// provisioning 1 healthy device, allocatable drops to 0 (capacity stays 1
/// during grace) and exact call counts remain 2 over the next 65s.
#[tokio::test(flavor = "current_thread")]
async fn list_and_watch_post_provisioning_failure_does_not_retry_or_probe_for_65s() {
    let dir = tempfile::tempdir().unwrap();
    let m = DevicePluginManager::start(DevicePluginConfig::new(dir.path())).unwrap();
    let mut ev = m.subscribe();
    let mut changes = m.changes();
    let p = FailurePlugin::new(vec![dev("d0", true)]);
    let _srv = serve_uds(
        &dir.path().join("p.sock"),
        Arc::new(FailureHandler(Arc::clone(&p))),
    )
    .unwrap();

    register(dir.path(), VERSION, "p.sock", RES).await.unwrap();
    assert!(matches!(
        next_event(&mut ev).await,
        DevicePluginEvent::Registered { .. }
    ));
    while view(&m).is_none_or(|v| v.allocatable() != 1) {
        changes.changed().await.unwrap();
    }
    let v = view(&m).unwrap();
    assert_eq!((v.connected, v.capacity(), v.allocatable()), (true, 1, 1));
    assert_eq!(p.total_calls(), 2);

    // Fail ListAndWatch post-provisioning.
    p.fail_stream
        .send_replace(Some("post-provisioning stream error".into()));
    assert!(matches!(
        next_event(&mut ev).await,
        DevicePluginEvent::Disconnected { .. }
    ));
    let v = view(&m).unwrap();
    assert_eq!((v.connected, v.capacity(), v.allocatable()), (false, 1, 0));

    tokio::time::pause();
    advance_paused(Duration::from_secs(65)).await;
    assert_eq!(
        p.options_calls.load(Ordering::SeqCst),
        1,
        "must not send periodic GetDevicePluginOptions after ListAndWatch failed"
    );
    assert_eq!(
        p.list_and_watch_calls.load(Ordering::SeqCst),
        1,
        "must not retry ListAndWatch"
    );
    assert_eq!(p.total_calls(), 2);
    let v = view(&m).unwrap();
    assert_eq!((v.connected, v.capacity(), v.allocatable()), (false, 1, 0));
    m.shutdown().await;
}

/// Upstream `device_plugin_failures_test.go`: unhealthy -> healthy transitions
/// keep capacity at 1 (and N for multiple devices) while allocatable drops to 0
/// and recovers; stopping the plugin drops allocatable to 0 and removes the
/// registry entry after the 5-minute grace period.
#[tokio::test(flavor = "current_thread")]
async fn unhealthy_healthy_transitions_and_plugin_stop_with_paused_time() {
    let dir = tempfile::tempdir().unwrap();
    let m = DevicePluginManager::start(DevicePluginConfig::new(dir.path())).unwrap();
    let mut ev = m.subscribe();
    let mut changes = m.changes();
    let p = FailurePlugin::new(vec![dev("d0", true)]);
    let srv = serve_uds(
        &dir.path().join("p.sock"),
        Arc::new(FailureHandler(Arc::clone(&p))),
    )
    .unwrap();

    register(dir.path(), VERSION, "p.sock", RES).await.unwrap();
    assert!(matches!(
        next_event(&mut ev).await,
        DevicePluginEvent::Registered { .. }
    ));
    while view(&m).is_none_or(|v| v.allocatable() != 1) {
        changes.changed().await.unwrap();
    }
    assert_eq!(
        view(&m).map(|v| (v.capacity(), v.allocatable())),
        Some((1, 1))
    );

    // Single device unhealthy: allocatable=0, capacity stays 1.
    p.devices.send_replace(vec![dev("d0", false)]);
    while view(&m).is_none_or(|v| v.allocatable() != 0) {
        changes.changed().await.unwrap();
    }
    assert_eq!(
        view(&m).map(|v| (v.connected, v.capacity(), v.allocatable())),
        Some((true, 1, 0))
    );

    // Single device healthy again: allocatable recovers to 1, capacity stays 1.
    p.devices.send_replace(vec![dev("d0", true)]);
    while view(&m).is_none_or(|v| v.allocatable() != 1) {
        changes.changed().await.unwrap();
    }
    assert_eq!(
        view(&m).map(|v| (v.connected, v.capacity(), v.allocatable())),
        Some((true, 1, 1))
    );

    // Stop the plugin: allocatable becomes 0 (capacity stays 1 during grace),
    // and after grace expires (5 min) the registry entry is swept.
    drop(srv);
    assert!(matches!(
        next_event(&mut ev).await,
        DevicePluginEvent::Disconnected { .. }
    ));
    assert_eq!(
        view(&m).map(|v| (v.connected, v.capacity(), v.allocatable())),
        Some((false, 1, 0))
    );

    tokio::time::pause();
    // 65s later (still inside 5-minute grace): disconnected, no retries, still (1, 0).
    advance_paused(Duration::from_secs(65)).await;
    assert_eq!(p.total_calls(), 2);
    assert_eq!(
        view(&m).map(|v| (v.connected, v.capacity(), v.allocatable())),
        Some((false, 1, 0))
    );

    // Past the 5-minute grace: sweeper removes the disconnected resource.
    advance_paused(Duration::from_secs(5 * 60)).await;
    assert!(view(&m).is_none());
    m.shutdown().await;
}

fn spawn_own_socket_watcher(
    dp_dir: PathBuf,
    endpoint: &'static str,
    resource: &'static str,
    registrations: Arc<AtomicUsize>,
    reg_errors: Arc<std::sync::Mutex<Vec<String>>>,
    mut stop_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let sock_task = dp_dir.join(endpoint);
    tokio::spawn(async move {
        while !*stop_rx.borrow_and_update() {
            let (_p, srv) = plugin(&sock_task, vec![dev("card0-0", true)]);
            // Single-shot Register without retry: kubelet.sock must already be
            // bound and listening when the old plugin socket is removed.
            match register(&dp_dir, VERSION, endpoint, resource).await {
                Ok(_) => {
                    registrations.fetch_add(1, Ordering::SeqCst);
                }
                Err(e) => {
                    reg_errors.lock().unwrap().push(e.to_string());
                    return;
                }
            }
            // Watch only our own socket (like Intel's watchFile).
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow_and_update() {
                            return;
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(10)) => {
                        if std::fs::symlink_metadata(&sock_task).is_err() {
                            break;
                        }
                    }
                }
            }
            srv.shutdown(Duration::from_secs(1)).await;
        }
    })
}

/// Upstream kubelet restart handshake (e.g. `intel-gpu-plugin:0.37.1`): the
/// plugin watches only its *own* socket for removal (never `kubelet.sock`),
/// ignores `ListAndWatch` closure while staying Ready, and re-binds + calls
/// `Register` once when its own socket disappears.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_removes_prior_plugin_socket_so_own_socket_watcher_reregisters() {
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::os::unix::net::UnixListener;

    const INTEL_RES: &str = "gpu.intel.com/i915";
    const INTEL_SOCK: &str = "gpu.intel.com-i915.sock";

    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let dp_dir = dir.path().to_path_buf();
    let plugin_sock = dp_dir.join(INTEL_SOCK);

    let m1 = DevicePluginManager::start(config(&dp_dir).with_clear_plugin_sockets(true)).unwrap();

    // Unrelated entries that must never be followed or removed on restart,
    // plus a dead stale plugin socket that must be removed.
    let stale_sock = dp_dir.join("stale-plugin.sock");
    drop(UnixListener::bind(&stale_sock).unwrap());
    let victim_sock = outside.path().join("victim.sock");
    let _victim = UnixListener::bind(&victim_sock).unwrap();
    let link_sock = dp_dir.join("link.sock");
    symlink(&victim_sock, &link_sock).unwrap();
    let checkpoint = dp_dir.join("kubelet_internal_checkpoint");
    std::fs::write(&checkpoint, b"keep-checkpoint").unwrap();
    let hidden_sock = dp_dir.join(".hidden.sock");
    let _hidden = UnixListener::bind(&hidden_sock).unwrap();
    let non_sock_ext = dp_dir.join("control");
    let _control = UnixListener::bind(&non_sock_ext).unwrap();
    let sub_dir = dp_dir.join("sub");
    std::fs::create_dir(&sub_dir).unwrap();
    let nested_sock = sub_dir.join("nested.sock");
    let _nested = UnixListener::bind(&nested_sock).unwrap();
    let preserved: Vec<_> = [
        &link_sock,
        &victim_sock,
        &hidden_sock,
        &non_sock_ext,
        &nested_sock,
    ]
    .into_iter()
    .map(|p| (p, std::fs::symlink_metadata(p).unwrap().ino()))
    .collect();

    let registrations = Arc::new(AtomicUsize::new(0));
    let reg_errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let (stop_tx, stop_rx) = watch::channel(false);
    let plugin_task = spawn_own_socket_watcher(
        dp_dir.clone(),
        INTEL_SOCK,
        INTEL_RES,
        Arc::clone(&registrations),
        Arc::clone(&reg_errors),
        stop_rx,
    );

    eventually("initial Intel plugin registration", || {
        m1.resource(INTEL_RES)
            .is_some_and(|v| v.capacity() == 1 && v.allocatable() == 1)
    })
    .await;
    assert_eq!(registrations.load(Ordering::SeqCst), 1);
    let old_ino = std::fs::symlink_metadata(&plugin_sock).unwrap().ino();

    // Shutdown must unlink kubelet.sock but leave the plugin socket intact so
    // the plugin does not wake up and fail Register while kubelet is down.
    m1.shutdown().await;
    assert!(!dp_dir.join(KUBELET_SOCKET).exists());
    assert_eq!(
        std::fs::symlink_metadata(&plugin_sock).unwrap().ino(),
        old_ino
    );

    // Restart: kubelet binds kubelet.sock and removes the prior plugin socket.
    let m2 = DevicePluginManager::start(config(&dp_dir).with_clear_plugin_sockets(true)).unwrap();

    eventually("Intel plugin re-registered after restart", || {
        registrations.load(Ordering::SeqCst) == 2
            && m2
                .resource(INTEL_RES)
                .is_some_and(|v| v.capacity() == 1 && v.allocatable() == 1)
    })
    .await;
    assert!(
        reg_errors.lock().unwrap().is_empty(),
        "unexpected single-shot Register errors: {:?}",
        *reg_errors.lock().unwrap()
    );
    let new_ino = std::fs::symlink_metadata(&plugin_sock).unwrap().ino();

    // Stale dead plugin socket was cleaned up; all scoped-out entries remain.
    assert!(!stale_sock.exists());
    assert_eq!(std::fs::read(&checkpoint).unwrap(), b"keep-checkpoint");
    for (p, ino) in preserved {
        assert_eq!(std::fs::symlink_metadata(p).unwrap().ino(), ino, "{p:?}");
    }

    // Single-active-manager guard: a second start while m2 is live fails with
    // AddrInUse and leaves the active plugin's socket untouched.
    let err =
        DevicePluginManager::start(config(&dp_dir).with_clear_plugin_sockets(true)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse, "{err}");
    assert_eq!(
        std::fs::symlink_metadata(&plugin_sock).unwrap().ino(),
        new_ino
    );
    assert_eq!(registrations.load(Ordering::SeqCst), 2);
    assert!(
        m2.resource(INTEL_RES)
            .is_some_and(|v| v.capacity() == 1 && v.allocatable() == 1)
    );

    stop_tx.send_replace(true);
    plugin_task.await.unwrap();
    m2.shutdown().await;
}

/// Custom device-plugin directories (such as a shared `/run`) must never have
/// unrelated `*.sock` listeners removed unless explicitly opted in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_dir_preserves_unrelated_sockets_without_opt_in() {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixListener;

    let shared = tempfile::tempdir().unwrap();
    let unrelated = shared.path().join("unrelated.sock");
    let _unrelated_srv = UnixListener::bind(&unrelated).unwrap();
    let unrelated_ino = std::fs::symlink_metadata(&unrelated).unwrap().ino();
    let stale_other = shared.path().join("stale-other.sock");
    drop(UnixListener::bind(&stale_other).unwrap());
    let stale_other_ino = std::fs::symlink_metadata(&stale_other).unwrap().ino();

    let cfg = config(shared.path());
    assert!(!cfg.clear_plugin_sockets);
    let m = DevicePluginManager::start(cfg).unwrap();
    assert!(m.socket_path().exists());
    assert_eq!(
        std::fs::symlink_metadata(&unrelated).unwrap().ino(),
        unrelated_ino
    );
    assert_eq!(
        std::fs::symlink_metadata(&stale_other).unwrap().ino(),
        stale_other_ino
    );
    m.shutdown().await;
}

const T: Duration = Duration::from_secs(10);

/// The kubelet's plugin watcher over `dir`, handing device plugins to
/// `watched`.
fn watch_plugins(dir: &Path, watched: &WatchedPlugins) -> PluginWatcherHandle {
    let mut c = PluginWatcherConfig::new(dir);
    c.rpc_timeout = Duration::from_secs(2);
    c.fallback_poll_interval = Duration::from_millis(50);
    c.retry_initial_backoff = Duration::from_millis(20);
    c.retry_max_backoff = Duration::from_millis(100);
    PluginWatcher::new(c, CsiPluginRegistry::new())
        .with_device_plugins(Arc::new(watched.clone()))
        .spawn()
}

/// A device plugin's registration socket, as the SR-IOV one serves it.
fn announce(resource: &str, endpoint: &Path, version: &str) -> MockRegistrar {
    MockRegistrar::new(PluginInfo {
        r#type: DEVICE_PLUGIN_TYPE.into(),
        name: resource.into(),
        endpoint: endpoint.to_string_lossy().into_owned(),
        supported_versions: vec![version.into()],
    })
}

/// Upstream `handler.go`: a plugin found in `plugins_registry` serves its
/// resource like one that called `Register`, survives a restart of the device
/// manager, and loses its devices with its socket although it still answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plugin_of_the_registration_directory_is_served_until_its_socket_goes() {
    let dir = tempfile::tempdir().unwrap();
    let registry = tempfile::tempdir().unwrap();
    let endpoint = registry.path().join("dev-plugin.sock.d");
    let (_p, _srv) = plugin(&endpoint, vec![dev("d0", true), dev("d1", true)]);
    let registrar = announce(RES, &endpoint, VERSION);
    let watched = WatchedPlugins::default();
    let socket = registrar.serve(&registry.path().join("dev.sock")).unwrap();
    let watcher = watch_plugins(registry.path(), &watched);

    // No manager yet: refused, and tried again until there is one.
    let refused = registrar.wait_for_status(T).await.unwrap();
    assert!(!refused.plugin_registered, "{refused:?}");
    let m = DevicePluginManager::start(config(dir.path())).unwrap();
    m.serve_watched(&watched);
    let two = |m: &DevicePluginManager| view(m).is_some_and(|v| v.allocatable() == 2);
    eventually("the devices", || two(&m)).await;
    assert_eq!(view(&m).unwrap().endpoint, endpoint);
    let told = || registrar.last_status().is_some_and(|s| s.plugin_registered);
    eventually("the acknowledgement", told).await;

    // Another manager serves the plugin without a new registration.
    m.shutdown().await;
    let calls = registrar.get_info_calls();
    let m = DevicePluginManager::start(config(dir.path())).unwrap();
    m.serve_watched(&watched);
    eventually("the devices again", || two(&m)).await;
    assert_eq!(registrar.get_info_calls(), calls);

    drop(socket);
    let _gone = std::fs::remove_file(registry.path().join("dev.sock"));
    eventually("no allocatable devices", || {
        view(&m).is_none_or(|v| v.allocatable() == 0)
    })
    .await;
    eventually("the resource to go", || view(&m).is_none()).await;
    watcher.shutdown().await;
    m.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invalid_plugin_of_the_registration_directory_is_told_why() {
    let dir = tempfile::tempdir().unwrap();
    let registry = tempfile::tempdir().unwrap();
    let endpoint = registry.path().join("dev-plugin.sock.d");
    let (_p, _srv) = plugin(&endpoint, vec![dev("d0", true)]);
    let watched = WatchedPlugins::default();
    let m = DevicePluginManager::start(config(dir.path())).unwrap();
    m.serve_watched(&watched);
    let watcher = watch_plugins(registry.path(), &watched);
    for (file, resource, version, why) in [
        (
            "a.sock",
            RES,
            "v1alpha",
            "is not among plugin supported versions",
        ),
        (
            "b.sock",
            "cpu",
            VERSION,
            "invalid name of device plugin socket: cpu",
        ),
    ] {
        let registrar = announce(resource, &endpoint, version);
        let _socket = registrar.serve(&registry.path().join(file)).unwrap();
        let status = registrar.wait_for_status(T).await.unwrap();
        assert!(!status.plugin_registered, "{status:?}");
        assert!(status.error.contains(why), "{status:?}");
    }
    assert!(m.resources().is_empty());
    watcher.shutdown().await;
    m.shutdown().await;
}

/// A plugin that is down when the next manager starts is tried until it
/// answers: its registration socket never changes, so nobody else would.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watched_plugin_reconnects_after_a_transient_failure() {
    let dir = tempfile::tempdir().unwrap();
    let registry = tempfile::tempdir().unwrap();
    let endpoint = registry.path().join("dev-plugin.sock.d");
    let socket = registry.path().join("dev.sock");
    let watched = WatchedPlugins::default();
    let (_p, srv) = plugin(&endpoint, vec![dev("d0", true)]);
    let m = DevicePluginManager::start(config(dir.path())).unwrap();
    m.serve_watched(&watched);
    watched.register(RES, &socket, &endpoint).await.unwrap();
    m.shutdown().await;
    drop(srv);

    let m = DevicePluginManager::start(config(dir.path())).unwrap();
    let mut events = m.subscribe();
    m.serve_watched(&watched);
    assert!(matches!(
        next_event(&mut events).await,
        DevicePluginEvent::Rejected { .. }
    ));
    let (_p, _srv) = plugin(&endpoint, vec![dev("d0", true)]);
    eventually("the device again", || {
        view(&m).is_some_and(|v| v.allocatable() == 1)
    })
    .await;
    assert!(watched.deregister(RES, &socket));
    eventually("the resource to go", || view(&m).is_none()).await;
    m.shutdown().await;
}

/// A plugin deregistered while it reconnects stays gone, even when the call
/// already under way succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plugin_deregistered_while_it_reconnects_stays_gone() {
    let dir = tempfile::tempdir().unwrap();
    let registry = tempfile::tempdir().unwrap();
    let endpoint = registry.path().join("dev-plugin.sock.d");
    let socket = registry.path().join("dev.sock");
    let watched = WatchedPlugins::default();
    let (p, _srv) = plugin(&endpoint, vec![dev("d0", true)]);
    let m = DevicePluginManager::start(config(dir.path())).unwrap();
    m.serve_watched(&watched);
    watched.register(RES, &socket, &endpoint).await.unwrap();
    m.shutdown().await;

    p.hang.send_replace(true);
    let slow = DevicePluginConfig {
        call_timeout: Duration::from_secs(10),
        ..config(dir.path())
    };
    let m = DevicePluginManager::start(slow).unwrap();
    let mut events = m.subscribe();
    m.serve_watched(&watched);
    // Let the reconnect reach the hung plugin.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(view(&m).is_none());
    assert!(watched.deregister(RES, &socket));
    p.hang.send_replace(false);
    // The call succeeds, and is undone at once.
    loop {
        if let DevicePluginEvent::Disconnected { error, .. } = next_event(&mut events).await {
            assert!(error.contains("deregistered"), "{error}");
            break;
        }
    }
    assert!(view(&m).is_none_or(|v| v.allocatable() == 0));
    eventually("the resource to go", || view(&m).is_none()).await;
    assert!(!watched.deregister(RES, &socket));
    m.shutdown().await;
}
