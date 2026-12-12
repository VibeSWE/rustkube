//! F-300 S2: the device-plugin manager against an in-process v1beta1 plugin
//! over real Unix sockets.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use rk_csi_node::grpc::UdsChannel;
use rk_csi_node::proto::Message as _;
use rk_csi_node::server::{GrpcHandler, GrpcServerHandle, MessageStream, serve_uds};
use rk_csi_node::{Code, Status};
use rk_device_plugin::api::{
    Device, DevicePluginOptions, Empty, GET_DEVICE_PLUGIN_OPTIONS, HEALTHY, KUBELET_SOCKET,
    LIST_AND_WATCH, ListAndWatchResponse, REGISTER, RegisterRequest, UNHEALTHY, VERSION,
};
use rk_device_plugin::{DevicePluginConfig, DevicePluginEvent, DevicePluginManager, ResourceView};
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
    assert!(e.message().contains("failed to dial device plugin"), "{e}");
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

// Diagnostic only. Both requests use the same fresh Rust manager and Python plugin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpcio_registration_authority_ab() {
    let dir = tempfile::tempdir().unwrap();
    let m = DevicePluginManager::start(DevicePluginConfig::new(dir.path())).unwrap();
    let mut events = m.subscribe();
    let mut child = std::process::Command::new("python3")
        .arg("tests/grpcio_ab.py")
        .arg(dir.path())
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let event = next_event(&mut events).await;
    eprintln!("first manager event: {event:?}");
    assert!(matches!(event, DevicePluginEvent::Registered { .. }));
    eventually("grpcio devices", || {
        m.resource("gpu.intel.com/i915")
            .is_some_and(|v| v.allocatable() == 3)
    })
    .await;
    eprintln!("Rust manager: 3 allocatable");
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}
