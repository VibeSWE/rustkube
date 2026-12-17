//! Checked-in `#[global_allocator]` (`CountingAlloc`) probes and FNV-1a
//! goldens for the per-event / per-relist adapter paths of
//! `rustkube-kubelet-rt`:
//!
//! * [`map_event`] (every journaled runtime event);
//! * `PodRuntime::{list_sandboxes, list_containers}` against an in-process
//!   fake `rustkube-rt` (a `SOCK_SEQPACKET` socket in a temp directory; no
//!   containers, cgroups, namespaces or mounts are touched).
//!
//! The counter tracks only opted-in threads (the test thread plus Tokio's
//! single `spawn_blocking` worker via `on_thread_start`), so libtest's
//! harness thread and the in-process fake `rustkube-rt` server thread never
//! pollute measurements. Tests are still serialized by [`serial`] because the
//! armed counter is shared across the test thread and Tokio's blocking worker.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use rk_kubelet::runtime::PodRuntime as _;
use rustkube_kubelet_rt::{RtPodRuntime, RtRuntimeConfig, SYSCTLS_PENDING_MARKER, map_event};
use rustkube_rt::api::{
    API_VERSION, ContainerSpec, ContainerState, ContainerStatus, EventKind, ExitInfo, ExitReason,
    ExitVia, Frame, Request, Response, SandboxSpec, SandboxState, SandboxStatus, UserNsMapping,
};
use rustkube_rt::ids::{ContainerId, PodUid};

struct CountingAlloc;

thread_local! {
    static TRACKED: Cell<bool> = const { Cell::new(false) };
}

static ARMED: AtomicBool = AtomicBool::new(false);
static CALLS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn record_alloc(size: usize) {
    if ARMED.load(Ordering::Relaxed) && TRACKED.try_with(Cell::get).unwrap_or(false) {
        CALLS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(size, Ordering::Relaxed);
    }
}

// SAFETY: Delegates directly to `std::alloc::System`; the counters are plain
// atomics (no allocation, no reentrancy).
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc(new_size);
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// Serializes the tests of this binary (the counter is process-global).
fn serial() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// RAII measurement guard: enables tracking on the current thread and arms the
/// shared counter, always disarming on drop (even on unwind).
struct ArmGuard {
    prev_tracked: bool,
}

impl ArmGuard {
    fn start() -> Self {
        let prev_tracked = TRACKED.with(|t| t.replace(true));
        CALLS.store(0, Ordering::SeqCst);
        BYTES.store(0, Ordering::SeqCst);
        ARMED.store(true, Ordering::SeqCst);
        Self { prev_tracked }
    }

    fn finish(self) -> (usize, usize) {
        ARMED.store(false, Ordering::SeqCst);
        let out = (CALLS.load(Ordering::SeqCst), BYTES.load(Ordering::SeqCst));
        drop(self);
        out
    }
}

impl Drop for ArmGuard {
    fn drop(&mut self) {
        ARMED.store(false, Ordering::SeqCst);
        TRACKED.with(|t| t.set(self.prev_tracked));
    }
}

/// FNV-1a 64 over `bytes` (golden transcripts).
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn cid(s: &str) -> ContainerId {
    ContainerId::new(s).expect("container id")
}

fn uid(s: &str) -> PodUid {
    PodUid::new(s).expect("pod uid")
}

fn exit(code: i32, signal: i32, reason: ExitReason) -> ExitInfo {
    ExitInfo {
        code,
        signal,
        reason,
        via: ExitVia::PidfdInfoExit,
        oom_kills: 0,
        finished_ns: 9_000,
    }
}

fn created(id: &str, pod: &str) -> EventKind {
    EventKind::ContainerCreated(Box::new(ContainerSpec {
        id: Some(cid(id)),
        pod_uid: Some(uid(pod)),
        ..ContainerSpec::default()
    }))
}

fn sandbox_spec(pod: &str, host_network: bool, user_ns: Option<UserNsMapping>) -> SandboxSpec {
    SandboxSpec {
        pod_uid: uid(pod),
        name: format!("{pod}-name"),
        namespace: format!("{pod}-ns"),
        hostname: format!("{pod}-host"),
        share_pid: false,
        host_network,
        host_pid: false,
        host_ipc: host_network,
        user_ns,
    }
}

/// Every [`EventKind`] shape, known and unknown owners, removal, and a
/// sandbox removal that drops its containers' ownership.
fn event_fixture() -> Vec<EventKind> {
    vec![
        EventKind::SandboxCreated(Box::new(sandbox_spec("pod-a", false, None))),
        created("ka-0", "pod-a"),
        created("ka-1", "pod-a"),
        created("kb-0", "pod-b"),
        EventKind::ContainerStarted {
            id: cid("ka-0"),
            pid: 10,
        },
        EventKind::ContainerStarted {
            id: cid("kb-0"),
            pid: 11,
        },
        EventKind::ContainerExited {
            id: cid("ka-0"),
            exit: exit(137, 9, ExitReason::OomKilled),
        },
        EventKind::ContainerLogIncomplete(cid("ka-1")),
        EventKind::ContainerStarted {
            id: cid("zz-unknown"),
            pid: 12,
        },
        EventKind::ContainerRemoved(cid("ka-0")),
        EventKind::ContainerExited {
            id: cid("ka-0"),
            exit: exit(0, 0, ExitReason::Completed),
        },
        EventKind::SandboxStopped(uid("pod-b")),
        EventKind::SandboxRemoved(uid("pod-b")),
        EventKind::ContainerStarted {
            id: cid("kb-0"),
            pid: 13,
        },
        EventKind::ContainerExited {
            id: cid("ka-1"),
            exit: exit(1, 0, ExitReason::Error),
        },
        EventKind::ContainerRemoved(cid("ka-1")),
    ]
}

fn map_event_transcript() -> String {
    let mut owners = HashMap::new();
    let mut out = String::new();
    for (i, ev) in event_fixture().iter().enumerate() {
        writeln!(out, "{i}: {:?}", map_event(ev, &mut owners)).unwrap();
    }
    let mut left: Vec<String> = owners
        .iter()
        .map(|(k, v)| format!("{}={}", k.as_str(), v.as_str()))
        .collect();
    left.sort();
    writeln!(out, "owners: {left:?}").unwrap();
    out
}

/// Golden: [`map_event`] output (and ownership bookkeeping) is identical to
/// the a1b4ed6d adapter.
#[test]
#[ignore = "golden pending pin"]
fn golden_map_event_fnv() {
    const GOLDEN: u64 = 0; // owner pins from a1b4ed6d
    let _serial = serial();
    let transcript = map_event_transcript();
    let got = fnv1a64(transcript.as_bytes());
    assert_eq!(got, GOLDEN, "map_event golden {got:#018x}\n{transcript}");
}

/// Probe: heap allocations of mapping 64 steady-state container
/// started / exited events with known owners.
#[test]
fn probe_map_event_allocs() {
    let _serial = serial();
    let mut owners = HashMap::new();
    for i in 0..8 {
        assert!(map_event(&created(&format!("kc-{i}"), "pod-steady"), &mut owners).is_none());
    }
    let events: Vec<EventKind> = (0..64)
        .map(|i| {
            let id = cid(&format!("kc-{}", i % 8));
            if i % 2 == 0 {
                EventKind::ContainerStarted { id, pid: 100 + i }
            } else {
                EventKind::ContainerExited {
                    id,
                    exit: exit(0, 0, ExitReason::Completed),
                }
            }
        })
        .collect();
    let mut mapped = 0usize;
    let guard = ArmGuard::start();
    for ev in &events {
        if map_event(ev, &mut owners).is_some() {
            mapped += 1;
        }
    }
    let (n, bytes) = guard.finish();
    assert_eq!(mapped, 64);
    const MAP_EVENT_ALLOCS_BUDGET: usize = 128;
    assert!(
        n <= MAP_EVENT_ALLOCS_BUDGET,
        "MAP_EVENT_ALLOCS measured {n} ({bytes} B)"
    );
}

fn container(
    id: &str,
    pod: &str,
    state: ContainerState,
    exit: Option<ExitInfo>,
) -> ContainerStatus {
    ContainerStatus {
        id: cid(id),
        pod_uid: uid(pod),
        name: format!("name-{id}"),
        state,
        pid: 0,
        created_ns: 1_000,
        started_ns: 2_000,
        exit,
        log_path: format!("/var/log/pods/{pod}/{id}.log"),
        log_incomplete: false,
        logs_drained: match state {
            ContainerState::Created => None,
            ContainerState::Running => Some(false),
            ContainerState::Exited => Some(true),
        },
    }
}

fn container_fixture() -> Vec<ContainerStatus> {
    vec![
        container("ka-0", "pod-a", ContainerState::Running, None),
        container("ka-1", "pod-a", ContainerState::Created, None),
        container(
            "kb-3",
            "pod-b",
            ContainerState::Exited,
            Some(exit(137, 9, ExitReason::OomKilled)),
        ),
        container(
            "kc-12",
            "pod-c",
            ContainerState::Exited,
            Some(exit(0, 0, ExitReason::Completed)),
        ),
        container("no_attempt", "pod-d", ContainerState::Running, None),
    ]
}

/// `pod-a` Ready (handler marker), `pod-b` Ready but sysctls pending,
/// `pod-c` NotReady with a pending marker, `pod-d` Ready user-namespaced.
fn sandbox_fixture() -> Vec<SandboxStatus> {
    let s = |pod: &str, state, host_network, user_ns| SandboxStatus {
        spec: sandbox_spec(pod, host_network, user_ns),
        state,
        created_ns: 5_000,
    };
    vec![
        s("pod-a", SandboxState::Ready, false, None),
        s("pod-b", SandboxState::Ready, true, None),
        s("pod-c", SandboxState::NotReady, false, None),
        s(
            "pod-d",
            SandboxState::Ready,
            false,
            Some(UserNsMapping {
                host_start: 65_536,
                length: 65_536,
            }),
        ),
    ]
}

/// Handle to the in-process fake `rustkube-rt` server thread; wakes and joins
/// the thread cleanly on drop so tests never leak background threads.
struct FakeRt {
    sock: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for FakeRt {
    fn drop(&mut self) {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

        self.stop.store(true, Ordering::Release);
        if let Ok(wake) = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        ) {
            if let Ok(addr) = SocketAddrUnix::new(&self.sock) {
                rustix::net::connect(&wake, &addr).ok();
            }
        }
        if let Some(h) = self.handle.take() {
            drop(h.join());
        }
    }
}

/// Minimal `rustkube-rt` bound at `sock`: answers `Version`,
/// `ListContainers` and `ListSandboxesV2` (one chunk each) from frames built
/// once. Runs on an untracked thread so server-side allocations never pollute
/// adapter measurements.
fn spawn_fake_rt(
    sock: &Path,
    containers: Vec<ContainerStatus>,
    sandboxes: Vec<SandboxStatus>,
) -> FakeRt {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

    let listener = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("socket");
    rustix::net::bind(&listener, &SocketAddrUnix::new(sock).expect("addr")).expect("bind");
    rustix::net::listen(&listener, 8).expect("listen");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let handle = std::thread::Builder::new()
        .name("fake-rt-alloc".into())
        .stack_size(512 * 1024)
        .spawn(move || {
            let mut version = Frame::Response {
                req_id: 0,
                resp: Response::Version {
                    api: API_VERSION,
                    anchor_proto: 1,
                    generation: 1,
                    pid: 1,
                    exit_info: String::new(),
                    resource_update: false,
                },
            };
            let mut list_containers = Frame::Response {
                req_id: 0,
                resp: Response::Containers {
                    list: containers,
                    more: false,
                },
            };
            let mut list_sandboxes = Frame::Response {
                req_id: 0,
                resp: Response::SandboxesV2 {
                    list: sandboxes,
                    more: false,
                },
            };
            let (mut buf, mut out) = (Vec::new(), Vec::with_capacity(1 << 16));
            while let Ok(conn) = rustix::net::accept(&listener) {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                while let Ok(Some((n, _fds))) = rustkube_rt::transport::recv_frame(&conn, &mut buf)
                {
                    let Ok(Frame::Request { req_id, req }) =
                        rustkube_rt::api::decode_frame(buf.get(..n).unwrap_or_default())
                    else {
                        break;
                    };
                    let frame = match req {
                        Request::Version => &mut version,
                        Request::ListContainers(_) => &mut list_containers,
                        Request::ListSandboxesV2 => &mut list_sandboxes,
                        _ => break,
                    };
                    if let Frame::Response { req_id: id, .. } = &mut *frame {
                        *id = req_id;
                    }
                    assert!(rustkube_rt::api::encode_frame(&mut out, frame));
                    if rustkube_rt::transport::send_frame(&conn, &out, &[]).is_err() {
                        break;
                    }
                }
            }
        })
        .expect("spawn fake-rt");
    FakeRt {
        sock: sock.to_path_buf(),
        stop,
        handle: Some(handle),
    }
}

/// Adapter + fake runtime + temp dir (ordered so `rt` drops and closes its
/// socket before `FakeRt` wakes and joins the server thread, even on unwind).
fn relist_setup(tag: &str) -> (RtPodRuntime, FakeRt, PathBuf) {
    let dir =
        std::env::temp_dir().join(format!("rk-kubelet-rt-alloc-{tag}-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).expect("mkdir");
    let sock = dir.join("rt.sock");
    let server = spawn_fake_rt(&sock, container_fixture(), sandbox_fixture());
    let state = dir.join("state");
    let meta = |pod: &str| state.join("sandboxes").join(pod);
    for pod in ["pod-a", "pod-b", "pod-c"] {
        std::fs::create_dir_all(meta(pod)).expect("mkdir meta");
    }
    std::fs::write(meta("pod-a").join("runtime-handler"), "runc").expect("handler");
    std::fs::write(meta("pod-b").join(SYSCTLS_PENDING_MARKER), b"1\n").expect("pending");
    std::fs::write(meta("pod-c").join(SYSCTLS_PENDING_MARKER), b"1\n").expect("pending");
    let rt = RtPodRuntime::new(RtRuntimeConfig {
        socket: sock,
        run_dir: dir.join("run"),
        state_dir: state,
        ..RtRuntimeConfig::default()
    });
    (rt, server, dir)
}

fn current_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        // Pin to one blocking worker so warm-up always reuses the same OS thread
        // and never spawns a second blocking worker mid-measurement.
        .max_blocking_threads(1)
        .on_thread_start(|| TRACKED.with(|t| t.set(true)))
        .build()
        .expect("runtime")
}

/// Golden: `list_sandboxes` / `list_containers` results (handler
/// provenance, sysctls-pending readiness, user namespaces, attempts, exits)
/// are identical to the a1b4ed6d adapter, on the first (negotiating) and a
/// steady-state call.
#[test]
#[ignore = "golden pending pin"]
fn golden_relist_fnv() {
    const GOLDEN: u64 = 0; // owner pins from a1b4ed6d
    let _serial = serial();
    let (rt, server, dir) = relist_setup("golden");
    let transcript = current_thread().block_on(Box::pin(async {
        let mut out = String::new();
        for round in 0..2 {
            let s = Box::pin(rt.list_sandboxes()).await;
            let c = Box::pin(rt.list_containers(None)).await;
            writeln!(out, "round{round} sandboxes: {s:?}").unwrap();
            writeln!(out, "round{round} containers: {c:?}").unwrap();
        }
        out
    }));
    drop(rt);
    drop(server);
    std::fs::remove_dir_all(&dir).ok();
    let got = fnv1a64(transcript.as_bytes());
    assert_eq!(got, GOLDEN, "relist golden {got:#018x}\n{transcript}");
}

/// Probe: heap allocations (adapter + client decode + `spawn_blocking`,
/// excluding libtest and the fake server thread) of one steady-state
/// `list_sandboxes` plus one `list_containers` over the fixtures.
#[test]
fn probe_relist_allocs() {
    let _serial = serial();
    let (rt, server, dir) = relist_setup("probe");
    let runtime = current_thread();
    // Sanity-check that CountingAlloc observes tracked-thread allocations and
    // ignores untracked threads (libtest harness, fake server).
    let probe_guard = ArmGuard::start();
    let probe_v = std::hint::black_box(vec![1u8; 64]);
    let (probe_calls, _) = probe_guard.finish();
    drop(probe_v);
    assert!(
        probe_calls >= 1,
        "CountingAlloc must observe tracked-thread allocations (saw {probe_calls})"
    );
    // Warm-up: connect, negotiate, probe capabilities, start the single
    // blocking worker and size every reused buffer.
    let warm = runtime.block_on(Box::pin(async {
        let s = Box::pin(rt.list_sandboxes()).await.map(|v| v.len());
        let c = Box::pin(rt.list_containers(None)).await.map(|v| v.len());
        (s, c)
    }));
    assert_eq!((warm.0.ok(), warm.1.ok()), (Some(4), Some(5)));
    // Every future (and its box) exists before the counter is armed.
    let sandboxes = Box::pin(rt.list_sandboxes());
    let containers = Box::pin(rt.list_containers(None));
    let relist = Box::pin(async move {
        let s = sandboxes.await.map(|v| v.len());
        let c = containers.await.map(|v| v.len());
        (s, c)
    });
    let guard = ArmGuard::start();
    let (s, c) = runtime.block_on(relist);
    let (n, bytes) = guard.finish();
    drop(rt);
    drop(server);
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!((s.ok(), c.ok()), (Some(4), Some(5)));
    const RELIST_ALLOCS_BUDGET: usize = 77;
    assert!(
        n <= RELIST_ALLOCS_BUDGET,
        "RELIST_ALLOCS measured {n} ({bytes} B)"
    );
}
