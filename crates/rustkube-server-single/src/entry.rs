//! The `rustkube-server-single` command line ([`run`]): shared by the
//! `rustkube-server-single` binary and the multicall `rustkube server`.

use std::io::{self, Write as _};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::cli::{Command, USAGE, parse_args};
use crate::diagnose::{self, Context, HostFacts, OutputOptions};
#[cfg(unix)]
use crate::managed_rt::{CpuController, ManagedRuntime, READY_TIMEOUT};
use crate::store_repair::{StoreDeleteKeyConfig, delete_key};
use crate::{ControlPlaneServer, ErrorCode, ErrorKind, ServerConfig, ServerError};
use rk_informer::ShutdownController;
use rk_raft_store::ha::HaRaftStore;

fn write_stdout(msg: &str) {
    let mut out = io::stdout().lock();
    let _ignored = out.write_all(msg.as_bytes());
}

/// Every server stderr line goes through [`crate::redact::redact_text`]
/// (F-108): no credential-bearing URL from argv or a private `--config`
/// file reaches a journal or log collector.
fn write_stderr(msg: &str) {
    let msg = crate::redact::redact_text(msg);
    let mut err = io::stderr().lock();
    let _ignored = err.write_all(msg.as_bytes());
}

/// Prints `e` as an actionable diagnosis (code, cause, fix; text or one JSON
/// line per `opts`) under `action` and returns its stable exit code.
fn report(
    e: &ServerError,
    action: &str,
    cfg: Option<&ServerConfig>,
    opts: OutputOptions,
) -> ExitCode {
    let ctx = Context {
        action,
        cfg,
        facts: HostFacts::probe(),
    };
    let d = diagnose::diagnose(e, &ctx);
    write_stderr(&diagnose::render(
        core::slice::from_ref(&d),
        action,
        "server",
        opts,
    ));
    ExitCode::from(d.exit_code)
}

/// Runs [`diagnose::preflight`] (unless `--no-preflight`), prints every
/// finding, and returns the exit code when any finding is fatal.
fn run_host_preflight(cfg: &ServerConfig, opts: OutputOptions) -> Result<(), ExitCode> {
    if opts.skip_preflight {
        return Ok(());
    }
    let findings = diagnose::preflight(cfg, HostFacts::probe().with_forward_probe(cfg));
    if findings.is_empty() {
        return Ok(());
    }
    write_stderr(&diagnose::render(&findings, "preflight", "server", opts));
    match diagnose::exit_code_of(&findings) {
        0 => Ok(()),
        code => {
            if !opts.json {
                write_stderr(
                    "rustkube-server-single: not starting; fix the problems above, or pass --no-preflight to skip these checks\n",
                );
            }
            Err(ExitCode::from(code))
        }
    }
}

#[cfg(unix)]
async fn wait_for_signal(mut sigterm: Option<tokio::signal::unix::Signal>) {
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            if let Some(s) = sigterm.as_mut() {
                s.recv().await;
            } else {
                core::future::pending::<()>().await;
            }
        } => {}
    }
}

#[cfg(not(unix))]
async fn wait_for_signal() {
    let _ignored = tokio::signal::ctrl_c().await;
}

/// Fatal unless `--no-preflight` (the preflight's opt-out) was given.
#[cfg(unix)]
fn cpu_controller_policy(opts: OutputOptions) -> CpuController {
    if opts.skip_preflight {
        CpuController::WarnIfUnavailable
    } else {
        CpuController::Require
    }
}

/// `--spawn-runtime`: spawns the server-owned `rustkube-anchor` + `rustkube-rt`
/// and waits for OUR rt to serve `rt.sock` (cancellable by SIGINT/SIGTERM).
/// `Ok(None)` when the runtime is supervised externally.
#[cfg(unix)]
async fn start_managed_runtime(
    cfg: &crate::ServerConfig,
    shutdown_ctl: &ShutdownController,
    opts: OutputOptions,
) -> Result<Option<ManagedRuntime>, ExitCode> {
    let Some(m) = cfg.managed_runtime.as_ref() else {
        return Ok(None);
    };
    // F-128: adopting may wait (bounded, `managed_rt::ADOPT_WAIT`) for a
    // recorded runtime that is respawning its rt: never on a runtime thread.
    // A runtime cgroup without the `cpu` controller fails every pod with a
    // CPU request or limit while the node looks healthy: fatal unless the
    // host checks were skipped (`--no-preflight`), then reported once here.
    let (spawn_cfg, spawn_m, cpu) = (cfg.clone(), m.clone(), cpu_controller_policy(opts));
    let spawned =
        tokio::task::spawn_blocking(move || ManagedRuntime::spawn_with(&spawn_cfg, &spawn_m, cpu))
            .await
            .unwrap_or_else(|e| {
                Err(crate::ServerError::new(
                    crate::ErrorKind::Server,
                    format!("managed runtime start task: {e}"),
                ))
            });
    let mut rt = spawned.map_err(|e| report(&e, "start managed runtime", Some(cfg), opts))?;
    if let Some(e) = rt.cpu_warning() {
        let ctx = Context {
            action: "start managed runtime",
            cfg: Some(cfg),
            facts: HostFacts::probe(),
        };
        let mut d = diagnose::diagnose(e, &ctx);
        d.severity = diagnose::Severity::Warning;
        write_stderr(&diagnose::render(
            core::slice::from_ref(&d),
            "start managed runtime",
            "server",
            opts,
        ));
    }
    // R4 P1-1: what crash recovery of a predecessor did (its subtree and
    // every socket-LB pin directory released).
    if let Some(recovery) = rt.recovery() {
        write_stdout(&format!(
            "rustkube-server-single runtime recovery: {recovery}\n"
        ));
    }
    let mut sig = shutdown_ctl.signal();
    let ready = tokio::select! {
        () = sig.cancelled() => Err(None),
        r = rt.wait_ready(READY_TIMEOUT) => r.map_err(Some),
    };
    if let Err(e) = ready {
        let status = release_unready_runtime(rt).await;
        return Err(match e {
            Some(e) => {
                let code = match e.code() {
                    ErrorCode::Unclassified => ErrorCode::RuntimeNotReady,
                    c => c,
                };
                let e = ServerError::new(e.kind(), format!("{} (anchor: {status})", e.message()))
                    .with_code(code);
                report(&e, "managed runtime not ready", Some(cfg), opts)
            }
            None => {
                write_stderr("startup cancelled while starting runtime\n");
                ExitCode::FAILURE
            }
        });
    }
    write_stdout(&format!(
        "rustkube-server-single runtime ready: rustkube-anchor pid={} rustkube-rt pid={} cgroup={}\n",
        rt.anchor_pid(),
        rt.rt_pid()
            .map_or_else(|| "?".to_owned(), |p| p.to_string()),
        rt.owned_cgroup().display(),
    ));
    Ok(Some(rt))
}

/// What happens to the managed runtime when this server stops.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RuntimeExit {
    /// Detach: the runtime and every pod keep running; the next start
    /// adopts them (the default).
    Detach,
    /// Stop it for good, after the kubelet tore every pod down.
    Stop,
}

/// The policy once the runtime was ready: stop it with
/// `--stop-runtime-on-exit`, or when its anchor died (nothing is left to
/// adopt, and the kubelet's teardown releases what the pods held); detach
/// otherwise — a restart or an upgrade never restarts workloads.
fn runtime_exit(stop_on_exit: bool, runtime_failed: bool) -> RuntimeExit {
    if stop_on_exit || runtime_failed {
        RuntimeExit::Stop
    } else {
        RuntimeExit::Detach
    }
}

/// RC16FC-07-A2-3: whether a failed start must retire the Service proxy
/// table it kept: only when the managed runtime stops with it (asked by
/// `--stop-runtime-on-exit`, or its anchor died); a detached runtime keeps
/// its pods and their Service forwarding.
#[cfg(target_os = "linux")]
fn failed_start_retires_proxy_table(exit: RuntimeExit) -> bool {
    exit == RuntimeExit::Stop
}

/// [`crate::addons::retire_kept_proxy_table`] after a failed start whose
/// runtime stopped; a failure is reported (the table then stays until the
/// next start or `rustkube uninstall`), never fatal on top of the start
/// error.
#[cfg(target_os = "linux")]
fn retire_proxy_table_after_failed_start(data_dir: &std::path::Path) {
    match crate::addons::retire_kept_proxy_table(data_dir) {
        Ok(crate::proxy_owner::Retired::Deleted) => write_stdout(
            "rustkube-server-single: removed the Service proxy table with the stopped runtime\n",
        ),
        Ok(_) => {}
        Err(e) => write_stderr(&format!(
            "error: remove the Service proxy table after the runtime stopped: {e}\n"
        )),
    }
}

/// A runtime that never became usable for this server (readiness, pinning
/// or supervision failed): one this server spawned is stopped (it holds no
/// pods yet); an ADOPTED one is detached from, so its pods survive a failed
/// start.
#[cfg(unix)]
async fn release_unready_runtime(rt: ManagedRuntime) -> String {
    if rt.is_adopted() {
        let status = rt.detach();
        write_stdout(&format!(
            "rustkube-server-single runtime detached: rustkube-anchor {status}\n"
        ));
        status
    } else {
        stop_managed_runtime(rt).await
    }
}

/// Lets the managed runtime go as `exit` says; prints a status line and
/// returns whether it failed.
#[cfg(unix)]
async fn release_managed_runtime(rt: ManagedRuntime, exit: RuntimeExit) -> bool {
    match exit {
        RuntimeExit::Detach => {
            write_stdout(&format!(
                "rustkube-server-single runtime detached: rustkube-anchor {}\n",
                rt.detach()
            ));
            false
        }
        RuntimeExit::Stop => stop_managed_runtime(rt).await.starts_with("FAILED"),
    }
}

/// Stops the managed runtime; prints and returns a
/// status line (errors included) — R4 P1-2: the retired subtree's released
/// socket-LB pins are reported on this path too.
#[cfg(unix)]
async fn stop_managed_runtime(rt: ManagedRuntime) -> String {
    match rt.shutdown().await {
        Ok(s) => {
            write_stdout(&format!(
                "rustkube-server-single runtime stopped: rustkube-anchor {s}\n"
            ));
            s
        }
        Err(e) => {
            write_stderr(&format!("error: {e}\n"));
            format!("FAILED: {e}")
        }
    }
}

/// Continuous anchor supervision: if `rustkube-anchor` exits at ANY point
/// (rest of startup or serving), flags the failure and triggers the
/// coordinated shutdown (the server then exits non-zero).
#[cfg(unix)]
fn supervise_anchor(
    rt: Option<&ManagedRuntime>,
    shutdown_ctl: &ShutdownController,
    failed: &Arc<AtomicBool>,
    diag_cfg: &ServerConfig,
    opts: OutputOptions,
) -> Result<Option<tokio::task::JoinHandle<()>>, String> {
    let Some(rt) = rt else {
        return Ok(None);
    };
    let watch = rt.exit_watch().map_err(|e| e.to_string())?;
    let ctl = shutdown_ctl.clone();
    let failed = Arc::clone(failed);
    let pid = rt.anchor_pid();
    let diag_cfg = diag_cfg.clone();
    Ok(Some(tokio::spawn(async move {
        watch.exited().await;
        failed.store(true, Ordering::SeqCst);
        let e = ServerError::new(
            ErrorKind::Kubelet,
            format!("rustkube-anchor (pid {pid}) exited unexpectedly; shutting down"),
        )
        .with_code(ErrorCode::AnchorExited);
        let _code = report(&e, "", Some(&diag_cfg), opts);
        ctl.shutdown();
    })))
}

/// Printed once ready when a non-root `server` defaulted to control plane only.
pub(crate) const UNPRIVILEGED_NOTE: &str = "\
note: not running as root, so this host runs the control plane only: no node, and pods stay Pending until a node joins
note: for a node on this host run `sudo rustkube server`; `--no-agent` picks control plane only explicitly and hides this note
";

/// Runs `server --single-node` until SIGINT/SIGTERM (or a managed-runtime
/// or Raft replica failure) and returns the process exit code.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn run_single_node(mut cfg: Box<crate::ServerConfig>, opts: OutputOptions) -> ExitCode {
    // A standalone node can spend longer than the first trim interval in
    // bootstrap. Start its timer after startup so the one-time cleanup
    // covers the whole boot. Keep the existing cadence for other modes.
    let startup_trim =
        (cfg.ha.is_some() || cfg.disable_agent).then(crate::heap_trim::spawn_periodic_heap_trim);
    // Host checks first: report every missing prerequisite at once, before
    // anything is spawned or any port / data dir is touched.
    if let Err(code) = run_host_preflight(&cfg, opts) {
        return code;
    }
    // Kept for diagnoses after `cfg` moves into the server.
    let diag_cfg = cfg.as_ref().clone();
    // `--stop-runtime-on-exit`: a stop tears every pod down and stops the
    // managed runtime; by default the server detaches from it.
    let stop_on_exit = cfg.tears_down_pods_on_stop();
    // Register SIGINT/SIGTERM handlers BEFORE start() and wire them to
    // the startup ShutdownController so early termination cancels startup
    // cleanly, drains partial components, and closes RaftStore.
    let shutdown_ctl = ShutdownController::new();
    #[cfg(unix)]
    let sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let signal_ctl = shutdown_ctl.clone();
    let signal_task = tokio::spawn(async move {
        #[cfg(unix)]
        wait_for_signal(sigterm).await;
        #[cfg(not(unix))]
        wait_for_signal().await;
        signal_ctl.shutdown();
    });

    // Fail closed before spawning any managed runtime or touching storage if
    // `csi-local` still holds a live adopted publication outside enabled roots.
    if let Err(e) = crate::csi::check_startup_csi_preflight(&cfg) {
        signal_task.abort();
        return report(&e, "start server", Some(&diag_cfg), opts);
    }

    // `--spawn-runtime`: bring up the server-owned anchor + rt first.
    #[cfg(unix)]
    let mut managed_rt = match start_managed_runtime(&cfg, &shutdown_ctl, opts).await {
        Ok(rt) => rt,
        Err(code) => {
            signal_task.abort();
            return code;
        }
    };
    // rt's pod cgroups live in the owned subtree: the kubelet can stop a
    // pod's processes through it if the runtime dies with live pods.
    // The kubelet gets a PINNED fd of the verified subtree root (the path is
    // for diagnostics only): offline teardown never re-resolves the path, so
    // a tree that replaced it there is never killed.
    #[cfg(unix)]
    {
        let pinned = managed_rt.as_ref().map(|rt| {
            rt.owned_cgroup_fd()
                .map(|fd| (rt.owned_cgroup().to_path_buf(), fd))
        });
        match pinned {
            None => {}
            Some(Ok((path, fd))) => {
                cfg.rt_pod_cgroup_parent = Some(path);
                cfg.rt_pod_cgroup_root = Some(rustkube_kubelet_rt::PinnedDir::new(fd));
            }
            Some(Err(e)) => {
                signal_task.abort();
                let code = report(&e, "pin managed runtime cgroup", Some(&diag_cfg), opts);
                if let Some(rt) = managed_rt.take() {
                    let _status = release_unready_runtime(rt).await;
                }
                return code;
            }
        }
    }
    // R4 P1-2: the `hybrid` socket-LB wiring the add-ons start `rk-proxy`
    // with (owned pod cgroup + its verified fd's id + node pin directory),
    // observable from outside the process.
    #[cfg(target_os = "linux")]
    if !cfg.disable_agent && cfg.enable_proxy && cfg.proxy_mode == rk_proxy::ProxyMode::Hybrid {
        write_stdout(&format!(
            "rustkube-server-single proxy: {}\n",
            crate::describe_socket_lb_wiring(&cfg)
        ));
    }
    let runtime_failed = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    let anchor_watch = match supervise_anchor(
        managed_rt.as_ref(),
        &shutdown_ctl,
        &runtime_failed,
        &diag_cfg,
        opts,
    ) {
        Ok(w) => w,
        Err(e) => {
            signal_task.abort();
            write_stderr(&format!("error: supervise managed runtime: {e}\n"));
            if let Some(rt) = managed_rt.take() {
                let _status = release_unready_runtime(rt).await;
            }
            return ExitCode::FAILURE;
        }
    };

    let handle = match Box::pin(ControlPlaneServer::start_with_shutdown(
        *cfg,
        shutdown_ctl.signal(),
    ))
    .await
    {
        Ok(h) => h,
        Err(e) => {
            signal_task.abort();
            #[cfg(unix)]
            if let Some(w) = anchor_watch {
                w.abort();
            }
            #[cfg(unix)]
            if let Some(rt) = managed_rt.take() {
                let exit = runtime_exit(stop_on_exit, runtime_failed.load(Ordering::SeqCst));
                let _failed = release_managed_runtime(rt, exit).await;
                // RC16FC-07-A2-3: the failed start kept the proxy table for
                // pods the runtime keeps; when the runtime stops instead
                // (asked, or its anchor died), the table goes with them.
                #[cfg(target_os = "linux")]
                if failed_start_retires_proxy_table(exit) {
                    retire_proxy_table_after_failed_start(&diag_cfg.data_dir);
                }
            }
            if runtime_failed.load(Ordering::SeqCst) {
                write_stderr(&format!(
                    "error: startup aborted: managed runtime died ({e})\n"
                ));
            } else if e.kind() == ErrorKind::Cancelled {
                write_stderr(&format!("startup cancelled: {e}\n"));
            } else {
                return report(&e, "start server", Some(&diag_cfg), opts);
            }
            return ExitCode::FAILURE;
        }
    };
    let _trim = startup_trim.unwrap_or_else(|| crate::heap_trim::spawn_single_node_trim(&diag_cfg));
    let state = if let Some(raft_addr) = handle.raft_addr() {
        format!(
            "ha-control-plane listening (raft={raft_addr}; /readyz 200 once quorum+bootstrap converge)"
        )
    } else if handle.is_ready() {
        "ready".to_owned()
    } else if handle.admission_syncer_healthy().load(Ordering::Acquire) {
        "DEGRADED (corrupt persisted RBAC; /readyz 503 until repaired offline via `rustkube-server-single store delete-key`)".to_owned()
    } else {
        // F-045: writes stay refused (`503`) until the undecodable entry is gone.
        "DEGRADED (corrupt persisted admission configuration; writes and /readyz 503 until the undecodable entry is deleted via break-glass API DELETE or `rustkube-server-single store delete-key`)".to_owned()
    };
    write_stdout(&format!(
        "rustkube-server-single {state} in {}ms: api={} node={} agent={} kms={} kubeconfig={}\n",
        handle.boot_duration().as_millis(),
        handle.server_url(),
        handle.node_name(),
        if handle.disable_agent() {
            "disabled"
        } else {
            "enabled"
        },
        if handle.store().is_encrypted() {
            "enabled"
        } else {
            "disabled"
        },
        handle.kubeconfig_path().display(),
    ));
    if diag_cfg.unprivileged_control_plane {
        write_stdout(UNPRIVILEGED_NOTE);
    }
    drop(diag_cfg);
    if handle.is_ready() && handle.raft_addr().is_none() {
        write_stdout(&format!(
            "next: export KUBECONFIG={} && kubectl get nodes\n",
            handle.kubeconfig_path().display()
        ));
    }
    // Graceful node shutdown (logind `PrepareForShutdown`): with a managed
    // runtime the drained server stops for good (below); otherwise the
    // kubelet releases the lock itself and the server keeps serving.
    let node_shutdown = handle.node_shutdown().cloned();
    let host_shutdown = handle.host_shutdown().cloned();
    let node_shutdown_log = node_shutdown.clone().map(log_node_shutdown);
    let mut run_sig = shutdown_ctl.signal();
    #[cfg(unix)]
    let managed = managed_rt.is_some();
    #[cfg(not(unix))]
    let managed = false;
    // This root future stays on the block_on thread. Once it parks waiting
    // for shutdown, that thread may never allocate again. A background task
    // on a Tokio worker cannot collect this thread's mimalloc heap.
    #[cfg(feature = "mimalloc")]
    crate::heap_trim::trim_heap();
    let cause = wait_for_stop(
        &mut run_sig,
        node_shutdown.clone().filter(|_| managed),
        handle.ha_store().map(Arc::as_ref),
    )
    .await;
    if cause == StopCause::Signal {
        signal_task.abort();
    }
    // Stop watching BEFORE the orderly stop (an anchor exit from
    // here on is ours, not a failure).
    #[cfg(unix)]
    if let Some(w) = anchor_watch {
        w.abort();
        let _joined = w.await;
    }
    // A managed runtime is detached from by default (every pod keeps
    // running; the next start adopts it). When it is stopped instead
    // (`--stop-runtime-on-exit`, or its anchor died), the server's shutdown
    // first tears every pod sandbox down (CNI DEL, netns, overlay) while rt
    // and CNI are still up; Pod objects stay in the API.
    let mut failed = runtime_failed.load(Ordering::SeqCst);
    // Once the host announced its shutdown the runtime is stopped for good
    // (pods first), so systemd's final sweep finds nothing; a plain stop,
    // restart or upgrade never gets here.
    let node_down = node_shutdown
        .as_ref()
        .is_some_and(rk_kubelet::node_shutdown::NodeShutdownHandle::started);
    let exit = runtime_exit(stop_on_exit || node_down, failed);
    // A host going down keeps this process until systemd stops it (below).
    if cause == StopCause::ReplicaStopped && !node_down {
        force_exit_after(if exit == RuntimeExit::Stop {
            STOP_LIMIT_WITH_PODS
        } else {
            STOP_LIMIT
        });
    }
    #[cfg(unix)]
    let teardown = managed_rt.is_some() && exit == RuntimeExit::Stop && !stop_on_exit;
    #[cfg(not(unix))]
    let teardown = false;
    let res = if teardown {
        handle.shutdown_tearing_down_pods().await
    } else {
        handle.shutdown().await
    };
    #[cfg(unix)]
    if let Some(rt) = managed_rt.take() {
        if release_managed_runtime(rt, exit).await {
            failed = true;
        }
    }
    if let Some(log) = node_shutdown_log {
        log.abort();
    }
    // Only now may the host go down.
    if node_down && node_shutdown.as_ref().is_some_and(|ns| ns.lock().release()) {
        write_stdout("rustkube-server-single node-shutdown: released the logind delay lock\n");
    }
    let mut ok = true;
    if let Err(e) = res {
        write_stderr(&format!("error: shutdown failed: {e}\n"));
        ok = false;
    } else if failed {
        write_stderr("rustkube-server-single stopped after a managed runtime failure\n");
        ok = false;
    } else if cause == StopCause::ReplicaStopped {
        write_stderr("rustkube-server-single stopped after a Raft replica failure\n");
        ok = false;
    }
    // Once the host announced its shutdown, stay up (stopped) until systemd
    // stops this unit as part of it, on the failure paths too (S-22): an
    // exit now could have `Restart=always` bring a fresh server (and
    // runtime) up on a host that is going down. A cancelled shutdown ends
    // the wait (F-179): exit non-zero so systemd brings the server back.
    if cause == StopCause::NodeShutdown || node_down {
        write_stdout(
            "rustkube-server-single stopped for the node shutdown; waiting for SIGTERM \
             (exits so systemd restarts it if the host cancels the shutdown)\n",
        );
        let end = wait_after_node_shutdown(&mut run_sig, host_shutdown).await;
        signal_task.abort();
        if end == AfterNodeShutdown::Cancelled {
            write_stderr(
                "rustkube-server-single: the host shutdown was cancelled after the drain; \
                 exiting so systemd restarts the server and its runtime\n",
            );
            return ExitCode::FAILURE;
        }
    }
    if !ok {
        return ExitCode::FAILURE;
    }
    write_stdout("rustkube-server-single stopped\n");
    ExitCode::SUCCESS
}

/// How the wait of a server stopped for a node shutdown ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AfterNodeShutdown {
    /// SIGTERM / SIGINT: systemd stops the unit as part of the shutdown.
    Signal,
    /// The host called the shutdown off (`PrepareForShutdown(false)`).
    Cancelled,
}

/// Waits, after the stop for a node shutdown, until systemd stops this unit
/// or the host cancels the shutdown (`host`, F-179; a SIGTERM wins a tie).
async fn wait_after_node_shutdown(
    run_sig: &mut rk_informer::ShutdownSignal,
    host: Option<crate::host_shutdown::HostShutdownWatch>,
) -> AfterNodeShutdown {
    let Some(mut host) = host else {
        run_sig.cancelled().await;
        return AfterNodeShutdown::Signal;
    };
    tokio::select! {
        biased;
        () = run_sig.cancelled() => AfterNodeShutdown::Signal,
        () = host.cancelled() => AfterNodeShutdown::Cancelled,
    }
}

/// Why the server stops.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StopCause {
    /// SIGTERM / SIGINT (or a fatal runtime failure).
    Signal,
    /// The host's shutdown drained every pod (managed runtime only).
    NodeShutdown,
    /// The Raft replica hit a fatal error (e.g. a WAL write on a full disk).
    /// It never resumes in this process: only a restart brings it back.
    ReplicaStopped,
}

/// Waits for a stop signal, a drained node shutdown (when `node_shutdown` is
/// given) or a fatal error of the Raft replica `ha`. A signal wins a tie.
async fn wait_for_stop(
    run_sig: &mut rk_informer::ShutdownSignal,
    node_shutdown: Option<rk_kubelet::node_shutdown::NodeShutdownHandle>,
    ha: Option<&HaRaftStore>,
) -> StopCause {
    let drained = async {
        match node_shutdown {
            Some(mut ns) => ns.drained().await,
            None => core::future::pending().await,
        }
    };
    let replica = async {
        match ha {
            Some(store) => replica_stopped(store).await,
            None => core::future::pending().await,
        }
    };
    tokio::select! {
        biased;
        () = run_sig.cancelled() => StopCause::Signal,
        () = drained => StopCause::NodeShutdown,
        () = replica => StopCause::ReplicaStopped,
    }
}

/// How often a serving process checks that its Raft replica still runs.
const REPLICA_CHECK: Duration = Duration::from_secs(1);

/// Resolves once `store`'s replica stopped after a fatal error, and says so
/// on stderr; an orderly [`HaRaftStore::shutdown`] never resolves it.
async fn replica_stopped(store: &HaRaftStore) {
    let why = loop {
        if let Some(why) = store.poison_reason() {
            break why;
        }
        tokio::time::sleep(REPLICA_CHECK).await;
    };
    write_stderr(&format!(
        "error: the Raft replica stopped ({why}); exiting so the service manager restarts this process\n"
    ));
}

/// Longest orderly stop after a replica failure.
const STOP_LIMIT: Duration = Duration::from_secs(30);
/// [`STOP_LIMIT`] when the stop also tears pods down: the `TimeoutStopSec`
/// the installed unit gives a `systemctl stop`.
const STOP_LIMIT_WITH_PODS: Duration = Duration::from_secs(150);

/// Ends the process with a failure after `limit` unless it exited before.
/// systemd times a stop only when it asked for it, so a process that stops by
/// itself and hangs (a task waiting on the dead replica, a stuck blocking
/// thread) would never be restarted. A plain thread, so a stuck Tokio runtime
/// cannot hold it back.
fn force_exit_after(limit: Duration) {
    let spawned = std::thread::Builder::new()
        .name("rk-force-exit".to_owned())
        .stack_size(FORCE_EXIT_STACK_SIZE)
        .spawn(move || {
            std::thread::sleep(limit);
            write_stderr(&format!(
                "error: the stop did not finish within {} s; exiting now\n",
                limit.as_secs_f32()
            ));
            #[allow(clippy::exit)] // The orderly path is stuck; nothing is left to unwind.
            std::process::exit(1);
        });
    if let Err(e) = spawned {
        write_stderr(&format!("warning: this stop has no time limit: {e}\n"));
    }
}

/// Stack of the [`force_exit_after`] thread, which only formats one line.
const FORCE_EXIT_STACK_SIZE: usize = 256 * 1024;

/// One stdout line per graceful-node-shutdown phase.
fn node_shutdown_line(p: &rk_kubelet::node_shutdown::NodeShutdownPhase) -> Option<String> {
    use rk_kubelet::node_shutdown::NodeShutdownPhase as P;
    let what = match p {
        P::Starting => return None,
        P::Unavailable(why) => format!("off: {why}"),
        P::Armed(detail) => format!("armed: {detail}"),
        P::ShuttingDown => "host shutdown announced: Node NotReady, terminating pods".to_owned(),
        P::Drained => "every pod group handled".to_owned(),
    };
    Some(format!("rustkube-server-single node-shutdown: {what}\n"))
}

/// Prints each phase change until the manager stops.
fn log_node_shutdown(
    mut ns: rk_kubelet::node_shutdown::NodeShutdownHandle,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last = None;
        loop {
            let phase = ns.phase();
            if last.as_ref() != Some(&phase) {
                if let Some(line) = node_shutdown_line(&phase) {
                    write_stdout(&line);
                }
                last = Some(phase);
            }
            if ns.changed().await.is_none() {
                return;
            }
        }
    })
}

/// `server --ha-voter`: serve one durable `rk-raft-store-ha` voter until
/// `SIGTERM` / `SIGINT`, then stop the client API and the replica cleanly. A
/// replica that stops after a fatal error ends the process with a failure.
async fn run_ha_voter(cfg: Box<crate::HaVoterConfig>) -> ExitCode {
    #[cfg(unix)]
    let sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let voters = cfg.voters();
    let voter = match crate::HaVoter::start(*cfg).await {
        Ok(v) => v,
        Err(e) => {
            write_stderr(&format!("error: start HA voter: {e}\n"));
            return ExitCode::FAILURE;
        }
    };
    write_stdout(&format!(
        "rustkube-server-single ha-voter ready: node={} raft={} client={} cluster_id={:#x} voters={voters:?}\n",
        voter.store().id(),
        voter.raft_addr(),
        voter.client_addr(),
        voter.cluster_id(),
    ));
    #[cfg(unix)]
    let signal = wait_for_signal(sigterm);
    #[cfg(not(unix))]
    let signal = wait_for_signal();
    let failed = tokio::select! {
        biased;
        () = signal => false,
        () = replica_stopped(voter.store()) => true,
    };
    if failed {
        force_exit_after(STOP_LIMIT);
    }
    voter.shutdown().await;
    if failed {
        write_stderr("rustkube-server-single ha-voter stopped after a Raft replica failure\n");
        return ExitCode::FAILURE;
    }
    write_stdout("rustkube-server-single ha-voter stopped\n");
    ExitCode::SUCCESS
}

/// `server ... --reseal-encryption-marker`: re-seal the durable cluster KMS
/// canary under the current KMS write key, then exit WITHOUT serving
/// (`crate::reseal`).
async fn run_reseal(cfg: &crate::ServerConfig) -> ExitCode {
    use crate::reseal::{ResealOutcome, reseal_encryption_marker_offline};

    let ctl = ShutdownController::new();
    #[cfg(unix)]
    let sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let signal_ctl = ctl.clone();
    let signal_task = tokio::spawn(async move {
        #[cfg(unix)]
        wait_for_signal(sigterm).await;
        #[cfg(not(unix))]
        wait_for_signal().await;
        signal_ctl.shutdown();
    });
    let res = Box::pin(reseal_encryption_marker_offline(cfg, ctl.signal())).await;
    signal_task.abort();
    match res {
        Ok(ResealOutcome::Resealed) => {
            write_stdout(
                "rustkube-server-single reseal-encryption-marker: RESEALED the cluster KMS canary under the current KMS write key; restart every voter normally with this KMS configuration\n",
            );
            ExitCode::SUCCESS
        }
        Ok(ResealOutcome::Verified) => {
            write_stdout(
                "rustkube-server-single reseal-encryption-marker: VERIFIED the cluster KMS canary is sealed under the current KMS write key (nothing left to re-seal); restart every voter normally with this KMS configuration\n",
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            write_stderr(&format!("error: reseal-encryption-marker: {e}\n"));
            ExitCode::FAILURE
        }
    }
}

/// Runs offline `store delete-key` and prints the machine-readable outcome.
fn run_store_delete_key(cfg: &StoreDeleteKeyConfig) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            write_stderr(&format!("error: build tokio runtime: {e}\n"));
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(delete_key(cfg)) {
        Ok(outcome) => {
            if let Some(rev) = outcome.delete_revision {
                write_stdout(&format!(
                    "deleted: key={} value_bytes={} prev_mod_revision={} revision={rev}\n",
                    outcome.key, outcome.value_bytes, outcome.prev_mod_revision
                ));
            } else if outcome.geometry_unverified {
                write_stderr(
                    "warning: WAL geometry sidecar missing; geometry is unverified (read-only dry-run)\n",
                );
                write_stdout(&format!(
                    "dry-run: key={} value_bytes={} mod_revision={} geometry=unverified\n",
                    outcome.key, outcome.value_bytes, outcome.prev_mod_revision
                ));
            } else {
                write_stdout(&format!(
                    "dry-run: key={} value_bytes={} mod_revision={}\n",
                    outcome.key, outcome.value_bytes, outcome.prev_mod_revision
                ));
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            write_stderr(&format!("error: store delete-key: {e}\n"));
            ExitCode::FAILURE
        }
    }
}

/// Raises the soft `RLIMIT_NOFILE` to the hard limit before a long-running
/// command opens its listeners (see [`crate::rlimit`]).
fn raise_nofile_limit() {
    #[cfg(unix)]
    match crate::rlimit::raise_nofile_limit() {
        Some(r) => crate::log::info("process", "rlimit-nofile", r.detail()),
        None => crate::log::warn(
            "process",
            "rlimit-nofile",
            "setrlimit failed; keeping the inherited soft limit",
        ),
    }
}

/// Logs one `WARN` per metrics table the first time it is full and drops a new
/// label tuple (F-196), so a long-running server says it stopped recording new
/// series instead of only counting them in
/// `rustkube_metrics_cardinality_dropped_total`.
fn install_metrics_cap_warning() {
    fn warn_cap(labels: &[&'static str], capacity: usize) {
        crate::log::warn(
            "metrics",
            "series_cap_reached",
            format!(
                "labels={} cap={capacity}: new label tuples are dropped and counted in rustkube_metrics_cardinality_dropped_total",
                labels.join(",")
            ),
        );
    }
    let _first = rk_metrics::set_series_cap_hook(warn_cap);
}

fn install_heap_trim_hook() {
    let _first = rk_apiserver::openapi::set_post_render_hook(crate::heap_trim::trim_heap_and_exe);
}

/// Maximum blocking worker threads for synchronous OCI/volume/WAL operations
/// (matches the standalone agent to avoid `spawn_blocking` starvation).
const MAX_BLOCKING_THREADS: usize = 32;
/// Compact blocking pool cap under `--memory-profile=low`.
const LOW_MEM_MAX_BLOCKING_THREADS: usize = 16;
fn build_runtime(workers: usize, max_blocking: usize) -> Result<tokio::runtime::Runtime, ExitCode> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(max_blocking)
        .thread_stack_size(WORKER_THREAD_STACK_SIZE)
        .enable_all()
        .build()
        .map_err(|e| {
            write_stderr(&format!("error: build tokio runtime: {e}\n"));
            ExitCode::FAILURE
        })
}

/// Tokio worker thread stack size (8 MiB): Linux demand-pages anonymous stacks
/// so unused virtual pages consume zero RSS while keeping deep admission,
/// webhook, and kubelet futures safe against stack overflow.
const WORKER_THREAD_STACK_SIZE: usize = 8 * 1024 * 1024;

/// Parses `args` (config file applied) into the command and its output
/// options; a parse failure is reported here and becomes exit 2.
fn parse_with_options(args: &[String]) -> Result<(Command, OutputOptions), ExitCode> {
    let env_format = std::env::var("RUSTKUBE_ERROR_FORMAT").ok();
    // `error-format` / `no-preflight` may also come from the config file
    // (best effort here: a bad file is reported by `parse_args`).
    let with_config = (args.first().map(String::as_str) == Some("server"))
        .then(|| {
            let env_config = std::env::var("RUSTKUBE_CONFIG").ok();
            crate::config_file::with_config_args(
                args.get(1..).unwrap_or_default().to_vec(),
                env_config.as_deref(),
                std::path::Path::new(crate::config_file::DEFAULT_CONFIG_PATH),
            )
            .ok()
        })
        .flatten();
    let opts = OutputOptions::scan(
        with_config.as_deref().unwrap_or(args),
        env_format.as_deref(),
    );
    match parse_args(args) {
        Ok(c) => Ok((c, opts)),
        Err(e) => {
            // Every parse failure is a usage error (exit 2), whatever its kind.
            let ctx = Context {
                action: "",
                cfg: None,
                facts: HostFacts::probe(),
            };
            let mut d = diagnose::diagnose(&e, &ctx);
            d.exit_code = diagnose::EXIT_USAGE;
            write_stderr(&diagnose::render(
                core::slice::from_ref(&d),
                "",
                "server",
                opts,
            ));
            if !opts.json {
                write_stderr("\nrun `rustkube server --help` for every mode and flag\n");
            }
            Err(ExitCode::from(diagnose::EXIT_USAGE))
        }
    }
}

fn server_runtime_threads(profile: crate::config::MemoryProfile) -> (usize, usize) {
    if profile.is_low() {
        (2, LOW_MEM_MAX_BLOCKING_THREADS)
    } else {
        (
            std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4)),
            MAX_BLOCKING_THREADS,
        )
    }
}

/// Runs the server command line `args` (without the program name) to
/// completion and returns the process exit code.
pub fn run(args: &[String]) -> ExitCode {
    let (cmd, opts) = match parse_with_options(args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    match cmd {
        Command::Help => {
            write_stdout(crate::cli::QUICKSTART);
            write_stdout(USAGE);
            #[cfg(feature = "console")]
            write_stdout(crate::cli::CONSOLE_USAGE);
            #[cfg(feature = "cri")]
            write_stdout(crate::cli::CRI_USAGE);
            #[cfg(feature = "ha-fault-hooks")]
            write_stdout(crate::cli::FAULT_USAGE);
            ExitCode::SUCCESS
        }
        Command::Version => {
            write_stdout(&format!(
                "rustkube-server-single {} (kubernetes {})\n",
                env!("CARGO_PKG_VERSION"),
                rk_apiserver::KUBE_VERSION
            ));
            ExitCode::SUCCESS
        }
        Command::StoreDeleteKey(cfg) => run_store_delete_key(&cfg),
        Command::RunSingleNode(cfg) => {
            crate::heap_trim::keep_heap_on_small_pages();
            raise_nofile_limit();
            install_metrics_cap_warning();
            install_heap_trim_hook();
            let (workers, max_blocking) = server_runtime_threads(cfg.memory_profile);
            match build_runtime(workers, max_blocking) {
                Ok(rt) => rt.block_on(Box::pin(run_single_node(cfg, opts))),
                Err(code) => code,
            }
        }
        Command::ResealEncryptionMarker(cfg) => {
            match build_runtime(2, LOW_MEM_MAX_BLOCKING_THREADS) {
                Ok(rt) => rt.block_on(run_reseal(&cfg)),
                Err(code) => code,
            }
        }
        Command::RunHaVoter(cfg) => {
            crate::heap_trim::keep_heap_on_small_pages();
            raise_nofile_limit();
            install_metrics_cap_warning();
            install_heap_trim_hook();
            let (_, max_blocking) = server_runtime_threads(cfg.memory_profile);
            match build_runtime(2, max_blocking) {
                Ok(rt) => rt.block_on(async move {
                    let _trim = crate::heap_trim::spawn_periodic_heap_trim();
                    Box::pin(run_ha_voter(cfg)).await
                }),
                Err(code) => code,
            }
        }
        Command::HaPki {
            out,
            voters,
            dns_suffix,
            extra_sans,
        } => match crate::ha_voter::write_ha_pki_with_sans(&out, &voters, &dns_suffix, &extra_sans)
        {
            Ok(()) => {
                write_stdout(&format!(
                    "rustkube-server-single ha-pki: wrote cluster PKI, ca.der and {} peer identities to {}\n",
                    voters.len(),
                    out.display()
                ));
                ExitCode::SUCCESS
            }
            Err(e) => {
                write_stderr(&format!("error: ha-pki: {e}\n"));
                ExitCode::FAILURE
            }
        },
        Command::Preflight(cfg) => run_preflight(&cfg),
        Command::CsiClearStalePublication {
            data_dir,
            volume_id,
            target,
            confirm_consumers_stopped,
        } => match crate::csi::clear_stale_csi_publication(
            &data_dir,
            &volume_id,
            &target,
            confirm_consumers_stopped,
        ) {
            Ok((removed, remaining)) => {
                let kind = match removed.kind {
                    rk_csi_local::PublicationKind::Stage => "stage",
                    rk_csi_local::PublicationKind::Publish => "publish",
                };
                write_stdout(&format!(
                    "rustkube-server-single csi-clear-stale-publication: cleared stale {kind} \
                     record for volume={} source={} target={} (remaining_publications={remaining}; \
                     source data untouched)\n",
                    removed.volume_id,
                    removed.source.display(),
                    removed.target.display(),
                ));
                ExitCode::SUCCESS
            }
            Err(e) => {
                write_stderr(&format!("error: csi-clear-stale-publication: {e}\n"));
                ExitCode::FAILURE
            }
        },
    }
}

/// Read-only offline upgrade preflight (`rustkube-server-single preflight`):
/// reuses the startup CSI adoption fence, prints every outstanding adopted
/// publication (with drain and offline stale-clear instructions), and exits
/// non-zero while any remain.
fn run_preflight(cfg: &crate::ServerConfig) -> ExitCode {
    match crate::csi::run_csi_preflight(cfg) {
        Ok(active) if active.is_empty() => {
            write_stdout(
                "rustkube-server-single preflight: OK (no outstanding adopted local-path publications outside enabled roots)\n",
            );
            ExitCode::SUCCESS
        }
        Ok(active) => {
            write_stdout(&format!(
                "rustkube-server-single preflight: BLOCKED ({} adopted volume(s) with outstanding writable publications)\n",
                active.len()
            ));
            for entry in &active {
                for (kind, target) in &entry.targets {
                    let kind_str = match kind {
                        rk_csi_local::PublicationKind::Stage => "stage",
                        rk_csi_local::PublicationKind::Publish => "publish",
                    };
                    write_stdout(&format!(
                        "  volume={} state={} kind={} source={} disabled_root={} target={}\n",
                        entry.volume_id,
                        entry.record_state.as_str(),
                        kind_str,
                        entry.source_path.display(),
                        entry.local_path_root.display(),
                        target.display(),
                    ));
                }
            }
            let refusal =
                rk_csi_local::format_adopted_publications_refusal(&active, Some(&cfg.data_dir));
            write_stderr(&format!("error: preflight: {refusal}\n"));
            ExitCode::FAILURE
        }
        Err(e) => {
            write_stderr(&format!("error: preflight: {e}\n"));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-179 (Savant S-21): after the server stopped for a drained node
    /// shutdown (kubelet, pods and managed runtime stopped, the kubelet's
    /// node-shutdown manager gone), a later `PrepareForShutdown(false)` must
    /// end the wait: the process then exits non-zero and `Restart=always`
    /// brings the server back. A re-announced shutdown is no cancel, and a
    /// SIGTERM still ends the wait as before.
    #[tokio::test]
    async fn f179_cancel_after_the_drained_stop_ends_the_wait() {
        use rk_kubelet::node_shutdown::{ChannelShutdownSource, InhibitLock};
        let (source, tx) = ChannelShutdownSource::pair();
        let (mut manager_source, host) = crate::host_shutdown::tee(Box::new(source));
        manager_source
            .inhibit(&InhibitLock::default())
            .await
            .unwrap();
        tx.send(true).await.unwrap();
        assert_eq!(manager_source.next().await, Some(true));
        drop(manager_source); // the kubelet stopped with the server
        let ctl = ShutdownController::new();
        let mut run_sig = ctl.signal();
        tx.send(false).await.unwrap();
        let end = tokio::time::timeout(
            Duration::from_secs(10),
            wait_after_node_shutdown(&mut run_sig, Some(host.clone())),
        )
        .await;
        assert_eq!(
            end.ok(),
            Some(AfterNodeShutdown::Cancelled),
            "a cancelled host shutdown left the stopped server waiting for SIGTERM"
        );

        tx.send(true).await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while host.state() != crate::host_shutdown::HostShutdown::Announced {
            assert!(tokio::time::Instant::now() < deadline, "re-announce lost");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        ctl.shutdown();
        assert_eq!(
            wait_after_node_shutdown(&mut run_sig, Some(host)).await,
            AfterNodeShutdown::Signal
        );
    }

    /// [`force_exit_after`] ends a process whose main thread is stuck. It runs
    /// in a second copy of this test binary, which it kills.
    #[test]
    fn a_stuck_stop_is_ended_with_a_failure() {
        const CHILD: &str = "RK_TEST_STUCK_STOP";
        if std::env::var_os(CHILD).is_some() {
            force_exit_after(Duration::from_millis(50));
            std::thread::sleep(Duration::from_secs(20));
            return; // exit 0: the limit never fired
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "entry::tests::a_stuck_stop_is_ended_with_a_failure",
            ])
            .arg("--nocapture")
            .env(CHILD, "1")
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains("the stop did not finish"), "{err}");
    }

    /// Item 1: only `--stop-runtime-on-exit` or a dead runtime stops the
    /// managed runtime; every other exit detaches (pods keep running).
    #[test]
    fn node_shutdown_phases_print_one_line_each() {
        use rk_kubelet::node_shutdown::NodeShutdownPhase as P;
        assert_eq!(node_shutdown_line(&P::Starting), None);
        assert_eq!(
            node_shutdown_line(&P::Unavailable("no logind".to_owned())).as_deref(),
            Some("rustkube-server-single node-shutdown: off: no logind\n")
        );
        assert!(
            node_shutdown_line(&P::Armed("logind delay lock held".to_owned()))
                .is_some_and(|l| l.contains("armed: logind delay lock held"))
        );
        assert!(
            node_shutdown_line(&P::ShuttingDown).is_some_and(|l| l.contains("terminating pods"))
        );
        assert!(
            node_shutdown_line(&P::Drained).is_some_and(|l| l.contains("every pod group handled"))
        );
    }

    #[test]
    fn runtime_exit_detaches_unless_asked_or_failed() {
        assert_eq!(runtime_exit(false, false), RuntimeExit::Detach);
        assert_eq!(runtime_exit(true, false), RuntimeExit::Stop);
        assert_eq!(runtime_exit(false, true), RuntimeExit::Stop);
        assert_eq!(runtime_exit(true, true), RuntimeExit::Stop);
    }

    /// RC16FC-07-A2-3: a failed start retires the kept Service proxy table
    /// exactly when the runtime stops — its anchor died during startup
    /// (`runtime_failed`) or `--stop-runtime-on-exit` — and keeps it for an
    /// ordinary cancellation that leaves the runtime and its pods running.
    #[cfg(target_os = "linux")]
    #[test]
    fn failed_start_retires_the_proxy_table_only_with_the_runtime() {
        let retires = |stop_on_exit, runtime_failed| {
            failed_start_retires_proxy_table(runtime_exit(stop_on_exit, runtime_failed))
        };
        assert!(retires(false, true), "anchor died during startup");
        assert!(retires(true, false), "--stop-runtime-on-exit");
        assert!(!retires(false, false), "ordinary cancellation keeps it");
    }

    #[cfg(unix)]
    #[test]
    fn cpu_controller_is_required_unless_preflight_is_skipped() {
        let scan = |a: &[&str]| {
            let a: Vec<String> = a.iter().map(|s| (*s).to_owned()).collect();
            cpu_controller_policy(OutputOptions::scan(&a, None))
        };
        assert_eq!(scan(&["server"]), CpuController::Require);
        assert_eq!(
            scan(&["server", "--no-preflight"]),
            CpuController::WarnIfUnavailable
        );
        assert_eq!(scan(&["--no-preflight=false"]), CpuController::Require);
    }
}
