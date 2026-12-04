//! `rustkube-server-single`: multicall single-node RustKube server binary.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

use std::io::{self, Write as _};
use std::process::ExitCode;

use rk_informer::ShutdownController;
use rustkube_server_single::cli::{Command, USAGE, parse_args};
use rustkube_server_single::{ErrorKind, SingleNodeServer};

fn write_stdout(msg: &str) {
    let mut out = io::stdout().lock();
    let _ignored = out.write_all(msg.as_bytes());
}

fn write_stderr(msg: &str) {
    let mut err = io::stderr().lock();
    let _ignored = err.write_all(msg.as_bytes());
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match parse_args(&args) {
        Ok(c) => c,
        Err(e) => {
            write_stderr(&format!("error: {e}\n\n{USAGE}"));
            return ExitCode::from(2);
        }
    };

    match cmd {
        Command::Help => {
            write_stdout(USAGE);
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
        Command::RunSingleNode(cfg) => {
            let workers = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4));
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .max_blocking_threads(16)
                .thread_stack_size(512 * 1024)
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    write_stderr(&format!("error: build tokio runtime: {e}\n"));
                    return ExitCode::FAILURE;
                }
            };
            rt.block_on(async move {
                // Register SIGINT/SIGTERM handlers BEFORE start() and wire them to
                // the startup ShutdownController so early termination cancels startup
                // cleanly, drains partial components, and closes RaftStore.
                let shutdown_ctl = ShutdownController::new();
                #[cfg(unix)]
                let sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
                let signal_ctl = shutdown_ctl.clone();
                let signal_task = tokio::spawn(async move {
                    #[cfg(unix)]
                    wait_for_signal(sigterm).await;
                    #[cfg(not(unix))]
                    wait_for_signal().await;
                    signal_ctl.shutdown();
                });

                let handle = match SingleNodeServer::start_with_shutdown(
                    *cfg,
                    shutdown_ctl.signal(),
                )
                .await
                {
                    Ok(h) => h,
                    Err(e) => {
                        signal_task.abort();
                        if e.kind() == ErrorKind::Cancelled {
                            write_stderr(&format!("startup cancelled: {e}\n"));
                        } else {
                            write_stderr(&format!("error: start single-node server: {e}\n"));
                        }
                        return ExitCode::FAILURE;
                    }
                };
                let state = if handle.is_ready() {
                    "ready"
                } else {
                    "DEGRADED (corrupt persisted RBAC; /readyz 503 until a system:masters repair)"
                };
                write_stdout(&format!(
                    "rustkube-server-single {state} in {}ms: api={} node={} kubeconfig={}\n",
                    handle.boot_duration().as_millis(),
                    handle.server_url(),
                    handle.node_name(),
                    handle.kubeconfig_path().display(),
                ));
                let mut run_sig = shutdown_ctl.signal();
                run_sig.cancelled().await;
                signal_task.abort();
                if let Err(e) = handle.shutdown().await {
                    write_stderr(&format!("error: shutdown failed: {e}\n"));
                    return ExitCode::FAILURE;
                }
                ExitCode::SUCCESS
            })
        }
    }
}
