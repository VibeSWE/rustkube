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

use rustkube_server_single::SingleNodeServer;
use rustkube_server_single::cli::{Command, USAGE, parse_args};

fn write_stdout(msg: &str) {
    let mut out = io::stdout().lock();
    let _ignored = out.write_all(msg.as_bytes());
}

fn write_stderr(msg: &str) {
    let mut err = io::stderr().lock();
    let _ignored = err.write_all(msg.as_bytes());
}

#[cfg(unix)]
async fn wait_for_signal(mut sigterm: Option<&mut tokio::signal::unix::Signal>) {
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
                // Register signal handlers before start() so SIGTERM during startup is caught cleanly.
                #[cfg(unix)]
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

                let handle = match SingleNodeServer::start(*cfg).await {
                    Ok(h) => h,
                    Err(e) => {
                        write_stderr(&format!("error: start single-node server: {e}\n"));
                        return ExitCode::FAILURE;
                    }
                };
                write_stdout(&format!(
                    "rustkube-server-single ready in {}ms: api={} node={} kubeconfig={}\n",
                    handle.boot_duration().as_millis(),
                    handle.server_url(),
                    handle.node_name(),
                    handle.kubeconfig_path().display(),
                ));
                #[cfg(unix)]
                wait_for_signal(sigterm.as_mut()).await;
                #[cfg(not(unix))]
                wait_for_signal().await;
                if let Err(e) = handle.shutdown().await {
                    write_stderr(&format!("error: shutdown failed: {e}\n"));
                    return ExitCode::FAILURE;
                }
                ExitCode::SUCCESS
            })
        }
    }
}
