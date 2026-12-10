//! CLI entry point for `rk-shadow-mirror`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

use std::env;
use std::io::{self, Write as _};
use std::process::ExitCode;

use rk_shadow_mirror::{
    CliOptions, MirrorEngine, ReadOnlySource, RunMode, TargetClient, USAGE, parse_args,
    verify_mirror,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let opts = match parse_args(&args) {
        Ok(Some(opts)) => opts,
        Ok(None) => {
            drop(io::stdout().write_all(USAGE.as_bytes()));
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            drop(writeln!(
                io::stderr(),
                "rk-shadow-mirror error: {err}\n\n{USAGE}"
            ));
            return ExitCode::from(2);
        }
    };

    // Load kubeconfig files synchronously before entering the async runtime.
    let source = match ReadOnlySource::from_kubeconfig_file(
        &opts.source_kubeconfig,
        opts.source_context.as_deref(),
    ) {
        Ok(s) => s.with_rate_limit(opts.source_rate_limit),
        Err(err) => {
            drop(writeln!(io::stderr(), "rk-shadow-mirror error: {err}"));
            return ExitCode::FAILURE;
        }
    };
    let target = match TargetClient::from_kubeconfig_file(
        &opts.target_kubeconfig,
        opts.target_context.as_deref(),
    ) {
        Ok(t) => t,
        Err(err) => {
            drop(writeln!(io::stderr(), "rk-shadow-mirror error: {err}"));
            return ExitCode::FAILURE;
        }
    };

    let workers = opts.mirror_config.max_concurrency.clamp(2, 8);
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(8)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            drop(writeln!(
                io::stderr(),
                "failed to build tokio runtime: {err}"
            ));
            return ExitCode::FAILURE;
        }
    };

    rt.block_on(run_cli(opts, source, target))
}

async fn run_cli(opts: CliOptions, source: ReadOnlySource, target: TargetClient) -> ExitCode {
    match opts.mode {
        RunMode::Verify => match verify_mirror(
            &source,
            &target,
            &opts.mirror_config.filter,
            opts.mirror_config.list_page_limit,
            opts.mirror_config.max_objects_per_gvr,
        )
        .await
        {
            Ok(report) => {
                let text = if opts.json_output {
                    report.to_json_pretty()
                } else {
                    report.to_string()
                };
                drop(writeln!(io::stdout(), "{text}"));
                if report.is_equal() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(err) => {
                drop(writeln!(io::stderr(), "verify failed: {err}"));
                ExitCode::FAILURE
            }
        },
        RunMode::Once => {
            let engine = MirrorEngine::new(source, target, opts.mirror_config);
            match engine.sync_once().await {
                Ok(summary) => {
                    if opts.json_output {
                        let json = serde_json::to_string_pretty(&summary.metrics)
                            .unwrap_or_else(|_| "{}".to_owned());
                        drop(writeln!(io::stdout(), "{json}"));
                    } else {
                        drop(writeln!(
                            io::stdout(),
                            "sync complete: crds={} gvrs={} creates={} updates={} status_updates={} deletes={} orphan_prunes={}",
                            summary.crds_mirrored,
                            summary.synced_gvrs,
                            summary.metrics.creates_total,
                            summary.metrics.updates_total,
                            summary.metrics.status_updates_total,
                            summary.metrics.deletes_total,
                            summary.metrics.orphan_prunes_total,
                        ));
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    drop(writeln!(io::stderr(), "sync failed: {err}"));
                    ExitCode::FAILURE
                }
            }
        }
        RunMode::Continuous => {
            let engine = MirrorEngine::new(source, target, opts.mirror_config);
            let handle = match engine.start().await {
                Ok(h) => h,
                Err(err) => {
                    drop(writeln!(io::stderr(), "mirror bootstrap failed: {err}"));
                    return ExitCode::FAILURE;
                }
            };
            wait_for_shutdown_signal().await;
            handle.shutdown().await;
            ExitCode::SUCCESS
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            res = tokio::signal::ctrl_c() => { drop(res); }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    let _sig = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        drop(tokio::signal::ctrl_c().await);
    }
}
