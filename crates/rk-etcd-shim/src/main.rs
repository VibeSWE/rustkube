//! Standalone `rk-etcd-shim` server binary backed by [`rk_mvcc_cacher::MvccCacher`].
//!
//! Accepts standard `etcd` v3 CLI flags (`--listen-client-urls`,
//! `--advertise-client-urls`, `--name`, `--data-dir`, `--max-request-bytes`,
//! etc.) so unmodified `kube-apiserver` scripts and upstream Go storage
//! harnesses can launch it directly as an `etcd` drop-in.

#![warn(missing_docs)]

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rk_etcd_shim::backend::{DEFAULT_MAX_REQUEST_BYTES, DEFAULT_MAX_TXN_OPS};
use rk_etcd_shim::lease::MAX_LEASE_TTL;
use rk_etcd_shim::{ETCD_SERVER_VERSION, EtcdShim, ShimConfig};
use rk_mvcc_cacher::{MvccCacher, MvccConfig};
use tokio::net::TcpListener;

#[derive(Debug, PartialEq, Eq)]
struct CliOptions {
    listen_client_urls: Vec<String>,
    advertise_client_urls: Vec<String>,
    name: String,
    ring_max_bytes: usize,
    ring_max_events: usize,
    watch_queue_capacity: usize,
    watch_progress_interval: Duration,
    min_lease_ttl_secs: i64,
    max_request_bytes: usize,
    max_txn_ops: usize,
    quiet: bool,
    show_version: bool,
    show_help: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            listen_client_urls: vec!["http://127.0.0.1:2379".to_owned()],
            advertise_client_urls: Vec::new(),
            name: "default".to_owned(),
            ring_max_bytes: 32 << 20,
            ring_max_events: 131_072,
            watch_queue_capacity: 4096,
            watch_progress_interval: Duration::from_secs(10),
            min_lease_ttl_secs: 1,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_txn_ops: DEFAULT_MAX_TXN_OPS,
            quiet: false,
            show_version: false,
            show_help: false,
        }
    }
}

fn split_csv(val: &str) -> Vec<String> {
    val.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliOptions, String> {
    let mut opts = CliOptions::default();
    let mut iter = args.into_iter().skip(1).peekable();

    while let Some(arg) = iter.next() {
        if arg == "-h" || arg == "--help" {
            opts.show_help = true;
            return Ok(opts);
        }
        if arg == "--version" || arg == "-version" {
            opts.show_version = true;
            return Ok(opts);
        }

        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) => (k.to_owned(), Some(v.to_owned())),
            None => (arg, None),
        };

        let mut next_val = |flag_name: &str| -> Result<String, String> {
            match inline_val.clone() {
                Some(v) => Ok(v),
                None => iter
                    .next()
                    .ok_or_else(|| format!("missing value for flag `{flag_name}`")),
            }
        };

        match flag.as_str() {
            "--listen-client-urls" | "-listen-client-urls" => {
                opts.listen_client_urls = split_csv(&next_val(&flag)?);
            }
            "--advertise-client-urls" | "-advertise-client-urls" => {
                opts.advertise_client_urls = split_csv(&next_val(&flag)?);
            }
            "--name" | "-name" => {
                opts.name = next_val(&flag)?;
            }
            "--log-level" | "-log-level" => {
                let lvl = next_val(&flag)?;
                if matches!(lvl.as_str(), "error" | "fatal" | "panic") {
                    opts.quiet = true;
                }
            }
            "--ring-max-bytes" => {
                let raw = next_val(&flag)?;
                opts.ring_max_bytes = raw
                    .parse()
                    .map_err(|e| format!("invalid --ring-max-bytes `{raw}`: {e}"))?;
            }
            "--ring-max-events" => {
                let raw = next_val(&flag)?;
                opts.ring_max_events = raw
                    .parse()
                    .map_err(|e| format!("invalid --ring-max-events `{raw}`: {e}"))?;
            }
            "--watch-queue-capacity" => {
                let raw = next_val(&flag)?;
                opts.watch_queue_capacity = raw
                    .parse()
                    .map_err(|e| format!("invalid --watch-queue-capacity `{raw}`: {e}"))?;
            }
            "--watch-progress-interval-ms" => {
                let raw = next_val(&flag)?;
                let ms: u64 = raw
                    .parse()
                    .map_err(|e| format!("invalid --watch-progress-interval-ms `{raw}`: {e}"))?;
                opts.watch_progress_interval = Duration::from_millis(ms);
            }
            "--min-lease-ttl" => {
                let raw = next_val(&flag)?;
                let secs: i64 = raw
                    .parse()
                    .map_err(|e| format!("invalid --min-lease-ttl `{raw}`: {e}"))?;
                if !(1..=MAX_LEASE_TTL).contains(&secs) {
                    return Err(format!(
                        "--min-lease-ttl must be in 1..={MAX_LEASE_TTL}, got {secs}"
                    ));
                }
                opts.min_lease_ttl_secs = secs;
            }
            "--max-request-bytes" | "-max-request-bytes" => {
                let raw = next_val(&flag)?;
                let bytes: usize = raw
                    .parse()
                    .map_err(|e| format!("invalid --max-request-bytes `{raw}`: {e}"))?;
                if bytes == 0 {
                    return Err("--max-request-bytes must be > 0".to_owned());
                }
                opts.max_request_bytes = bytes;
            }
            "--max-txn-ops" | "-max-txn-ops" => {
                let raw = next_val(&flag)?;
                let ops: usize = raw
                    .parse()
                    .map_err(|e| format!("invalid --max-txn-ops `{raw}`: {e}"))?;
                if ops == 0 {
                    return Err("--max-txn-ops must be > 0".to_owned());
                }
                opts.max_txn_ops = ops;
            }
            // Standard boolean-only etcd compat flags (never consume the next `--flag`).
            "--unsafe-no-fsync" | "--enable-v2" | "--experimental-initial-corrupt-check" => {
                // Allow optional explicit `true`/`false` value when not starting with `-`.
                if inline_val.is_none()
                    && iter
                        .peek()
                        .is_some_and(|next| matches!(next.as_str(), "true" | "false"))
                {
                    let _ = iter.next();
                }
            }
            // Standard value-bearing etcd flags accepted for drop-in harness compatibility.
            // Never swallow a subsequent `--flag` if a value was omitted.
            "--data-dir"
            | "-data-dir"
            | "--wal-dir"
            | "--listen-peer-urls"
            | "-listen-peer-urls"
            | "--initial-advertise-peer-urls"
            | "-initial-advertise-peer-urls"
            | "--listen-metrics-urls"
            | "--initial-cluster"
            | "-initial-cluster"
            | "--initial-cluster-token"
            | "--initial-cluster-state"
            | "--logger"
            | "--log-outputs"
            | "--auto-compaction-retention"
            | "--auto-compaction-mode"
            | "--quota-backend-bytes"
            | "--snapshot-count"
            | "--heartbeat-interval"
            | "--election-timeout"
            | "--grpc-keepalive-min-time"
            | "--grpc-keepalive-interval"
            | "--grpc-keepalive-timeout"
            | "--experimental-watch-progress-notify-interval" => {
                if inline_val.is_none() && iter.peek().is_some_and(|next| !next.starts_with('-')) {
                    let _ = iter.next();
                }
            }
            // Unknown flags: never swallow a subsequent `--flag` token.
            other
                if other.starts_with('-')
                    && inline_val.is_none()
                    && iter.peek().is_some_and(|next| !next.starts_with('-')) =>
            {
                let _ = iter.next();
            }
            _ => {}
        }
    }

    if opts.listen_client_urls.is_empty() {
        return Err("at least one --listen-client-urls entry is required".to_owned());
    }
    if opts.listen_client_urls.len() > 1 {
        return Err(format!(
            "only one --listen-client-urls endpoint is supported, got {}",
            opts.listen_client_urls.len()
        ));
    }
    Ok(opts)
}

fn parse_url_to_socket_addr(url: &str) -> Result<SocketAddr, String> {
    let trimmed = url
        .trim()
        .strip_prefix("http://")
        .or_else(|| url.trim().strip_prefix("https://"))
        .or_else(|| url.trim().strip_prefix("unix://"))
        .unwrap_or(url.trim());
    let host_port = trimmed.split('/').next().unwrap_or(trimmed);
    host_port
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve client listen address `{url}`: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address resolved for `{url}`"))
}

fn print_help() {
    println!(
        "rk-etcd-shim (etcd v{ETCD_SERVER_VERSION} wire-compatible gRPC shim over rk-mvcc-cacher)\n\
         \n\
         Options:\n\
           --listen-client-urls URL              Client listen URL (default: http://127.0.0.1:2379)\n\
           --advertise-client-urls URL[,URL...]  Advertised client URLs for MemberList\n\
           --name NAME                           Member name (default: default)\n\
           --data-dir DIR                        Accepted for etcd CLI compatibility\n\
           --ring-max-bytes BYTES                DeltaRing byte budget (default: 33554432)\n\
           --ring-max-events N                   DeltaRing event cap (default: 131072)\n\
           --watch-queue-capacity N              Per-watcher queue cap (default: 4096)\n\
           --watch-progress-interval-ms MS       Progress notify interval (default: 10000)\n\
           --min-lease-ttl SECS                  Minimum lease TTL clamp in 1..={MAX_LEASE_TTL} (default: 1)\n\
           --max-request-bytes BYTES             Max request size in bytes (default: {DEFAULT_MAX_REQUEST_BYTES})\n\
           --max-txn-ops N                       Max operations per Txn (default: {DEFAULT_MAX_TXN_OPS})\n\
           --version                             Print etcd-compatible version line\n\
           -h, --help                            Print this help"
    );
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::select! {
            _ = ctrl_c => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let opts = match parse_args(std::env::args()) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("rk-etcd-shim: {e}");
            std::process::exit(2);
        }
    };

    if opts.show_help {
        print_help();
        return Ok(());
    }
    if opts.show_version {
        println!("etcd Version: {ETCD_SERVER_VERSION}");
        println!("Git SHA: rustkube-rk-etcd-shim");
        println!("Go Version: rust-{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let bind_addr = parse_url_to_socket_addr(&opts.listen_client_urls[0])?;
    let listener = TcpListener::bind(bind_addr).await?;
    let actual_addr = listener.local_addr()?;

    // Only advertise the endpoint we actually listen on unless explicitly set.
    let advertise_client_urls = if opts.advertise_client_urls.is_empty() {
        vec![format!("http://{actual_addr}")]
    } else {
        opts.advertise_client_urls
    };

    let mvcc_cfg = MvccConfig {
        ring_max_bytes: opts.ring_max_bytes,
        ring_max_events: opts.ring_max_events,
        watch_queue_capacity: opts.watch_queue_capacity,
        ..MvccConfig::default()
    };
    let store = Arc::new(MvccCacher::with_config(mvcc_cfg));

    let shim_cfg = ShimConfig {
        member_name: opts.name,
        advertise_client_urls: advertise_client_urls.clone(),
        advertise_peer_urls: Vec::new(),
        min_lease_ttl_secs: opts.min_lease_ttl_secs,
        watch_progress_interval: opts.watch_progress_interval,
        max_txn_ops: opts.max_txn_ops,
        max_request_bytes: opts.max_request_bytes,
        ..ShimConfig::default()
    };

    let (_backend, handle) = EtcdShim::new(store, shim_cfg).serve_on(listener)?;

    if !opts.quiet {
        eprintln!(
            "rk-etcd-shim listening on http://{actual_addr} (etcd v{ETCD_SERVER_VERSION} compat, advertise={advertise_client_urls:?})"
        );
    }

    wait_shutdown_signal().await;
    handle.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn flags_do_not_swallow_following_flags() {
        let parsed = parse_args(args(&[
            "rk-etcd-shim",
            "--enable-v2",
            "--listen-client-urls",
            "http://127.0.0.1:2479",
            "--unknown-flag",
            "--max-request-bytes",
            "2097152",
            "--experimental-initial-corrupt-check",
            "--name",
            "node-a",
        ]))
        .unwrap();
        assert_eq!(parsed.listen_client_urls, vec!["http://127.0.0.1:2479"]);
        assert_eq!(parsed.max_request_bytes, 2_097_152);
        assert_eq!(parsed.name, "node-a");
    }

    #[test]
    fn min_lease_ttl_rejects_out_of_range() {
        assert!(parse_args(args(&["rk-etcd-shim", "--min-lease-ttl", "0"])).is_err());
        assert!(parse_args(args(&["rk-etcd-shim", "--min-lease-ttl", "-5"])).is_err());
        assert!(parse_args(args(&["rk-etcd-shim", "--min-lease-ttl", "9000000001"])).is_err());
        let ok = parse_args(args(&["rk-etcd-shim", "--min-lease-ttl", "9000000000"])).unwrap();
        assert_eq!(ok.min_lease_ttl_secs, MAX_LEASE_TTL);
    }

    #[test]
    fn multiple_listen_urls_rejected() {
        assert!(
            parse_args(args(&[
                "rk-etcd-shim",
                "--listen-client-urls",
                "http://127.0.0.1:2379,http://127.0.0.1:2389",
            ]))
            .is_err()
        );
    }
}
