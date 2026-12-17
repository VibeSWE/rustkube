//! Online snapshot save: `rustkube ctl snapshot save <FILE> --kubeconfig <PATH>`.
//!
//! Calls `POST /raft/snapshot` over the authenticated API listener, streams the raw
//! `RKSNAP` bytes through a bounded channel into [`save_verified_stream`] (which writes
//! a `0600` temp file, runs full CRC32C + SHA-256 + EOF + `--fence-rev` verification,
//! `fsync`s it, and only then atomically publishes `<FILE>`).

use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use rk_client_api::{ClientError, ClientErrorKind, RequestContext};
use rk_client_remote::{RemoteClient, RemoteClientConfig};
use rk_raft_store_snapshot::{Error, ErrorKind, SaveReport, save_verified_stream};
use rk_store_api::Revision;
use tokio::sync::mpsc;

use super::{Failure, Parsed, num};

const STREAM_CHANNEL_DEPTH: usize = 16;
const DEFAULT_TIMEOUT_SECS: u64 = 300;
const SNAPSHOT_ACCEPT: &str = "application/octet-stream";

/// Flags that are only valid for online snapshot saves.
pub(super) const ONLINE_ONLY: [&str; 3] = ["--endpoint", "--consistency", "--timeout"];

fn map_client_err(e: &ClientError) -> Error {
    let kind = match e.status_code() {
        Some(400 | 401 | 403 | 405 | 409 | 412) => ErrorKind::Refused,
        Some(501) => ErrorKind::Unsupported,
        _ => match e.kind() {
            ClientErrorKind::InvalidArgument => ErrorKind::Refused,
            ClientErrorKind::Timeout | ClientErrorKind::Transport => ErrorKind::Io,
            _ => ErrorKind::Store,
        },
    };
    Error::new(kind, format!("online snapshot request failed: {e}"))
}

pub(super) fn save_online(p: &Parsed, file: &Path) -> Result<SaveReport, Failure> {
    let kubeconfig = match p.get("--kubeconfig") {
        Some(k) => k.to_owned(),
        None => std::env::var("KUBECONFIG").map_err(|_err| {
            Failure::Usage(
                "--endpoint requires --kubeconfig (or KUBECONFIG) for TLS/auth".to_owned(),
            )
        })?,
    };
    if kubeconfig.is_empty() {
        return Err(Failure::Usage("--kubeconfig must not be empty".to_owned()));
    }
    let consistency = match p.get("--consistency") {
        None | Some("linearizable") => "linearizable",
        Some("serializable") => "serializable",
        Some(other) => {
            return Err(Failure::Usage(format!(
                "invalid --consistency {other:?}: expected linearizable or serializable"
            )));
        }
    };
    let fence_rev = num(p, "--fence-rev")?.map(Revision);
    let timeout_secs = num(p, "--timeout")?.unwrap_or(DEFAULT_TIMEOUT_SECS);
    if timeout_secs == 0 {
        return Err(Failure::Usage(
            "--timeout must be at least 1 second".to_owned(),
        ));
    }
    let timeout = Duration::from_secs(timeout_secs);

    let mut cfg = RemoteClientConfig::from_kubeconfig_file(&kubeconfig).map_err(|e| {
        Failure::Lib(Error::new(
            ErrorKind::Io,
            format!("load kubeconfig `{kubeconfig}`: {e}"),
        ))
    })?;
    if let Some(endpoint) = p.get("--endpoint") {
        if endpoint.is_empty() {
            return Err(Failure::Usage("--endpoint must not be empty".to_owned()));
        }
        endpoint.clone_into(&mut cfg.server_url);
    }
    cfg.timeouts.request_timeout = timeout;
    cfg.timeouts.watch_idle_timeout = Some(timeout);

    let client = RemoteClient::from_config(cfg)
        .map_err(|e| Failure::Lib(Error::new(ErrorKind::Io, format!("build API client: {e}"))))?;

    let fence_str = fence_rev.map(|r| r.get().to_string());
    let mut query: Vec<(&str, &str)> = Vec::with_capacity(2);
    if consistency != "linearizable" {
        query.push(("consistency", consistency));
    }
    if let Some(ref f) = fence_str {
        query.push(("minRevision", f.as_str()));
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Failure::Lib(Error::new(ErrorKind::Io, format!("start runtime: {e}"))))?;

    let overwrite = p.has("--force");
    let dest = file.to_path_buf();
    let rep = rt.block_on(async move {
        let ctx = RequestContext {
            timeout: Some(timeout),
            ..Default::default()
        };
        let mut stream = client
            .post_path_stream(&ctx, "/raft/snapshot", &query, Some(SNAPSHOT_ACCEPT))
            .await
            .map_err(|e| map_client_err(&e))?;

        let (tx, mut rx) = mpsc::channel::<Result<Bytes, String>>(STREAM_CHANNEL_DEPTH);
        let writer_task = tokio::task::spawn_blocking(move || {
            save_verified_stream(&dest, overwrite, fence_rev, &mut |w| {
                while let Some(item) = rx.blocking_recv() {
                    let chunk = item.map_err(|msg| Error::new(ErrorKind::Io, msg))?;
                    w.write_all(&chunk)
                        .map_err(|e| Error::new(ErrorKind::Io, format!("write snapshot: {e}")))?;
                }
                Ok(())
            })
        });

        let mut stream_err: Option<Error> = None;
        loop {
            match stream.next_chunk().await {
                Ok(Some(chunk)) => {
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let mapped = map_client_err(&e);
                    drop(tx.send(Err(mapped.detail().to_owned())).await);
                    stream_err = Some(mapped);
                    break;
                }
            }
        }
        drop(tx);

        match writer_task.await {
            Ok(Ok(report)) => Ok(report),
            Ok(Err(e)) => Err(stream_err.unwrap_or(e)),
            Err(e) => Err(stream_err.unwrap_or_else(|| {
                Error::new(ErrorKind::Io, format!("snapshot writer task failed: {e}"))
            })),
        }
    })?;

    Ok(rep)
}
