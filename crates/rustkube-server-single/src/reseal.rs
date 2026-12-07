//! `server ... --reseal-encryption-marker`: the explicit, OFFLINE KMS key
//! rotation step of [`crate::store::verify_encryption_marker`].
//!
//! It opens the configured durable store exactly like a normal start (same
//! `--data-dir`, `--kms-*`, and for HA the same `--ha-cluster` / `--node-id` /
//! `--initial-cluster` flags), re-seals the durable cluster KMS canary under
//! the CURRENT KMS write key via [`crate::store::reseal_encryption_marker`]
//! (the old canary must still DECRYPT with this configuration, e.g. a
//! `--kms-config` keyring holding the old key in `previousKeys`; the swap is a
//! compare-and-swap on the marker revision), logs the outcome, and exits
//! WITHOUT binding HTTPS or starting controllers.
//!
//! HA: every voter is stopped and then run ONCE with
//! `--reseal-encryption-marker` at the same time. Replicated writes commit
//! only on the Raft leader, so the process that becomes leader performs the
//! compare-and-swap; the others confirm the replicated re-sealed canary from
//! their local applied state. Each process keeps its replica up for
//! [`RESEAL_LINGER`] after it is done so its peers keep a quorum while they
//! confirm, then exits `0`. Any configuration problem (no KMS, no marker, a
//! canary this configuration cannot decrypt, a stale new canary, a concurrent
//! marker change) exits non-zero.

use std::time::{Duration, Instant};

use rk_crypto_kms::EncryptionConfig;
use rk_informer::ShutdownSignal;
use rk_raft_store::ha::ReadConsistency;

use crate::config::{ServerConfig, StorageMode};
use crate::error::{ErrorKind, ServerError, err_cancelled, err_config, err_server};
use crate::ha_voter::open_ha_replica_store;
use crate::pki::acquire_init_lock_cancellable;
use crate::server::{open_storage_blocking, shutdown_store};
use crate::single_marker::reseal_single_node_encryption_marker;
use crate::store::{
    KEY_SECRETS_ENCRYPTION_MARKER, ServerStore, build_encryption_config, reseal_encryption_marker,
    verify_encryption_marker,
};

/// Overall bound of an HA re-seal (quorum + leader election + the swap).
const RESEAL_DEADLINE: Duration = Duration::from_secs(120);
/// Bound of each individual store call.
const RESEAL_RPC_TIMEOUT: Duration = Duration::from_secs(10);
/// Poll interval while waiting for leadership / the replicated marker.
const RESEAL_POLL: Duration = Duration::from_millis(200);
/// How long an HA process keeps its replica up after it is done, so peers
/// still confirming the re-sealed canary keep a Raft quorum.
pub const RESEAL_LINGER: Duration = Duration::from_secs(3);

/// What [`reseal_encryption_marker_offline`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResealOutcome {
    /// This process compare-and-swapped the canary to the current write key.
    Resealed,
    /// The durable canary already verifies (non-stale) under this
    /// configuration (re-sealed by a peer, or nothing to rotate).
    Verified,
}

/// Runs the `--reseal-encryption-marker` rotation step for `config` (see the
/// module docs).
///
/// # Errors
/// [`ServerError`] when KMS is not configured, the store has no KMS marker,
/// the current canary does not decrypt with this configuration, the new
/// canary is stale, the marker changed concurrently, the store cannot be
/// opened, the HA quorum is not reached within the deadline, or `shutdown`
/// fires first.
pub async fn reseal_encryption_marker_offline(
    config: &ServerConfig,
    mut shutdown: ShutdownSignal,
) -> Result<ResealOutcome, ServerError> {
    let Some(kms) = config.kms.clone() else {
        return Err(err_config(
            "--reseal-encryption-marker requires the cluster's KMS configuration (--kms-key-file / --kms-socket / --kms-config) with the NEW write key",
        ));
    };
    if config.storage == StorageMode::Ephemeral {
        return Err(err_config(
            "--reseal-encryption-marker re-seals a durable store; it cannot be combined with --ephemeral",
        ));
    }
    if !config.data_dir.is_dir() {
        return Err(err_config(format!(
            "--reseal-encryption-marker: data dir {} does not exist",
            config.data_dir.display()
        )));
    }
    let init_lock = acquire_init_lock_cancellable(&config.data_dir, &mut shutdown).await?;
    let cfg = config.clone();
    let open = tokio::task::spawn_blocking(move || {
        let _init_lock = init_lock;
        let enc = build_encryption_config(&kms)?;
        if let Some(ha) = &cfg.ha {
            let voter_cfg = ha.to_voter_config(&cfg.data_dir, &cfg.pki_dir(), cfg.wal);
            let stalls = std::sync::Arc::default();
            let (ha_store, _raft_addr) = open_ha_replica_store(&voter_cfg, &stalls)?;
            return Ok::<_, ServerError>(ServerStore::ha(ha_store, Some(enc)));
        }
        if !cfg.store_dir().join("wal").is_dir() {
            return Err(err_config(format!(
                "--reseal-encryption-marker: no durable store under {}",
                cfg.store_dir().display()
            )));
        }
        Ok(ServerStore::single(open_storage_blocking(&cfg)?, Some(enc)))
    });
    let store = open
        .await
        .map_err(|e| err_server(format!("reseal store open task failed: {e}")))??;
    let res = if store.raw_ha().is_some() {
        Box::pin(reseal_ha(&store, &mut shutdown)).await
    } else {
        Box::pin(reseal_single_node(&store)).await
    };
    shutdown_store(store).await;
    res
}

/// Single-node re-seal / pre-marker bootstrap using the key-set marker.
async fn reseal_single_node(store: &ServerStore) -> Result<ResealOutcome, ServerError> {
    let enc = encryption(store)?;
    let changed = Box::pin(reseal_single_node_encryption_marker(store, &enc)).await?;
    Ok(if changed {
        ResealOutcome::Resealed
    } else {
        ResealOutcome::Verified
    })
}

/// Linearizable read of the marker; `Verified` when it already verifies,
/// otherwise the compare-and-swap re-seal.
async fn reseal_once(store: &ServerStore) -> Result<ResealOutcome, ServerError> {
    let enc = encryption(store)?;
    let (entry, _) = timed(Box::pin(store.raw_get(KEY_SECRETS_ENCRYPTION_MARKER, None))).await?;
    if let Some(entry) = &entry {
        if verify_encryption_marker(&entry.value, Some(&*enc)).is_ok() {
            return Ok(ResealOutcome::Verified);
        }
    }
    Box::pin(reseal_encryption_marker(store, &enc)).await?;
    Ok(ResealOutcome::Resealed)
}

/// HA driver: the Raft leader re-seals; followers confirm locally. Transient
/// storage errors (no quorum / leader yet) retry until [`RESEAL_DEADLINE`].
async fn reseal_ha(
    store: &ServerStore,
    shutdown: &mut ShutdownSignal,
) -> Result<ResealOutcome, ServerError> {
    let Some(ha) = store.raw_ha().cloned() else {
        return Err(err_server("HA store missing"));
    };
    let enc = encryption(store)?;
    let deadline = Instant::now() + RESEAL_DEADLINE;
    let mut last = String::from("no Raft leader elected yet");
    let outcome = loop {
        if Instant::now() >= deadline {
            return Err(err_server(format!(
                "--reseal-encryption-marker: no outcome within {}s ({last}); stop every voter and run --reseal-encryption-marker on ALL of them at the same time so they form a quorum",
                RESEAL_DEADLINE.as_secs()
            )));
        }
        if ha.leader_hint() == ha.id() {
            match Box::pin(reseal_once(store)).await {
                Ok(o) => break o,
                // Not (yet / any longer) the ready leader, no quorum: retry.
                Err(e) if e.kind() == ErrorKind::Storage => last = e.to_string(),
                Err(e) => return Err(e),
            }
        } else {
            // A follower never writes: confirm the replicated marker from the
            // local applied state (the leader re-seals).
            let local = tokio::time::timeout(
                RESEAL_RPC_TIMEOUT,
                ha.get_with(
                    KEY_SECRETS_ENCRYPTION_MARKER,
                    None,
                    ReadConsistency::Serializable,
                ),
            )
            .await;
            match local {
                Ok(Ok((Some(entry), _))) => {
                    match verify_encryption_marker(&entry.value, Some(&*enc)) {
                        Ok(()) => break ResealOutcome::Verified,
                        Err(e) => last = format!("waiting for the Raft leader to re-seal: {e}"),
                    }
                }
                Ok(Ok((None, _))) => {
                    last = "this replica has no Secrets encryption marker yet".to_owned();
                }
                Ok(Err(e)) => last = e.to_string(),
                Err(_elapsed) => last = "local marker read timed out".to_owned(),
            }
        }
        tokio::select! {
            () = shutdown.cancelled() => {
                return Err(err_cancelled("--reseal-encryption-marker cancelled"));
            }
            () = tokio::time::sleep(RESEAL_POLL) => {}
        }
    };
    // Keep this replica in the quorum while peers confirm the new canary.
    tokio::select! {
        () = shutdown.cancelled() => {}
        () = tokio::time::sleep(RESEAL_LINGER) => {}
    }
    Ok(outcome)
}

fn encryption(store: &ServerStore) -> Result<std::sync::Arc<EncryptionConfig>, ServerError> {
    store.encryption_config().ok_or_else(|| {
        err_config("--reseal-encryption-marker requires a KMS-encrypted store configuration")
    })
}

/// `fut` (boxed by the caller) bounded by [`RESEAL_RPC_TIMEOUT`]; storage errors and timeouts map
/// to [`ErrorKind::Storage`] (retryable by the HA driver).
async fn timed<T, F>(fut: F) -> Result<T, ServerError>
where
    F: core::future::Future<Output = Result<T, rk_store_api::StoreError>> + Unpin,
{
    match tokio::time::timeout(RESEAL_RPC_TIMEOUT, fut).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(crate::error::err_storage(format!(
            "read the cluster Secrets encryption marker: {e}"
        ))),
        Err(_) => Err(crate::error::err_storage(
            "read the cluster Secrets encryption marker: timed out",
        )),
    }
}
