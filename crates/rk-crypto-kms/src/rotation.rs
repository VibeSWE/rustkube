//! Online key rotation: re-encrypt stale values in place with CAS.

use std::sync::Arc;

use bytes::Bytes;
use rk_store_api::{
    KvEntry, KvStore, Revision, StoreError, TxnOutcome, TxnRequest, TxnReturnFlags,
};

use crate::config::EncryptionConfig;
use crate::error::{KmsErrorKind, err};
use crate::store::{EncStoreError, EncryptedKvStore};
use crate::transformer::{StatusWitness, TransformerChain};

/// CAS retries per key before rotation gives up with `409 Conflict`.
pub const MAX_ROTATION_RETRIES_PER_KEY: u32 = 16;

/// Status-refresh / epoch attempts while racing concurrent `set_config` calls; when
/// exhausted, rotation fails with `409 Conflict` instead of opening an unrefreshed
/// epoch.
pub const MAX_ROTATION_EPOCH_ATTEMPTS: u32 = 8;

/// Options of [`EncryptedKvStore::rotate_prefix_with`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RotationOptions {
    /// Rotate encrypted resources that no TTL guard
    /// ([`EncryptionConfig::ttl_guard_prefixes`]) covers. **Off by default**: rotation
    /// rewrites rows through `KvEntry`, which carries no TTL, so a TTL-bearing row
    /// written before the resource was encrypted (e.g. under `/registry/events/`)
    /// would silently lose its expiry. Set it only when the caller knows no such row
    /// exists (the resource never had store TTLs, or they all expired).
    pub allow_unguarded_prefixes: bool,
}

#[cold]
#[inline(never)]
fn unguarded_prefix() -> EncStoreError {
    EncStoreError::from(err(
        KmsErrorKind::InvalidConfig,
        "rotation would rewrite an encrypted resource no TTL guard covers",
    ))
}

#[cold]
#[inline(never)]
fn superseded() -> EncStoreError {
    // 409: the configuration changed under the rotation; re-run it.
    EncStoreError::Store(StoreError::Conflict { current: None })
}

/// Outcome of [`EncryptedKvStore::rotate_prefix`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RotationReport {
    /// Keys visited.
    pub scanned: u64,
    /// Keys re-encrypted under the current write provider / key.
    pub rotated: u64,
    /// Keys already written by the current write provider / key.
    pub already_current: u64,
    /// CAS conflicts with concurrent writers that were re-read and retried.
    pub conflicts_retried: u64,
    /// Keys deleted concurrently before they could be rotated.
    pub vanished: u64,
    /// Keys under the scanned prefix that no encryption rule covers (left untouched).
    pub unconfigured: u64,
    /// The MVCC revision the scan was pinned to: taken *after* every writer that
    /// encrypted under an older configuration or KMS key had committed, so every stale
    /// value is visible at it, and every later write uses the current key.
    pub scan_revision: Revision,
    /// The store revision once the last rewrite committed. Historical revisions below
    /// it may still hold values encrypted under the retired keys: compact to at least
    /// this revision before destroying an old KEK / removing an old provider if pinned
    /// reads or watch replays at older revisions must keep working.
    pub rotation_revision: Revision,
}

impl Default for RotationReport {
    fn default() -> Self {
        Self {
            scanned: 0,
            rotated: 0,
            already_current: 0,
            conflicts_retried: 0,
            vanished: 0,
            unconfigured: 0,
            scan_revision: Revision(0),
            rotation_revision: Revision(0),
        }
    }
}

impl<S: KvStore> EncryptedKvStore<S> {
    /// Online rotation of every key under `prefix`, `batch_size` keys per page.
    ///
    /// 1. Polls KMS `Status` (so a KMS-side key rotation is seen by every later write).
    /// 2. Only after that refresh succeeded — and only if the configuration it refreshed
    ///    is still the active one — starts a new writer epoch, then **waits for every
    ///    in-flight write that started under an older epoch** (old config or old KMS
    ///    key, caller-cancelled writes and other rotations' rewrites included) to
    ///    resolve. A configuration that keeps changing fails the rotation (`409`) after
    ///    [`MAX_ROTATION_EPOCH_ATTEMPTS`] instead of fencing an unrefreshed epoch.
    /// 3. Pins the scan to a linearizable revision taken after that drain
    ///    ([`RotationReport::scan_revision`]): every stale value is visible at it, and
    ///    every write after it already uses the current key.
    /// 4. For each key whose stored provider or KMS `key_id` is not the current write
    ///    provider/key, decrypts and re-encrypts it and writes it back with a `mod_rev`
    ///    precondition. A concurrent update wins: rotation re-reads it and only
    ///    rewrites it if it is still stale, so no write is ever lost. Undecryptable
    ///    values abort the rotation (fail closed) instead of being skipped. Every
    ///    rewrite is itself a fenced writer (registered before it encrypts, released
    ///    only once its CAS resolved), so a later rotation drains it before scanning;
    ///    a rewrite that would start under a configuration other than the one this
    ///    rotation fenced fails the rotation with `409` instead.
    ///
    /// **Status witnesses.** Step 1 yields one [`StatusWitness`] per KMS provider: the
    /// key id it published and its *key epoch*, which advances on every health
    /// revocation (`Encrypt` key-id mismatch, failed poll, cache reset) **and** every
    /// switch to a different key id. Rotation validates every witness (provider still
    /// healthy, same key epoch, same key id) at four points: (a) atomically with
    /// opening the epoch, (b) once every pre-epoch writer drained — a pre-epoch writer
    /// that revoked a provider after (a) makes rotation re-refresh and re-fence —
    /// (c) before every rewrite's CAS, and (d) after the whole scan, before reporting
    /// success. A failed check at (c) or (d) is a `409 Conflict`: the scan cannot
    /// certify its rows (an `A -> B -> A` switch during the scan may have let writers
    /// store `B` rows the scan never saw), so re-run it. Whether a row is already
    /// current is decided against the witnessed key id itself.
    ///
    /// Plaintext temporaries live in zeroize-on-drop buffers. If the store compacts
    /// past `scan_revision` mid-rotation the scan fails with `410` and can simply be
    /// re-run.
    ///
    /// **TTL guard.** Rotation rewrites rows through [`KvEntry`], which omits TTL
    /// metadata, so it could only strip an expiry. Encrypted and TTL-guarded resources
    /// reject store TTLs at write time ([`EncryptionConfig::ttl_guard_prefixes`]), but a
    /// row written *before* its resource was guarded may still carry one. Rotation
    /// therefore fails with [`KmsErrorKind::InvalidConfig`] — before refreshing status
    /// or opening an epoch — when `prefix` covers any encrypted resource that no TTL
    /// guard covers (e.g. rotating `/registry/` with an unguarded
    /// `/registry/events/` rule). Guard such prefixes from the store's initial creation
    /// ([`EncryptionConfig::with_ttl_guard_prefix`]), or expire / drain their TTL rows
    /// and opt in with [`EncryptedKvStore::rotate_prefix_with`].
    pub async fn rotate_prefix(
        &self,
        prefix: &[u8],
        batch_size: usize,
    ) -> Result<RotationReport, EncStoreError> {
        self.rotate_prefix_with(prefix, batch_size, RotationOptions::default())
            .await
    }

    /// [`EncryptedKvStore::rotate_prefix`] with explicit [`RotationOptions`].
    pub async fn rotate_prefix_with(
        &self,
        prefix: &[u8],
        batch_size: usize,
        opts: RotationOptions,
    ) -> Result<RotationReport, EncStoreError> {
        let ttl_safe = |cfg: &EncryptionConfig| {
            if opts.allow_unguarded_prefixes || cfg.unguarded_rotation_rule(prefix).is_none() {
                Ok(())
            } else {
                Err(unguarded_prefix())
            }
        };
        // Checked on every candidate configuration *before* it is refreshed or fenced;
        // the configuration returned is exactly the one that passed.
        let (cfg, witnesses) = self.fenced_epoch(&ttl_safe).await?;
        let scan_revision = self.inner().read_index().await?;
        let limit = batch_size.max(1);
        let mut report = RotationReport {
            scan_revision,
            ..RotationReport::default()
        };
        let mut cursor: Option<Bytes> = None;
        loop {
            let page = self
                .inner()
                .list_page(prefix, cursor.as_deref(), limit, Some(scan_revision))
                .await?;
            for entry in page.entries {
                report.scanned += 1;
                match cfg.chain_for(&entry.key) {
                    Some(chain) => {
                        self.rotate_one(&cfg, &witnesses, chain, entry, &mut report)
                            .await?;
                    }
                    None => report.unconfigured += 1,
                }
            }
            match page.continue_after {
                Some(k) => cursor = Some(k),
                None => break,
            }
        }
        report.rotation_revision = self.inner().read_index().await?;
        // (d) Every provider stayed healthy on its witnessed key for the whole scan
        // (no revocation, no switch — `A -> B -> A` included): only then are the rows
        // counted as current really current.
        if !self.witnesses_hold(&cfg, &witnesses) {
            return Err(superseded());
        }
        Ok(report)
    }

    /// `true` while `cfg` is still the active configuration and every KMS provider
    /// still stands by its rotation witness.
    fn witnesses_hold(&self, cfg: &Arc<EncryptionConfig>, witnesses: &[StatusWitness]) -> bool {
        Arc::ptr_eq(&self.config(), cfg) && cfg.status_keys_current(witnesses)
    }

    /// Steps 1–2 of [`EncryptedKvStore::rotate_prefix`]: check the TTL guard
    /// (`ttl_safe`) on the candidate configuration, refresh KMS status, then open a new
    /// writer epoch atomically conditioned on the refreshed configuration still being
    /// active **and** on every KMS provider still standing by exactly the healthy
    /// publication that refresh produced (still healthy, same key epoch — not revoked
    /// by an `Encrypt` key-id mismatch / failed poll / cache reset, not switched to
    /// another key — same key id), and drain every older writer. The witnesses are
    /// validated **again once the drain completed**: a pre-epoch writer that revoked a
    /// provider between that provider's check and the epoch bump (or while draining)
    /// makes this attempt retry — re-refresh, re-fence — instead of returning a
    /// witness whose key a revoked provider merely retained. No epoch is ever opened
    /// for a configuration whose status refresh did not succeed, nor on a refresh whose
    /// reply was discarded, revoked or replaced.
    ///
    /// The TTL guard runs at the top of **every** attempt: a configuration swapped in
    /// by `set_config` during a retry fails with `InvalidConfig` before any of its
    /// providers is refreshed and before any epoch is opened or writer drained.
    async fn fenced_epoch(
        &self,
        ttl_safe: &impl Fn(&EncryptionConfig) -> Result<(), EncStoreError>,
    ) -> Result<(Arc<EncryptionConfig>, Vec<StatusWitness>), EncStoreError> {
        for _ in 0..MAX_ROTATION_EPOCH_ATTEMPTS {
            let cfg = self.config();
            ttl_safe(&cfg)?;
            let keys = cfg.refresh_status_keys()?;
            // (a) A concurrent `set_config` (or a newer / reset status) between the
            // refresh and here: retry with (and refresh) the current state before
            // opening any epoch.
            let Some(drain) = self.new_epoch_if_current(&cfg, || cfg.status_keys_current(&keys))
            else {
                continue;
            };
            drain.await;
            // (b) A pre-epoch writer may have revoked a provider after (a) checked it
            // (e.g. an `Encrypt` key-id mismatch): its retained key id must not be
            // certified as current. Retry with a fresh refresh and a new epoch.
            if self.witnesses_hold(&cfg, &keys) {
                return Ok((cfg, keys));
            }
        }
        Err(superseded())
    }

    async fn rotate_one(
        &self,
        cfg: &Arc<EncryptionConfig>,
        witnesses: &[StatusWitness],
        chain: &TransformerChain,
        mut entry: KvEntry,
        report: &mut RotationReport,
    ) -> Result<(), EncStoreError> {
        let mut retries = 0u32;
        loop {
            // Register the rewrite with the writer fence *before* encrypting, under the
            // configuration this rotation fenced: a later rotation then drains it, and
            // a rewrite can never start under a configuration it was not fenced for.
            let (now, token) = self.begin_write();
            if !Arc::ptr_eq(&now, cfg) {
                return Err(superseded());
            }
            let fresh = {
                // Stale against the *witnessed* key ids, never a revoked provider's
                // retained `current_key_id`.
                let (plain, stale) =
                    chain.decrypt_witnessed(&entry.key, &entry.value, witnesses)?;
                if !stale {
                    report.already_current += 1;
                    return Ok(());
                }
                chain.encrypt_slice(&entry.key, &plain)?
            };
            // (c) The rewrite must land under the witnessed keys: any revocation or
            // key switch since the fence (including during this `Encrypt`) is a 409.
            if !cfg.status_keys_current(witnesses) {
                return Err(superseded());
            }
            self.admit_write_ciphertext(cfg, &entry.key, &fresh).await?;
            let req = TxnRequest::update(entry.key.clone(), entry.mod_rev, fresh)
                .with_return_flags(TxnReturnFlags {
                    return_prev: false,
                    return_current: false,
                });
            match self.fenced_txn(token, req).await? {
                TxnOutcome::Committed { .. } => {
                    report.rotated += 1;
                    return Ok(());
                }
                TxnOutcome::Conflict { current, .. } => {
                    let current = match current {
                        Some(c) => Some(c),
                        None => self.inner().get(&entry.key, None).await?.0,
                    };
                    let Some(current) = current else {
                        report.vanished += 1;
                        return Ok(());
                    };
                    retries += 1;
                    if retries > MAX_ROTATION_RETRIES_PER_KEY {
                        return Err(EncStoreError::Store(StoreError::Conflict {
                            current: Some(current.mod_rev),
                        }));
                    }
                    report.conflicts_retried += 1;
                    entry = current;
                }
            }
        }
    }
}

/// Free-function form of [`EncryptedKvStore::rotate_prefix`].
///
/// Fails with [`KmsErrorKind::InvalidConfig`] when `prefix` covers an encrypted
/// resource no TTL guard covers (see [`EncryptedKvStore::rotate_prefix`]).
pub async fn rotate_prefix<S: KvStore>(
    store: &EncryptedKvStore<S>,
    prefix: &[u8],
    batch_size: usize,
) -> Result<RotationReport, EncStoreError> {
    store.rotate_prefix(prefix, batch_size).await
}
