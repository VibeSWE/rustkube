//! Concurrent OCI image pull orchestrator with cancel-resilient bounded-channel
//! [`Singleflight`] deduplication at the image-reference, blob-digest, and
//! unpacked-layer levels.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::sync::watch;

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::manifest::{
    MAX_MANIFEST_LAYERS, ManifestDocument, Platform, layer_compression_from_media_type,
    parse_image_config,
};
use crate::reference::ImageReference;
use crate::registry::RegistryClient;
use crate::store::{ImageStore, LayerMeta, PulledImage, StoredManifestRecord};
use crate::unpack::{UnpackOptions, UnpackPrivilegeMode, unpack_layer_file};

type SharedOutcome<V> = core::result::Result<V, Arc<String>>;
type SlotTx<V> = watch::Sender<Option<SharedOutcome<V>>>;
type SlotRx<V> = watch::Receiver<Option<SharedOutcome<V>>>;

struct InFlightSlot<V> {
    rx: SlotRx<V>,
}

enum LeaderOutcome<V> {
    Finished(Result<V>),
    Cancelled,
}

/// Bounded singleflight deduplicator (`tokio::sync::watch` capacity = 1).
///
/// When multiple concurrent tasks request the same key `K`, exactly ONE leader
/// executes the async work while all concurrent followers await the leader's
/// `watch::Receiver`. When the leader finishes (`Ok` or `Err`), all followers
/// receive the shared result and the key is removed from the active map.
///
/// If the leader is dropped or cancelled mid-flight, waiting followers wake up,
/// loop back, and cleanly elect a new leader among themselves instead of all
/// failing immediately.
pub struct Singleflight<K, V> {
    in_flight: Mutex<HashMap<K, Arc<InFlightSlot<V>>>>,
}

impl<K, V> Default for Singleflight<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> core::fmt::Debug for Singleflight<K, V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Singleflight").finish_non_exhaustive()
    }
}

impl<K, V> Singleflight<K, V> {
    /// Creates an empty [`Singleflight`] table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            in_flight: Mutex::new(HashMap::new()),
        }
    }
}

impl<K, V> Singleflight<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    /// Deduplicates concurrent calls for `key`. Exactly one leader runs `work`.
    ///
    /// If the current leader is cancelled/dropped before finishing, surviving
    /// followers loop and elect a new leader cleanly.
    pub async fn do_work<F, Fut>(&self, key: K, work: F) -> Result<V>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<V>>,
    {
        loop {
            let (tx, rx) = self.enter_slot(&key);
            if let Some(tx) = tx {
                let mut cleanup = LeaderCleanup {
                    map: &self.in_flight,
                    key: Some(key),
                    tx: Some(tx),
                };
                let result = work().await;
                cleanup.finish(&result);
                return result;
            }
            match await_leader(rx).await {
                LeaderOutcome::Finished(res) => return res,
                LeaderOutcome::Cancelled => {
                    // Leader dropped before publishing a result; re-enter to elect
                    // a new leader (or join the newly elected one).
                    continue;
                }
            }
        }
    }

    fn enter_slot(&self, key: &K) -> (Option<SlotTx<V>>, SlotRx<V>) {
        let mut guard = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.get(key) {
            (None, existing.rx.clone())
        } else {
            let (tx, rx) = watch::channel(None);
            let slot = Arc::new(InFlightSlot { rx: rx.clone() });
            guard.insert(key.clone(), slot);
            (Some(tx), rx)
        }
    }
}

async fn await_leader<V: Clone>(mut rx: SlotRx<V>) -> LeaderOutcome<V> {
    loop {
        if let Some(outcome) = rx.borrow().clone() {
            return LeaderOutcome::Finished(
                outcome.map_err(|msg| Error::singleflight((*msg).clone())),
            );
        }
        if rx.changed().await.is_err() {
            // Re-check latest value in case the leader published right before dropping `tx`.
            if let Some(outcome) = rx.borrow().clone() {
                return LeaderOutcome::Finished(
                    outcome.map_err(|msg| Error::singleflight((*msg).clone())),
                );
            }
            return LeaderOutcome::Cancelled;
        }
    }
}

struct LeaderCleanup<'a, K: Eq + Hash, V: Clone> {
    map: &'a Mutex<HashMap<K, Arc<InFlightSlot<V>>>>,
    key: Option<K>,
    tx: Option<SlotTx<V>>,
}

impl<K: Eq + Hash, V: Clone> LeaderCleanup<'_, K, V> {
    fn finish(&mut self, result: &Result<V>) {
        if let Some(k) = self.key.take() {
            let mut guard = self
                .map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(&k);
        }
        if let Some(tx) = self.tx.take() {
            let shared = match result {
                Ok(v) => Ok(v.clone()),
                Err(err) => Err(Arc::new(err.to_string())),
            };
            // Ignore error when all followers have already dropped their watch receivers.
            drop(tx.send(Some(shared)));
        }
    }
}

impl<K: Eq + Hash, V: Clone> Drop for LeaderCleanup<'_, K, V> {
    fn drop(&mut self) {
        if let Some(k) = self.key.take() {
            let mut guard = self
                .map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(&k);
        }
        // Explicitly drop `tx` AFTER releasing the map lock so waking followers
        // immediately observe the freed slot when electing a replacement leader.
        drop(self.tx.take());
    }
}

/// High-level OCI image puller combining [`RegistryClient`], [`ImageStore`],
/// layer unpacking, and three-level [`Singleflight`] deduplication (image pull,
/// blob download, and layer unpack).
pub struct ImagePuller {
    client: RegistryClient,
    store: ImageStore,
    unpack_options: UnpackOptions,
    pull_flight: Singleflight<String, PulledImage>,
    blob_flight: Singleflight<Digest, PathBuf>,
    layer_flight: Singleflight<Digest, (PathBuf, u64)>,
}

impl core::fmt::Debug for ImagePuller {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ImagePuller")
            .field("store", &self.store)
            .field("unpack_options", &self.unpack_options)
            .finish_non_exhaustive()
    }
}

impl ImagePuller {
    /// Creates a new [`ImagePuller`] backed by `client` and `store`.
    #[must_use]
    pub fn new(client: RegistryClient, store: ImageStore) -> Self {
        Self {
            client,
            store,
            unpack_options: UnpackOptions::default(),
            pull_flight: Singleflight::new(),
            blob_flight: Singleflight::new(),
            layer_flight: Singleflight::new(),
        }
    }

    /// Configures [`UnpackOptions`] (e.g. strict privileged whiteout/xattr enforcement).
    #[must_use]
    pub fn with_unpack_options(mut self, options: UnpackOptions) -> Self {
        self.unpack_options = options;
        self
    }

    /// Returns a reference to the underlying [`ImageStore`].
    #[must_use]
    pub fn store(&self) -> &ImageStore {
        &self.store
    }

    /// Returns a reference to the underlying [`RegistryClient`].
    #[must_use]
    pub fn client(&self) -> &RegistryClient {
        &self.client
    }

    /// Pulls and unpacks an OCI image reference for the host Linux platform.
    pub async fn pull(&self, image_ref: &str) -> Result<PulledImage> {
        let platform = Platform::host_linux();
        self.pull_for_platform(image_ref, &platform).await
    }

    /// Pulls and unpacks an OCI image reference for an explicit target `platform`.
    ///
    /// Concurrent pulls for the same `(canonical_ref, platform)` deduplicate
    /// via `pull_flight` so only 1 manifest request is issued; concurrent pulls
    /// of different images sharing base layers deduplicate via `blob_flight`
    /// and `layer_flight`.
    pub async fn pull_for_platform(
        &self,
        image_ref: &str,
        platform: &Platform,
    ) -> Result<PulledImage> {
        let reference = ImageReference::parse(image_ref)?;
        let flight_key = platform_record_key(&reference, platform);
        self.pull_flight
            .do_work(flight_key, || {
                Box::pin(self.pull_inner(reference, platform.clone()))
            })
            .await
    }

    async fn pull_inner(
        &self,
        reference: ImageReference,
        platform: Platform,
    ) -> Result<PulledImage> {
        // 1. Fetch top-level manifest or multi-arch image index.
        let top = self.client.fetch_manifest(&reference, None).await?;
        let (manifest, manifest_digest) = match top.document {
            ManifestDocument::Manifest(m) => (m, top.digest),
            ManifestDocument::Index(idx) => {
                let selected = idx.select_platform(&platform)?;
                let child_digest = selected.digest;
                let child = self
                    .client
                    .fetch_manifest(&reference, Some(child_digest))
                    .await?;
                match child.document {
                    ManifestDocument::Manifest(m) => (m, child.digest),
                    ManifestDocument::Index(_) => {
                        return Err(Error::invalid_manifest(
                            "nested OCI Image Index is not supported",
                        ));
                    }
                }
            }
        };

        if manifest.layers.len() > MAX_MANIFEST_LAYERS {
            return Err(Error::size_limit_exceeded(
                "OCI manifest layer count",
                MAX_MANIFEST_LAYERS as u64,
                manifest.layers.len() as u64,
            ));
        }

        // 2. Fetch and verify image configuration blob.
        let config_digest = manifest.config.digest;
        let max_config = self.client.config().max_config_bytes;
        let _config_path = self
            .ensure_blob(
                &reference,
                config_digest,
                Some(manifest.config.size),
                max_config,
            )
            .await?;

        let store_cfg = self.store.clone();
        let config_bytes = tokio::task::spawn_blocking(move || {
            store_cfg.read_blob_bounded(config_digest, max_config)
        })
        .await
        .map_err(|err| Error::http("read config blob join", err.to_string()))??;
        let config = parse_image_config(&config_bytes)?;

        // Verify the resolved image configuration's `os` and `architecture`
        // match the requested target `platform` (catches single-manifest
        // platform mismatches as well as mislabeled index entries).
        if !config.matches_platform(&platform) {
            return Err(Error::platform_not_found(
                platform.os.clone(),
                platform.architecture.clone(),
                platform.variant.clone(),
            ));
        }

        if config.rootfs.diff_ids.len() != manifest.layers.len() {
            return Err(Error::invalid_manifest(format!(
                "manifest layer count ({}) does not match config rootfs.diff_ids count ({})",
                manifest.layers.len(),
                config.rootfs.diff_ids.len()
            )));
        }

        // 3. Download and unpack each layer (deduplicated by blob digest & diff_id)
        //    while enforcing total unpacked bytes across the entire image.
        let max_layer = self.client.config().max_layer_bytes;
        let max_total_unpacked = self.unpack_options.max_total_unpacked_bytes;
        let mut total_unpacked_bytes: u64 = 0;
        let mut layer_dirs = Vec::with_capacity(manifest.layers.len());

        for (layer_desc, &diff_id) in manifest.layers.iter().zip(config.rootfs.diff_ids.iter()) {
            let compression = layer_compression_from_media_type(&layer_desc.media_type)?;
            let remaining_budget = max_total_unpacked.saturating_sub(total_unpacked_bytes);
            let (layer_dir, layer_unpacked_bytes) = self
                .ensure_unpacked_layer(
                    &reference,
                    layer_desc.digest,
                    Some(layer_desc.size),
                    max_layer,
                    diff_id,
                    compression,
                    remaining_budget,
                )
                .await?;
            total_unpacked_bytes = total_unpacked_bytes.saturating_add(layer_unpacked_bytes);
            if total_unpacked_bytes > max_total_unpacked {
                return Err(Error::size_limit_exceeded(
                    "total unpacked OCI image bytes",
                    max_total_unpacked,
                    total_unpacked_bytes,
                ));
            }
            layer_dirs.push(layer_dir);
        }

        // 4. Atomically persist platform-keyed manifest metadata record so concurrent
        //    multi-arch pulls (`linux/amd64` vs `linux/arm64`) never clobber each other.
        let record_key = platform_record_key(&reference, &platform);
        let record = StoredManifestRecord {
            reference: reference.canonical(),
            platform: Some(platform),
            manifest_digest,
            config_digest,
            diff_ids: config.rootfs.diff_ids.clone(),
        };
        let store_rec = self.store.clone();
        tokio::task::spawn_blocking(move || store_rec.write_manifest_record(&record_key, &record))
            .await
            .map_err(|err| Error::http("write manifest record join", err.to_string()))??;

        Ok(PulledImage {
            reference,
            manifest_digest,
            config_digest,
            config,
            layer_dirs,
        })
    }

    async fn ensure_blob(
        &self,
        reference: &ImageReference,
        digest: Digest,
        expected_size: Option<u64>,
        max_bytes: u64,
    ) -> Result<PathBuf> {
        let store_check = self.store.clone();
        let already = tokio::task::spawn_blocking(move || {
            if store_check.has_blob(digest) {
                Some(store_check.blob_path(digest))
            } else {
                None
            }
        })
        .await
        .map_err(|err| Error::http("check blob cache join", err.to_string()))?;
        if let Some(path) = already {
            return Ok(path);
        }

        self.blob_flight
            .do_work(digest, || async {
                self.client
                    .fetch_blob_to_store(reference, digest, expected_size, max_bytes, &self.store)
                    .await
            })
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn ensure_unpacked_layer(
        &self,
        reference: &ImageReference,
        blob_digest: Digest,
        expected_size: Option<u64>,
        max_bytes: u64,
        diff_id: Digest,
        compression: crate::manifest::LayerCompression,
        remaining_image_budget: u64,
    ) -> Result<(PathBuf, u64)> {
        let require_privileged =
            self.unpack_options.privilege_mode == UnpackPrivilegeMode::StrictPrivileged;

        let store_check = self.store.clone();
        let already = tokio::task::spawn_blocking(move || {
            store_check
                .cached_layer_for_mode(diff_id, require_privileged)
                .map(|(dir, meta)| (dir, meta.uncompressed_bytes))
        })
        .await
        .map_err(|err| Error::http("check layer cache join", err.to_string()))?;
        if let Some(cached) = already {
            return Ok(cached);
        }

        let blob_path = self
            .ensure_blob(reference, blob_digest, expected_size, max_bytes)
            .await?;

        self.layer_flight
            .do_work(diff_id, || async {
                let store_unpack = self.store.clone();
                let mut opts = self.unpack_options.clone();
                opts.max_unpacked_bytes = opts.max_unpacked_bytes.min(remaining_image_budget);
                let blob_path_owned = blob_path.clone();
                tokio::task::spawn_blocking(move || {
                    if let Some((dir, meta)) =
                        store_unpack.cached_layer_for_mode(diff_id, require_privileged)
                    {
                        return Ok((dir, meta.uncompressed_bytes));
                    }
                    let tmp_dir = store_unpack.create_temp_dir("layer")?;
                    let stats = unpack_layer_file(
                        &blob_path_owned,
                        compression,
                        Some(diff_id),
                        tmp_dir.path(),
                        &opts,
                    )?;
                    let meta = LayerMeta {
                        privileged: stats.privileged,
                        has_fallback_whiteouts: stats.has_fallback_whiteouts,
                        uncompressed_bytes: stats.uncompressed_bytes,
                    };
                    let (dir, committed_meta) = store_unpack.commit_layer_with_meta(
                        tmp_dir,
                        diff_id,
                        &meta,
                        require_privileged,
                    )?;
                    Ok((dir, committed_meta.uncompressed_bytes))
                })
                .await
                .map_err(|err| Error::http("unpack layer join", err.to_string()))?
            })
            .await
    }
}

/// Builds the canonical `(reference, platform)` cache key used by both
/// singleflight pull deduplication and `manifests/<hash>.json` persistence.
#[must_use]
pub fn platform_record_key(reference: &ImageReference, platform: &Platform) -> String {
    format!(
        "{}|{}|{}|{}",
        reference.canonical(),
        platform.os,
        platform.architecture,
        platform.variant.as_deref().unwrap_or("")
    )
}
