//! Concurrent OCI image pull orchestrator with cancel-resilient bounded-channel
//! [`Singleflight`] deduplication at the image-reference, blob-digest, and
//! unpacked-layer levels.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::auth::{AuthStore, PullAuthOutcome};
use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::manifest::{
    MAX_MANIFEST_LAYERS, ManifestDocument, Platform, layer_compression_from_media_type,
    parse_image_config,
};
use crate::reference::ImageReference;
use crate::registry::RegistryClient;
use crate::store::{
    ImageStore, LayerMeta, MANIFEST_RECORD_VERSION, PullPin, PulledImage, StoredManifestRecord,
    VerifiedLayerDescriptor, check_blob_len,
};
use crate::unpack::{UnpackOptions, UnpackPrivilegeMode, unpack_layer_file_staged};

/// Default maximum number of image layers fetched and unpacked concurrently per pull.
pub const DEFAULT_MAX_CONCURRENT_LAYERS: usize = 4;
/// Upper bound on per-pull layer concurrency to keep socket and blocking-pool usage bounded.
const MAX_CONCURRENT_LAYERS_CAP: usize = 16;

type BlobFlight =
    Singleflight<(Digest, Option<u64>, u64, Option<Digest>), (PathBuf, PullAuthOutcome)>;
type LayerFlight = Singleflight<LayerFlightKey, (PathBuf, u64)>;
type LayerResult = (PathBuf, u64, Option<PullAuthOutcome>);

#[derive(Clone, Copy, Eq, PartialEq, Hash)]
struct LayerFlightKey {
    desc: VerifiedLayerDescriptor,
    unpack_cap: u64,
    max_deferred_dirs: usize,
    require_privileged: bool,
}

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
        if let Some(existing) = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key)
        {
            return (None, existing.rx.clone());
        }
        // Prepare a candidate without holding the map lock, then recheck
        // for a leader elected in the meantime.
        let (tx, rx) = watch::channel(None);
        let slot = Arc::new(InFlightSlot { rx: rx.clone() });
        let owned_key = key.clone();
        let mut guard = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.get(key) {
            return (None, existing.rx.clone());
        }
        guard.insert(owned_key, slot);
        (Some(tx), rx)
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
/// bounded-parallel layer fetch/unpack, and three-level [`Singleflight`]
/// deduplication (image pull, blob download, and layer unpack).
pub struct ImagePuller {
    client: RegistryClient,
    store: ImageStore,
    unpack_options: UnpackOptions,
    max_concurrent_layers: usize,
    /// Node-wide semaphore shared across all concurrent image pulls (including
    /// [`Self::with_pod_auth`] clones) so simultaneous pod starts cannot stack
    /// `4N` concurrent `libzstd` decoders (up to 100–128 MiB window each).
    layer_sem: Arc<Semaphore>,
    pull_flight: Singleflight<String, (PulledImage, PullAuthOutcome)>,
    /// Keyed by `(digest, expected_size, max_bytes, credential fingerprint)`:
    /// isolates credential-specific registry failures. A pull declaring a
    /// different `size` (or limit) never shares — nor inherits the error
    /// of — another descriptor's download (followers still re-validate).
    blob_flight: Arc<BlobFlight>,
    /// Shared only for identical descriptors, effective limits and privilege
    /// requirements. A strict follower must never inherit a degraded unpack.
    layer_flight: Arc<LayerFlight>,
}

/// Cheaply cloneable worker context shared across concurrent layer tasks.
#[derive(Clone)]
struct LayerWorkerCtx {
    client: RegistryClient,
    store: ImageStore,
    unpack_options: UnpackOptions,
    blob_flight: Arc<BlobFlight>,
    layer_flight: Arc<LayerFlight>,
}

impl core::fmt::Debug for ImagePuller {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ImagePuller")
            .field("store", &self.store)
            .field("unpack_options", &self.unpack_options)
            .field("max_concurrent_layers", &self.max_concurrent_layers)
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
            max_concurrent_layers: DEFAULT_MAX_CONCURRENT_LAYERS,
            layer_sem: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_LAYERS)),
            pull_flight: Singleflight::new(),
            blob_flight: Arc::new(Singleflight::new()),
            layer_flight: Arc::new(Singleflight::new()),
        }
    }

    /// Creates a pod-scoped puller without reopening the store or rebuilding TLS.
    /// Whole-image outcomes are private to this puller. Shared blob followers
    /// still prove access independently in `settle_provenance`.
    #[must_use]
    pub fn with_pod_auth(&self, auth: AuthStore) -> Self {
        self.scoped(self.client.with_pod_auth(auth))
    }

    /// Like [`Self::with_pod_auth`] but replaces the node-wide credentials.
    #[must_use]
    pub fn with_node_auth(&self, auth: AuthStore) -> Self {
        self.scoped(self.client.with_node_auth(auth))
    }

    fn scoped(&self, client: RegistryClient) -> Self {
        Self {
            client,
            store: self.store.clone(),
            unpack_options: self.unpack_options.clone(),
            max_concurrent_layers: self.max_concurrent_layers,
            layer_sem: Arc::clone(&self.layer_sem),
            pull_flight: Singleflight::new(),
            blob_flight: Arc::clone(&self.blob_flight),
            layer_flight: Arc::clone(&self.layer_flight),
        }
    }

    /// Configures [`UnpackOptions`] (e.g. strict privileged whiteout/xattr enforcement).
    #[must_use]
    pub fn with_unpack_options(mut self, options: UnpackOptions) -> Self {
        self.unpack_options = options;
        self
    }

    /// Configures maximum concurrent layer downloads/unpacks shared across
    /// this puller and its [`Self::with_pod_auth`] clones (clamped to
    /// `1..=16`; default [`DEFAULT_MAX_CONCURRENT_LAYERS`]).
    #[must_use]
    pub fn with_max_concurrent_layers(mut self, concurrency: usize) -> Self {
        let clamped = concurrency.clamp(1, MAX_CONCURRENT_LAYERS_CAP);
        self.max_concurrent_layers = clamped;
        self.layer_sem = Arc::new(Semaphore::new(clamped));
        self
    }

    fn worker_ctx(&self) -> LayerWorkerCtx {
        LayerWorkerCtx {
            client: self.client.clone(),
            store: self.store.clone(),
            unpack_options: self.unpack_options.clone(),
            blob_flight: Arc::clone(&self.blob_flight),
            layer_flight: Arc::clone(&self.layer_flight),
        }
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

    /// Like [`Self::pull`], but also returns the [`PullAuthOutcome`] the
    /// registry actually required across **every** request of the pull —
    /// the manifest(s), the config blob and every layer blob — aggregated
    /// with [`PullAuthOutcome::strongest`] (pod Secret > node credential >
    /// anonymous), or [`PullAuthOutcome::Anonymous`] when no credential was
    /// ever sent. Callers recording credential provenance must use this
    /// outcome rather than recomputing it from the configured Secrets.
    ///
    /// A blob satisfied from the local content store (warm cache, or
    /// downloaded by a concurrent pull) carries no evidence about this
    /// client's access to it: **every** such blob is re-verified with
    /// [`RegistryClient::verify_blob_access`] (no download) using this
    /// client's credential scope — whether the manifest was fetched
    /// anonymously or with a credential — and the observed outcome is
    /// aggregated into the pull's. A blob the registry refuses this client
    /// fails the pull, so a layer warmed by a pod Secret never lets a node
    /// credential that can only read the manifest record the image.
    pub async fn pull_with_auth_outcome(
        &self,
        image_ref: &str,
    ) -> Result<(PulledImage, PullAuthOutcome)> {
        let platform = Platform::host_linux();
        self.pull_for_platform_with_auth_outcome(image_ref, &platform)
            .await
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
        self.pull_for_platform_with_auth_outcome(image_ref, platform)
            .await
            .map(|(pulled, _)| pulled)
    }

    /// [`Self::pull_for_platform`] plus the observed [`PullAuthOutcome`]
    /// (see [`Self::pull_with_auth_outcome`]).
    pub async fn pull_for_platform_with_auth_outcome(
        &self,
        image_ref: &str,
        platform: &Platform,
    ) -> Result<(PulledImage, PullAuthOutcome)> {
        let reference = ImageReference::parse(image_ref)?;
        let flight_key = platform_record_key(&reference, platform);
        self.pull_flight
            .do_work(flight_key, || {
                Box::pin(self.pull_inner(reference, platform.clone()))
            })
            .await
    }

    async fn resolve_target_manifest(
        &self,
        reference: &ImageReference,
        platform: &Platform,
    ) -> Result<(crate::manifest::ImageManifest, Digest, PullAuthOutcome)> {
        const MAX_INDEX_DEPTH: usize = 4;
        let top = self.client.fetch_manifest(reference, None).await?;
        let mut auth = top.auth;
        let mut current = (top.document, top.digest);
        let (manifest, manifest_digest) = {
            let mut resolved = None;
            for _depth in 0..=MAX_INDEX_DEPTH {
                match current.0 {
                    ManifestDocument::Manifest(m) => {
                        resolved = Some((m, current.1));
                        break;
                    }
                    ManifestDocument::Index(idx) => {
                        let selected = idx.select_platform(platform)?;
                        let child = self
                            .client
                            .fetch_manifest(reference, Some(selected.digest))
                            .await?;
                        auth = auth.strongest(child.auth);
                        current = (child.document, child.digest);
                    }
                }
            }
            resolved.ok_or_else(|| {
                Error::invalid_manifest("nested OCI Image Index exceeded max depth")
            })?
        };

        if manifest.layers.len() > MAX_MANIFEST_LAYERS {
            return Err(Error::size_limit_exceeded(
                "OCI manifest layer count",
                MAX_MANIFEST_LAYERS as u64,
                manifest.layers.len() as u64,
            ));
        }
        Ok((manifest, manifest_digest, auth))
    }

    async fn pull_inner(
        &self,
        reference: ImageReference,
        platform: Platform,
    ) -> Result<(PulledImage, PullAuthOutcome)> {
        // 1. Fetch top-level manifest or multi-arch image index.
        let (manifest, manifest_digest, auth) =
            Box::pin(self.resolve_target_manifest(&reference, &platform)).await?;

        // Pin every digest this pull will create or reuse (config, layer blobs,
        // layer diff_ids) under the store GC lock BEFORE touching cached layers
        // and keep the pin alive until AFTER `write_manifest_record` commits.
        let store_pin = self.store.clone();
        let pull_pin = tokio::task::spawn_blocking(move || store_pin.begin_pull_pin())
            .await
            .map_err(|err| Error::http("begin pull pin join", err.to_string()))??;

        // 2. Fetch and verify image configuration blob.
        let config_digest = manifest.config.digest;
        let pull_pin = pin_digests_blocking(pull_pin, vec![manifest_digest, config_digest]).await?;
        let max_config = self.client.config().max_config_bytes;
        let mut prov = Provenance {
            auth,
            unverified: Vec::new(),
        };
        let (_config_path, config_auth) = self
            .worker_ctx()
            .ensure_blob(
                &reference,
                config_digest,
                Some(manifest.config.size),
                max_config,
            )
            .await?;
        prov.note(config_digest, config_auth);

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

        let pull_pin =
            pin_layer_digests(pull_pin, &manifest.layers, &config.rootfs.diff_ids).await?;

        // 3. Download and unpack each layer with bounded parallelism (deduplicated
        //    by blob digest & diff_id) while preserving exact base-first manifest
        //    ordering and enforcing total unpacked bytes across the entire image.
        let max_layer = self.client.config().max_layer_bytes;
        let max_total_unpacked = self.unpack_options.max_total_unpacked_bytes;
        let mut verified_layers = Vec::with_capacity(manifest.layers.len());
        for (layer_desc, &diff_id) in manifest.layers.iter().zip(config.rootfs.diff_ids.iter()) {
            let desc = VerifiedLayerDescriptor {
                blob_digest: layer_desc.digest,
                diff_id,
                compression: layer_compression_from_media_type(&layer_desc.media_type)?,
                compressed_size: layer_desc.size,
            };
            if desc.compressed_size > max_layer {
                return Err(Error::size_limit_exceeded(
                    format!("blob {}", desc.blob_digest),
                    max_layer,
                    desc.compressed_size,
                ));
            }
            verified_layers.push(desc);
        }

        let (layer_dirs, layer_auths) = Box::pin(self.fetch_and_unpack_layers(
            &reference,
            &verified_layers,
            max_layer,
            max_total_unpacked,
        ))
        .await?;
        for (desc, layer_auth) in verified_layers.iter().zip(layer_auths) {
            prov.note(desc.blob_digest, layer_auth);
        }

        let auth = self.settle_provenance(&reference, prov).await?;

        // 4. Atomically persist platform-keyed manifest metadata record so concurrent
        //    multi-arch pulls (`linux/amd64` vs `linux/arm64`) never clobber each other.
        let record_key = platform_record_key(&reference, &platform);
        let record = StoredManifestRecord {
            record_version: MANIFEST_RECORD_VERSION,
            reference: reference.canonical(),
            platform: Some(platform),
            manifest_digest,
            config_digest,
            diff_ids: config.rootfs.diff_ids.clone(),
            verified_layers,
        };
        let store_rec = self.store.clone();
        // The pull pin MOVES into the blocking writer and is released there
        // only after the manifest record is durably published: cancelling this
        // async caller can never drop the pin while the writer still runs.
        spawn_blocking_pinned(pull_pin, move || {
            #[cfg(test)]
            pin_tests::manifest_writer_hook(&record_key);
            store_rec.write_manifest_record(&record_key, &record)
        })
        .await
        .map_err(|err| Error::http("write manifest record join", err.to_string()))??;

        Ok((
            PulledImage {
                reference,
                manifest_digest,
                config_digest,
                config,
                layer_dirs,
            },
            auth,
        ))
    }

    /// Resolves all layers in `verified_layers` into base-first ordered
    /// `(layer_dirs, layer_auths)`:
    /// 1. Checks cached layers in a single batched blocking pass so their
    ///    unpacked byte budgets are accounted before any uncached layer unpacks.
    /// 2. Downloads and unpacks uncached layers with bounded concurrency
    ///    (`self.max_concurrent_layers`), preserving exact manifest ordering
    ///    and enforcing both per-layer and total-image unpacked caps.
    async fn fetch_and_unpack_layers(
        &self,
        reference: &ImageReference,
        verified_layers: &[VerifiedLayerDescriptor],
        max_layer: u64,
        max_total_unpacked: u64,
    ) -> Result<(Vec<PathBuf>, Vec<Option<PullAuthOutcome>>)> {
        let count = verified_layers.len();
        if count == 0 {
            return Ok((Vec::new(), Vec::new()));
        }

        let require_privileged =
            self.unpack_options.privilege_mode == UnpackPrivilegeMode::StrictPrivileged;
        let max_per_layer = self.unpack_options.max_unpacked_bytes;

        // Batched local cache probe: one `spawn_blocking` call instead of N.
        let store_probe = self.store.clone();
        let probe_descs = verified_layers.to_vec();
        let cached_hits = tokio::task::spawn_blocking(move || {
            probe_descs
                .into_iter()
                .map(|desc| {
                    store_probe
                        .cached_layer_for_blob(&desc, require_privileged)
                        .map(|(dir, meta)| (dir, meta.uncompressed_bytes))
                })
                .collect::<Vec<_>>()
        })
        .await
        .map_err(|err| Error::http("check layer cache join", err.to_string()))?;

        let mut results: Vec<Option<LayerResult>> = vec![None; count];
        let mut uncached: Vec<(usize, VerifiedLayerDescriptor)> = Vec::new();
        let mut total_unpacked_bytes: u64 = 0;

        for ((idx, &desc), hit) in verified_layers.iter().enumerate().zip(cached_hits) {
            if let Some((dir, bytes)) = hit {
                check_unpacked_len(desc.diff_id, bytes, max_per_layer)?;
                total_unpacked_bytes = total_unpacked_bytes.saturating_add(bytes);
                if total_unpacked_bytes > max_total_unpacked {
                    return Err(Error::size_limit_exceeded(
                        "total unpacked OCI image bytes",
                        max_total_unpacked,
                        total_unpacked_bytes,
                    ));
                }
                if let Some(slot) = results.get_mut(idx) {
                    *slot = Some((dir, bytes, None));
                }
            } else {
                uncached.push((idx, desc));
            }
        }

        let ctx = self.worker_ctx();
        if uncached.len() == 1 || self.max_concurrent_layers == 1 {
            for (idx, desc) in uncached {
                let remaining = max_total_unpacked.saturating_sub(total_unpacked_bytes);
                let (dir, bytes, layer_auth) = ctx
                    .fetch_and_unpack_one(reference, desc, max_layer, remaining)
                    .await?;
                total_unpacked_bytes = total_unpacked_bytes.saturating_add(bytes);
                if total_unpacked_bytes > max_total_unpacked {
                    return Err(Error::size_limit_exceeded(
                        "total unpacked OCI image bytes",
                        max_total_unpacked,
                        total_unpacked_bytes,
                    ));
                }
                if let Some(slot) = results.get_mut(idx) {
                    *slot = Some((dir, bytes, layer_auth));
                }
            }
        } else if uncached.len() > 1 {
            self.fetch_and_unpack_parallel(
                &ctx,
                reference,
                uncached,
                max_layer,
                max_total_unpacked,
                &mut total_unpacked_bytes,
                &mut results,
            )
            .await?;
        }

        let mut layer_dirs = Vec::with_capacity(count);
        let mut layer_auths = Vec::with_capacity(count);
        for slot in results {
            let (dir, _bytes, layer_auth) = slot.ok_or_else(|| {
                Error::store(None, "internal error: missing unpacked layer result")
            })?;
            layer_dirs.push(dir);
            layer_auths.push(layer_auth);
        }
        Ok((layer_dirs, layer_auths))
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_and_unpack_parallel(
        &self,
        ctx: &LayerWorkerCtx,
        reference: &ImageReference,
        uncached: Vec<(usize, VerifiedLayerDescriptor)>,
        max_layer: u64,
        max_total_unpacked: u64,
        total_unpacked_bytes: &mut u64,
        results: &mut [Option<LayerResult>],
    ) -> Result<()> {
        let sem = Arc::clone(&self.layer_sem);
        let accounted = Arc::new(AtomicU64::new(*total_unpacked_bytes));
        let mut set: JoinSet<Result<(usize, LayerResult)>> = JoinSet::new();

        for (idx, desc) in uncached {
            let sem = Arc::clone(&sem);
            let accounted = Arc::clone(&accounted);
            let ctx = ctx.clone();
            let reference = reference.clone();
            set.spawn(async move {
                let _permit = sem
                    .acquire_owned()
                    .await
                    .map_err(|err| Error::http("layer semaphore", err.to_string()))?;
                let (blob_path, blob_auth) = ctx
                    .ensure_blob(
                        &reference,
                        desc.blob_digest,
                        Some(desc.compressed_size),
                        max_layer,
                    )
                    .await?;
                let remaining =
                    max_total_unpacked.saturating_sub(accounted.load(Ordering::Acquire));
                let (dir, bytes) = ctx
                    .unpack_verified_layer(desc, blob_path, max_layer, remaining)
                    .await?;
                accounted.fetch_add(bytes, Ordering::AcqRel);
                Ok((idx, (dir, bytes, blob_auth)))
            });
        }

        while let Some(joined) = set.join_next().await {
            let res = match joined {
                Ok(r) => r,
                Err(err) => {
                    set.abort_all();
                    return Err(Error::http("layer task join", err.to_string()));
                }
            };
            match res {
                Ok((idx, (dir, bytes, layer_auth))) => {
                    *total_unpacked_bytes = total_unpacked_bytes.saturating_add(bytes);
                    if *total_unpacked_bytes > max_total_unpacked {
                        set.abort_all();
                        return Err(Error::size_limit_exceeded(
                            "total unpacked OCI image bytes",
                            max_total_unpacked,
                            *total_unpacked_bytes,
                        ));
                    }
                    if let Some(slot) = results.get_mut(idx) {
                        *slot = Some((dir, bytes, layer_auth));
                    }
                }
                Err(err) => {
                    set.abort_all();
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    /// Final [`PullAuthOutcome`] of a pull. Every blob the pull did not
    /// fetch itself (local cache / concurrent leader) is checked on the wire
    /// with **this** client's credentials
    /// ([`RegistryClient::verify_blob_access`]) and its observed outcome is
    /// aggregated — unconditionally: a credentialed manifest is no evidence
    /// that the same credential may read every blob (a registry may grant a
    /// node credential the manifest yet deny it a layer that a pod Secret
    /// warmed). A refusal fails the pull.
    async fn settle_provenance(
        &self,
        reference: &ImageReference,
        prov: Provenance,
    ) -> Result<PullAuthOutcome> {
        let mut auth = prov.auth;
        if prov.unverified.len() <= 1 || self.max_concurrent_layers == 1 {
            for digest in prov.unverified {
                let observed = self.client.verify_blob_access(reference, digest).await?;
                auth = auth.strongest(observed);
            }
            return Ok(auth);
        }

        let count = prov.unverified.len();
        let sem = Arc::clone(&self.layer_sem);
        let mut set: JoinSet<Result<(usize, PullAuthOutcome)>> = JoinSet::new();
        for (idx, digest) in prov.unverified.into_iter().enumerate() {
            let sem = Arc::clone(&sem);
            let client = self.client.clone();
            let reference = reference.clone();
            set.spawn(async move {
                let _permit = sem
                    .acquire_owned()
                    .await
                    .map_err(|err| Error::http("verify semaphore", err.to_string()))?;
                let observed = client.verify_blob_access(&reference, digest).await?;
                Ok((idx, observed))
            });
        }

        let mut outcomes: Vec<Option<PullAuthOutcome>> = vec![None; count];
        while let Some(joined) = set.join_next().await {
            let res = match joined {
                Ok(r) => r,
                Err(err) => {
                    set.abort_all();
                    return Err(Error::http("verify blob access join", err.to_string()));
                }
            };
            match res {
                Ok((idx, observed)) => {
                    if let Some(slot) = outcomes.get_mut(idx) {
                        *slot = Some(observed);
                    }
                }
                Err(err) => {
                    set.abort_all();
                    return Err(err);
                }
            }
        }
        // Fold in deterministic manifest order to match sequential `strongest` tie-breaking.
        for observed in outcomes.into_iter().flatten() {
            auth = auth.strongest(observed);
        }
        Ok(auth)
    }
}

impl LayerWorkerCtx {
    /// The blob's path, plus the observed [`PullAuthOutcome`] when **this**
    /// call fetched it from the registry (`None`: served from the local
    /// store, or downloaded by a concurrent singleflight leader).
    ///
    /// Every caller validates its **own** `expected_size` and `max_bytes`
    /// against the blob's true verified length, whichever path produced it:
    /// * a cached blob is validated via [`ImageStore::verify_cached_blob_fast`]
    ///   (full SHA-256 re-hash when no matching verified stamp exists or any
    ///   stat `(dev, ino, mode, len, mtime, ctime)` change is observed; fast
    ///   stat hit when an already-verified blob is unchanged; any corrupt entry
    ///   is re-downloaded);
    /// * the flight is keyed by `(digest, expected_size, max_bytes)` and a
    ///   follower still re-checks the leader's blob against its own
    ///   descriptor size and limit, so a concurrent pull declaring a
    ///   different `size` never inherits the leader's verification.
    async fn ensure_blob(
        &self,
        reference: &ImageReference,
        digest: Digest,
        expected_size: Option<u64>,
        max_bytes: u64,
    ) -> Result<(PathBuf, Option<PullAuthOutcome>)> {
        if let Some(exp) = expected_size {
            if exp > max_bytes {
                return Err(Error::size_limit_exceeded(
                    format!("blob {digest}"),
                    max_bytes,
                    exp,
                ));
            }
        }
        let store_check = self.store.clone();
        let already = tokio::task::spawn_blocking(move || {
            store_check.verify_cached_blob_fast(digest, expected_size, max_bytes)
        })
        .await
        .map_err(|err| Error::http("check blob cache join", err.to_string()))??;
        if let Some((path, _len)) = already {
            return Ok((path, None));
        }

        let fingerprint = self
            .client
            .config()
            .select_credentials(reference.registry(), reference.repository())
            .map(|(credential, _)| credential.cache_fingerprint());
        let led = AtomicBool::new(false);
        let (path, auth) = self
            .blob_flight
            .do_work((digest, expected_size, max_bytes, fingerprint), || {
                led.store(true, Ordering::Relaxed);
                async {
                    self.client
                        .fetch_blob_to_store_with_auth(
                            reference,
                            digest,
                            expected_size,
                            max_bytes,
                            &self.store,
                        )
                        .await
                }
            })
            .await?;
        let led = led.load(Ordering::Relaxed);
        if !led {
            // Follower: the leader validated ITS descriptor, not ours.
            let p = path.clone();
            let actual =
                tokio::task::spawn_blocking(move || std::fs::metadata(&p).map(|m| m.len()))
                    .await
                    .map_err(|err| Error::http("stat shared blob join", err.to_string()))?
                    .map_err(|err| Error::io(format!("stat blob {}", path.display()), err))?;
            check_blob_len(digest, actual, expected_size, max_bytes)?;
        }
        Ok((path, led.then_some(auth)))
    }

    async fn fetch_and_unpack_one(
        &self,
        reference: &ImageReference,
        desc: VerifiedLayerDescriptor,
        max_bytes: u64,
        remaining_image_budget: u64,
    ) -> Result<LayerResult> {
        let (blob_path, blob_auth) = self
            .ensure_blob(
                reference,
                desc.blob_digest,
                Some(desc.compressed_size),
                max_bytes,
            )
            .await?;
        let (dir, bytes) = self
            .unpack_verified_layer(desc, blob_path, max_bytes, remaining_image_budget)
            .await?;
        Ok((dir, bytes, blob_auth))
    }

    fn layer_flight_key(
        &self,
        desc: VerifiedLayerDescriptor,
        remaining_image_budget: u64,
    ) -> LayerFlightKey {
        let opts = &self.unpack_options;
        LayerFlightKey {
            desc,
            unpack_cap: opts.max_unpacked_bytes.min(remaining_image_budget),
            max_deferred_dirs: opts.max_deferred_dirs,
            require_privileged: opts.privilege_mode == UnpackPrivilegeMode::StrictPrivileged,
        }
    }

    async fn unpack_verified_layer(
        &self,
        desc: VerifiedLayerDescriptor,
        blob_path: PathBuf,
        max_bytes: u64,
        remaining_image_budget: u64,
    ) -> Result<(PathBuf, u64)> {
        let key = self.layer_flight_key(desc, remaining_image_budget);
        let require_privileged = key.require_privileged;
        let VerifiedLayerDescriptor {
            blob_digest,
            diff_id,
            compression,
            compressed_size,
        } = desc;

        self.layer_flight
            .do_work(key, || async {
                let store_unpack = self.store.clone();
                let mut opts = self.unpack_options.clone();
                opts.max_unpacked_bytes = key.unpack_cap;
                let blob_path_owned = blob_path.clone();
                tokio::task::spawn_blocking(move || {
                    if let Some((dir, meta)) =
                        store_unpack.cached_layer_for_blob(&desc, require_privileged)
                    {
                        check_unpacked_len(
                            diff_id,
                            meta.uncompressed_bytes,
                            opts.max_unpacked_bytes,
                        )?;
                        return Ok((dir, meta.uncompressed_bytes));
                    }
                    // Even when `diff_id` is already unpacked (warmed from a
                    // different blob), `blob_digest` must be decompressed and
                    // verified to hash to `diff_id` before it may be linked.
                    // The staging guard carries `store.durability()`: in
                    // `SyncFs` mode it pins the `syncfs` fd BEFORE the unpack
                    // writes anything, the unpack skips per-file `sync_data`,
                    // and `commit_layer_with_meta` `syncfs`es that fd. The
                    // policy comes from the guard, never from `opts`.
                    let tmp_dir = store_unpack.create_temp_dir("layer")?;
                    let stats = unpack_layer_file_staged(
                        &blob_path_owned,
                        compression,
                        Some(diff_id),
                        &tmp_dir,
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
                    // `ensure_blob` verified the blob's digest and exact
                    // `compressed_size`; `unpack_layer_file_staged` decoded it with
                    // `compression` and verified sha256(uncompressed) == diff_id.
                    // Re-check the true length right before persisting so a
                    // descriptor whose `size` differs can never be recorded.
                    let actual = std::fs::metadata(&blob_path_owned)
                        .map_err(|err| {
                            Error::io(format!("stat blob {}", blob_path_owned.display()), err)
                        })?
                        .len();
                    check_blob_len(blob_digest, actual, Some(compressed_size), max_bytes)?;
                    store_unpack.write_blob_diff_link(&desc)?;
                    Ok((dir, committed_meta.uncompressed_bytes))
                })
                .await
                .map_err(|err| Error::http("unpack layer join", err.to_string()))?
            })
            .await
    }
}

/// `Err` ([`Error::size_limit_exceeded`]) when a cached layer's recorded
/// unpacked size exceeds the caller's unpack cap: a layer warmed by a
/// puller with a larger cap is never handed to one with a smaller cap.
fn check_unpacked_len(diff_id: Digest, bytes: u64, cap: u64) -> Result<()> {
    if bytes > cap {
        return Err(Error::size_limit_exceeded(
            format!("unpacked layer {diff_id}"),
            cap,
            bytes,
        ));
    }
    Ok(())
}

/// Credential evidence gathered over one pull.
struct Provenance {
    /// Strongest outcome observed on the wire so far.
    auth: PullAuthOutcome,
    /// Blobs not fetched from the registry by this pull (local cache /
    /// concurrent leader): no wire evidence yet.
    unverified: Vec<Digest>,
}

impl Provenance {
    fn note(&mut self, digest: Digest, observed: Option<PullAuthOutcome>) {
        match observed {
            Some(a) => self.auth = self.auth.strongest(a),
            None => self.unverified.push(digest),
        }
    }
}

/// Runs blocking publication `f` on the blocking pool with ownership of `pin`
/// moved INTO the blocking closure: the pin drops only after `f` returned
/// (e.g. the manifest record is durably on disk), so dropping / cancelling the
/// awaiting async caller can never release the pin while `f` may still
/// publish.
fn spawn_blocking_pinned<T, F>(pin: PullPin, f: F) -> tokio::task::JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let out = f();
        drop(pin);
        out
    })
}

async fn pin_digests_blocking(mut pin: PullPin, digests: Vec<Digest>) -> Result<PullPin> {
    tokio::task::spawn_blocking(move || {
        pin.pin_digests(&digests)?;
        Ok(pin)
    })
    .await
    .map_err(|err| Error::http("pin pull digests join", err.to_string()))?
}

async fn pin_layer_digests(
    pin: PullPin,
    layers: &[crate::manifest::Descriptor],
    diff_ids: &[Digest],
) -> Result<PullPin> {
    let mut digests = Vec::with_capacity(layers.len() * 2);
    for (layer_desc, &diff_id) in layers.iter().zip(diff_ids.iter()) {
        digests.push(layer_desc.digest);
        digests.push(diff_id);
    }
    pin_digests_blocking(pin, digests).await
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

#[test]
fn pod_layer_flights_isolate_strict_unpack_from_auto() {
    let root = std::env::temp_dir().join(format!(
        "rk-oci-layer-flight-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let base = ImagePuller::new(
        RegistryClient::new(crate::registry::RegistryConfig::default()).expect("client"),
        ImageStore::open(&root).expect("store"),
    );
    let auto = base.with_pod_auth(AuthStore::new()).worker_ctx();
    let strict = base
        .with_pod_auth(AuthStore::new())
        .with_unpack_options(UnpackOptions {
            privilege_mode: UnpackPrivilegeMode::StrictPrivileged,
            ..UnpackOptions::default()
        })
        .worker_ctx();
    assert!(Arc::ptr_eq(&auto.layer_flight, &strict.layer_flight));
    let desc = VerifiedLayerDescriptor {
        blob_digest: Digest::sha256(b"blob"),
        diff_id: Digest::sha256(b"layer"),
        compression: crate::manifest::LayerCompression::Gzip,
        compressed_size: 4,
    };
    // Hold the Auto slot open without relying on filesystem capabilities or timing.
    let key = auto.layer_flight_key(desc, 1024);
    let (leader, _) = auto.layer_flight.enter_slot(&key);
    assert!(leader.is_some());
    assert!(auto.layer_flight.enter_slot(&key).0.is_none());
    let strict_key = strict.layer_flight_key(desc, 1024);
    assert!(strict.layer_flight.enter_slot(&strict_key).0.is_some());
    std::fs::remove_dir_all(root).expect("remove store");
}

#[cfg(test)]
mod pin_tests {
    use super::*;

    /// Pauses the PRODUCTION manifest writer of the pull whose record key
    /// contains `key_part` (see [`manifest_writer_hook`]).
    struct WriterHook {
        key_part: String,
        started: std::sync::mpsc::SyncSender<()>,
        go: std::sync::mpsc::Receiver<()>,
    }

    static WRITER_HOOK: Mutex<Option<WriterHook>> = Mutex::new(None);

    /// Test seam called inside `pull_inner`'s blocking manifest-writer
    /// closure, right before `write_manifest_record`: the matching pull's
    /// writer reports it started and blocks until the test releases it.
    pub(super) fn manifest_writer_hook(record_key: &str) {
        let hook = {
            let mut slot = WRITER_HOOK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if slot
                .as_ref()
                .is_some_and(|h| record_key.contains(h.key_part.as_str()))
            {
                slot.take()
            } else {
                None
            }
        };
        if let Some(h) = hook {
            h.started.send(()).ok();
            h.go.recv().ok();
        }
    }

    /// R4 blocker 6 regression, end to end through [`ImagePuller`]: a real
    /// pull from a local registry reaches the PRODUCTION manifest writer in
    /// `pull_inner`; the caller is cancelled while that writer is still
    /// publishing, and a GC scan (under `gc.lock`, as image GC does) must
    /// still see the manifest + config digests pinned. Releasing the pin
    /// before / outside the writer (the pre-R3 shape) fails this test.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn image_puller_production_writer_holds_pin_across_cancellation() {
        use crate::manifest::{MEDIA_TYPE_OCI_CONFIG_V1, MEDIA_TYPE_OCI_MANIFEST_V1};
        use crate::registry::RegistryConfig;
        use bytes::Bytes;
        use http_body_util::Full;
        use hyper_util::rt::TokioIo;

        let repo = format!("pin/writer-{}", std::process::id());
        let config =
            br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#
                .to_vec();
        let config_digest = Digest::sha256(&config);
        let manifest = format!(
            r#"{{"schemaVersion":2,"mediaType":"{MEDIA_TYPE_OCI_MANIFEST_V1}","config":{{"mediaType":"{MEDIA_TYPE_OCI_CONFIG_V1}","digest":"{config_digest}","size":{}}},"layers":[]}}"#,
            config.len()
        )
        .into_bytes();
        let manifest_digest = Digest::sha256(&manifest);
        let routes: Arc<HashMap<String, (&'static str, Vec<u8>)>> = Arc::new(HashMap::from([
            (
                format!("/v2/{repo}/manifests/latest"),
                (MEDIA_TYPE_OCI_MANIFEST_V1, manifest),
            ),
            (
                format!("/v2/{repo}/blobs/{config_digest}"),
                ("application/octet-stream", config),
            ),
        ]));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let routes = Arc::clone(&routes);
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(
                        move |req: http::Request<hyper::body::Incoming>| {
                            let hit = routes.get(req.uri().path()).cloned();
                            async move {
                                match hit {
                                    Some((ct, body)) => http::Response::builder()
                                        .status(http::StatusCode::OK)
                                        .header(http::header::CONTENT_TYPE, ct)
                                        .body(Full::new(Bytes::from(body))),
                                    None => http::Response::builder()
                                        .status(http::StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::new())),
                                }
                            }
                        },
                    );
                    drop(
                        hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await,
                    );
                });
            }
        });

        let root = std::env::temp_dir().join(format!(
            "rk-oci-pin-e2e-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let store = ImageStore::open(&root).expect("open");
        let client =
            RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
                .expect("client");
        let puller = Arc::new(ImagePuller::new(client, store.clone()));
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (go_tx, go_rx) = std::sync::mpsc::sync_channel::<()>(1);
        *WRITER_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(WriterHook {
            key_part: repo.clone(),
            started: started_tx,
            go: go_rx,
        });
        let image_ref = format!("{addr}/{repo}:latest");
        let platform = Platform::linux_amd64();
        let caller = {
            let (puller, image_ref, platform) =
                (Arc::clone(&puller), image_ref.clone(), platform.clone());
            tokio::spawn(async move {
                puller
                    .pull_for_platform(&image_ref, &platform)
                    .await
                    .map(|_| ())
            })
        };
        let started = tokio::task::spawn_blocking(move || {
            started_rx.recv_timeout(std::time::Duration::from_secs(30))
        })
        .await
        .expect("join");
        if started.is_err() {
            // Release a writer that starts right after the timeout BEFORE
            // awaiting the caller, or both would wait on each other forever.
            drop(go_tx);
            let outcome = caller.await;
            panic!("the production manifest writer never ran: {outcome:?}");
        }

        // Cancel the async caller while the production writer is mid-publish.
        caller.abort();
        assert!(caller.await.is_err(), "caller was cancelled");
        let pinned = store
            .acquire_gc_lock()
            .expect("gc lock")
            .collect_pinned_hex()
            .expect("scan");
        assert!(
            pinned.contains(&manifest_digest.hex()) && pinned.contains(&config_digest.hex()),
            "the production writer must hold the pull pin while publishing: {pinned:?}"
        );

        go_tx.send(()).expect("finish publish");
        let reference = ImageReference::parse(&image_ref).expect("reference");
        let record = store.manifest_record_path(&platform_record_key(&reference, &platform));
        let mut released = false;
        for _ in 0..500 {
            let still = store
                .acquire_gc_lock()
                .expect("gc lock")
                .collect_pinned_hex()
                .expect("scan");
            if still.is_empty() && record.exists() {
                released = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            released,
            "the writer publishes the record, then releases the pin"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    /// R3 blocker 8B regression: the pull pin is owned by the blocking
    /// manifest writer, so dropping (cancelling) the async caller mid-write
    /// keeps the pin live until the writer finishes publishing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pull_pin_outlives_cancelled_caller_until_blocking_publish_finishes() {
        let root = std::env::temp_dir().join(format!(
            "rk-oci-pin-cancel-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let store = ImageStore::open(&root).expect("open");
        let digest = Digest::sha256(b"manifest-under-publication");
        let mut pin = store.begin_pull_pin().expect("pin");
        pin.pin_digests(&[digest]).expect("pin digests");
        let pinned = |store: &ImageStore| {
            store
                .acquire_gc_lock()
                .expect("gc lock")
                .collect_pinned_hex()
                .expect("scan")
                .contains(&digest.hex())
        };

        let (started_tx, started_rx) = std::sync::mpsc::sync_channel::<()>(4);
        let (go_tx, go_rx) = std::sync::mpsc::sync_channel::<()>(4);
        let caller = tokio::spawn(async move {
            spawn_blocking_pinned(pin, move || {
                started_tx.send(()).ok();
                // The "manifest writer" is still publishing.
                go_rx.recv().ok();
            })
            .await
        });
        tokio::task::spawn_blocking(move || started_rx.recv())
            .await
            .expect("join")
            .expect("writer started");
        // Cancel the async caller while the blocking writer is mid-publish.
        caller.abort();
        assert!(caller.await.is_err(), "caller was cancelled");
        assert!(
            pinned(&store),
            "pin must stay live while the blocking writer is still publishing"
        );

        go_tx.send(()).expect("finish publish");
        let mut released = false;
        for _ in 0..500 {
            if !pinned(&store) {
                released = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(released, "pin released once the blocking publish completed");
        std::fs::remove_dir_all(&root).ok();
    }
}
