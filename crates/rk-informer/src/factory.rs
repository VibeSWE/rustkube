//! [`SharedInformerFactory`] hub managing multiple typed [`SharedIndexInformer`]
//! instances over a single shared [`RkClient`].
//!
//! Requesting the same `(TypeId, scope, label_selector, field_selector,
//! caller_identity, requested_impersonation)` twice returns the **exact same**
//! [`SharedIndexInformer<T>`], guaranteeing at most one API watch per
//! resource/filter/identity while isolating distinct callers and impersonated
//! identities so one caller can never read another identity's cached objects.

use core::any::{Any, TypeId};
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rk_client_api::{Identity, NamespaceScope, ResourceObject, RkClient};
use tokio::task::JoinSet;

use crate::clock::{ShutdownController, ShutdownSignal};
use crate::error::InformerError;
use crate::informer::{
    InformerConfig, InformerTransform, SharedIndexInformer, TombstoneFn, default_tombstone,
};

/// Order-independent canonical representation of an [`Identity`] for registry
/// isolation keys.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct CanonicalIdentity {
    username: String,
    uid: String,
    groups: Vec<String>,
    extra: BTreeMap<String, Vec<String>>,
}

impl CanonicalIdentity {
    fn from_identity(id: &Identity) -> Self {
        let mut groups = id.groups.clone();
        groups.sort_unstable();
        groups.dedup();
        let mut extra = BTreeMap::new();
        for (k, vals) in &id.extra {
            let mut canonical_vals = vals.clone();
            canonical_vals.sort_unstable();
            canonical_vals.dedup();
            extra.insert(k.clone(), canonical_vals);
        }
        Self {
            username: id.username.clone(),
            uid: id.uid.clone(),
            groups,
            extra,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct InformerRegistryKey {
    type_id: TypeId,
    scope: NamespaceScope,
    label_selector: String,
    field_selector: String,
    retain_store: bool,
    caller_identity: CanonicalIdentity,
    requested_impersonation: Option<CanonicalIdentity>,
}

static NEXT_FACTORY_ID: AtomicU64 = AtomicU64::new(1);

fn alloc_factory_id() -> u64 {
    loop {
        let id = NEXT_FACTORY_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

#[derive(Clone, Debug, Default)]
struct EntryStartState {
    /// `0` when not started; non-zero epoch owned by the active `FactoryHandle`.
    epoch: u64,
    /// Minimum `run_gen` that sync waiters observing this factory epoch must
    /// wait for so a predecessor's `Stopped` transition never causes a false
    /// `Cancelled` error.
    min_run_gen: u64,
    /// Fires when this active factory epoch (`min_run_gen > 0`) is retired so
    /// owners and joiners waiting for `min_run_gen` wake promptly if the epoch
    /// exits before acquiring a `RunGuard`.
    epoch_retired: Option<ShutdownController>,
}

type RunnerFuture = Pin<Box<dyn Future<Output = Result<(), InformerError>> + Send>>;
type StarterFn<C> = Arc<
    dyn Fn(C, ShutdownSignal, Arc<Mutex<EntryStartState>>, u64, u64) -> (RunnerFuture, u64)
        + Send
        + Sync,
>;
type SyncWaiterFn =
    Arc<dyn Fn(u64, ShutdownSignal, Option<ShutdownSignal>) -> RunnerFuture + Send + Sync>;
type HasSyncedFn = Arc<dyn Fn() -> bool + Send + Sync>;
type MarkAbortedFn = Arc<dyn Fn(u64, u64) + Send + Sync>;

struct SyncWaiterEntry {
    waiter: SyncWaiterFn,
    min_run_gen: u64,
    epoch_retired: Option<ShutdownSignal>,
}

struct RegisteredInformer<C> {
    any: Arc<dyn Any + Send + Sync>,
    starter: StarterFn<C>,
    sync_waiter: SyncWaiterFn,
    has_synced: HasSyncedFn,
    mark_aborted: MarkAbortedFn,
    start_state: Arc<Mutex<EntryStartState>>,
}

struct EntrySnapshot<C> {
    starter: StarterFn<C>,
    sync_waiter: SyncWaiterFn,
    mark_aborted: MarkAbortedFn,
    start_state: Arc<Mutex<EntryStartState>>,
}

impl<C> RegisteredInformer<C> {
    fn snapshot(&self) -> EntrySnapshot<C> {
        EntrySnapshot {
            starter: Arc::clone(&self.starter),
            sync_waiter: Arc::clone(&self.sync_waiter),
            mark_aborted: Arc::clone(&self.mark_aborted),
            start_state: Arc::clone(&self.start_state),
        }
    }
}

struct OwnedEntry {
    start_state: Arc<Mutex<EntryStartState>>,
    factory_id: u64,
    epoch: u64,
    mark_aborted: MarkAbortedFn,
}

impl Drop for OwnedEntry {
    fn drop(&mut self) {
        let retired = {
            let mut st = self
                .start_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if st.epoch == self.epoch {
                // Mark this `(factory_id, epoch)` as aborting BEFORE clearing
                // `st.epoch` so a concurrent `factory.start()` claiming the freed
                // entry can never observe the retiring owner as non-aborted active.
                // Never mutate `SyncPhase` directly — the informer's own `RunGuard`
                // handles that atomically under `run_state`, and only if it owned the run.
                (self.mark_aborted)(self.factory_id, self.epoch);
                st.epoch = 0;
                st.min_run_gen = 0;
                st.epoch_retired.take()
            } else {
                None
            }
        };
        if let Some(retired) = retired {
            retired.shutdown();
        }
    }
}

/// Hub sharing one `C: RkClient + Clone` across any number of typed
/// [`SharedIndexInformer`]s with unified start, sync-wait, and shutdown.
pub struct SharedInformerFactory<C> {
    factory_id: u64,
    client: C,
    default_config: InformerConfig,
    shutdown: ShutdownController,
    next_epoch: AtomicU64,
    registry: Mutex<BTreeMap<InformerRegistryKey, RegisteredInformer<C>>>,
}

impl<C> fmt::Debug for SharedInformerFactory<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedInformerFactory")
            .field("registered", &self.registered_count())
            .field("is_shutdown", &self.shutdown.is_shutdown())
            .finish_non_exhaustive()
    }
}

impl<C> SharedInformerFactory<C> {
    /// Number of distinct informers currently registered in this factory.
    #[must_use]
    pub fn registered_count(&self) -> usize {
        let guard = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        guard.len()
    }

    /// `true` if every registered informer has completed initial cache sync.
    #[must_use]
    pub fn all_synced(&self) -> bool {
        let checks: Vec<HasSyncedFn> = {
            let guard = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
            guard.values().map(|e| Arc::clone(&e.has_synced)).collect()
        };
        checks.iter().all(|f| f())
    }

    /// Signals all informers started by this factory to shut down cleanly.
    pub fn shutdown(&self) {
        self.shutdown.shutdown();
    }
}

impl<C: RkClient + Clone + 'static> SharedInformerFactory<C> {
    /// Creates a factory with [`InformerConfig::default`].
    #[must_use]
    pub fn new(client: C) -> Self {
        Self {
            factory_id: alloc_factory_id(),
            client,
            default_config: InformerConfig::default(),
            shutdown: ShutdownController::new(),
            next_epoch: AtomicU64::new(1),
            registry: Mutex::new(BTreeMap::new()),
        }
    }

    /// Creates a factory with custom default [`InformerConfig`] applied to
    /// informers created via [`Self::informer`].
    #[must_use]
    pub fn with_default_config(client: C, default_config: InformerConfig) -> Self {
        Self {
            factory_id: alloc_factory_id(),
            client,
            default_config,
            shutdown: ShutdownController::new(),
            next_epoch: AtomicU64::new(1),
            registry: Mutex::new(BTreeMap::new()),
        }
    }

    /// Returns the shared [`SharedIndexInformer<T>`] for the factory's default
    /// scope and selectors, creating it on first request.
    pub fn informer<T: ResourceObject>(&self) -> Result<SharedIndexInformer<T>, InformerError> {
        self.informer_with(self.default_config.clone())
    }

    /// Returns the shared [`SharedIndexInformer<T>`] for `(T, config.scope,
    /// config.label_selector, config.field_selector, config.retain_store,
    /// caller_identity, requested_impersonation)`, creating it on first request.
    pub fn informer_with<T: ResourceObject>(
        &self,
        config: InformerConfig,
    ) -> Result<SharedIndexInformer<T>, InformerError> {
        self.informer_with_options(config, None, None)
    }

    /// Returns the shared [`SharedIndexInformer<T>`] for the factory's default
    /// config, attaching `transform` if this informer is created on first request.
    pub fn for_type_with_transform<T: ResourceObject>(
        &self,
        transform: InformerTransform<T>,
    ) -> Result<SharedIndexInformer<T>, InformerError> {
        self.informer_with_options(self.default_config.clone(), Some(transform), None)
    }

    /// Returns the shared [`SharedIndexInformer<T>`] for `config`, attaching
    /// `transform` if this informer is created on first request.
    pub fn informer_with_transform<T: ResourceObject>(
        &self,
        config: InformerConfig,
        transform: InformerTransform<T>,
    ) -> Result<SharedIndexInformer<T>, InformerError> {
        self.informer_with_options(config, Some(transform), None)
    }

    /// Returns a storeless shared reflector (`retain_store = false`) using the
    /// factory's default config and [`default_tombstone::<T>()`].
    pub fn storeless_informer<T: ResourceObject + Default>(
        &self,
    ) -> Result<SharedIndexInformer<T>, InformerError> {
        self.storeless_informer_with(self.default_config.clone(), None)
    }

    /// Returns a storeless shared reflector (`retain_store = false`) using
    /// `config`, optional ingest `transform`, and [`default_tombstone::<T>()`].
    pub fn storeless_informer_with<T: ResourceObject + Default>(
        &self,
        config: InformerConfig,
        transform: Option<InformerTransform<T>>,
    ) -> Result<SharedIndexInformer<T>, InformerError> {
        self.informer_with_options(
            config.with_retain_store(false),
            transform,
            Some(default_tombstone::<T>()),
        )
    }

    /// Returns the shared [`SharedIndexInformer<T>`] for `config`, attaching
    /// optional `transform` and storeless `tombstone` constructor if created on
    /// first request.
    pub fn informer_with_options<T: ResourceObject>(
        &self,
        config: InformerConfig,
        transform: Option<InformerTransform<T>>,
        tombstone: Option<TombstoneFn<T>>,
    ) -> Result<SharedIndexInformer<T>, InformerError> {
        config.validate(T::is_namespaced())?;
        if !config.retain_store && tombstone.is_none() {
            return Err(InformerError::invalid_config(
                "retain_store=false requires a tombstone constructor; use SharedInformerFactory::storeless_informer, storeless_informer_with, or informer_with_options",
            ));
        }
        let key = InformerRegistryKey {
            type_id: TypeId::of::<T>(),
            scope: config.scope.clone(),
            label_selector: config.label_selector.clone(),
            field_selector: config.field_selector.clone(),
            retain_store: config.retain_store,
            caller_identity: CanonicalIdentity::from_identity(
                config.request_context.caller_identity(),
            ),
            requested_impersonation: config
                .request_context
                .requested_impersonation()
                .map(CanonicalIdentity::from_identity),
        };
        let mut guard = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.get(&key) {
            if let Some(typed) = existing.any.downcast_ref::<SharedIndexInformer<T>>() {
                return Ok(typed.clone());
            }
        }
        let informer = SharedIndexInformer::<T>::with_options(config, transform, tombstone)?;
        let entry = build_registered_entry(informer.clone());
        guard.insert(key, entry);
        Ok(informer)
    }

    /// Spawns every not-yet-started registered informer onto a [`JoinSet`] and
    /// returns a [`FactoryHandle`] for sync waiting and graceful shutdown.
    ///
    /// Validates that a Tokio runtime is active before mutating any started
    /// state, returning `Err(InformerErrorKind::InvalidConfig)` otherwise.
    pub fn start(&self) -> Result<FactoryHandle, InformerError> {
        let rt = tokio::runtime::Handle::try_current().map_err(|err| {
            InformerError::invalid_config(format!(
                "SharedInformerFactory::start requires an active Tokio runtime: {err}"
            ))
        })?;

        let epoch = loop {
            let candidate = self.next_epoch.fetch_add(1, Ordering::Relaxed);
            if candidate != 0 {
                break candidate;
            }
        };

        let entries: Vec<EntrySnapshot<C>> = {
            let guard = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
            guard.values().map(RegisteredInformer::snapshot).collect()
        };

        let handle_shutdown = ShutdownController::new();
        let mut to_start = Vec::new();
        let mut sync_waiters = Vec::new();
        let mut owned = Vec::new();
        for entry in entries {
            let already_started = {
                let st = entry
                    .start_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if st.epoch != 0 {
                    Some((
                        st.min_run_gen,
                        st.epoch_retired.as_ref().map(ShutdownController::signal),
                    ))
                } else {
                    None
                }
            };
            if let Some((min_run_gen, epoch_retired)) = already_started {
                sync_waiters.push(SyncWaiterEntry {
                    waiter: entry.sync_waiter,
                    min_run_gen,
                    epoch_retired,
                });
                continue;
            }

            // Clone user-defined `C` outside both `self.registry` and
            // `entry.start_state` so a reentrant `C::clone()` (e.g. calling
            // `factory.registered_count()`) can never deadlock.
            let client = self.client.clone();
            let outcome = {
                let mut st = entry
                    .start_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if st.epoch == 0 {
                    let signal = handle_shutdown.signal_with_parent(&self.shutdown);
                    let (fut, min_run_gen) = (entry.starter)(
                        client,
                        signal,
                        Arc::clone(&entry.start_state),
                        self.factory_id,
                        epoch,
                    );
                    let epoch_retired = if min_run_gen > 0 {
                        let ctrl = ShutdownController::new();
                        let sig = ctrl.signal();
                        st.epoch_retired = Some(ctrl);
                        Some(sig)
                    } else {
                        st.epoch_retired = None;
                        None
                    };
                    st.epoch = epoch;
                    st.min_run_gen = min_run_gen;
                    Ok((fut, min_run_gen, epoch_retired))
                } else {
                    Err((
                        client,
                        st.min_run_gen,
                        st.epoch_retired.as_ref().map(ShutdownController::signal),
                    ))
                }
            };

            match outcome {
                Ok((fut, min_run_gen, epoch_retired)) => {
                    to_start.push(fut);
                    sync_waiters.push(SyncWaiterEntry {
                        waiter: entry.sync_waiter,
                        min_run_gen,
                        epoch_retired,
                    });
                    owned.push(OwnedEntry {
                        start_state: entry.start_state,
                        factory_id: self.factory_id,
                        epoch,
                        mark_aborted: entry.mark_aborted,
                    });
                }
                Err((unused_client, min_run_gen, epoch_retired)) => {
                    // Drop `unused_client` outside every lock.
                    drop(unused_client);
                    sync_waiters.push(SyncWaiterEntry {
                        waiter: entry.sync_waiter,
                        min_run_gen,
                        epoch_retired,
                    });
                }
            }
        }

        let mut tasks = JoinSet::new();
        for fut in to_start {
            tasks.spawn_on(fut, &rt);
        }

        let sync_cancel = handle_shutdown.signal_with_parent(&self.shutdown);
        Ok(FactoryHandle {
            handle_shutdown,
            sync_cancel,
            tasks,
            sync_waiters,
            owned,
        })
    }
}

fn build_registered_entry<C, T>(informer: SharedIndexInformer<T>) -> RegisteredInformer<C>
where
    C: RkClient + Clone + 'static,
    T: ResourceObject,
{
    let aborted_handle = informer.clone();
    let mark_aborted: MarkAbortedFn = Arc::new(move |factory_id, epoch| {
        aborted_handle.mark_factory_epoch_aborted(factory_id, epoch);
    });

    let run_handle = informer.clone();
    let run_mark_aborted = Arc::clone(&mark_aborted);
    let starter: StarterFn<C> = Arc::new(
        move |client: C,
              signal: ShutdownSignal,
              start_state: Arc<Mutex<EntryStartState>>,
              factory_id: u64,
              epoch: u64| {
            let inf = run_handle.clone();
            let prepared = inf.prepare_factory_run(factory_id, epoch);
            let min_run_gen = match &prepared {
                crate::informer::PreparedFactoryRun::Acquired { min_run_gen, .. }
                | crate::informer::PreparedFactoryRun::WaitForAborted { min_run_gen } => {
                    *min_run_gen
                }
                crate::informer::PreparedFactoryRun::AlreadyRunning => 0,
            };
            let entry_guard = OwnedEntry {
                start_state,
                factory_id,
                epoch,
                mark_aborted: Arc::clone(&run_mark_aborted),
            };
            let fut: RunnerFuture = Box::pin(async move {
                let _entry_guard = entry_guard;
                inf.run_prepared_factory(&client, signal, prepared, factory_id, epoch)
                    .await
            });
            (fut, min_run_gen)
        },
    );

    let wait_handle = informer.clone();
    let sync_waiter: SyncWaiterFn = Arc::new(
        move |min_run_gen: u64, cancel: ShutdownSignal, epoch_retired: Option<ShutdownSignal>| {
            let inf = wait_handle.clone();
            Box::pin(async move {
                inf.wait_for_sync_from_run(min_run_gen, cancel, epoch_retired)
                    .await
            })
        },
    );

    let synced_handle = informer.clone();
    let has_synced: HasSyncedFn = Arc::new(move || synced_handle.has_synced());

    RegisteredInformer {
        any: Arc::new(informer),
        starter,
        sync_waiter,
        has_synced,
        mark_aborted,
        start_state: Arc::new(Mutex::new(EntryStartState::default())),
    }
}

/// Running task handle returned by [`SharedInformerFactory::start`].
///
/// Dropping a [`FactoryHandle`] aborts all reflector tasks it owns, releases
/// their started state so a subsequent [`SharedInformerFactory::start`] can
/// restart them without racing `AlreadyRunning`, and lets each aborted task's
/// `RunGuard` atomically transition any still-pending informer to `Stopped`.
pub struct FactoryHandle {
    handle_shutdown: ShutdownController,
    sync_cancel: ShutdownSignal,
    tasks: JoinSet<Result<(), InformerError>>,
    sync_waiters: Vec<SyncWaiterEntry>,
    owned: Vec<OwnedEntry>,
}

impl Drop for FactoryHandle {
    fn drop(&mut self) {
        self.handle_shutdown.shutdown();
        self.tasks.abort_all();
        // Release `start_epoch` and mark active runs of this `(factory_id, epoch)`
        // as aborting so a subsequent `factory.start()` awaits their `RunGuard`
        // teardown cleanly without touching any direct runner.
        self.owned.clear();
    }
}

impl fmt::Debug for FactoryHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FactoryHandle")
            .field("running_tasks", &self.tasks.len())
            .field("is_shutdown", &self.handle_shutdown.is_shutdown())
            .finish_non_exhaustive()
    }
}

impl FactoryHandle {
    /// Number of active reflector tasks owned by this handle.
    #[must_use]
    pub fn running_count(&self) -> usize {
        self.tasks.len()
    }

    /// Waits until every informer registered in the factory has completed its
    /// initial cache sync (or returns the first cancellation error).
    pub async fn wait_for_cache_sync(&self) -> Result<(), InformerError> {
        for entry in &self.sync_waiters {
            (entry.waiter)(
                entry.min_run_gen,
                self.sync_cancel.clone(),
                entry.epoch_retired.clone(),
            )
            .await?;
        }
        Ok(())
    }

    /// Signals all reflector tasks owned by this handle to shut down cleanly.
    pub fn shutdown(&self) {
        self.handle_shutdown.shutdown();
    }

    /// Awaits completion of all reflector tasks after shutdown.
    pub async fn join_all(mut self) -> Vec<Result<(), InformerError>> {
        let mut results = Vec::with_capacity(self.tasks.len());
        while let Some(joined) = self.tasks.join_next().await {
            match joined {
                Ok(res) => results.push(res),
                Err(join_err) => {
                    results.push(Err(InformerError::cancelled(format!(
                        "reflector task terminated unexpectedly: {join_err}"
                    ))));
                }
            }
        }
        results
    }

    /// Triggers graceful shutdown and waits for all reflector tasks to exit.
    pub async fn shutdown_and_join(self) -> Vec<Result<(), InformerError>> {
        self.shutdown();
        self.join_all().await
    }
}
