//! [`EncryptedKvStore`]: a transparent, fail-closed encryption layer over any
//! [`KvStore`] (`MvccCacher`, `RaftStore`, `SimKvStore`, ...).

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::task::Wake;

use bytes::Bytes;
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, ListPageOpts, Revision,
    StoreError, TxnOutcome, TxnRequest, WatchCursor, WatchEvent, WriteOp,
};

use crate::config::EncryptionConfig;
use crate::error::{KmsError, KmsErrorKind, err};
use crate::transformer::check_not_reserved;

/// Error of the typed (`*_typed`) API: a storage error or a crypto error.
#[derive(Debug)]
pub enum EncStoreError {
    /// The wrapped store failed.
    Store(StoreError),
    /// Encryption or decryption failed.
    Crypto {
        /// The crypto failure.
        error: KmsError,
        /// `Some(rev)` when the write had already committed at `rev` and only decrypting
        /// a returned value (`prev_kv`) failed.
        committed: Option<Revision>,
    },
}

impl EncStoreError {
    /// The crypto failure class, if this is a crypto error.
    #[must_use]
    pub fn crypto_kind(&self) -> Option<KmsErrorKind> {
        match self {
            Self::Crypto { error, .. } => Some(error.kind()),
            Self::Store(_) => None,
        }
    }

    /// Maps onto the closed [`StoreError`] set of the [`KvStore`] trait: crypto failures
    /// before or without a commit become `503` [`StoreError::Transient`] with a static
    /// reason (nothing was mutated); a crypto failure after a commit becomes `504`
    /// [`StoreError::UncertainWrite`] so callers re-read instead of retrying blindly.
    #[must_use]
    pub fn into_store_error(self) -> StoreError {
        match self {
            Self::Store(e) => e,
            Self::Crypto {
                committed: Some(_), ..
            } => StoreError::UncertainWrite,
            Self::Crypto {
                error,
                committed: None,
            } => StoreError::Transient(error.kind().as_str()),
        }
    }
}

impl fmt::Display for EncStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(e) => fmt::Display::fmt(e, f),
            Self::Crypto {
                error,
                committed: None,
            } => fmt::Display::fmt(error, f),
            Self::Crypto {
                error,
                committed: Some(rev),
            } => write!(f, "{error} (write committed at {rev})"),
        }
    }
}

impl std::error::Error for EncStoreError {}

impl From<StoreError> for EncStoreError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<KmsError> for EncStoreError {
    fn from(error: KmsError) -> Self {
        Self::Crypto {
            error,
            committed: None,
        }
    }
}

fn committed_err(rev: Revision) -> impl FnOnce(KmsError) -> EncStoreError {
    move |error| EncStoreError::Crypto {
        error,
        committed: Some(rev),
    }
}

/// Encrypts a `Put` in place; returns the plaintext when a non-identity provider
/// transformed it.
///
/// * TTL-bearing writes under an encrypted (rotatable) resource prefix **or** under a
///   TTL-guarded prefix ([`EncryptionConfig::ttl_guard_prefixes`], default
///   `/registry/secrets/` even while it is not encrypted) are rejected: rotation
///   rewrites values through `KvEntry`, which carries no TTL, so it could only strip
///   the expiry silently — including when a previously unconfigured resource is
///   migrated to encryption.
/// * A `rv_offset` (in-place `resourceVersion` stamping) on a value that is about to
///   be encrypted is rejected instead of silently dropped: the offset would point into
///   ciphertext. With an identity write provider the plaintext offset stays valid.
/// * Plaintext starting with the reserved `k8s:enc:` prefix is never stored as-is.
fn encrypt_op(
    cfg: &EncryptionConfig,
    key: &[u8],
    op: &mut WriteOp,
) -> Result<Option<Bytes>, KmsError> {
    let WriteOp::Put {
        value,
        ttl_secs,
        rv_offset,
    } = op
    else {
        return Ok(None);
    };
    if ttl_secs.is_some() && cfg.ttl_forbidden(key) {
        return Err(err(
            KmsErrorKind::UnsupportedWrite,
            "store TTLs are not supported on encrypted or TTL-guarded resources",
        ));
    }
    let Some(chain) = cfg.chain_for(key) else {
        check_not_reserved(value)?;
        return Ok(None);
    };
    if chain.write_transformer().is_identity() {
        check_not_reserved(value)?;
        return Ok(None);
    }
    if rv_offset.is_some() {
        return Err(err(
            KmsErrorKind::UnsupportedWrite,
            "rv_offset cannot address an encrypted value",
        ));
    }
    let encrypted = chain.encrypt(key, value)?;
    Ok(Some(core::mem::replace(value, encrypted)))
}

fn decrypt_opt(cfg: &EncryptionConfig, entry: &mut Option<KvEntry>) -> Result<(), KmsError> {
    match entry {
        Some(e) => cfg.decrypt_in_place(e),
        None => Ok(()),
    }
}

/// [`decrypt_opt`] on a shared `prev`: copy-on-write, so a value the inner store
/// still shares (its history / tree) is never decrypted in place, and unencrypted
/// values never clone the `Arc`.
fn decrypt_shared_opt(
    cfg: &EncryptionConfig,
    entry: &mut Option<Arc<KvEntry>>,
) -> Result<(), KmsError> {
    match entry {
        Some(e) => {
            if let Some(plain) = cfg.decrypt_if_needed(&e.key, &e.value)? {
                Arc::make_mut(e).value = plain;
            }
            Ok(())
        }
        None => Ok(()),
    }
}

/// Restores the written plaintext into `current` (or decrypts what the store returned).
fn restore_current(
    cfg: &EncryptionConfig,
    current: &mut Option<KvEntry>,
    plain: Option<Bytes>,
) -> Result<(), KmsError> {
    match (current.as_mut(), plain) {
        (Some(c), Some(p)) => {
            c.value = p;
            Ok(())
        }
        _ => decrypt_opt(cfg, current),
    }
}

/// Live configuration plus the in-flight writer fence.
///
/// Every write registers itself under the configuration *epoch* (`epoch`) it read its
/// config in, from before encryption until the inner store call has **resolved**.
/// Rotation bumps the epoch and waits for every older-epoch writer to finish, so a
/// write that encrypted under an old config or KMS key can never commit behind the
/// rotation cursor.
///
/// A writer whose caller is cancelled (future dropped) after the inner store call was
/// submitted does not release its registration: the still-live inner future is
/// *parked* in `orphans` together with its epoch and driven to completion (a dropped
/// `RaftStore` proposal can still commit) by rotation drains **and** opportunistically
/// by `park` itself and by every later `txn` / `batch_txn`, so cancelled writes never
/// accumulate even when no rotation runs.
///
/// **Wakeups.** Every parked future is only ever polled with its **own**
/// [`OrphanWaker`] (never with one drain's waker), and every waiting drain registers
/// its waker in [`DrainWaiters`] *before* it inspects the orphans or the writer
/// counts. A backend completion sets that entry's own `woken` flag and wakes **every**
/// registered drain; a park and a writer release wake every drain too. A reaper clears
/// an entry's flag right before polling it and, after putting the still-pending
/// entries back, re-wakes every drain if any of *its* entries was woken meanwhile.
/// Because the flag is per entry, a concurrent reaper holding other entries can never
/// consume another entry's wakeup (Astra R4 P1-1), and neither the park-vs-register
/// race nor one cancelled drain can strand a rotation.
/// One configuration epoch and its atomic in-flight writer counter.
///
/// Writers acquire `active.read()` and increment `inflight` while holding the read
/// guard; `set_config` and `new_epoch_if_current` swap `active` under `active.write()`,
/// guaranteeing that no writer can increment a retired slot's counter after it is
/// retired. Steady-state writes therefore take zero mutexes.
struct ActiveEpoch {
    config: Arc<EncryptionConfig>,
    epoch: u64,
    inflight: AtomicUsize,
}

pub(crate) struct ConfigCell {
    active: RwLock<Arc<ActiveEpoch>>,
    /// Retired epochs that still had in-flight writers when superseded, plus the
    /// serialization lock for epoch bumps (`set_config` / `new_epoch_if_current`).
    retired: Mutex<Vec<Arc<ActiveEpoch>>>,
    orphans: Mutex<Vec<Orphan>>,
    /// Live parked orphans; `0` lets `reap_orphans` skip the `orphans` mutex.
    orphan_count: AtomicUsize,
    /// Wakers of every waiting drain.
    drains: Arc<DrainWaiters>,
}

/// The inner store call of a cancelled writer, still holding its epoch registration.
struct Orphan {
    fut: Pin<Box<dyn Future<Output = ()> + Send>>,
    slot: Arc<ActiveEpoch>,
    /// This entry's own wake record (shared with `waker`).
    signal: Arc<OrphanWaker>,
    /// The waker this entry's future is always polled with.
    waker: Waker,
}

impl Orphan {
    fn new(
        fut: Pin<Box<dyn Future<Output = ()> + Send>>,
        slot: Arc<ActiveEpoch>,
        drains: &Arc<DrainWaiters>,
    ) -> Self {
        let signal = Arc::new(OrphanWaker {
            woken: AtomicBool::new(false),
            drains: Arc::clone(drains),
        });
        let waker = Waker::from(Arc::clone(&signal));
        Self {
            fut,
            slot,
            signal,
            waker,
        }
    }
}

/// The waker of exactly one parked backend future: waking it records the wakeup in
/// this entry's own `woken` flag and wakes every registered drain task (fan-out), so a
/// backend's single stored waker can never belong to just one (possibly cancelled)
/// rotation, and a reaper only ever consumes the wakeups of the entries it polls.
pub(crate) struct OrphanWaker {
    /// Set whenever the backend fired this waker; cleared by the reaper right before
    /// it polls the entry, checked after it put the still-pending entry back.
    woken: AtomicBool,
    drains: Arc<DrainWaiters>,
}

impl Wake for OrphanWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.woken.store(true, Ordering::SeqCst);
        self.drains.wake_all();
    }
}

/// Registry of the wakers of every waiting [`DrainWriters`], keyed by a per-drain id:
/// a drain unregisters itself when it resolves **and** when it is dropped, so neither
/// completed nor cancelled drains retain task wakers (Astra R4 P2-5).
#[derive(Default)]
pub(crate) struct DrainWaiters {
    waiters: Mutex<Vec<(u64, Waker)>>,
    /// Registered waiter count; `0` lets `wake_all` skip the `waiters` mutex.
    count: AtomicUsize,
    next_id: AtomicU64,
}

impl DrainWaiters {
    fn waiters(&self) -> MutexGuard<'_, Vec<(u64, Waker)>> {
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    #[inline]
    fn has_waiters(&self) -> bool {
        self.count.load(Ordering::SeqCst) != 0
    }

    /// Registers (or refreshes) drain `id`'s waker until the next wake.
    fn register(&self, id: u64, w: &Waker) {
        let mut ws = self.waiters();
        match ws.iter_mut().find(|(i, _)| *i == id) {
            Some((_, slot)) => {
                if !slot.will_wake(w) {
                    slot.clone_from(w);
                }
            }
            None => ws.push((id, w.clone())),
        }
        self.count.store(ws.len(), Ordering::SeqCst);
    }

    /// Removes drain `id`'s waker (no-op when it is not registered).
    fn unregister(&self, id: u64) {
        let mut ws = self.waiters();
        ws.retain(|(i, _)| *i != id);
        self.count.store(ws.len(), Ordering::SeqCst);
    }

    /// Wakes (and unregisters) every registered drain; they re-register on re-poll.
    fn wake_all(&self) {
        if self.count.load(Ordering::SeqCst) == 0 {
            return;
        }
        let ws = {
            let mut g = self.waiters();
            if g.is_empty() {
                return;
            }
            self.count.store(0, Ordering::SeqCst);
            core::mem::take(&mut *g)
        };
        for (_, w) in ws {
            w.wake();
        }
    }

    /// Registered drain wakers (diagnostics / tests).
    fn len(&self) -> usize {
        self.waiters().len()
    }
}

impl ConfigCell {
    fn new(config: EncryptionConfig) -> Self {
        Self {
            active: RwLock::new(Arc::new(ActiveEpoch {
                config: Arc::new(config),
                epoch: 0,
                inflight: AtomicUsize::new(0),
            })),
            retired: Mutex::new(Vec::new()),
            orphans: Mutex::new(Vec::new()),
            orphan_count: AtomicUsize::new(0),
            drains: Arc::new(DrainWaiters::default()),
        }
    }

    fn load(&self) -> Arc<EncryptionConfig> {
        Arc::clone(
            &self
                .active
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .config,
        )
    }

    fn retired(&self) -> MutexGuard<'_, Vec<Arc<ActiveEpoch>>> {
        self.retired.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn orphans(&self) -> MutexGuard<'_, Vec<Orphan>> {
        self.orphans.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Registers one writer in the current epoch with zero mutex acquisitions.
    fn acquire_epoch(&self) -> Arc<ActiveEpoch> {
        let g = self.active.read().unwrap_or_else(PoisonError::into_inner);
        g.inflight.fetch_add(1, Ordering::SeqCst);
        Arc::clone(&g)
    }

    /// Releases one writer of `slot` and wakes every drain waiting on the fence when
    /// `slot`'s in-flight count drops to zero.
    fn release(&self, slot: &ActiveEpoch) {
        let prev = slot.inflight.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 {
            self.drains.wake_all();
        }
    }

    /// Parks a cancelled writer's still-live inner store call, wakes every registered
    /// drain, and polls it once right away (a backend call that already completed is
    /// reaped immediately).
    fn park(&self, fut: Pin<Box<dyn Future<Output = ()> + Send>>, slot: Arc<ActiveEpoch>) {
        {
            let mut o = self.orphans();
            o.push(Orphan::new(fut, slot, &self.drains));
            self.orphan_count.fetch_add(1, Ordering::SeqCst);
        }
        self.drains.wake_all();
        self.reap_orphans();
    }

    /// Non-blocking: polls every parked inner store call once (each with its own
    /// [`OrphanWaker`]) and releases the finished ones. The futures are polled (and
    /// dropped) with no lock held; ones still pending are put back.
    ///
    /// Reapers may overlap (a park, a write and several drains): each one takes a
    /// disjoint batch. An entry's `woken` flag is cleared right before it is polled, so
    /// a backend wakeup that fires while this reaper holds the entry out of the list
    /// stays recorded on *that entry* — no other reaper can consume it — and is
    /// re-delivered to every drain once the entry is back in the list.
    fn reap_orphans(&self) {
        if self.orphan_count.load(Ordering::SeqCst) == 0 {
            return;
        }
        let mut taken = {
            let mut o = self.orphans();
            if o.is_empty() {
                return;
            }
            core::mem::take(&mut *o)
        };
        let mut done: Vec<Arc<ActiveEpoch>> = Vec::new();
        taken.retain_mut(|o| {
            o.signal.woken.store(false, Ordering::SeqCst);
            let mut cx = Context::from_waker(&o.waker);
            match o.fut.as_mut().poll(&mut cx) {
                Poll::Ready(()) => {
                    done.push(Arc::clone(&o.slot));
                    false
                }
                Poll::Pending => true,
            }
        });
        if !taken.is_empty() {
            let n = taken.len();
            let rewake = {
                let mut o = self.orphans();
                o.append(&mut taken);
                // Checked only once the entries are back (under the list lock): a wake
                // that fired while they were out of the list re-wakes every drain now
                // that a re-poll can find them; a later wake finds them in the list.
                o.iter()
                    .rev()
                    .take(n)
                    .any(|e| e.signal.woken.load(Ordering::SeqCst))
            };
            if rewake {
                self.drains.wake_all();
            }
        }
        drop(taken);
        if !done.is_empty() {
            self.orphan_count.fetch_sub(done.len(), Ordering::SeqCst);
            for slot in done {
                self.release(&slot);
            }
        }
    }
}

/// An in-flight write registered with the fence; dropping it (after the inner store
/// call resolved, or on any error before it was submitted) releases the writer and
/// wakes rotations waiting to drain.
pub(crate) struct WriteToken {
    cell: Arc<ConfigCell>,
    slot: Arc<ActiveEpoch>,
    armed: bool,
}

impl WriteToken {
    /// Hands a still-live inner store call over to the fence: the registration is
    /// only released once `fut` resolves (driven by drains, `park` and later writes).
    fn orphan(mut self, fut: Pin<Box<dyn Future<Output = ()> + Send>>) {
        self.armed = false;
        self.cell.park(fut, Arc::clone(&self.slot));
    }
}

impl Drop for WriteToken {
    fn drop(&mut self) {
        if self.armed {
            self.cell.release(&self.slot);
        }
    }
}

/// Cancellation-safe inner store call carrying its [`WriteToken`].
///
/// The token is released only when the inner call resolves. If the caller drops this
/// future after the inner call was first polled (submitted) but before it resolved,
/// the inner future and the token move to the fence's orphan list instead, so the
/// writer stays registered until the backend has actually committed or failed.
pub(crate) struct Fenced<T: Send + 'static> {
    fut: Option<Pin<Box<dyn Future<Output = T> + Send>>>,
    token: Option<WriteToken>,
    submitted: bool,
}

const _: () = assert!(core::mem::size_of::<Fenced<Result<TxnOutcome, StoreError>>>() <= 64);

impl<T: Send + 'static> Fenced<T> {
    fn new(token: WriteToken, fut: impl Future<Output = T> + Send + 'static) -> Self {
        Self {
            fut: Some(Box::pin(fut)),
            token: Some(token),
            submitted: false,
        }
    }
}

impl<T: Send + 'static> Future for Fenced<T> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let this = &mut *self;
        let Some(fut) = this.fut.as_mut() else {
            // Polled after completion: contract violation, never resolves again.
            return Poll::Pending;
        };
        this.submitted = true;
        match fut.as_mut().poll(cx) {
            Poll::Ready(v) => {
                this.fut = None;
                this.token = None; // the backend call resolved: release the writer
                Poll::Ready(v)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: Send + 'static> Drop for Fenced<T> {
    fn drop(&mut self) {
        if !self.submitted {
            return; // never submitted: the token simply releases the writer
        }
        if let (Some(fut), Some(token)) = (self.fut.take(), self.token.take()) {
            token.orphan(Box::pin(async move {
                drop(fut.await);
            }));
        }
    }
}

/// Resolves once no writer registered under an epoch older than `target` remains,
/// driving orphaned (caller-cancelled) inner store calls to completion meanwhile.
///
/// Its waker is registered under a unique id and removed again when it resolves and
/// when it is dropped (cancelled), so the registry never retains stale task wakers.
pub(crate) struct DrainWriters {
    cell: Arc<ConfigCell>,
    target: u64,
    id: u64,
}

impl DrainWriters {
    fn new(cell: Arc<ConfigCell>, target: u64) -> Self {
        let id = cell.drains.next_id();
        Self { cell, target, id }
    }
}

impl Future for DrainWriters {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Register *before* inspecting the orphans and the writer counts: a writer that
        // parks or releases after any of the checks below wakes this task.
        self.cell.drains.register(self.id, cx.waker());
        self.cell.reap_orphans();
        let drained = {
            let mut retired = self.cell.retired();
            retired.retain(|s| s.inflight.load(Ordering::SeqCst) > 0);
            !retired.iter().any(|s| s.epoch < self.target)
        };
        if drained {
            self.cell.drains.unregister(self.id);
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

impl Drop for DrainWriters {
    fn drop(&mut self) {
        self.cell.drains.unregister(self.id);
    }
}

/// Transparent encryption at rest over any [`KvStore`].
///
/// Keys under a configured resource prefix (default `/registry/secrets/`) are
/// encrypted on `txn`/`batch_txn` and decrypted on `get`, `list_page`, `txn` results
/// (`prev`/`current`/conflict values) and every watch event (`entry` and `prev`). Other
/// keys pass through untouched (but the reserved `k8s:enc:` prefix is never written or
/// read as plaintext). Every crypto failure is an error; a stored ciphertext is never
/// returned as plaintext.
///
/// Through the [`KvStore`] trait crypto errors surface as
/// [`EncStoreError::into_store_error`]; the `*_typed` methods keep the [`KmsError`].
pub struct EncryptedKvStore<S> {
    inner: Arc<S>,
    cell: Arc<ConfigCell>,
}

impl<S: fmt::Debug> fmt::Debug for EncryptedKvStore<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedKvStore")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S: KvStore> EncryptedKvStore<S> {
    /// Wraps `inner`. Callers should gate startup on [`EncryptionConfig::self_test`].
    pub fn new(inner: S, config: EncryptionConfig) -> Self {
        Self {
            inner: Arc::new(inner),
            cell: Arc::new(ConfigCell::new(config)),
        }
    }

    /// The raw (ciphertext) store.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Unwraps the raw store.
    ///
    /// Fails (returning `self`) while the inner call of a caller-cancelled write is
    /// still pending: run [`EncryptedKvStore::rotate_prefix`] (which drains it) or any
    /// later write (which reaps completed ones) first.
    pub fn into_inner(self) -> Result<S, Self> {
        self.cell.reap_orphans();
        let Self { inner, cell } = self;
        Arc::try_unwrap(inner).map_err(|inner| Self { inner, cell })
    }

    /// The active configuration snapshot.
    pub fn config(&self) -> Arc<EncryptionConfig> {
        self.cell.load()
    }

    /// Hot-swaps the configuration. Self-test the new configuration first.
    ///
    /// Every read, write and **existing watch cursor** uses the new configuration from
    /// the next operation / event on. Writes already in flight finish under the
    /// configuration they started with; [`EncryptedKvStore::rotate_prefix`] waits for
    /// them before scanning.
    pub fn set_config(&self, config: EncryptionConfig) {
        let mut retired = self.cell.retired();
        let old = {
            let mut active = self
                .cell
                .active
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let next_epoch = active.epoch + 1;
            let next = Arc::new(ActiveEpoch {
                config: Arc::new(config),
                epoch: next_epoch,
                inflight: AtomicUsize::new(0),
            });
            core::mem::replace(&mut *active, next)
        };
        if old.inflight.load(Ordering::SeqCst) > 0 {
            retired.push(old);
        }
        retired.retain(|s| s.inflight.load(Ordering::SeqCst) > 0);
    }

    /// Registers a writer under the current epoch and returns its config snapshot
    /// (read atomically with the epoch: `set_config` swaps both under `active.write()`).
    ///
    /// Also reaps (non-blocking) every parked cancelled write whose backend call has
    /// completed, so they never accumulate while no rotation runs.
    pub(crate) fn begin_write(&self) -> (Arc<EncryptionConfig>, WriteToken) {
        self.cell.reap_orphans();
        let slot = self.cell.acquire_epoch();
        let cfg = Arc::clone(&slot.config);
        (
            cfg,
            WriteToken {
                cell: Arc::clone(&self.cell),
                slot,
                armed: true,
            },
        )
    }

    /// Starts a new epoch **only if** `expected` is still the active configuration and
    /// `still_valid` holds (both checked atomically with the bump, under the retired
    /// and active write locks), returning a future that resolves once every writer of
    /// an older epoch — including caller-cancelled ones whose inner store call is
    /// still pending — has resolved. `None` when the configuration changed.
    pub(crate) fn new_epoch_if_current(
        &self,
        expected: &Arc<EncryptionConfig>,
        still_valid: impl FnOnce() -> bool,
    ) -> Option<DrainWriters> {
        let mut retired = self.cell.retired();
        let (old, target) = {
            let mut active = self
                .cell
                .active
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if !Arc::ptr_eq(&active.config, expected) || !still_valid() {
                return None;
            }
            let next_epoch = active.epoch + 1;
            let next = Arc::new(ActiveEpoch {
                config: Arc::clone(&active.config),
                epoch: next_epoch,
                inflight: AtomicUsize::new(0),
            });
            let old = core::mem::replace(&mut *active, next);
            (old, next_epoch)
        };
        if old.inflight.load(Ordering::SeqCst) > 0 {
            retired.push(old);
        }
        retired.retain(|s| s.inflight.load(Ordering::SeqCst) > 0);
        drop(retired);
        Some(DrainWriters::new(Arc::clone(&self.cell), target))
    }

    /// Runs one inner single-key transaction under `token` (cancellation-safe: the
    /// token outlives a dropped caller until the inner call resolves).
    pub(crate) fn fenced_txn(
        &self,
        token: WriteToken,
        req: TxnRequest,
    ) -> Fenced<Result<TxnOutcome, StoreError>> {
        let inner = Arc::clone(&self.inner);
        Fenced::new(token, async move { inner.txn(req).await })
    }

    /// Writers currently between encryption and the resolution of their inner store
    /// call, caller-cancelled ones included (diagnostics / tests).
    #[must_use]
    pub fn writes_in_flight(&self) -> usize {
        let retired = self.cell.retired();
        let active = self
            .cell
            .active
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let cur = active.inflight.load(Ordering::SeqCst);
        let old: usize = retired
            .iter()
            .map(|s| s.inflight.load(Ordering::SeqCst))
            .sum();
        cur + old
    }

    /// Drain tasks (rotations waiting on the writer fence) whose wakers are currently
    /// registered; `0` once every drain resolved or was dropped (diagnostics / tests).
    #[must_use]
    pub fn drain_waiters(&self) -> usize {
        self.cell.drains.len()
    }

    /// The writer-fence epoch: bumped by every `set_config` and by every rotation
    /// that actually opened a fence (diagnostics / tests).
    #[must_use]
    pub fn writer_epoch(&self) -> u64 {
        self.cell
            .active
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .epoch
    }

    /// Point read with typed crypto errors.
    pub async fn get_typed(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), EncStoreError> {
        let cfg = self.config();
        let (mut entry, rev) = self.inner.get(key, at).await?;
        decrypt_opt(&cfg, &mut entry)?;
        Ok((entry, rev))
    }

    /// Paginated range read with typed crypto errors (one bad entry fails the page).
    pub async fn list_page_typed(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, EncStoreError> {
        let cfg = self.config();
        let mut page = self.inner.list_page(prefix, start_after, limit, at).await?;
        cfg.decrypt_page_in_place(prefix, &mut page.entries)?;
        Ok(page)
    }

    /// Paginated range read with explicit cursor/lease options and typed crypto errors.
    pub async fn list_page_opts_typed(
        &self,
        prefix: &[u8],
        opts: ListPageOpts<'_>,
    ) -> Result<ListPage, EncStoreError> {
        let cfg = self.config();
        let mut page = self.inner.list_page_opts(prefix, opts).await?;
        cfg.decrypt_page_in_place(prefix, &mut page.entries)?;
        Ok(page)
    }

    /// Single-key transaction with typed crypto errors.
    ///
    /// Every returned entry (`prev`, `current`, conflict `current`) goes through the
    /// same check as `get`: decrypted under an encryption rule, and for keys no rule
    /// covers rejected if it still holds raw `k8s:enc:` envelope bytes (e.g. after the
    /// rule was removed before its data was rotated to identity).
    pub async fn txn_typed(&self, mut req: TxnRequest) -> Result<TxnOutcome, EncStoreError> {
        let (cfg, token) = self.begin_write();
        let covered = cfg.chain_for(&req.key).is_some();
        let plain = encrypt_op(&cfg, &req.key, &mut req.op)?;
        // Unencrypted keys with no active rotation drain execute inline (0 `Box::pin`
        // allocations) while still holding `WriteToken`'s atomic epoch registration.
        let outcome = if !covered && !self.cell.drains.has_waiters() {
            let res = self.inner.txn(req).await?;
            drop(token);
            res
        } else {
            self.fenced_txn(token, req).await?
        };
        match outcome {
            TxnOutcome::Committed {
                rev,
                mut prev,
                mut current,
            } => {
                decrypt_opt(&cfg, &mut prev).map_err(committed_err(rev))?;
                restore_current(&cfg, &mut current, plain).map_err(committed_err(rev))?;
                Ok(TxnOutcome::Committed { rev, prev, current })
            }
            TxnOutcome::Conflict { rev, mut current } => {
                decrypt_opt(&cfg, &mut current)?;
                Ok(TxnOutcome::Conflict { rev, current })
            }
        }
    }

    /// Atomic batch with typed crypto errors. Every returned `prev` / `current` is
    /// checked exactly like [`EncryptedKvStore::txn_typed`] results.
    pub async fn batch_txn_typed(
        &self,
        mut req: BatchTxnRequest,
    ) -> Result<BatchTxnResponse, EncStoreError> {
        let (cfg, token) = self.begin_write();
        // Sparse list of `(op_index, plaintext)` kept lazy (`Vec::new()`) so unencrypted
        // batches allocate 0 bytes.
        let mut plains: Vec<(usize, Bytes)> = Vec::new();
        let mut any_covered = false;
        for (i, op) in req.ops.iter_mut().enumerate() {
            if cfg.chain_for(&op.key).is_some() {
                any_covered = true;
            }
            if let Some(plain) = encrypt_op(&cfg, &op.key, &mut op.op)? {
                plains.push((i, plain));
            }
        }
        let mut resp = if !any_covered && !self.cell.drains.has_waiters() {
            let res = self.inner.batch_txn(req).await?;
            drop(token);
            res
        } else {
            let inner = Arc::clone(&self.inner);
            Fenced::new(token, async move { inner.batch_txn(req).await }).await?
        };
        let rev = resp.rev;
        let mut plains = plains.into_iter().peekable();
        for (i, r) in resp.results.iter_mut().enumerate() {
            let plain = plains.next_if(|&(idx, _)| idx == i).map(|(_, p)| p);
            decrypt_shared_opt(&cfg, &mut r.prev).map_err(committed_err(rev))?;
            restore_current(&cfg, &mut r.current, plain).map_err(committed_err(rev))?;
        }
        Ok(resp)
    }

    /// `subscribe` returning the typed cursor.
    pub fn subscribe_typed(
        &self,
        prefix: &[u8],
        from_rev: Revision,
    ) -> Result<EncryptedWatch<S::Watch>, StoreError> {
        Ok(EncryptedWatch {
            inner: self.inner.subscribe(prefix, from_rev)?,
            cell: Arc::clone(&self.cell),
            pending: None,
        })
    }

    /// `watch_list` returning the typed cursor.
    pub fn watch_list_typed(&self, prefix: &[u8]) -> Result<EncryptedWatch<S::Watch>, StoreError> {
        Ok(EncryptedWatch {
            inner: self.inner.watch_list(prefix)?,
            cell: Arc::clone(&self.cell),
            pending: None,
        })
    }
}

impl<S: KvStore> KvStore for EncryptedKvStore<S> {
    type Watch = EncryptedWatch<S::Watch>;

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn watch_progress_revision(&self) -> Revision {
        self.inner.watch_progress_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    fn durable_compacted_revision(&self) -> Revision {
        self.inner.durable_compacted_revision()
    }

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }

    async fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        self.get_typed(key, at)
            .await
            .map_err(EncStoreError::into_store_error)
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        self.list_page_typed(prefix, start_after, limit, at)
            .await
            .map_err(EncStoreError::into_store_error)
    }

    async fn list_page_opts(
        &self,
        prefix: &[u8],
        opts: ListPageOpts<'_>,
    ) -> Result<ListPage, StoreError> {
        self.list_page_opts_typed(prefix, opts)
            .await
            .map_err(EncStoreError::into_store_error)
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.txn_typed(req)
            .await
            .map_err(EncStoreError::into_store_error)
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        self.batch_txn_typed(req)
            .await
            .map_err(EncStoreError::into_store_error)
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.subscribe_typed(prefix, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.watch_list_typed(prefix)
    }

    fn subscribe_prefixes(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        Ok(EncryptedWatch {
            inner: self.inner.subscribe_prefixes(prefixes, from_rev)?,
            cell: Arc::clone(&self.cell),
            pending: None,
        })
    }

    fn watch_list_prefixes(&self, prefixes: &[&[u8]]) -> Result<Self::Watch, StoreError> {
        Ok(EncryptedWatch {
            inner: self.inner.watch_list_prefixes(prefixes)?,
            cell: Arc::clone(&self.cell),
            pending: None,
        })
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        Ok(EncryptedWatch {
            inner: self
                .inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)?,
            cell: Arc::clone(&self.cell),
            pending: None,
        })
    }
}

/// A watch cursor decrypting `entry` and `prev` of every event.
///
/// * **Live configuration.** Each event is decrypted with the store's configuration
///   *at delivery time*, so a cursor opened before encryption was enabled (or before a
///   key rotation) never hands out raw `k8s:enc:` envelope bytes: they are decrypted
///   with the new config, or fail closed with a typed error.
/// * **No lost events.** When decrypting fails (for example a transient KMS timeout on
///   a cold seed), the raw event is retained and the next poll retries exactly that
///   event; it is never skipped.
pub struct EncryptedWatch<W> {
    inner: W,
    cell: Arc<ConfigCell>,
    /// Boxed so every watch cursor carries an 8 B niche-optimized pointer instead of an
    /// inline `Option<WatchEvent>` (saves 104 B per watch cursor).
    pending: Option<Box<WatchEvent>>,
}

const _: () = assert!(core::mem::size_of::<EncryptedWatch<()>>() <= 16);

impl<W: fmt::Debug> fmt::Debug for EncryptedWatch<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedWatch")
            .field("inner", &self.inner)
            .field("pending", &self.pending.is_some())
            .finish_non_exhaustive()
    }
}

impl<W: WatchCursor> EncryptedWatch<W> {
    /// Polls the next event keeping typed crypto errors. After a crypto error the same
    /// event is retried by the next poll.
    pub fn poll_event_typed(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<WatchEvent, EncStoreError>> {
        if let Some(mut pending) = self.pending.take() {
            if matches!(*pending, WatchEvent::Bookmark { .. }) {
                return Poll::Ready(Ok(*pending));
            }
            let cfg = self.cell.load();
            return match decrypt_watch_event(&cfg, &mut pending) {
                Ok(()) => Poll::Ready(Ok(*pending)),
                Err(e) => {
                    self.pending = Some(pending);
                    Poll::Ready(Err(e.into()))
                }
            };
        }
        let mut raw = match self.inner.poll_event(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(EncStoreError::Store(e))),
            Poll::Ready(Ok(ev)) => ev,
        };
        if matches!(raw, WatchEvent::Bookmark { .. }) {
            return Poll::Ready(Ok(raw));
        }
        let cfg = self.cell.load();
        match decrypt_watch_event(&cfg, &mut raw) {
            Ok(()) => Poll::Ready(Ok(raw)),
            Err(e) => {
                self.pending = Some(Box::new(raw));
                Poll::Ready(Err(e.into()))
            }
        }
    }

    /// `true` when an event whose decryption failed is waiting to be retried.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Borrows the raw (ciphertext) cursor.
    #[must_use]
    pub fn inner(&self) -> &W {
        &self.inner
    }

    /// The raw (ciphertext) cursor. A retained, not yet delivered event is dropped.
    pub fn into_inner(self) -> W {
        self.inner
    }
}

/// Validates and decrypts `ev` in place without cloning `ev` on the fast path.
///
/// Any ciphertext decryption happens into local `Bytes` **before** mutating `ev`, so an
/// error on `Modified { entry, prev }` leaves both `entry` and `prev` untouched and safe
/// to retain in [`EncryptedWatch::pending`]. Unencrypted events and `Bookmark` perform
/// zero clones and zero `Arc` refcount bumps.
fn decrypt_watch_event(cfg: &EncryptionConfig, ev: &mut WatchEvent) -> Result<(), KmsError> {
    match ev {
        WatchEvent::Bookmark { .. } => Ok(()),
        WatchEvent::Added { entry } => {
            if let Some(plain) = cfg.decrypt_if_needed(&entry.key, &entry.value)? {
                entry.value = plain;
            }
            Ok(())
        }
        WatchEvent::Modified { entry, prev } => {
            let entry_plain = cfg.decrypt_if_needed(&entry.key, &entry.value)?;
            let prev_plain = cfg.decrypt_if_needed(&prev.key, &prev.value)?;
            if let Some(plain) = entry_plain {
                entry.value = plain;
            }
            if let Some(plain) = prev_plain {
                Arc::make_mut(prev).value = plain;
            }
            Ok(())
        }
        WatchEvent::Deleted { prev, .. } => {
            if let Some(plain) = cfg.decrypt_if_needed(&prev.key, &prev.value)? {
                prev.value = plain;
            }
            Ok(())
        }
    }
}

impl<W: WatchCursor> WatchCursor for EncryptedWatch<W> {
    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
        self.poll_event_typed(cx)
            .map_err(EncStoreError::into_store_error)
    }

    /// The inner cursor's last event is the one delivered (a retried event is
    /// re-delivered unchanged), so its end-of-revision signal applies as is.
    fn rev_has_more(&self) -> bool {
        self.inner.rev_has_more()
    }

    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    fn confirmed_progress(&self, store_progress: Revision) -> Option<Revision> {
        if self.pending.is_some() {
            return None;
        }
        self.inner.confirmed_progress(store_progress)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use super::*;
    use crate::transformer::{Transformer, TransformerChain};

    const WAIT: Duration = Duration::from_secs(10);

    fn cell() -> Arc<ConfigCell> {
        Arc::new(ConfigCell::new(EncryptionConfig::secrets(
            TransformerChain::single(Transformer::identity()),
        )))
    }

    /// Wake record of a test task: set by its waker, which also unparks the test thread.
    struct Flag {
        woken: AtomicBool,
        thread: thread::Thread,
    }

    impl Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.woken.store(true, Ordering::SeqCst);
            self.thread.unpark();
        }
    }

    /// A drain driven by a strict waker: it is only re-polled after its own waker fired.
    struct DrainTask {
        fut: Pin<Box<DrainWriters>>,
        flag: Arc<Flag>,
        waker: Waker,
    }

    impl DrainTask {
        fn new(cell: &Arc<ConfigCell>, target: u64) -> Self {
            let flag = Arc::new(Flag {
                woken: AtomicBool::new(false),
                thread: thread::current(),
            });
            let waker = Waker::from(Arc::clone(&flag));
            Self {
                fut: Box::pin(DrainWriters::new(Arc::clone(cell), target)),
                flag,
                waker,
            }
        }

        fn poll(&mut self) -> Poll<()> {
            self.flag.woken.store(false, Ordering::SeqCst);
            self.fut
                .as_mut()
                .poll(&mut Context::from_waker(&self.waker))
        }

        fn woken(&self) -> bool {
            self.flag.woken.load(Ordering::SeqCst)
        }

        fn wait_woken(&self) -> bool {
            let t0 = std::time::Instant::now();
            while !self.woken() {
                let left = WAIT.saturating_sub(t0.elapsed());
                if left.is_zero() {
                    return false;
                }
                thread::park_timeout(left);
            }
            true
        }

        /// Re-polls while this task's own waker keeps firing (as an executor would),
        /// returning the last result.
        fn poll_until_quiet(&mut self) -> Poll<()> {
            loop {
                let r = self.poll();
                if r.is_ready() || !self.woken() {
                    return r;
                }
            }
        }
    }

    /// A scripted backend call: its waker is published on every poll; it resolves once
    /// `ready` is set. With `hold`, its first poll blocks inside `poll` (signalling
    /// `entered`) until `go` fires — a reaper holding the entry out of the list.
    struct Backend {
        waker: Arc<Mutex<Option<Waker>>>,
        ready: Arc<AtomicBool>,
        hold: Option<(mpsc::SyncSender<()>, mpsc::Receiver<()>)>,
    }

    impl Future for Backend {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            *self.waker.lock().unwrap() = Some(cx.waker().clone());
            if let Some((entered, go)) = self.hold.take() {
                entered.send(()).unwrap();
                go.recv().unwrap();
                return Poll::Pending;
            }
            if self.ready.load(Ordering::SeqCst) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    struct Handle {
        waker: Arc<Mutex<Option<Waker>>>,
        ready: Arc<AtomicBool>,
    }

    impl Handle {
        /// The backend call completes: it becomes ready and fires its stored waker.
        fn complete(&self) {
            self.ready.store(true, Ordering::SeqCst);
            self.waker.lock().unwrap().take().unwrap().wake();
        }
    }

    fn backend(hold: Option<(mpsc::SyncSender<()>, mpsc::Receiver<()>)>) -> (Backend, Handle) {
        let waker = Arc::new(Mutex::new(None));
        let ready = Arc::new(AtomicBool::new(false));
        (
            Backend {
                waker: Arc::clone(&waker),
                ready: Arc::clone(&ready),
                hold,
            },
            Handle { waker, ready },
        )
    }

    fn register_writers(cell: &ConfigCell, n: usize) -> (Arc<ActiveEpoch>, u64) {
        let mut retired = cell.retired();
        let old = {
            let mut active = cell.active.write().unwrap();
            if n > 0 {
                active.inflight.fetch_add(n, Ordering::SeqCst);
            }
            let next_epoch = active.epoch + 1;
            let next = Arc::new(ActiveEpoch {
                config: Arc::clone(&active.config),
                epoch: next_epoch,
                inflight: AtomicUsize::new(0),
            });
            core::mem::replace(&mut *active, next)
        };
        let target = old.epoch + 1;
        if old.inflight.load(Ordering::SeqCst) > 0 {
            retired.push(Arc::clone(&old));
        }
        (old, target)
    }

    fn push(cell: &ConfigCell, fut: Backend, slot: Arc<ActiveEpoch>) {
        cell.orphans()
            .push(Orphan::new(Box::pin(fut), slot, &cell.drains));
        cell.orphan_count.fetch_add(1, Ordering::SeqCst);
    }

    /// Astra R4 P1-1: reaper A holds parked write X out of the list while X's backend
    /// completes; reaper B (the drain) concurrently reaps another parked write Y and
    /// finds X missing. Once A puts X back, the drain must be woken — by X's own
    /// per-entry flag, which B can never consume — and then reaps X; Y's later
    /// completion wakes it again and the drain resolves. No manual re-poll anywhere.
    #[test]
    fn overlapping_reapers_never_lose_a_backend_wakeup() {
        for _ in 0..20 {
            let cell = cell();
            let (slot, target) = register_writers(&cell, 2);
            let (entered_tx, entered_rx) = mpsc::sync_channel(1);
            let (go_tx, go_rx) = mpsc::sync_channel(1);
            let (x, x_handle) = backend(Some((entered_tx, go_rx)));
            let (y, y_handle) = backend(None);

            // Reaper A takes [X] and blocks inside X's poll.
            push(&cell, x, Arc::clone(&slot));
            let reaper_a = {
                let cell = Arc::clone(&cell);
                thread::spawn(move || cell.reap_orphans())
            };
            entered_rx.recv_timeout(WAIT).unwrap();
            // X's backend completes while reaper A holds it.
            x_handle.complete();

            // Y is parked; the drain (reaper B) reaps [Y] — X is not in the list.
            push(&cell, y, Arc::clone(&slot));
            let mut drain = DrainTask::new(&cell, target);
            assert!(drain.poll_until_quiet().is_pending(), "X and Y unresolved");

            // Reaper A puts X back: the drain must be woken to re-poll it.
            go_tx.send(()).unwrap();
            reaper_a.join().unwrap();
            assert!(
                drain.wait_woken(),
                "lost wakeup: X completed while held by reaper A"
            );
            assert!(drain.poll_until_quiet().is_pending(), "Y still pending");
            assert_eq!(slot.inflight.load(Ordering::SeqCst), 1, "X reaped");

            y_handle.complete();
            assert!(drain.wait_woken(), "lost wakeup: Y completed");
            assert!(drain.poll_until_quiet().is_ready());
            assert!(cell.orphans().is_empty());
            assert_eq!(cell.orphan_count.load(Ordering::SeqCst), 0);
            assert_eq!(cell.drains.len(), 0);
        }
    }

    /// Astra R4 P2-5: drains unregister their waker when they resolve and when they are
    /// dropped while pending; repeated drains on an idle store leave no waker behind.
    #[test]
    fn completed_and_cancelled_drains_release_their_wakers() {
        let cell = cell();
        for _ in 0..100 {
            let (_, target) = register_writers(&cell, 0);
            let mut drain = DrainTask::new(&cell, target);
            assert!(drain.poll().is_ready());
            assert_eq!(cell.drains.len(), 0, "resolved drain retained its waker");
        }
        // A pending drain (one live writer) is registered until it is dropped.
        let (slot, target) = register_writers(&cell, 1);
        let mut pending = DrainTask::new(&cell, target);
        let mut other = DrainTask::new(&cell, target);
        assert!(pending.poll().is_pending());
        assert!(other.poll().is_pending());
        assert!(
            pending.poll().is_pending(),
            "re-poll refreshes, never duplicates"
        );
        assert_eq!(cell.drains.len(), 2);
        drop(pending);
        assert_eq!(cell.drains.len(), 1, "cancelled drain retained its waker");
        // Releasing the writer wakes the survivor, which then resolves.
        cell.release(&slot);
        assert!(other.woken());
        assert!(other.poll().is_ready());
        drop(other);
        assert_eq!(cell.drains.len(), 0);
    }

    /// Scripted watch cursor backed by a queue of events for unit-testing `EncryptedWatch`.
    struct QueueWatch {
        events: std::collections::VecDeque<Result<WatchEvent, StoreError>>,
    }

    impl QueueWatch {
        fn new(events: impl IntoIterator<Item = WatchEvent>) -> Self {
            Self {
                events: events.into_iter().map(Ok).collect(),
            }
        }
    }

    impl WatchCursor for QueueWatch {
        fn poll_event(&mut self, _cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
            match self.events.pop_front() {
                Some(ev) => Poll::Ready(ev),
                None => Poll::Pending,
            }
        }

        fn rev_has_more(&self) -> bool {
            false
        }

        fn is_closed(&self) -> bool {
            false
        }

        fn confirmed_progress(&self, store_progress: Revision) -> Option<Revision> {
            Some(store_progress)
        }
    }

    fn kv_entry(key: &'static [u8], value: Bytes, rev: u64) -> KvEntry {
        KvEntry {
            key: Bytes::from_static(key),
            value,
            create_rev: Revision(1),
            mod_rev: Revision(rev),
            version: rev,
        }
    }

    fn aead_transformer(name: &str, byte: u8) -> Transformer {
        Transformer::aead(
            name,
            crate::aead::AeadAlgorithm::Aes256Gcm,
            crate::secret::SecretKey::from_bytes([byte; 32]),
        )
        .unwrap()
    }

    fn noop_cx() -> Context<'static> {
        Context::from_waker(Waker::noop())
    }

    #[test]
    fn watch_unencrypted_and_bookmark_pass_through_without_cloning_prev_arc() {
        let chain = TransformerChain::single(aead_transformer("k1", 0x11));
        let cell = Arc::new(ConfigCell::new(EncryptionConfig::secrets(chain)));

        let prev_shared = Arc::new(kv_entry(
            b"/registry/configmaps/default/cm1",
            Bytes::from_static(b"v1"),
            1,
        ));
        let prev_keep = Arc::clone(&prev_shared);
        let prev_unique = Arc::new(kv_entry(
            b"/registry/configmaps/default/cm2",
            Bytes::from_static(b"u1"),
            2,
        ));
        let prev_unique_ptr = Arc::as_ptr(&prev_unique);

        let mut watch = EncryptedWatch {
            inner: QueueWatch::new([
                WatchEvent::Bookmark {
                    rev: Revision(7),
                    initial_events_end: true,
                },
                WatchEvent::Modified {
                    entry: kv_entry(
                        b"/registry/configmaps/default/cm1",
                        Bytes::from_static(b"v2"),
                        2,
                    ),
                    prev: prev_shared,
                },
                WatchEvent::Modified {
                    entry: kv_entry(
                        b"/registry/configmaps/default/cm2",
                        Bytes::from_static(b"u2"),
                        3,
                    ),
                    prev: prev_unique,
                },
                WatchEvent::Added {
                    entry: kv_entry(
                        b"/registry/configmaps/default/stray",
                        Bytes::from_static(b"k8s:enc:rk-aead:v1:k1:bogus"),
                        4,
                    ),
                },
            ]),
            cell,
            pending: None,
        };

        let mut cx = noop_cx();
        // Bookmark returns immediately without touching config or cloning.
        match watch.poll_event_typed(&mut cx) {
            Poll::Ready(Ok(WatchEvent::Bookmark {
                rev,
                initial_events_end,
            })) => {
                assert_eq!(rev, Revision(7));
                assert!(initial_events_end);
            }
            other => panic!("expected Bookmark, got {other:?}"),
        }

        // Unencrypted Modified with shared `prev`: zero clones, same Arc pointer.
        match watch.poll_event_typed(&mut cx) {
            Poll::Ready(Ok(WatchEvent::Modified { entry, prev })) => {
                assert_eq!(entry.value, Bytes::from_static(b"v2"));
                assert!(Arc::ptr_eq(&prev, &prev_keep));
                assert_eq!(Arc::strong_count(&prev), 2);
            }
            other => panic!("expected Modified (shared prev), got {other:?}"),
        }

        // Unencrypted Modified with unique `prev`: zero clones, same raw pointer.
        match watch.poll_event_typed(&mut cx) {
            Poll::Ready(Ok(WatchEvent::Modified { entry, prev })) => {
                assert_eq!(entry.value, Bytes::from_static(b"u2"));
                assert_eq!(Arc::as_ptr(&prev), prev_unique_ptr);
                assert_eq!(Arc::strong_count(&prev), 1);
            }
            other => panic!("expected Modified (unique prev), got {other:?}"),
        }

        // Unencrypted resource carrying reserved `k8s:enc:` fails closed and parks in pending.
        let err = match watch.poll_event_typed(&mut cx) {
            Poll::Ready(Err(e)) => e,
            other => panic!("expected UnknownPrefix error, got {other:?}"),
        };
        assert_eq!(err.crypto_kind(), Some(KmsErrorKind::UnknownPrefix));
        assert!(watch.has_pending());
        assert_eq!(watch.confirmed_progress(Revision(4)), None);
    }

    #[test]
    fn watch_encrypted_modified_in_place_prev_and_pending_retry() {
        let key: &'static [u8] = b"/registry/secrets/default/s1";
        let chain_k1 = TransformerChain::single(aead_transformer("k1", 0x22));
        let chain_k2 = TransformerChain::single(aead_transformer("k2", 0x33));

        let ct_v1_k1 = chain_k1
            .encrypt(key, &Bytes::from_static(b"secret-v1"))
            .unwrap();
        let ct_v2_k1 = chain_k1
            .encrypt(key, &Bytes::from_static(b"secret-v2"))
            .unwrap();
        let ct_old_k2 = chain_k2
            .encrypt(key, &Bytes::from_static(b"secret-old-k2"))
            .unwrap();

        // Event 1: uniquely-owned `prev` should be mutated in place (same Arc ptr).
        let unique_prev = Arc::new(kv_entry(key, ct_v1_k1.clone(), 1));
        let unique_prev_ptr = Arc::as_ptr(&unique_prev);

        // Event 2: shared `prev` must copy-on-write so the store's ciphertext stays intact.
        let shared_prev = Arc::new(kv_entry(key, ct_v1_k1.clone(), 1));
        let shared_prev_keep = Arc::clone(&shared_prev);

        // Event 3: `entry` decrypts under k1, `prev` is encrypted under k2 -> partial failure
        // must leave `entry` untouched in `pending` and succeed once k2 is added to config.
        let partial_fail_prev = Arc::new(kv_entry(key, ct_old_k2, 2));

        let cell = Arc::new(ConfigCell::new(EncryptionConfig::secrets(chain_k1)));
        let mut watch = EncryptedWatch {
            inner: QueueWatch::new([
                WatchEvent::Modified {
                    entry: kv_entry(key, ct_v2_k1.clone(), 2),
                    prev: unique_prev,
                },
                WatchEvent::Modified {
                    entry: kv_entry(key, ct_v2_k1.clone(), 3),
                    prev: shared_prev,
                },
                WatchEvent::Modified {
                    entry: kv_entry(key, ct_v2_k1, 4),
                    prev: partial_fail_prev,
                },
            ]),
            cell: Arc::clone(&cell),
            pending: None,
        };

        let mut cx = noop_cx();
        // 1. Unique `prev` mutated in place (0 Arc::new allocation).
        match watch.poll_event_typed(&mut cx) {
            Poll::Ready(Ok(WatchEvent::Modified { entry, prev })) => {
                assert_eq!(entry.value, Bytes::from_static(b"secret-v2"));
                assert_eq!(prev.value, Bytes::from_static(b"secret-v1"));
                assert_eq!(Arc::as_ptr(&prev), unique_prev_ptr);
            }
            other => panic!("expected decrypted Modified (unique prev), got {other:?}"),
        }

        // 2. Shared `prev` copy-on-write preserves inner store's ciphertext.
        match watch.poll_event_typed(&mut cx) {
            Poll::Ready(Ok(WatchEvent::Modified { entry, prev })) => {
                assert_eq!(entry.value, Bytes::from_static(b"secret-v2"));
                assert_eq!(prev.value, Bytes::from_static(b"secret-v1"));
                assert!(!Arc::ptr_eq(&prev, &shared_prev_keep));
                assert_eq!(shared_prev_keep.value, ct_v1_k1);
            }
            other => panic!("expected decrypted Modified (shared prev), got {other:?}"),
        }

        // 3. Partial failure on `prev` keeps raw event untouched in `pending` across retries.
        for _ in 0..2 {
            let err = match watch.poll_event_typed(&mut cx) {
                Poll::Ready(Err(e)) => e,
                other => panic!("expected UnknownPrefix on prev, got {other:?}"),
            };
            assert_eq!(err.crypto_kind(), Some(KmsErrorKind::UnknownPrefix));
            assert!(watch.has_pending());
            assert_eq!(watch.confirmed_progress(Revision(4)), None);
        }

        // Hot-swap config to include k2 and retry: both `entry` and `prev` decrypt cleanly.
        let both = TransformerChain::new(vec![
            aead_transformer("k1", 0x22),
            aead_transformer("k2", 0x33),
        ])
        .unwrap();
        *cell.active.write().unwrap() = Arc::new(ActiveEpoch {
            config: Arc::new(EncryptionConfig::secrets(both)),
            epoch: 1,
            inflight: AtomicUsize::new(0),
        });

        match watch.poll_event_typed(&mut cx) {
            Poll::Ready(Ok(WatchEvent::Modified { entry, prev })) => {
                assert_eq!(entry.value, Bytes::from_static(b"secret-v2"));
                assert_eq!(prev.value, Bytes::from_static(b"secret-old-k2"));
            }
            other => panic!("expected retried Modified to succeed, got {other:?}"),
        }
        assert!(!watch.has_pending());
        assert_eq!(watch.confirmed_progress(Revision(4)), Some(Revision(4)));
    }
}
