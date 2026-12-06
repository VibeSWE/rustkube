//! Term-scoped fenced `coordination.k8s.io/v1/Lease` leader election.
//!
//! Interoperates wire-for-wire with upstream `k8s.io/client-go/tools/leaderelection`
//! while enforcing strict monotonic-clock fencing (Track 06 §2.3 & `dst_lease_fencing`):
//! * **Exact `LeaseSpec` fields & `client-go` v0.34 transition rules:**
//!   `holderIdentity`, `leaseDurationSeconds`, `acquireTime`, `renewTime`, and
//!   `leaseTransitions`:
//!   - Fresh `Create` (after `404 NotFound`) initializes `leaseTransitions = 0`.
//!   - Same-holder renewal preserves `leaseTransitions` and `acquireTime`.
//!   - Voluntary [`LeaseElector::release`] clears `holderIdentity = ""` and sets
//!     `leaseDurationSeconds = 1` while preserving `leaseTransitions`.
//!   - Acquiring any existing `Lease` whose `holderIdentity != self` — including
//!     an existing `Lease` with empty `holderIdentity` (such as after release) —
//!     increments `leaseTransitions` by `1`, matching upstream
//!     `k8s.io/client-go` v0.34 `leaderelection.go`.
//! * **Monotonic expiry & write gate:** lease expiry and leadership step-down
//!   are judged strictly on the local monotonic clock (never wall-clock
//!   `renewTime`), making elections immune to NTP steps. Observation aging
//!   compares the `LeaderElectionRecord` spec fields (`holderIdentity`,
//!   `leaseDurationSeconds`, `acquireTime`, `renewTime`, `leaseTransitions`,
//!   `strategy`, `preferredHolder`) so metadata-only (annotation/label) RV
//!   bumps never starve takeover.
//! * **Pre-expiry revocation:** every active [`LeaseTerm`] closes its write gate
//!   at `sent_at + renew_deadline` (`< sent_at + lease_duration` by the positive
//!   margin `lease_duration - renew_deadline`), firing the term's
//!   [`ShutdownSignal`] BEFORE another candidate can legally acquire the lease.
//! * **Distinguishable commits & ambiguous write resolution:** every renewal
//!   strictly advances `renewTime` past the prior stored `renewTime` (and
//!   same-holder reacquisition strictly advances `acquireTime`), and both
//!   normal responses and ambiguous-write re-reads verify matching holder,
//!   epoch, `acquireTime`, strictly advanced `renewTime`, and new
//!   `resourceVersion` before extending the deadline anchored to `sent_at`.

use core::fmt;
use core::future::Future;
use core::time::Duration;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_coordination::{Lease, LeaseSpec};
use rk_api_meta::{MicroTime, ObjectMeta, TypeMeta};
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, EncodedBody, GetOptions,
    GroupVersionKind, GroupVersionResource, Identity, NamespaceScope, ObjectRef, RawObject,
    RequestContext, ResourceObject, RkClient, USER_AGENT_KUBE_CONTROLLER_MANAGER, UpdateOptions,
};
use rk_informer::{ShutdownController, ShutdownSignal};
use rk_wire::{DecodeOptions, ScratchBuf, WireFormat};
use tokio::sync::watch;

use crate::clock::{RuntimeClock, RuntimeInstant};
use crate::error::ControllerError;

/// Default upstream Kubernetes `LeaseDuration` (`15s`).
pub const DEFAULT_LEASE_DURATION: Duration = Duration::from_secs(15);
/// Default upstream Kubernetes `RenewDeadline` (`10s`).
pub const DEFAULT_RENEW_DEADLINE: Duration = Duration::from_secs(10);
/// Default upstream Kubernetes `RetryPeriod` (`2s`).
pub const DEFAULT_RETRY_PERIOD: Duration = Duration::from_secs(2);

/// Default namespace for control-plane leader election leases.
const DEFAULT_LEASE_NAMESPACE: &str = "kube-system";

/// Typed [`ResourceObject`] wrapper around [`rk_api_coordination::Lease`] using
/// `rk-wire` JSON and `k8s\0` Protobuf codecs for upstream `client-go` parity.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LeaseResource(pub Lease);

impl LeaseResource {
    /// Borrows the wrapped [`Lease`].
    #[inline]
    #[must_use]
    pub fn as_lease(&self) -> &Lease {
        &self.0
    }

    /// Unwraps the inner [`Lease`].
    #[inline]
    #[must_use]
    pub fn into_lease(self) -> Lease {
        self.0
    }
}

impl From<Lease> for LeaseResource {
    #[inline]
    fn from(lease: Lease) -> Self {
        Self(lease)
    }
}

impl ResourceObject for LeaseResource {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::new("coordination.k8s.io", "v1", "leases")
    }

    fn gvk() -> GroupVersionKind {
        GroupVersionKind::new("coordination.k8s.io", "v1", "Lease")
    }

    fn is_namespaced() -> bool {
        true
    }

    fn metadata(&self) -> &ObjectMeta {
        &self.0.metadata
    }

    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.0.metadata
    }

    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        let wire_fmt = content_to_wire(format)?;
        let mut scratch = ScratchBuf::new();
        let mut out = Vec::new();
        if self.0.type_meta.api_version.is_empty() || self.0.type_meta.kind.is_empty() {
            let mut lease = self.0.clone();
            lease.type_meta = TypeMeta::new("coordination.k8s.io/v1", "Lease");
            rk_wire::encode(&lease, wire_fmt, false, &mut out, &mut scratch)
                .map_err(|e| ClientError::codec(e.to_string()))?;
        } else {
            rk_wire::encode(&self.0, wire_fmt, false, &mut out, &mut scratch)
                .map_err(|e| ClientError::codec(e.to_string()))?;
        }
        Ok(EncodedBody::new(format, out))
    }

    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        let wire_fmt = content_to_wire(body.format)?;
        let mut warnings = Vec::new();
        let lease: Lease = rk_wire::decode(
            body.as_slice(),
            wire_fmt,
            &DecodeOptions::default(),
            &mut warnings,
        )
        .map_err(|e| ClientError::codec(e.to_string()))?;
        Ok(Self(lease))
    }
}

fn content_to_wire(format: ContentFormat) -> Result<WireFormat, ClientError> {
    match format {
        ContentFormat::Json => Ok(WireFormat::Json),
        ContentFormat::Protobuf => Ok(WireFormat::Protobuf),
        other => Err(ClientError::codec(format!(
            "unsupported Lease wire format: {other}"
        ))),
    }
}

/// Configuration for [`LeaseElector`], matching upstream `client-go` invariants.
#[derive(Clone, Debug)]
pub struct LeaderElectionConfig {
    /// Namespace of the `coordination.k8s.io/v1/Lease` object (default `"kube-system"`).
    pub lease_namespace: String,
    /// Name of the `coordination.k8s.io/v1/Lease` object (e.g. `"kube-controller-manager"`).
    pub lease_name: String,
    /// Unique non-empty identity of this candidate (e.g. `<hostname>_<uid>`).
    pub holder_identity: String,
    /// Duration non-leaders wait without observing a lease change before takeover
    /// (default `15s`; must be `>= 1s`).
    pub lease_duration: Duration,
    /// Monotonic renewal deadline & write-gate ceiling (`< lease_duration`,
    /// default `10s`). The safety step-down margin is `lease_duration - renew_deadline`.
    pub renew_deadline: Duration,
    /// Interval between acquire/renew attempts (default `2s`; must satisfy
    /// `renew_deadline > retry_period * 1.2`).
    pub retry_period: Duration,
    /// If `true`, release the lease (`holderIdentity = ""`, `leaseDurationSeconds = 1`)
    /// on clean shutdown AFTER all in-flight leadership work has drained.
    pub release_on_cancel: bool,
    /// Pluggable monotonic + wall clock (`RuntimeClock::System` or `Manual`).
    pub clock: RuntimeClock,
    /// Request identity & tracing context passed to `RkClient`.
    pub request_context: RequestContext,
    /// Deterministic PRNG seed for acquisition retry jitter (`JitterFactor = 1.2`).
    pub jitter_seed: u64,
}

impl LeaderElectionConfig {
    /// Creates a [`LeaderElectionConfig`] with upstream Kubernetes defaults
    /// (`15s` lease duration, `10s` renew deadline, `2s` retry period).
    #[must_use]
    pub fn new(
        lease_namespace: impl Into<String>,
        lease_name: impl Into<String>,
        holder_identity: impl Into<String>,
    ) -> Self {
        Self {
            lease_namespace: lease_namespace.into(),
            lease_name: lease_name.into(),
            holder_identity: holder_identity.into(),
            lease_duration: DEFAULT_LEASE_DURATION,
            renew_deadline: DEFAULT_RENEW_DEADLINE,
            retry_period: DEFAULT_RETRY_PERIOD,
            release_on_cancel: false,
            clock: RuntimeClock::System,
            request_context: RequestContext::new(Identity::kube_controller_manager())
                .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
            jitter_seed: 0x9e37_79b9_7f4a_7c15,
        }
    }

    /// Creates a config targeting `kube-system/<lease_name>`.
    #[must_use]
    pub fn kube_system(lease_name: impl Into<String>, holder_identity: impl Into<String>) -> Self {
        Self::new(DEFAULT_LEASE_NAMESPACE, lease_name, holder_identity)
    }

    /// Sets `lease_duration`, `renew_deadline`, and `retry_period`.
    #[must_use]
    pub const fn with_timings(
        mut self,
        lease_duration: Duration,
        renew_deadline: Duration,
        retry_period: Duration,
    ) -> Self {
        self.lease_duration = lease_duration;
        self.renew_deadline = renew_deadline;
        self.retry_period = retry_period;
        self
    }

    /// Enables or disables releasing the lease on clean shutdown.
    #[must_use]
    pub const fn with_release_on_cancel(mut self, release: bool) -> Self {
        self.release_on_cancel = release;
        self
    }

    /// Sets the [`RuntimeClock`].
    #[must_use]
    pub fn with_clock(mut self, clock: RuntimeClock) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the [`RequestContext`].
    #[must_use]
    pub fn with_request_context(mut self, ctx: RequestContext) -> Self {
        self.request_context = ctx;
        self
    }

    /// Sets the deterministic jitter seed.
    #[must_use]
    pub const fn with_jitter_seed(mut self, seed: u64) -> Self {
        self.jitter_seed = seed;
        self
    }

    /// Validates all upstream `client-go` and fencing safety invariants.
    pub fn validate(&self) -> Result<(), ControllerError> {
        if self.lease_namespace.is_empty() {
            return Err(ControllerError::invalid_config(
                "lease_namespace must not be empty",
            ));
        }
        if self.lease_name.is_empty() {
            return Err(ControllerError::invalid_config(
                "lease_name must not be empty",
            ));
        }
        if self.holder_identity.is_empty() {
            return Err(ControllerError::invalid_config(
                "holder_identity must not be empty",
            ));
        }
        let secs = self.lease_duration.as_secs();
        if secs == 0 || i32::try_from(secs).is_err() {
            return Err(ControllerError::invalid_config(
                "lease_duration must be between 1s and i32::MAX seconds",
            ));
        }
        if self.lease_duration.subsec_nanos() != 0 {
            return Err(ControllerError::invalid_config(
                "lease_duration must be a whole number of seconds (coordination.k8s.io/v1 leaseDurationSeconds is i32)",
            ));
        }
        let wire_lease_duration = Duration::from_secs(secs);
        if self.renew_deadline.is_zero() {
            return Err(ControllerError::invalid_config(
                "renew_deadline must be > 0",
            ));
        }
        if wire_lease_duration <= self.renew_deadline {
            return Err(ControllerError::invalid_config(
                "whole-second lease_duration must be strictly greater than renew_deadline (step-down margin > 0)",
            ));
        }
        if self.retry_period.is_zero() {
            return Err(ControllerError::invalid_config("retry_period must be > 0"));
        }
        // Upstream client-go check: renewDeadline > retryPeriod * 1.2 (exact integer math).
        let renew_x10 = self.renew_deadline.as_nanos().saturating_mul(10);
        let retry_x12 = self.retry_period.as_nanos().saturating_mul(12);
        if renew_x10 <= retry_x12 {
            return Err(ControllerError::invalid_config(
                "renew_deadline must be greater than retry_period * 1.2",
            ));
        }
        Ok(())
    }

    fn lease_duration_i32(&self) -> i32 {
        i32::try_from(self.lease_duration.as_secs()).unwrap_or(i32::MAX)
    }
}

/// Monotonic fencing token identifying a single leadership term.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct FencingToken {
    /// Identity of the leader holding this term.
    pub holder_identity: Arc<str>,
    /// Server-assigned `Lease.metadata.uid` distinguishing recreated `Lease` objects.
    pub lease_uid: Arc<str>,
    /// Monotonic `Lease.spec.leaseTransitions` epoch for this term.
    pub lease_transitions: i32,
    /// Term-specific `Lease.spec.acquireTime` that strictly advances on every
    /// acquisition (including same-holder reacquisition without an intermediate
    /// holder change).
    pub acquire_time: MicroTime,
    /// Latest committed `Lease.metadata.resourceVersion` observed in this term.
    pub resource_version: Arc<str>,
}

const _: () = assert!(core::mem::size_of::<FencingToken>() <= 80);

#[derive(Clone, Debug)]
struct TermTiming {
    resource_version: Arc<str>,
    observed_at: RuntimeInstant,
    deadline: RuntimeInstant,
    revoked: bool,
}

struct LeaseTermInner {
    holder_identity: Arc<str>,
    lease_uid: Arc<str>,
    lease_transitions: i32,
    acquire_time: MicroTime,
    clock: RuntimeClock,
    revoked: AtomicBool,
    shutdown: ShutdownController,
    timing: Mutex<TermTiming>,
}

/// Term-scoped leadership lease handle and monotonic write gate.
///
/// Cloning [`LeaseTerm`] shares the same revocation flag, deadline updates, and
/// [`ShutdownSignal`]. When renewal fails past `renew_deadline` or another
/// candidate takes over, [`LeaseTerm::revoke`] closes the write gate and cancels
/// every attached [`ShutdownSignal`] BEFORE the lease expires on peers.
#[derive(Clone)]
pub struct LeaseTerm {
    inner: Arc<LeaseTermInner>,
}

impl fmt::Debug for LeaseTerm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let timing = self
            .inner
            .timing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        f.debug_struct("LeaseTerm")
            .field("holder_identity", &self.inner.holder_identity)
            .field("lease_uid", &self.inner.lease_uid)
            .field("lease_transitions", &self.inner.lease_transitions)
            .field("acquire_time", &self.inner.acquire_time)
            .field("resource_version", &timing.resource_version)
            .field("observed_at", &timing.observed_at)
            .field("deadline", &timing.deadline)
            .field("revoked", &timing.revoked)
            .finish()
    }
}

impl LeaseTerm {
    #[allow(clippy::too_many_arguments)]
    fn new(
        holder_identity: Arc<str>,
        lease_uid: Arc<str>,
        lease_transitions: i32,
        acquire_time: MicroTime,
        resource_version: Arc<str>,
        observed_at: RuntimeInstant,
        deadline: RuntimeInstant,
        clock: RuntimeClock,
    ) -> Self {
        Self {
            inner: Arc::new(LeaseTermInner {
                holder_identity,
                lease_uid,
                lease_transitions,
                acquire_time,
                clock,
                revoked: AtomicBool::new(false),
                shutdown: ShutdownController::new(),
                timing: Mutex::new(TermTiming {
                    resource_version,
                    observed_at,
                    deadline,
                    revoked: false,
                }),
            }),
        }
    }

    /// Identity of the leader holding this term.
    #[inline]
    #[must_use]
    pub fn holder_identity(&self) -> &str {
        &self.inner.holder_identity
    }

    /// Server-assigned `Lease.metadata.uid` bound to this leadership term.
    #[inline]
    #[must_use]
    pub fn lease_uid(&self) -> &str {
        &self.inner.lease_uid
    }

    /// Monotonic `Lease.spec.leaseTransitions` fencing epoch for this term.
    #[inline]
    #[must_use]
    pub fn lease_transitions(&self) -> i32 {
        self.inner.lease_transitions
    }

    /// Term-specific `Lease.spec.acquireTime` distinguishing sequential terms
    /// even when the same holder reacquires without an intermediate holder change.
    #[inline]
    #[must_use]
    pub fn acquire_time(&self) -> MicroTime {
        self.inner.acquire_time
    }

    /// Latest committed `Lease.metadata.resourceVersion` for this term.
    #[must_use]
    pub fn resource_version(&self) -> Arc<str> {
        let timing = self
            .inner
            .timing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&timing.resource_version)
    }

    /// Local monotonic instant when this term's lease commit was last observed.
    #[must_use]
    pub fn observed_at(&self) -> RuntimeInstant {
        let timing = self
            .inner
            .timing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        timing.observed_at
    }

    /// Local monotonic instant at which this term's write gate closes.
    #[must_use]
    pub fn deadline(&self) -> RuntimeInstant {
        let timing = self
            .inner
            .timing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        timing.deadline
    }

    /// Returns `true` iff this term has NOT been revoked and the local
    /// monotonic clock is strictly before [`Self::deadline`].
    #[must_use]
    pub fn is_valid(&self) -> bool {
        if self.inner.revoked.load(Ordering::Acquire) {
            return false;
        }
        let timing = self
            .inner
            .timing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        !timing.revoked && self.inner.clock.now_monotonic() < timing.deadline
    }

    /// Remaining monotonic duration before the write gate closes (`Duration::ZERO`
    /// once revoked or expired).
    #[must_use]
    pub fn remaining(&self) -> Duration {
        if self.inner.revoked.load(Ordering::Acquire) {
            return Duration::ZERO;
        }
        let timing = self
            .inner
            .timing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if timing.revoked {
            return Duration::ZERO;
        }
        let now = self.inner.clock.now_monotonic();
        timing.deadline.saturating_duration_since(now)
    }

    /// Subscribes a [`ShutdownSignal`] that triggers immediately upon term revocation.
    #[must_use]
    pub fn shutdown_signal(&self) -> ShutdownSignal {
        self.inner.shutdown.signal()
    }

    /// Resolves as soon as this term is revoked OR its local monotonic
    /// [`Self::deadline`] is reached (automatically calling [`Self::revoke`] on
    /// expiry).
    ///
    /// Re-arms automatically if a concurrent renewal extends [`Self::deadline`],
    /// and guarantees even a standalone [`LeaseTerm`] obtained from
    /// [`LeaseElector::try_acquire_or_renew`] without a renewal watchdog cannot
    /// sleep past its write-gate deadline.
    pub async fn wait_until_lost(&self) {
        let mut sig = self.shutdown_signal();
        loop {
            let (maybe_deadline, should_shutdown) = {
                let mut timing = self
                    .inner
                    .timing
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if timing.revoked {
                    (None, false)
                } else {
                    let now = self.inner.clock.now_monotonic();
                    if now >= timing.deadline {
                        timing.revoked = true;
                        self.inner.revoked.store(true, Ordering::Release);
                        (None, true)
                    } else {
                        (Some(timing.deadline), false)
                    }
                }
            };
            if should_shutdown {
                self.inner.shutdown.shutdown();
            }
            let Some(deadline) = maybe_deadline else {
                return;
            };
            tokio::select! {
                biased;
                () = sig.cancelled() => return,
                () = self.inner.clock.sleep_until(deadline) => {}
            }
        }
    }

    /// Current [`FencingToken`] snapshot for this term.
    #[must_use]
    pub fn fencing_token(&self) -> FencingToken {
        FencingToken {
            holder_identity: Arc::clone(&self.inner.holder_identity),
            lease_uid: Arc::clone(&self.inner.lease_uid),
            lease_transitions: self.inner.lease_transitions,
            acquire_time: self.inner.acquire_time,
            resource_version: self.resource_version(),
        }
    }

    /// Monotonic write gate checked prior to every controller mutation.
    ///
    /// Samples the local monotonic clock while holding the term timing lock so
    /// a concurrent renewal cannot race between reading `deadline` and sampling
    /// the clock. If the term is revoked or `now_monotonic() >= deadline`,
    /// immediately revokes the term and returns
    /// [`ControllerErrorKind::LeaseLost`](crate::ControllerErrorKind::LeaseLost).
    pub fn check_write_gate(&self) -> Result<FencingToken, ControllerError> {
        if self.inner.revoked.load(Ordering::Acquire) {
            return Err(ControllerError::lease_lost(
                "leader lease term has been revoked",
            ));
        }
        enum GateCheck {
            Valid(Arc<str>),
            AlreadyRevoked,
            ExpiredNow,
        }
        let outcome = {
            let mut timing = self
                .inner
                .timing
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if timing.revoked {
                GateCheck::AlreadyRevoked
            } else if self.inner.clock.now_monotonic() >= timing.deadline {
                timing.revoked = true;
                self.inner.revoked.store(true, Ordering::Release);
                GateCheck::ExpiredNow
            } else {
                GateCheck::Valid(Arc::clone(&timing.resource_version))
            }
        };
        match outcome {
            GateCheck::Valid(rv) => Ok(FencingToken {
                holder_identity: Arc::clone(&self.inner.holder_identity),
                lease_uid: Arc::clone(&self.inner.lease_uid),
                lease_transitions: self.inner.lease_transitions,
                acquire_time: self.inner.acquire_time,
                resource_version: rv,
            }),
            GateCheck::AlreadyRevoked => Err(ControllerError::lease_lost(
                "leader lease term has been revoked",
            )),
            GateCheck::ExpiredNow => {
                self.inner.shutdown.shutdown();
                Err(ControllerError::lease_lost(
                    "leader lease monotonic write gate expired before renewal",
                ))
            }
        }
    }

    /// Immediately revokes leadership and cancels all attached [`ShutdownSignal`]s.
    pub fn revoke(&self) {
        let should_shutdown = {
            let mut timing = self
                .inner
                .timing
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if timing.revoked {
                false
            } else {
                timing.revoked = true;
                self.inner.revoked.store(true, Ordering::Release);
                true
            }
        };
        if should_shutdown {
            self.inner.shutdown.shutdown();
        }
    }

    /// Atomically validates that this term is still live (`!revoked && now < deadline`)
    /// and extends its monotonic deadline under a single timing lock acquisition.
    ///
    /// Returns `false` (and revokes the term if expired) without modifying the
    /// deadline whenever the term was already revoked or expired — ensuring a
    /// racing renewal can never revive a revoked handle.
    fn try_extend(
        &self,
        resource_version: Arc<str>,
        observed_at: RuntimeInstant,
        new_deadline: RuntimeInstant,
    ) -> bool {
        let (extended, should_shutdown) = {
            let mut timing = self
                .inner
                .timing
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if timing.revoked {
                (false, false)
            } else {
                let now = self.inner.clock.now_monotonic();
                if now >= timing.deadline || now >= new_deadline {
                    timing.revoked = true;
                    self.inner.revoked.store(true, Ordering::Release);
                    (false, true)
                } else {
                    timing.resource_version = resource_version;
                    timing.observed_at = observed_at;
                    if new_deadline > timing.deadline {
                        timing.deadline = new_deadline;
                    }
                    (true, false)
                }
            }
        };
        if should_shutdown {
            self.inner.shutdown.shutdown();
        }
        extended
    }
}

/// Outcome of a single [`LeaseElector::try_acquire_or_renew`] step.
#[derive(Clone, Debug)]
pub enum ElectionStep {
    /// Newly acquired leadership for a fresh [`LeaseTerm`].
    Acquired(LeaseTerm),
    /// Extended an active [`LeaseTerm`].
    Renewed(LeaseTerm),
    /// Lease is validly held by another candidate (monotonic expiry not reached).
    Observed {
        /// Current `spec.holderIdentity`, if set.
        holder: Option<String>,
        /// Current `spec.leaseTransitions`.
        lease_transitions: i32,
    },
    /// Optimistic CAS `409 Conflict` / `AlreadyExists`; caller should retry.
    Conflict,
    /// Transient transport/API failure (or renewal exceeded `renew_deadline`).
    TransientError(ControllerError),
}

#[derive(Clone, Debug)]
struct ObservedLease {
    lease: Lease,
    observed_at: RuntimeInstant,
}

struct ElectorState {
    observed: Option<ObservedLease>,
    active_term: Option<LeaseTerm>,
    last_attempted_acquire_time: Option<MicroTime>,
    last_attempted_renew_time: Option<MicroTime>,
    prng_state: u64,
}

impl ElectorState {
    fn next_jitter_delay(&mut self, retry_period: Duration) -> Duration {
        // Upstream JitterFactor = 1.2 -> wait in `[retry_period, retry_period * 2.2]`
        // (matching `wait.Jitter(retry_period, 1.2)`: `d + rand(0..1.2*d)`).
        self.prng_state = self.prng_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.prng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let rand = z ^ (z >> 31);

        let base_ns = retry_period.as_nanos();
        // Jitter range = 1.2 * retry_period = 6/5 * retry_period.
        let max_extra = base_ns.saturating_mul(6) / 5;
        let extra = if max_extra == 0 {
            0
        } else {
            u128::from(rand) % max_extra.saturating_add(1)
        };
        let total = base_ns.saturating_add(extra);
        let secs = u64::try_from(total / 1_000_000_000).unwrap_or(u64::MAX);
        let sub_ns = u32::try_from(total % 1_000_000_000).unwrap_or(0);
        Duration::new(secs, sub_ns)
    }
}

/// Fenced `coordination.k8s.io/v1/Lease` leader elector over any [`RkClient`].
pub struct LeaseElector<C> {
    client: C,
    config: LeaderElectionConfig,
    holder_arc: Arc<str>,
    state: Mutex<ElectorState>,
    step_lock: tokio::sync::Mutex<()>,
    leader_tx: watch::Sender<Option<String>>,
}

impl<C> fmt::Debug for LeaseElector<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseElector")
            .field("lease_namespace", &self.config.lease_namespace)
            .field("lease_name", &self.config.lease_name)
            .field("holder_identity", &self.config.holder_identity)
            .finish_non_exhaustive()
    }
}

impl<C: RkClient> LeaseElector<C> {
    /// Creates and validates a new [`LeaseElector`].
    pub fn new(client: C, config: LeaderElectionConfig) -> Result<Self, ControllerError> {
        config.validate()?;
        let holder_arc: Arc<str> = Arc::from(config.holder_identity.as_str());
        let seed = if config.jitter_seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            config.jitter_seed
        };
        let (leader_tx, _rx) = watch::channel(None);
        Ok(Self {
            client,
            config,
            holder_arc,
            state: Mutex::new(ElectorState {
                observed: None,
                active_term: None,
                last_attempted_acquire_time: None,
                last_attempted_renew_time: None,
                prng_state: seed,
            }),
            step_lock: tokio::sync::Mutex::new(()),
            leader_tx,
        })
    }

    /// Borrows the active [`LeaderElectionConfig`].
    #[inline]
    #[must_use]
    pub fn config(&self) -> &LeaderElectionConfig {
        &self.config
    }

    /// Subscribes to leader-identity transitions observed by this elector.
    #[must_use]
    pub fn leader_watch(&self) -> watch::Receiver<Option<String>> {
        self.leader_tx.subscribe()
    }

    /// Last observed leader identity, if any.
    #[must_use]
    pub fn observed_leader(&self) -> Option<String> {
        self.leader_tx.borrow().clone()
    }

    /// Returns the currently active valid [`LeaseTerm`], if this candidate is leading.
    #[must_use]
    pub fn current_term(&self) -> Option<LeaseTerm> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(term) = &state.active_term {
            if term.is_valid() {
                return Some(term.clone());
            }
            term.revoke();
            state.active_term = None;
        }
        None
    }

    /// Executes a single acquire-or-renew step against the API server.
    ///
    /// Safe to drive manually in deterministic simulation tests or automatically
    /// via [`Self::run_once`] / [`Self::run_loop`].
    pub fn try_acquire_or_renew(&self) -> impl Future<Output = ElectionStep> + Send + '_ {
        Box::pin(self.try_acquire_or_renew_inner())
    }

    async fn try_acquire_or_renew_inner(&self) -> ElectionStep {
        let _step_guard = self.step_lock.lock().await;

        // 1. Check monotonic gate on active term; attempt optimistic fast-path renewal.
        if let Some((term, base_lease)) = self.prepare_fast_path() {
            if let Some(step) = self.try_fast_renew(&term, base_lease).await {
                return step;
            }
        }

        // 2. Slow path: GET current Lease (or CREATE on 404 NotFound).
        let fetched = self.get_lease_raw().await;

        let existing = match fetched {
            Ok(lease) => lease,
            Err(err) if err.is_not_found() => {
                if self.revoke_active_term() {
                    // Lease disappeared mid-term: immediately revoke local leadership
                    // instead of silently creating a brand-new Lease during renewal.
                    return ElectionStep::TransientError(err.into());
                }
                return self.try_create_lease().await;
            }
            Err(err) => {
                self.revoke_if_expired();
                return ElectionStep::TransientError(err.into());
            }
        };

        // 3. Record observation on local monotonic clock & detect leadership loss.
        let now = self.config.clock.now_monotonic();
        let obs_at = self.record_observed(&existing, now);
        let existing_holder = existing.spec.holder_identity.as_deref().unwrap_or("");
        let existing_transitions = existing.spec.lease_transitions.unwrap_or(0);

        self.revoke_if_overtaken(
            existing_holder,
            existing.metadata.uid.as_str(),
            existing_transitions,
            existing.spec.acquire_time,
            existing.spec.lease_duration_seconds,
        );

        // 4. Enforce monotonic expiry before attempting takeover from another holder.
        let same_holder = existing_holder == self.config.holder_identity;
        if !existing_holder.is_empty() && !same_holder {
            let lease_dur = effective_lease_duration(
                existing.spec.lease_duration_seconds,
                self.config.lease_duration,
            );
            if now.saturating_duration_since(obs_at) < lease_dur {
                return ElectionStep::Observed {
                    holder: Some(existing_holder.to_owned()),
                    lease_transitions: existing_transitions,
                };
            }
        }

        // 5. Build CAS Update payload preserving exact client-go v0.34 fields:
        //    - Require a non-empty server-assigned `metadata.uid` before issuing
        //      any CAS Update so fencing tokens can always distinguish recreated
        //      Leases.
        //    - Active same-holder renewal preserves `acquireTime` and
        //      `leaseTransitions` while strictly advancing `renewTime` past both
        //      the prior stored `renewTime` and any previously attempted `renewTime`
        //      (even across consecutive ambiguous retries or repeated wall clocks).
        //    - Same-holder reacquisition (no valid active term) keeps
        //      `leaseTransitions` but strictly advances `acquireTime` and
        //      `renewTime` so server fencing tokens distinguish term 2 from term 1.
        //    - Acquiring an existing Lease whose `holderIdentity != self`
        //      (including empty `holderIdentity == ""` left by `release()`)
        //      increments `leaseTransitions` by 1 and strictly advances `renewTime`.
        if existing.metadata.uid.is_empty() {
            self.revoke_if_expired();
            return ElectionStep::TransientError(ControllerError::lease_lost(
                "existing lease missing non-empty metadata.uid",
            ));
        }

        let prior_renew = existing.spec.renew_time;
        let continuing_active_term = same_holder
            && self.is_continuing_active_term(
                existing_holder,
                existing.metadata.uid.as_str(),
                existing_transitions,
                existing.spec.acquire_time,
            );
        let (acquire_time, renew_time, transitions, is_renewal) = if continuing_active_term {
            let Some(next_renew) = self.next_renew_time(prior_renew) else {
                self.revoke_if_expired();
                return ElectionStep::TransientError(ControllerError::lease_lost(
                    "lease renewTime MicroTime overflow: cannot strictly advance timestamp",
                ));
            };
            let acq = existing.spec.acquire_time.unwrap_or(next_renew);
            (acq, next_renew, existing_transitions, true)
        } else if same_holder {
            let Some(ts) =
                self.next_acquire_and_renew_time(existing.spec.acquire_time, prior_renew)
            else {
                self.revoke_if_expired();
                return ElectionStep::TransientError(ControllerError::lease_lost(
                    "lease acquireTime/renewTime MicroTime overflow: cannot strictly advance timestamp",
                ));
            };
            (ts, ts, existing_transitions, false)
        } else {
            let Some(ts) =
                self.next_acquire_and_renew_time(existing.spec.acquire_time, prior_renew)
            else {
                self.revoke_if_expired();
                return ElectionStep::TransientError(ControllerError::lease_lost(
                    "lease acquireTime/renewTime MicroTime overflow: cannot strictly advance timestamp",
                ));
            };
            (ts, ts, existing_transitions.saturating_add(1), false)
        };

        let mut candidate = existing;
        candidate.type_meta = TypeMeta::new("coordination.k8s.io/v1", "Lease");
        candidate.spec = LeaseSpec {
            holder_identity: Some(self.config.holder_identity.clone()),
            lease_duration_seconds: Some(self.config.lease_duration_i32()),
            acquire_time: Some(acquire_time),
            renew_time: Some(renew_time),
            lease_transitions: Some(transitions),
            strategy: candidate.spec.strategy,
            preferred_holder: None,
        };

        self.commit_update(
            candidate,
            transitions,
            acquire_time,
            renew_time,
            prior_renew,
            is_renewal,
        )
        .await
    }

    /// Campaigns until leadership is acquired, runs `on_leading(term)` until
    /// leadership is lost or `shutdown` triggers, drains `on_leading`, and returns.
    ///
    /// Matches upstream `client-go`'s single-term `LeaderElector.Run` lifecycle.
    pub fn run_once<'a, F, Fut>(
        &'a self,
        shutdown: ShutdownSignal,
        on_leading: F,
    ) -> impl Future<Output = Result<(), ControllerError>> + Send + 'a
    where
        F: FnMut(LeaseTerm) -> Fut + Send + 'a,
        Fut: Future<Output = ()> + Send + 'a,
    {
        Box::pin(self.run_once_inner(shutdown, on_leading))
    }

    async fn run_once_inner<F, Fut>(
        &self,
        mut shutdown: ShutdownSignal,
        mut on_leading: F,
    ) -> Result<(), ControllerError>
    where
        F: FnMut(LeaseTerm) -> Fut,
        Fut: Future<Output = ()> + Send,
    {
        let Some(term) = self.acquire_loop(&mut shutdown).await else {
            return Ok(());
        };
        self.lead_term(term, &mut shutdown, &mut on_leading).await;
        Ok(())
    }

    /// Continuously campaigns and leads across multiple terms until `shutdown`
    /// triggers, revoking and draining each term before re-campaigning.
    pub fn run_loop<'a, F, Fut>(
        &'a self,
        shutdown: ShutdownSignal,
        on_leading: F,
    ) -> impl Future<Output = Result<(), ControllerError>> + Send + 'a
    where
        F: FnMut(LeaseTerm) -> Fut + Send + 'a,
        Fut: Future<Output = ()> + Send + 'a,
    {
        Box::pin(self.run_loop_inner(shutdown, on_leading))
    }

    async fn run_loop_inner<F, Fut>(
        &self,
        mut shutdown: ShutdownSignal,
        mut on_leading: F,
    ) -> Result<(), ControllerError>
    where
        F: FnMut(LeaseTerm) -> Fut,
        Fut: Future<Output = ()> + Send,
    {
        while !shutdown.is_triggered() {
            let Some(term) = self.acquire_loop(&mut shutdown).await else {
                break;
            };
            self.lead_term(term, &mut shutdown, &mut on_leading).await;
        }
        Ok(())
    }

    /// Explicitly releases the lease (`holderIdentity = ""`, `leaseDurationSeconds = 1`)
    /// if this candidate currently observes itself as holder with a non-empty server UID.
    pub async fn release(&self) -> Result<bool, ControllerError> {
        let _step_guard = self.step_lock.lock().await;
        let base_lease = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(term) = state.active_term.take() {
                term.revoke();
            }
            match &state.observed {
                Some(obs)
                    if !obs.lease.metadata.uid.is_empty()
                        && obs.lease.spec.holder_identity.as_deref()
                            == Some(self.config.holder_identity.as_str()) =>
                {
                    obs.lease.clone()
                }
                _ => return Ok(false),
            }
        };

        let now_wall = self.config.clock.now_wall_micro();
        let transitions = base_lease.spec.lease_transitions.unwrap_or(0);
        let mut released = base_lease;
        released.type_meta = TypeMeta::new("coordination.k8s.io/v1", "Lease");
        released.spec = LeaseSpec {
            holder_identity: Some(String::new()),
            lease_duration_seconds: Some(1),
            acquire_time: Some(now_wall),
            renew_time: Some(now_wall),
            lease_transitions: Some(transitions),
            strategy: released.spec.strategy,
            preferred_holder: None,
        };

        let updated = self.update_lease_raw(&released).await?;
        let now = self.config.clock.now_monotonic();
        self.record_observed(&updated, now);
        if updated.metadata.uid.is_empty() || updated.metadata.uid != released.metadata.uid {
            return Err(ControllerError::lease_lost(
                "lease release response missing or mismatched metadata.uid",
            ));
        }
        Ok(true)
    }

    async fn acquire_loop(&self, shutdown: &mut ShutdownSignal) -> Option<LeaseTerm> {
        loop {
            if shutdown.is_triggered() {
                return None;
            }
            let step = tokio::select! {
                biased;
                () = shutdown.cancelled() => return None,
                step = self.try_acquire_or_renew() => step,
            };
            match step {
                ElectionStep::Acquired(term) | ElectionStep::Renewed(term) => return Some(term),
                ElectionStep::Observed { .. }
                | ElectionStep::Conflict
                | ElectionStep::TransientError(_) => {}
            }

            let delay = {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                state.next_jitter_delay(self.config.retry_period)
            };
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return None,
                () = self.config.clock.sleep(delay) => {}
            }
        }
    }

    async fn lead_term<F, Fut>(
        &self,
        term: LeaseTerm,
        shutdown: &mut ShutdownSignal,
        on_leading: &mut F,
    ) where
        F: FnMut(LeaseTerm) -> Fut,
        Fut: Future<Output = ()> + Send,
    {
        let lead_done = ShutdownController::new();
        let mut lead_done_sig = lead_done.signal();
        let term_for_user = term.clone();

        let leading_task = async move {
            on_leading(term_for_user).await;
            lead_done.shutdown();
        };

        let watchdog_task = async {
            self.renew_until_lost(&term, shutdown, &mut lead_done_sig)
                .await;
            term.revoke();
            self.clear_active_term(&term);
        };

        // Run controller work and monotonic renewal watchdog concurrently;
        // both finish before any optional release so zero writes can race release.
        tokio::join!(leading_task, watchdog_task);

        if self.config.release_on_cancel && shutdown.is_triggered() {
            let _released = self.release().await;
        }
    }

    async fn renew_until_lost(
        &self,
        term: &LeaseTerm,
        shutdown: &mut ShutdownSignal,
        lead_done: &mut ShutdownSignal,
    ) {
        loop {
            if !term.is_valid() || shutdown.is_triggered() || lead_done.is_triggered() {
                return;
            }
            let deadline = term.deadline();
            let next_try = self
                .config
                .clock
                .now_monotonic()
                .saturating_add(self.config.retry_period);
            let wait_until = next_try.min(deadline);

            tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                () = lead_done.cancelled() => return,
                () = self.config.clock.sleep_until(wait_until) => {}
            }

            if !term.is_valid() || shutdown.is_triggered() || lead_done.is_triggered() {
                return;
            }

            // Race the renewal RPC against the hard monotonic deadline and shutdown:
            // even a blackholed socket revokes the term BEFORE lease expiry!
            let deadline = term.deadline();
            let step = tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                () = lead_done.cancelled() => return,
                () = self.config.clock.sleep_until(deadline) => {
                    term.revoke();
                    return;
                }
                step = self.try_acquire_or_renew() => step,
            };

            match step {
                ElectionStep::Renewed(_) => {}
                ElectionStep::Acquired(new_term) => {
                    if !Arc::ptr_eq(&new_term.inner, &term.inner) {
                        new_term.revoke();
                        return;
                    }
                }
                ElectionStep::Observed { .. } => return,
                ElectionStep::Conflict | ElectionStep::TransientError(_) => {
                    if !term.is_valid() {
                        return;
                    }
                }
            }
        }
    }

    async fn get_lease_raw(&self) -> Result<Lease, ClientError> {
        let target = ObjectRef::new(
            LeaseResource::gvr(),
            NamespaceScope::namespaced(self.config.lease_namespace.clone()),
            &self.config.lease_name,
        );
        let raw = self
            .client
            .get(
                &self.config.request_context,
                &target,
                &GetOptions::default(),
            )
            .await?;
        decode_lease_raw(raw)
    }

    async fn create_lease_raw(&self, lease: &Lease) -> Result<Lease, ClientError> {
        let collection = CollectionRef::new(
            LeaseResource::gvr(),
            NamespaceScope::namespaced(self.config.lease_namespace.clone()),
        );
        let encoded = LeaseResource(lease.clone()).encode(self.client.preferred_format())?;
        let raw = self
            .client
            .create(
                &self.config.request_context,
                &collection,
                encoded,
                &CreateOptions::default(),
            )
            .await?;
        decode_lease_raw(raw)
    }

    async fn update_lease_raw(&self, lease: &Lease) -> Result<Lease, ClientError> {
        let target = ObjectRef::new(
            LeaseResource::gvr(),
            NamespaceScope::namespaced(self.config.lease_namespace.clone()),
            &self.config.lease_name,
        );
        let encoded = LeaseResource(lease.clone()).encode(self.client.preferred_format())?;
        let raw = self
            .client
            .update(
                &self.config.request_context,
                &target,
                encoded,
                &UpdateOptions::default(),
            )
            .await?;
        decode_lease_raw(raw)
    }

    fn next_renew_time(&self, observed_renew: Option<MicroTime>) -> Option<MicroTime> {
        let now_wall = self.config.clock.now_wall_micro();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let floor = max_micro_opt(observed_renew, state.last_attempted_renew_time);
        let next = strictly_after_micro(now_wall, floor)?;
        state.last_attempted_renew_time = Some(next);
        Some(next)
    }

    fn next_acquire_and_renew_time(
        &self,
        observed_acquire: Option<MicroTime>,
        observed_renew: Option<MicroTime>,
    ) -> Option<MicroTime> {
        let now_wall = self.config.clock.now_wall_micro();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let observed_floor = max_micro_opt(observed_acquire, observed_renew);
        let attempted_floor = max_micro_opt(
            state.last_attempted_acquire_time,
            state.last_attempted_renew_time,
        );
        let floor = max_micro_opt(observed_floor, attempted_floor);
        let next = strictly_after_micro(now_wall, floor)?;
        state.last_attempted_acquire_time = Some(next);
        state.last_attempted_renew_time = Some(next);
        Some(next)
    }

    fn prepare_fast_path(&self) -> Option<(LeaseTerm, Lease)> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let term = state.active_term.as_ref()?.clone();
        if !term.is_valid() {
            term.revoke();
            state.active_term = None;
            return None;
        }
        let obs = state.observed.as_ref()?;
        if obs.lease.spec.holder_identity.as_deref() != Some(self.config.holder_identity.as_str())
            || obs.lease.metadata.uid.as_str() != term.lease_uid()
            || obs.lease.spec.lease_transitions.unwrap_or(0) != term.lease_transitions()
            || obs.lease.spec.acquire_time != Some(term.acquire_time())
        {
            return None;
        }
        Some((term, obs.lease.clone()))
    }

    async fn try_fast_renew(&self, term: &LeaseTerm, mut lease: Lease) -> Option<ElectionStep> {
        let prior_rv = lease.metadata.resource_version.clone();
        let prior_renew = lease.spec.renew_time;
        let Some(renew_time) = self.next_renew_time(prior_renew) else {
            self.revoke_if_expired();
            return Some(ElectionStep::TransientError(ControllerError::lease_lost(
                "lease renewTime MicroTime overflow: cannot strictly advance timestamp",
            )));
        };
        let acquire_time = term.acquire_time();
        let transitions = term.lease_transitions();
        let expected_lease_duration_secs = self.config.lease_duration_i32();
        lease.type_meta = TypeMeta::new("coordination.k8s.io/v1", "Lease");
        lease.spec.acquire_time = Some(acquire_time);
        lease.spec.renew_time = Some(renew_time);
        lease.spec.lease_duration_seconds = Some(expected_lease_duration_secs);

        let expected = ExpectedCommit {
            transitions,
            acquire_time,
            renew_time,
            prior_renew_time: prior_renew,
            prior_rv: Some(prior_rv.as_str()),
            expected_uid: Some(term.lease_uid()),
            expected_lease_duration_secs,
            is_renewal: true,
        };

        let sent_at = self.config.clock.now_monotonic();
        let new_deadline = sent_at.saturating_add(self.config.renew_deadline);

        match self.update_lease_raw(&lease).await {
            Ok(updated) => Some(self.verify_and_finish_committed(updated, &expected, new_deadline)),
            Err(err) if err.is_not_found() => {
                term.revoke();
                self.revoke_active_term();
                Some(ElectionStep::TransientError(err.into()))
            }
            Err(err) if err.is_conflict() => None, // fall back to slow path GET + CAS
            Err(err) if err.is_retryable() => {
                if let Some(recovered) = self.resolve_ambiguous_write(&expected, new_deadline).await
                {
                    return Some(recovered);
                }
                self.revoke_if_expired();
                Some(ElectionStep::TransientError(err.into()))
            }
            Err(err) => {
                self.revoke_if_expired();
                Some(ElectionStep::TransientError(err.into()))
            }
        }
    }

    async fn try_create_lease(&self) -> ElectionStep {
        let Some(ts) = self.next_acquire_and_renew_time(None, None) else {
            return ElectionStep::TransientError(ControllerError::lease_lost(
                "lease acquireTime/renewTime MicroTime overflow: cannot strictly advance timestamp",
            ));
        };
        let expected_lease_duration_secs = self.config.lease_duration_i32();
        let lease = Lease {
            type_meta: TypeMeta::new("coordination.k8s.io/v1", "Lease"),
            metadata: ObjectMeta {
                namespace: self.config.lease_namespace.clone(),
                name: self.config.lease_name.clone(),
                ..ObjectMeta::default()
            },
            spec: LeaseSpec {
                holder_identity: Some(self.config.holder_identity.clone()),
                lease_duration_seconds: Some(expected_lease_duration_secs),
                acquire_time: Some(ts),
                renew_time: Some(ts),
                lease_transitions: Some(0),
                strategy: None,
                preferred_holder: None,
            },
        };

        let expected = ExpectedCommit {
            transitions: 0,
            acquire_time: ts,
            renew_time: ts,
            prior_renew_time: None,
            prior_rv: None,
            expected_uid: None,
            expected_lease_duration_secs,
            is_renewal: false,
        };

        let sent_at = self.config.clock.now_monotonic();
        let new_deadline = sent_at.saturating_add(self.config.renew_deadline);

        match self.create_lease_raw(&lease).await {
            Ok(created) => self.verify_and_finish_committed(created, &expected, new_deadline),
            Err(err) if err.is_already_exists() || err.is_conflict() => ElectionStep::Conflict,
            Err(err) if err.is_retryable() => {
                // On an ambiguous CREATE (`expected_uid == None`), NEVER adopt
                // leadership directly from a recovery GET — a delete+recreate
                // with identical holder/timestamps would mint a different UID.
                // Observe any existing Lease and return unacquired so the next
                // retry proves ownership via an explicit CAS PUT with a known
                // non-empty `expected_uid`.
                let _ = self.resolve_ambiguous_write(&expected, new_deadline).await;
                ElectionStep::TransientError(err.into())
            }
            Err(err) => ElectionStep::TransientError(err.into()),
        }
    }

    async fn commit_update(
        &self,
        candidate: Lease,
        transitions: i32,
        acquire_time: MicroTime,
        renew_time: MicroTime,
        prior_renew_time: Option<MicroTime>,
        is_renewal: bool,
    ) -> ElectionStep {
        let prior_rv = candidate.metadata.resource_version.clone();
        let expected_uid = candidate.metadata.uid.clone();
        let expected_lease_duration_secs = self.config.lease_duration_i32();
        let expected = ExpectedCommit {
            transitions,
            acquire_time,
            renew_time,
            prior_renew_time,
            prior_rv: Some(prior_rv.as_str()),
            expected_uid: Some(expected_uid.as_str()),
            expected_lease_duration_secs,
            is_renewal,
        };
        let sent_at = self.config.clock.now_monotonic();
        let new_deadline = sent_at.saturating_add(self.config.renew_deadline);

        match self.update_lease_raw(&candidate).await {
            Ok(updated) => self.verify_and_finish_committed(updated, &expected, new_deadline),
            Err(err) if err.is_not_found() => {
                self.revoke_active_term();
                ElectionStep::TransientError(err.into())
            }
            Err(err) if err.is_conflict() => {
                self.revoke_if_expired();
                ElectionStep::Conflict
            }
            Err(err) if err.is_retryable() => {
                if let Some(recovered) = self.resolve_ambiguous_write(&expected, new_deadline).await
                {
                    return recovered;
                }
                self.revoke_if_expired();
                ElectionStep::TransientError(err.into())
            }
            Err(err) => {
                self.revoke_if_expired();
                ElectionStep::TransientError(err.into())
            }
        }
    }

    async fn resolve_ambiguous_write(
        &self,
        expected: &ExpectedCommit<'_>,
        new_deadline: RuntimeInstant,
    ) -> Option<ElectionStep> {
        let reread = match self.get_lease_raw().await {
            Ok(lease) => lease,
            Err(err) if err.is_not_found() => {
                self.revoke_active_term();
                return None;
            }
            Err(_) => return None,
        };
        // Only an ambiguous CAS UPDATE with a known non-empty `expected_uid` can
        // be confirmed from a recovery GET. Ambiguous CREATE (`expected_uid == None`)
        // must only observe the Lease and retry with an explicit CAS PUT.
        if expected.expected_uid.is_some_and(|uid| !uid.is_empty())
            && self.matches_expected_commit(&reread, expected)
        {
            Some(self.finish_committed(reread, expected, new_deadline))
        } else {
            let now = self.config.clock.now_monotonic();
            self.record_observed(&reread, now);
            let h = reread.spec.holder_identity.as_deref().unwrap_or("");
            let t = reread.spec.lease_transitions.unwrap_or(0);
            self.revoke_if_overtaken(
                h,
                reread.metadata.uid.as_str(),
                t,
                reread.spec.acquire_time,
                reread.spec.lease_duration_seconds,
            );
            None
        }
    }

    fn matches_expected_commit(&self, fetched: &Lease, expected: &ExpectedCommit<'_>) -> bool {
        if fetched.metadata.uid.is_empty() {
            return false;
        }
        let same_holder =
            fetched.spec.holder_identity.as_deref() == Some(self.config.holder_identity.as_str());
        let same_uid = match expected.expected_uid {
            Some(uid) => !uid.is_empty() && fetched.metadata.uid == uid,
            None => true,
        };
        let same_epoch = fetched.spec.lease_transitions.unwrap_or(0) == expected.transitions;
        let same_acquire = fetched.spec.acquire_time == Some(expected.acquire_time);
        let same_renew = fetched.spec.renew_time == Some(expected.renew_time);
        let valid_duration = fetched
            .spec
            .lease_duration_seconds
            .is_some_and(|secs| secs >= expected.expected_lease_duration_secs);
        let renew_strictly_advanced = expected
            .prior_renew_time
            .is_none_or(|prev| expected.renew_time > prev);
        let rv_advanced = match expected.prior_rv {
            Some(prev) => {
                !fetched.metadata.resource_version.is_empty()
                    && fetched.metadata.resource_version != prev
            }
            None => true,
        };
        same_holder
            && same_uid
            && same_epoch
            && same_acquire
            && same_renew
            && valid_duration
            && renew_strictly_advanced
            && rv_advanced
    }

    fn verify_and_finish_committed(
        &self,
        updated: Lease,
        expected: &ExpectedCommit<'_>,
        new_deadline: RuntimeInstant,
    ) -> ElectionStep {
        let missing_uid = updated.metadata.uid.is_empty();
        if missing_uid || !self.matches_expected_commit(&updated, expected) {
            let now = self.config.clock.now_monotonic();
            self.record_observed(&updated, now);
            let h = updated.spec.holder_identity.as_deref().unwrap_or("");
            let t = updated.spec.lease_transitions.unwrap_or(0);
            self.revoke_if_overtaken(
                h,
                updated.metadata.uid.as_str(),
                t,
                updated.spec.acquire_time,
                updated.spec.lease_duration_seconds,
            );
            self.revoke_if_expired();
            let msg = if missing_uid {
                "lease server response missing non-empty metadata.uid"
            } else {
                "lease update response did not reflect expected election record commit"
            };
            return ElectionStep::TransientError(ControllerError::lease_lost(msg));
        }
        self.finish_committed(updated, expected, new_deadline)
    }

    fn finish_committed(
        &self,
        updated: Lease,
        expected: &ExpectedCommit<'_>,
        new_deadline: RuntimeInstant,
    ) -> ElectionStep {
        let now = self.config.clock.now_monotonic();
        let rv: Arc<str> = Arc::from(updated.metadata.resource_version.as_str());
        let uid: Arc<str> = Arc::from(updated.metadata.uid.as_str());
        let holder = updated.spec.holder_identity.clone();

        let step = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.observed = Some(ObservedLease {
                lease: updated,
                observed_at: now,
            });

            if uid.is_empty() {
                if let Some(prev) = state.active_term.take() {
                    prev.revoke();
                }
                ElectionStep::TransientError(ControllerError::lease_lost(
                    "lease server response missing non-empty metadata.uid",
                ))
            } else if now >= new_deadline {
                if let Some(prev) = state.active_term.take() {
                    prev.revoke();
                }
                ElectionStep::TransientError(ControllerError::lease_lost(
                    "lease commit completed after monotonic renew_deadline elapsed",
                ))
            } else if expected.is_renewal {
                match &state.active_term {
                    Some(active)
                        if active.lease_uid() == uid.as_ref()
                            && active.lease_transitions() == expected.transitions
                            && active.acquire_time() == expected.acquire_time =>
                    {
                        if active.try_extend(rv, now, new_deadline) {
                            ElectionStep::Renewed(active.clone())
                        } else {
                            if let Some(prev) = state.active_term.take() {
                                prev.revoke();
                            }
                            ElectionStep::TransientError(ControllerError::lease_lost(
                                "active lease term expired or was revoked before renewal could extend it",
                            ))
                        }
                    }
                    _ => {
                        if let Some(prev) = state.active_term.take() {
                            prev.revoke();
                        }
                        ElectionStep::TransientError(ControllerError::lease_lost(
                            "active lease term was cleared or overtaken before renewal completed",
                        ))
                    }
                }
            } else {
                if let Some(prev) = state.active_term.take() {
                    prev.revoke();
                }
                let term = LeaseTerm::new(
                    Arc::clone(&self.holder_arc),
                    uid,
                    expected.transitions,
                    expected.acquire_time,
                    rv,
                    now,
                    new_deadline,
                    self.config.clock.clone(),
                );
                state.active_term = Some(term.clone());
                ElectionStep::Acquired(term)
            }
        };

        self.publish_leader(holder);
        step
    }

    fn record_observed(&self, lease: &Lease, now: RuntimeInstant) -> RuntimeInstant {
        let holder = lease.spec.holder_identity.clone();
        let obs_at = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let observed_at = state
                .observed
                .as_ref()
                .and_then(|prev| {
                    if prev.lease.metadata.uid == lease.metadata.uid
                        && leader_election_record_eq(&prev.lease.spec, &lease.spec)
                    {
                        Some(prev.observed_at)
                    } else {
                        None
                    }
                })
                .unwrap_or(now);
            // Always update the stored Lease so `metadata.resourceVersion` stays
            // current for CAS updates, while preserving `observed_at` when only
            // metadata (e.g. annotations/labels) changed without LeaderElectionRecord progress.
            state.observed = Some(ObservedLease {
                lease: lease.clone(),
                observed_at,
            });
            observed_at
        };
        self.publish_leader(holder);
        obs_at
    }

    fn publish_leader(&self, holder: Option<String>) {
        let normalized = holder.filter(|h| !h.is_empty());
        if *self.leader_tx.borrow() != normalized {
            self.leader_tx.send_replace(normalized);
        }
    }

    fn revoke_active_term(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(term) = state.active_term.take() {
            term.revoke();
            true
        } else {
            false
        }
    }

    fn revoke_if_expired(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(term) = &state.active_term {
            if !term.is_valid() {
                term.revoke();
                state.active_term = None;
            }
        }
    }

    fn is_continuing_active_term(
        &self,
        holder: &str,
        uid: &str,
        transitions: i32,
        acquire_time: Option<MicroTime>,
    ) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.active_term.as_ref().is_some_and(|term| {
            term.is_valid()
                && holder == self.config.holder_identity
                && uid == term.lease_uid()
                && transitions == term.lease_transitions()
                && acquire_time == Some(term.acquire_time())
        })
    }

    fn revoke_if_overtaken(
        &self,
        holder: &str,
        uid: &str,
        transitions: i32,
        acquire_time: Option<MicroTime>,
        lease_duration_seconds: Option<i32>,
    ) {
        let expected_secs = self.config.lease_duration_i32();
        let duration_shortened = lease_duration_seconds.is_none_or(|secs| secs < expected_secs);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(term) = &state.active_term {
            if holder != self.config.holder_identity
                || uid != term.lease_uid()
                || transitions != term.lease_transitions()
                || acquire_time != Some(term.acquire_time())
                || duration_shortened
                || !term.is_valid()
            {
                term.revoke();
                state.active_term = None;
            }
        }
    }

    fn clear_active_term(&self, term: &LeaseTerm) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state
            .active_term
            .as_ref()
            .is_some_and(|curr| Arc::ptr_eq(&curr.inner, &term.inner))
        {
            state.active_term = None;
        }
    }
}

#[derive(Copy, Clone, Debug)]
struct ExpectedCommit<'a> {
    transitions: i32,
    acquire_time: MicroTime,
    renew_time: MicroTime,
    prior_renew_time: Option<MicroTime>,
    prior_rv: Option<&'a str>,
    expected_uid: Option<&'a str>,
    expected_lease_duration_secs: i32,
    is_renewal: bool,
}

fn decode_lease_raw(raw: RawObject) -> Result<Lease, ClientError> {
    let mut lease = LeaseResource::decode(&raw.body)?.0;
    if !raw.resource_version.is_empty() {
        lease.metadata.resource_version = raw.resource_version;
    }
    Ok(lease)
}

fn strictly_after_micro(now_wall: MicroTime, prior: Option<MicroTime>) -> Option<MicroTime> {
    let now_trunc = now_wall.truncate_to_micros();
    match prior.map(|p| p.truncate_to_micros()) {
        Some(prev) if now_trunc <= prev => {
            let next_nanos = i64::from(prev.nanos()) + 1_000;
            if next_nanos >= 1_000_000_000 {
                let next_secs = prev.unix_seconds().checked_add(1)?;
                Some(MicroTime::from_unix(next_secs, next_nanos - 1_000_000_000))
            } else {
                Some(MicroTime::from_unix(prev.unix_seconds(), next_nanos))
            }
        }
        _ => Some(now_trunc),
    }
}

fn max_micro_opt(a: Option<MicroTime>, b: Option<MicroTime>) -> Option<MicroTime> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if x >= y { x } else { y }),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn leader_election_record_eq(a: &LeaseSpec, b: &LeaseSpec) -> bool {
    a.holder_identity == b.holder_identity
        && a.lease_duration_seconds == b.lease_duration_seconds
        && a.acquire_time == b.acquire_time
        && a.renew_time == b.renew_time
        && a.lease_transitions == b.lease_transitions
        && a.strategy == b.strategy
        && a.preferred_holder == b.preferred_holder
}

fn effective_lease_duration(spec_seconds: Option<i32>, fallback: Duration) -> Duration {
    match spec_seconds {
        Some(secs) if secs <= 0 => Duration::ZERO,
        Some(secs) => Duration::from_secs(u64::try_from(secs).unwrap_or(0)),
        None => fallback,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualRuntimeClock;
    use crate::error::ControllerErrorKind;

    #[test]
    fn lease_term_try_extend_never_revives_expired_or_revoked_term() {
        let clock = ManualRuntimeClock::paused();
        let rt_clock = RuntimeClock::Manual(Arc::clone(&clock));
        let start = rt_clock.now_monotonic();
        let deadline = start.saturating_add(Duration::from_secs(10));
        let acq = rt_clock.now_wall_micro();

        // 1. Valid term extends atomically.
        let term = LeaseTerm::new(
            Arc::from("node-a"),
            Arc::from("lease-uid-1"),
            0,
            acq,
            Arc::from("1"),
            start,
            deadline,
            rt_clock.clone(),
        );
        clock.advance(Duration::from_secs(4));
        let ext_dl = rt_clock
            .now_monotonic()
            .saturating_add(Duration::from_secs(10));
        assert!(term.try_extend(Arc::from("2"), rt_clock.now_monotonic(), ext_dl));
        assert_eq!(term.deadline(), ext_dl);
        assert_eq!(term.resource_version().as_ref(), "2");
        assert!(term.is_valid());

        // 2. Revoked term refuses extension and stays revoked with old deadline.
        term.revoke();
        let far_dl = rt_clock
            .now_monotonic()
            .saturating_add(Duration::from_secs(100));
        assert!(!term.try_extend(Arc::from("3"), rt_clock.now_monotonic(), far_dl));
        assert!(!term.is_valid());
        assert_eq!(term.deadline(), ext_dl);
        assert_eq!(term.resource_version().as_ref(), "2");

        // 3. Expired (not yet explicitly revoked) term refuses extension and revokes itself.
        let t2_start = rt_clock.now_monotonic();
        let t2_dl = t2_start.saturating_add(Duration::from_secs(5));
        let term2 = LeaseTerm::new(
            Arc::from("node-a"),
            Arc::from("lease-uid-1"),
            1,
            acq,
            Arc::from("10"),
            t2_start,
            t2_dl,
            rt_clock.clone(),
        );
        let sig2 = term2.shutdown_signal();
        clock.advance(Duration::from_secs(5));
        let later_dl = rt_clock
            .now_monotonic()
            .saturating_add(Duration::from_secs(20));
        assert!(!term2.try_extend(Arc::from("11"), rt_clock.now_monotonic(), later_dl));
        assert!(!term2.is_valid());
        assert!(sig2.is_triggered());
        assert_eq!(term2.deadline(), t2_dl);
    }

    #[test]
    fn strictly_after_micro_checked_overflow_returns_none_and_never_wraps() {
        let max_micro = MicroTime::from_unix(i64::MAX, 999_999_000);
        // Carrying across `i64::MAX` seconds must return `None`, never wrap to `i64::MIN`!
        assert_eq!(strictly_after_micro(max_micro, Some(max_micro)), None);
        assert_eq!(
            strictly_after_micro(MicroTime::from_unix(1_767_225_600, 0), Some(max_micro)),
            None
        );

        // One microsecond below the max advances cleanly to `max_micro`.
        let one_below = MicroTime::from_unix(i64::MAX, 999_998_000);
        assert_eq!(
            strictly_after_micro(one_below, Some(one_below)),
            Some(max_micro)
        );

        // Ordinary second-boundary carry increments seconds by +1 and resets nanos to 0.
        let end_of_sec = MicroTime::from_unix(42, 999_999_000);
        assert_eq!(
            strictly_after_micro(MicroTime::from_unix(42, 0), Some(end_of_sec)),
            Some(MicroTime::from_unix(43, 0))
        );
    }

    #[derive(Clone, Default)]
    struct ProtoLeaseMock {
        lease: Arc<Mutex<Option<Lease>>>,
        creates: Arc<std::sync::atomic::AtomicUsize>,
        updates: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl RkClient for ProtoLeaseMock {
        type Watch = rk_client_api::mock::MockWatchStream;
        type TypedWatch<T: ResourceObject> = rk_client_api::MappedWatchStream<Self::Watch, T>;

        fn preferred_format(&self) -> rk_client_api::ContentFormat {
            rk_client_api::ContentFormat::Protobuf
        }

        async fn get(
            &self,
            _ctx: &RequestContext,
            target: &ObjectRef,
            _opts: &GetOptions,
        ) -> Result<RawObject, ClientError> {
            let guard = self.lease.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(lease) = guard.as_ref() else {
                return Err(ClientError::from(rk_api_meta::Status::not_found(
                    rk_api_meta::GroupResource::new("coordination.k8s.io", "leases"),
                    &target.name,
                )));
            };
            let body =
                LeaseResource(lease.clone()).encode(rk_client_api::ContentFormat::Protobuf)?;
            Ok(RawObject::from_body(body)
                .with_resource_version(lease.metadata.resource_version.clone()))
        }

        async fn create(
            &self,
            _ctx: &RequestContext,
            _collection: &CollectionRef,
            body: rk_client_api::EncodedBody,
            _opts: &CreateOptions,
        ) -> Result<RawObject, ClientError> {
            self.creates.fetch_add(1, Ordering::SeqCst);
            let mut lease = LeaseResource::decode(&body)?.0;
            lease.metadata.uid = "proto-uid-1".to_owned();
            lease.metadata.resource_version = "1".to_owned();
            let encoded =
                LeaseResource(lease.clone()).encode(rk_client_api::ContentFormat::Protobuf)?;
            *self.lease.lock().unwrap_or_else(PoisonError::into_inner) = Some(lease);
            Ok(RawObject::from_body(encoded).with_resource_version("1"))
        }

        async fn update(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            body: rk_client_api::EncodedBody,
            _opts: &UpdateOptions,
        ) -> Result<RawObject, ClientError> {
            self.updates.fetch_add(1, Ordering::SeqCst);
            let mut lease = LeaseResource::decode(&body)?.0;
            lease.metadata.resource_version = "2".to_owned();
            let encoded =
                LeaseResource(lease.clone()).encode(rk_client_api::ContentFormat::Protobuf)?;
            *self.lease.lock().unwrap_or_else(PoisonError::into_inner) = Some(lease);
            Ok(RawObject::from_body(encoded).with_resource_version("2"))
        }

        async fn list(
            &self,
            _ctx: &RequestContext,
            _collection: &CollectionRef,
            _opts: &rk_client_api::ListOptions,
        ) -> Result<rk_client_api::ListResult<RawObject>, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn patch(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _patch: rk_client_api::PatchBody,
            _opts: &rk_client_api::PatchOptions,
        ) -> Result<RawObject, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn delete(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _opts: &rk_client_api::DeleteOptions,
        ) -> Result<rk_client_api::DeleteResult<RawObject>, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn delete_collection(
            &self,
            _ctx: &RequestContext,
            _collection: &CollectionRef,
            _opts: &rk_client_api::DeleteCollectionOptions,
        ) -> Result<rk_client_api::DeleteCollectionResult, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn watch(
            &self,
            _ctx: &RequestContext,
            _collection: &CollectionRef,
            _opts: &rk_client_api::WatchOptions,
        ) -> Result<Self::Watch, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn get_subresource(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _subresource: &rk_client_api::Subresource,
            _opts: &GetOptions,
        ) -> Result<RawObject, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn update_subresource(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _subresource: &rk_client_api::Subresource,
            _body: rk_client_api::EncodedBody,
            _opts: &UpdateOptions,
        ) -> Result<RawObject, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn patch_subresource(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _subresource: &rk_client_api::Subresource,
            _patch: rk_client_api::PatchBody,
            _opts: &rk_client_api::PatchOptions,
        ) -> Result<RawObject, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn create_subresource(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _subresource: &rk_client_api::Subresource,
            _body: rk_client_api::EncodedBody,
            _opts: &CreateOptions,
        ) -> Result<RawObject, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn watch_typed<T: ResourceObject>(
            &self,
            ctx: &RequestContext,
            namespace: NamespaceScope,
            opts: &rk_client_api::WatchOptions,
        ) -> Result<Self::TypedWatch<T>, ClientError> {
            rk_client_api::watch_typed_mapped(self, ctx, namespace, opts).await
        }
    }

    #[tokio::test]
    async fn microtime_overflow_fails_step_without_write_and_preserves_floor() {
        let max_micro = MicroTime::from_unix(i64::MAX, 999_999_000);
        let prev_floor = MicroTime::from_unix(1_767_225_600, 500_000_000);
        let clock = ManualRuntimeClock::paused();
        let mock = ProtoLeaseMock::default();
        let cfg = LeaderElectionConfig::kube_system("overflow-lease", "node-a")
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock)));
        let elector = LeaseElector::new(mock.clone(), cfg).expect("valid elector");

        // 1. Existing Lease at `(i64::MAX, 999_999_000)` on slow-path acquire/takeover:
        //    must fail cleanly BEFORE issuing UPDATE and preserve `prev_floor`.
        *mock.lease.lock().unwrap_or_else(PoisonError::into_inner) = Some(Lease {
            type_meta: TypeMeta::new("coordination.k8s.io/v1", "Lease"),
            metadata: ObjectMeta {
                namespace: "kube-system".to_owned(),
                name: "overflow-lease".to_owned(),
                uid: "proto-uid-existing".to_owned(),
                resource_version: "10".to_owned(),
                ..ObjectMeta::default()
            },
            spec: LeaseSpec {
                holder_identity: Some("node-a".to_owned()),
                lease_duration_seconds: Some(15),
                acquire_time: Some(prev_floor),
                renew_time: Some(max_micro),
                lease_transitions: Some(0),
                strategy: None,
                preferred_holder: None,
            },
        });
        {
            let mut st = elector.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.last_attempted_acquire_time = Some(prev_floor);
            st.last_attempted_renew_time = Some(prev_floor);
        }

        let step = elector.try_acquire_or_renew().await;
        assert!(
            matches!(step, ElectionStep::TransientError(ref e) if e.kind() == ControllerErrorKind::LeaseLost),
            "MicroTime overflow on slow-path must return TransientError(LeaseLost), got {step:?}"
        );
        assert_eq!(mock.creates.load(Ordering::SeqCst), 0);
        assert_eq!(mock.updates.load(Ordering::SeqCst), 0);
        {
            let st = elector.state.lock().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(st.last_attempted_acquire_time, Some(prev_floor));
            assert_eq!(st.last_attempted_renew_time, Some(prev_floor));
        }

        // 2. Fast-path renewal when observed `renew_time == max_micro`:
        //    must fail cleanly BEFORE issuing UPDATE and preserve `prev_floor`.
        let now = RuntimeClock::Manual(Arc::clone(&clock)).now_monotonic();
        let active = LeaseTerm::new(
            Arc::from("node-a"),
            Arc::from("proto-uid-existing"),
            0,
            prev_floor,
            Arc::from("10"),
            now,
            now.saturating_add(Duration::from_secs(10)),
            RuntimeClock::Manual(Arc::clone(&clock)),
        );
        {
            let mut st = elector.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.active_term = Some(active);
        }
        let fast_step = elector.try_acquire_or_renew().await;
        assert!(
            matches!(fast_step, ElectionStep::TransientError(ref e) if e.kind() == ControllerErrorKind::LeaseLost),
            "MicroTime overflow on fast-path renew must return TransientError(LeaseLost), got {fast_step:?}"
        );
        assert_eq!(mock.updates.load(Ordering::SeqCst), 0);
        {
            let st = elector.state.lock().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(st.last_attempted_renew_time, Some(prev_floor));
            assert_eq!(st.last_attempted_acquire_time, Some(prev_floor));
        }

        // 3. CREATE path when `last_attempted_acquire_time == max_micro`:
        //    must fail cleanly BEFORE issuing CREATE and preserve `max_micro`.
        *mock.lease.lock().unwrap_or_else(PoisonError::into_inner) = None;
        {
            let mut st = elector.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.active_term = None;
            st.observed = None;
            st.last_attempted_acquire_time = Some(max_micro);
            st.last_attempted_renew_time = Some(max_micro);
        }
        let create_step = elector.try_acquire_or_renew().await;
        assert!(
            matches!(create_step, ElectionStep::TransientError(ref e) if e.kind() == ControllerErrorKind::LeaseLost),
            "MicroTime overflow on CREATE must return TransientError(LeaseLost), got {create_step:?}"
        );
        assert_eq!(mock.creates.load(Ordering::SeqCst), 0);
        {
            let st = elector.state.lock().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(st.last_attempted_acquire_time, Some(max_micro));
            assert_eq!(st.last_attempted_renew_time, Some(max_micro));
        }
    }
}
