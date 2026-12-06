//! `hybrid` proxy mode: socket LB layered on the always-complete nftables
//! dataplane, with automatic, permanent fallback to nftables-only.
//!
//! The nftables dataplane is programmed first on every sync and is correct
//! on its own; socket LB only short-circuits TCP sockets of the attached
//! node-scoped cgroup and allowed netns set. Therefore *any* fast-path problem
//! degrades to nftables-only instead of failing the proxy:
//!
//! * the loader fails (`InvalidConfig` for missing/root cgroup, `EPERM` /
//!   `EACCES` without `CAP_BPF`, `ENOSYS`, unsupported attach type, verifier
//!   rejection) -> [`FastPathStatus::NftablesOnly`] from the start;
//! * a map sync fails twice in a row (the retry reconciles from the kernel
//!   first) -> the forward programs are detached, then nftables-only.
//!
//! While the committed nftables state is uncertain (a partially applied or
//! ambiguously acknowledged batch, or any apply error), `rk-proxy` calls
//! [`SocketLbSync::suspend`]: every forward rewrite stops immediately
//! ([`FastPathStatus::Suspended`]) and resumes only with the next sync after
//! nftables confirmed a clean commit (R2 P1-1).
//!
//! R3 P1-1: an nftables apply may span several batches, each committed on
//! its own (and a lost acknowledgement can stretch the gap by the receive
//! timeout). So **before** the first batch is sent, `rk-proxy` calls
//! [`SocketLbSync::prepare`] with the target state: every published
//! frontend whose rewrite the target would retire or change is withdrawn
//! (falls through to nftables) for the whole apply, and only the sync after
//! a clean commit re-publishes it. No new connection is ever rewritten to a
//! backend that an already committed batch retired.
//!
//! Neither suspend nor fallback touches reverse translation (R2 P1-4): the
//! `getpeername{4,6}` programs and `rk_sk_revnat` storage stay attached for
//! the lifetime of the [`HybridDataplane`] (the fallen-back backend is
//! retained, not dropped) and, with [`EbpfConfig::pin_dir`], across restarts.

#![forbid(unsafe_code)]

use rk_proxy_model::ProxyState;

use crate::backend::BpfMapBackend;
use crate::desired::{EbpfConfig, NetnsScope};
use crate::error::{EbpfError, EbpfErrorKind};
use crate::sync::{EbpfMapSync, SyncReport};

/// Where the fast path gave up.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum FallbackStage {
    /// Map creation, program load or cgroup attach.
    Load,
    /// A map sync after the programs were attached.
    Sync,
}

/// Why `hybrid` runs nftables-only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FallbackReason {
    /// Load vs runtime sync.
    pub stage: FallbackStage,
    /// Error category.
    pub kind: EbpfErrorKind,
    /// Kernel `errno` (`0` when not a syscall error).
    pub errno: i32,
    /// `true` for missing privilege / kernel support (`EPERM`, `EACCES`,
    /// `ENOSYS`, `EOPNOTSUPP`, non-Linux).
    pub capability: bool,
    /// Human-readable detail.
    pub detail: String,
}

impl FallbackReason {
    fn new(stage: FallbackStage, err: &EbpfError) -> Self {
        Self {
            stage,
            kind: err.kind(),
            errno: err.errno(),
            capability: err.is_capability_error(),
            detail: err.to_string(),
        }
    }
}

/// Current fast-path state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FastPathStatus {
    /// Programs attached and maps in sync with the last state.
    Active,
    /// Programs attached but forward rewrites disabled (empty `rk_netns`,
    /// no master entries) until nftables confirms a clean commit; reverse
    /// translation stays active (R2 P1-1 / P1-4).
    Suspended,
    /// nftables carries all traffic.
    NftablesOnly(FallbackReason),
}

impl FastPathStatus {
    /// `true` while socket LB is attached.
    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Result of one fast-path sync.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FastPathOutcome {
    /// Maps converged.
    Synced(SyncReport),
    /// This sync retired the fast path (forward programs detached).
    FellBack(FallbackReason),
    /// Forward rewrites were disabled pending a clean nftables commit.
    Suspended,
    /// R3 P1-1: before an nftables apply, this many frontends whose rewrite
    /// the target state retires or changes were withdrawn (the others keep
    /// serving) until the next sync after a clean commit.
    Quiesced(usize),
    /// Already nftables-only; nothing to do.
    Inactive,
}

/// Type-erased fast path driven by `rk-proxy` after each nftables apply.
pub trait SocketLbSync: Send {
    /// Converges the socket-LB maps to `state` (resuming forward rewrites
    /// after [`Self::suspend`]); never fails the caller.
    fn sync(&mut self, state: &ProxyState) -> FastPathOutcome;

    /// R3 P1-1: called **before** nftables starts applying `target` (whose
    /// batches may commit one by one): withdraws every forward rewrite that
    /// `target` retires or changes, so none is served while nftables is
    /// part-way through the cutover. The next [`Self::sync`] after a clean
    /// commit re-publishes it. Never fails the caller.
    ///
    /// The default is the conservative [`Self::suspend`] (every forward
    /// rewrite stops).
    fn prepare(&mut self, _target: &ProxyState) -> FastPathOutcome {
        self.suspend()
    }

    /// Immediately disables every forward rewrite because the committed
    /// nftables state is uncertain, keeping reverse `getpeername`
    /// translation intact; never fails the caller (a failed suspend detaches
    /// the forward programs instead).
    fn suspend(&mut self) -> FastPathOutcome;

    /// Current status.
    fn status(&self) -> &FastPathStatus;
}

/// Socket LB over any [`BpfMapBackend`], with graceful nftables fallback.
#[derive(Debug)]
pub struct HybridDataplane<B> {
    sync: Option<EbpfMapSync<B>>,
    status: FastPathStatus,
    /// The backend after a runtime fallback: forward programs detached,
    /// reverse translation still attached for established sockets.
    retained: Option<B>,
}

impl<B: BpfMapBackend> HybridDataplane<B> {
    /// Builds the dataplane from a loader result: `Err` selects
    /// nftables-only with the classified reason.
    #[must_use]
    pub fn from_load(loaded: Result<B, EbpfError>, cfg: EbpfConfig) -> Self {
        match loaded {
            Ok(backend) => Self {
                sync: Some(EbpfMapSync::new(backend, cfg)),
                status: FastPathStatus::Active,
                retained: None,
            },
            Err(e) => Self {
                sync: None,
                status: FastPathStatus::NftablesOnly(FallbackReason::new(FallbackStage::Load, &e)),
                retained: None,
            },
        }
    }

    /// Current status.
    #[must_use]
    pub fn status(&self) -> &FastPathStatus {
        &self.status
    }

    /// The map synchroniser while active.
    #[must_use]
    pub fn map_sync(&self) -> Option<&EbpfMapSync<B>> {
        self.sync.as_ref()
    }

    /// Mutable map synchroniser while active.
    pub fn map_sync_mut(&mut self) -> Option<&mut EbpfMapSync<B>> {
        self.sync.as_mut()
    }

    /// The backend retained after a runtime fallback (forward programs
    /// detached, reverse translation still attached).
    #[must_use]
    pub fn retained_backend(&self) -> Option<&B> {
        self.retained.as_ref()
    }

    /// Converges the maps; retries once (reconciling from the kernel) and
    /// otherwise detaches the forward programs and falls back to
    /// nftables-only. Resumes forward rewrites after [`Self::suspend`].
    pub fn sync(&mut self, state: &ProxyState) -> FastPathOutcome {
        let Some(sync) = self.sync.as_mut() else {
            return FastPathOutcome::Inactive;
        };
        let err = match sync.sync(state) {
            Ok(report) => {
                self.status = FastPathStatus::Active;
                return FastPathOutcome::Synced(report);
            }
            Err(first) => match sync.sync(state) {
                Ok(report) => {
                    self.status = FastPathStatus::Active;
                    return FastPathOutcome::Synced(report);
                }
                Err(second) => {
                    if first.errno() == second.errno() {
                        second
                    } else {
                        first
                    }
                }
            },
        };
        self.fall_back(&err)
    }

    /// Disables every forward rewrite (empties `rk_netns`, then removes the
    /// master entries) while keeping reverse translation; a failed suspend
    /// detaches the forward programs instead (R2 P1-1).
    pub fn suspend(&mut self) -> FastPathOutcome {
        let Some(sync) = self.sync.as_mut() else {
            return FastPathOutcome::Inactive;
        };
        match sync.suspend_forward() {
            Ok(_) => {
                self.status = FastPathStatus::Suspended;
                FastPathOutcome::Suspended
            }
            Err(err) => self.fall_back(&err),
        }
    }

    /// R3 P1-1: before an nftables apply of `target`, withdraws every
    /// published frontend `target` would retire or change
    /// ([`EbpfMapSync::quiesce_retiring`]); already suspended stays
    /// suspended. A failed withdrawal suspends every forward rewrite
    /// instead (and a failed suspend detaches the forward programs).
    pub fn prepare(&mut self, target: &ProxyState) -> FastPathOutcome {
        let Some(sync) = self.sync.as_mut() else {
            return FastPathOutcome::Inactive;
        };
        if self.status == FastPathStatus::Suspended {
            return FastPathOutcome::Suspended;
        }
        if sync.needs_reconcile() {
            return self.suspend();
        }
        match sync.quiesce_retiring(target) {
            Ok(n) => FastPathOutcome::Quiesced(n),
            Err(_) => self.suspend(),
        }
    }

    fn fall_back(&mut self, err: &EbpfError) -> FastPathOutcome {
        let reason = FallbackReason::new(FallbackStage::Sync, err);
        self.status = FastPathStatus::NftablesOnly(reason.clone());
        // Detach only the forward programs and RETAIN the backend: dropping a
        // Linux backend would also close the `getpeername{4,6}` links and
        // change `peer_addr()` of established sockets (R2 P1-4).
        if let Some(mut s) = self.sync.take() {
            s.detach();
            self.retained = Some(s.into_backend());
        }
        FastPathOutcome::FellBack(reason)
    }
}

impl<B: BpfMapBackend> SocketLbSync for HybridDataplane<B> {
    fn sync(&mut self, state: &ProxyState) -> FastPathOutcome {
        Self::sync(self, state)
    }

    fn prepare(&mut self, target: &ProxyState) -> FastPathOutcome {
        Self::prepare(self, target)
    }

    fn suspend(&mut self) -> FastPathOutcome {
        Self::suspend(self)
    }

    fn status(&self) -> &FastPathStatus {
        Self::status(self)
    }
}

/// Opens the real kernel fast path for `cfg` (Linux: [`crate::LinuxSocketLb`]),
/// resolving [`NetnsScope::CurrentNetns`] via `SO_NETNS_COOKIE` and selecting
/// nftables-only on any validation or load failure.
#[must_use]
pub fn open_hybrid(mut cfg: EbpfConfig) -> HybridDataplane<Box<dyn BpfMapBackend>> {
    let loaded = load_kernel_backend(&mut cfg);
    HybridDataplane::from_load(loaded, cfg)
}

#[cfg(target_os = "linux")]
fn load_kernel_backend(cfg: &mut EbpfConfig) -> Result<Box<dyn BpfMapBackend>, EbpfError> {
    // Validate cgroup first so invalid/root cgroup paths fail immediately with InvalidConfig.
    let _ = cfg.validated_cgroup_path()?;
    if matches!(cfg.netns_scope, NetnsScope::CurrentNetns) {
        let cookie = crate::linux::LinuxSocketLb::current_netns_cookie()?;
        cfg.netns_scope = NetnsScope::Allowed(vec![cookie]);
    }
    // R2 P1-5: the proxy runs in the host network namespace; deny it.
    if let NetnsScope::PodNetns { host_netns_cookies } = &mut cfg.netns_scope {
        if host_netns_cookies.is_empty() {
            host_netns_cookies.push(crate::linux::LinuxSocketLb::current_netns_cookie()?);
        }
    }
    crate::linux::LinuxSocketLb::open(cfg).map(|lb| Box::new(lb) as Box<dyn BpfMapBackend>)
}

#[cfg(not(target_os = "linux"))]
fn load_kernel_backend(_cfg: &mut EbpfConfig) -> Result<Box<dyn BpfMapBackend>, EbpfError> {
    let _ = NetnsScope::CurrentNetns;
    Err(EbpfError::new(
        EbpfErrorKind::Unsupported,
        crate::error::ENOSYS,
        "socket LB requires Linux cgroup v2 + bpf(2)",
    ))
}
