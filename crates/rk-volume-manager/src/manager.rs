//! [`VolumeManager`]: one actor task per [`UniqueVolumeName`].
//!
//! Every volume key owns exactly one actor; the actor is the only code that
//! issues operations for that volume, so `NodeStageVolume` /
//! `NodePublishVolume` / `NodeUnpublishVolume` / `NodeUnstageVolume` on the
//! same volume are serialized *by construction*, while different volumes
//! progress concurrently. Each actor loop:
//!
//! 1. under the state lock, plans the next step from DSW vs ASW and marks the
//!    transitional ASW state (`Staging`, `Publishing`, ...);
//! 2. executes it without the lock (blocking filesystem work on the blocking
//!    pool, CSI RPCs through the [`VolumeBackend`]);
//! 3. records the outcome; failures leave the *uncertain* state in place and
//!    back off exponentially (CSI calls are idempotent). Every operation
//!    backs off **its own slot** only ([`Slot`]: one target's publish or
//!    unpublish, or one volume-wide step): the actor never sleeps on a
//!    failure, it waits for the earliest slot to become eligible or for a
//!    nudge (upstream reconciles every `(volume, pod)` independently).
//!
//! Scheduling (rc17 audit2 RC16FC-05-K): target operations (publish,
//! refresh, unpublish alike) take turns round-robin from a per-volume
//! cursor, so however slowly two targets fail, a third one reaches the
//! driver within one rotation. A selected operation keeps its turn through
//! its preflight; a back-off only decides whether a target is eligible when
//! the cursor reaches it. Retries draw from one token bucket shared by
//! every actor ([`VolumeManagerConfig::retry_rate`]), and retry delays are
//! jittered (never above their cap), so many failing volumes neither
//! synchronize nor exceed an aggregate retry rate.
//!
//! Error scope (rc17 audit2 RC16FC-05-L): a target's failure is the
//! target's own. A staged `NodePublishVolume` refused with
//! `FAILED_PRECONDITION` never demotes the shared stage: the CSI spec gives
//! that code to a missing staging path but drivers also use it for
//! target-specific refusals (a single-writer volume published elsewhere, a
//! read-only symlink), and upstream never demotes a globally mounted device
//! on a publish error. It queues a separate stage verify instead: an
//! idempotent `NodeStageVolume` re-call (the spec requires `OK` for an
//! identical, existing stage; upstream re-issues it after reconstruction)
//! on its own turn and back-off, so a missing stage-only Secret holds only
//! the verify. Only a *confirmed* loss (the stage was journaled as a mount
//! point and the mount table no longer shows it) demotes the stage.
//!
//! Ordering rules enforced by the planner:
//! * teardown of pods that no longer want the volume comes first;
//! * `NodeStageVolume` precedes any `NodePublishVolume` when the driver
//!   advertises `STAGE_UNSTAGE_VOLUME`;
//! * `NodeUnstageVolume` only runs once *no* pod holds a publication (in any
//!   state) and no pod desires the volume, and never while reconstruction
//!   found an unattributed live pod mount ([`VolumeManager::unresolved_mounts`]);
//! * reconstructed state is never torn down before
//!   [`VolumeManager::mark_desired_state_populated`] (or the kubelet's
//!   explicit [`VolumeManager::remove_pod`]);
//! * a live CSI publication recovered at startup, and a `requiresRepublish`
//!   one the kubelet re-processed, is published again (idempotent
//!   `NodePublishVolume`, current secrets and publish context) without any
//!   ownership change; a failure keeps the mount;
//! * an owed ownership walk is durable (`rkOwnershipOwed` in the pending
//!   journal) and never completed on an uncertain sharing state.
//!
//! Per-consumer state: one actor and one global stage per
//! `(driver, volume_handle)`, but every pod keeps its own [`DesiredMount`]
//! (its own `readOnly`, publish secrets / context, access mode, `fsGroup`)
//! and its durable on-disk directory (PV name, like stock kubelet) separate
//! from its pod-local volume alias. Stage owners are derived, never
//! journaled (rc17 audit2 r8 S1, like upstream): a stage belongs to its
//! desired pods and to every pod whose journal references it (its pending
//! journal is durable before its `NodePublishVolume`). The global record
//! holds stage state only, and a stage is unstaged only behind a synced
//! desired state and a matching record ([`unstage_step`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::hash::BuildHasher as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rk_csi_node::csi::{
    CapacityRange, NodeExpandVolumeRequest, NodePublishVolumeRequest, NodeStageVolumeRequest,
    NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest,
};
use rk_csi_node::{Code, NodeCapabilities, Status};
use tokio::sync::{Notify, watch};
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::backend::{CsiOperation, VolumeBackend};
use crate::csi_block;
use crate::error::{Error, ErrorKind, Result};
use crate::fsops::{self, MemoryBacking, MemoryPolicy};
use crate::journal::{DurableDirs, JournalState, VolData};
use crate::mountinfo::{MountInfoSource, MountTable};
use crate::observe::{self, Observed, Root};
use crate::paths::{CSI_MOUNT_DIR, KubeletPaths, VOL_DATA_TMP_FILE};
use crate::reconstruct::{ReconstructionReport, Rescan, reconstruct, rescan_pod_tree};
use crate::state::{
    ActualPodMount, ActualStateOfWorld, ActualVolume, CsiIdentity, DesiredMount,
    DesiredStateOfWorld, DesiredVolume, GlobalMountState, PodMountState, StageLayout, VolumeStatus,
};
use crate::types::{
    CsiVolumeSpec, FsGroupPolicy, MountState, NodeExpansion, PodUid, PodVolumes, RuntimeUse,
    UniqueVolumeName, VolumePlugin, VolumeSpec,
};

/// Volume manager configuration.
#[derive(Clone, Debug)]
pub struct VolumeManagerConfig {
    /// Kubelet root (`/var/lib/kubelet`); created if missing.
    pub kubelet_root: PathBuf,
    /// Node name (journals, diagnostics).
    pub node_name: String,
    /// First retry delay after a failed operation.
    pub initial_backoff: Duration,
    /// Retry delay cap (upstream `2m2s`).
    pub max_backoff: Duration,
    /// Retry delay cap of one failed (or held) publish / unpublish target
    /// (rc17 audit2 RC16FC-05-K): a target whose obstacle went away (a
    /// foreign cover unmounted, a hold lifted) is set up within this
    /// delay, never after a volume-wide `2m2s` back-off; each kubelet sync
    /// of the pod ([`VolumeManager::add_pod`]) also retries its held
    /// publish targets at once.
    pub max_target_backoff: Duration,
    /// Retries per second all volume actors may start together (a token
    /// bucket refilled at this rate; first attempts are never limited).
    pub retry_rate: u32,
    /// Retries the shared bucket holds at most (burst).
    pub retry_burst: u32,
    /// How `emptyDir{medium: Memory}` and memory-backed payload volumes
    /// (Secrets, bound tokens) get their size-capped `tmpfs`.
    pub memory_backing: MemoryBacking,
    /// Degrade memory-backed volumes to a disk directory when the `tmpfs`
    /// cannot be mounted. **Off by default**: a Secret must never silently
    /// land on disk; the setup error is surfaced instead (the pod stays
    /// `ContainerCreating` with the error in `wait_for_pod_volumes_mounted`).
    pub allow_disk_fallback_for_memory_volumes: bool,
}

impl VolumeManagerConfig {
    /// Defaults for `kubelet_root` / `node_name`.
    #[must_use]
    pub fn new(kubelet_root: impl Into<PathBuf>, node_name: &str) -> Self {
        Self {
            kubelet_root: kubelet_root.into(),
            node_name: node_name.to_owned(),
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(122),
            max_target_backoff: Duration::from_secs(5),
            retry_rate: 20,
            retry_burst: 40,
            memory_backing: MemoryBacking::Tmpfs,
            allow_disk_fallback_for_memory_volumes: false,
        }
    }

    fn memory_policy(&self) -> MemoryPolicy {
        MemoryPolicy {
            backing: self.memory_backing,
            allow_disk_fallback: self.allow_disk_fallback_for_memory_volumes,
        }
    }
}

struct ActorEntry {
    notify: Arc<Notify>,
    abort: AbortHandle,
}

/// Why an unresolved hold (see [`VolumeManager::unresolved_mounts`]) exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HoldKind {
    /// A live pod mount no journal accounts for (or a live mount found on
    /// a pending orphan): held while anything not attributed to a
    /// driver-confirmed (`Published`) publication is mounted beneath it.
    /// Once nothing is, a hold on an unowned pod CSI volume directory (or
    /// its `mount` target) becomes a pending orphan, so the directory left
    /// behind is still removed.
    Mount,
    /// A `pods/` directory that could not be enumerated (or a pod CSI
    /// volume directory whose `vol_data.json` could not be read): held
    /// until a re-scan of it (by the hold re-scanner or before an unstage)
    /// completes without an I/O error or a missing journal under an
    /// unattributed live mount. That re-scan loads and
    /// adopts the journals it was hiding, and only then does the hold
    /// degrade to a [`HoldKind::Mount`] hold. An empty mount table alone
    /// never clears it.
    Unreadable,
}

/// One schedulable unit of a volume actor, with its own back-off.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Slot {
    /// The recreation of an absent global record ([`Op::Restore`]).
    Restore,
    /// The driver's capability probe.
    Caps,
    /// `NodeStageVolume` of a stage that is not (or no longer) staged.
    Stage,
    /// The stage verify of a staged volume ([`ActualVolume::stage_verify`]).
    Verify,
    /// `NodeUnstageVolume`.
    Unstage,
    /// The publish / refresh / unpublish of target `(pod, directory)`.
    Target(PodUid, String),
}

/// Retry back-off of one slot's failed (or held) operation.
#[derive(Clone, Copy, Debug)]
struct SlotBackoff {
    /// The backed-off op is an unpublish: a publish back-off never delays
    /// the target's teardown, nor the other way round.
    unpublish: bool,
    failures: u32,
    until: Instant,
    /// The retry was denied a token and holds a reservation at `until`
    /// instead ([`RetryBudget::reserve`]): it runs then without drawing
    /// again.
    granted: bool,
    waiting_report: bool,
}

/// The retry budget every volume actor draws from
/// ([`VolumeManagerConfig::retry_rate`]): a generic cell rate algorithm
/// over exact (sub-millisecond) time. A retry over the budget is not
/// refused but *scheduled*: it reserves the next free emission time, so
/// denied retries run in arrival order and none can be starved by others
/// racing for each refill (rc17 audit2 RC16FC-05-rate-fairness).
#[derive(Clone, Copy, Debug, Default)]
struct RetryBudget {
    /// Theoretical arrival time of the next retry (`None`: idle, full).
    tat: Option<Instant>,
}

impl RetryBudget {
    /// One retry at `now`: `Ok` when it may run now, else the reserved
    /// time it runs at (committed: later retries queue behind it).
    fn reserve(
        &mut self,
        now: Instant,
        rate: u32,
        burst: u32,
    ) -> core::result::Result<(), Instant> {
        let interval = Duration::from_secs(1) / rate.max(1);
        let tolerance = interval.saturating_mul(burst.max(1).saturating_sub(1));
        let tat = self.tat.map_or(now, |t| t.max(now));
        let allowed_at = tat.checked_sub(tolerance).unwrap_or(now);
        self.tat = Some(tat + interval);
        if allowed_at <= now {
            Ok(())
        } else {
            Err(allowed_at)
        }
    }
}

/// A complete API inventory can include pods whose workers have not
/// registered a desire yet. Only the all-registered contract can use an
/// empty local desired state as permission to unstage a recovered volume.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Population {
    #[default]
    Pending,
    Inventory,
    AllRegistered,
}

#[derive(Default)]
struct State {
    dsw: DesiredStateOfWorld,
    asw: ActualStateOfWorld,
    actors: BTreeMap<UniqueVolumeName, ActorEntry>,
    /// Unattributed live pod mounts / unreadable pod dirs found by
    /// reconstruction: `NodeUnstageVolume` is held while anything
    /// unattributed is mounted beneath one of them.
    holds: BTreeMap<PathBuf, HoldKind>,
    /// Journal-less pod CSI volume directories a hold re-scan found while
    /// their pod still desired them but no in-memory publication owned
    /// them yet (e.g. the driver's capability probe keeps failing). They
    /// never block `NodeUnstageVolume` by themselves (only a live mount
    /// beneath one, or a failed removal, does), but the hold re-scanner
    /// keeps re-checking them until a publication owns the directory, or
    /// the pod no longer wants it and it is removed (or is gone), so
    /// [`VolumeManager::is_pod_unmounted`] can become `true`. A live
    /// unattributed mount found on one turns it into a [`HoldKind::Mount`]
    /// hold (never released by a mere `Publishing` intent).
    pending_orphans: BTreeSet<(PodUid, String)>,
    stale_globals: BTreeSet<(String, String)>,
    /// Recovered volume identities discovered by runtime hold re-scans,
    /// drained by [`VolumeManager::take_rescanned_volumes`] for the CSI gate.
    rescanned_volumes: Vec<crate::reconstruct::RecoveredVolume>,
    /// The hold re-scanner task (see [`run_hold_rescanner`]), while any
    /// hold (of either kind) or pending orphan exists.
    rescanner: Option<AbortHandle>,
    /// A clean hold scan left an ownerless UID waiting for its actor or
    /// directory sync. Retry against current journals with the scan backoff.
    retry_pending_promotion: bool,
    /// Bumped whenever [`VolumeManager::reconstruct`] records (or upgrades
    /// to) a [`HoldKind::Unreadable`] hold. `reconstruct()` does not take
    /// [`Shared::scan`], so a hold-check pass whose snapshot predates a bump
    /// never degrades or drops a currently unreadable hold (see
    /// [`update_holds`]); the next pass re-scans it.
    hold_epoch: u64,
    /// Volumes with a `NodeExpandVolume` in flight
    /// ([`VolumeManager::expand_pod_volume`]): their actor starts no
    /// stage / unstage / publish / unpublish until the expansion ends, and
    /// a second expansion of the same volume waits for the first.
    expanding: BTreeSet<UniqueVolumeName>,
    /// Volumes with an out-of-lock legacy journal conservation write in flight
    /// (`add_pod`, `update_pod_volumes`, `observe_first`, or `preflight`):
    /// serialized against all actor journal writers (`run_actor` / `preflight`
    /// park while present, and every release notifies the volume's actor).
    conserving: BTreeSet<UniqueVolumeName>,
    /// Monotonic token for in-flight out-of-lock pod registrations.
    reg_seq: u64,
    /// In-flight out-of-lock pod registrations (`(pod, token) -> superseded`),
    /// marked superseded by concurrent `remove_pod`, `add_pod`, or
    /// `update_pod_volumes` commits for the same pod.
    in_flight_regs: BTreeMap<(PodUid, u64), bool>,
    /// Volumes whose actor is running a stage / unstage / publish /
    /// unpublish ([`excludes_expansion`]): a `NodeExpandVolume` waits for
    /// it.
    exclusive: BTreeSet<UniqueVolumeName>,
    /// Largest size a `NodeExpandVolume` of each volume succeeded with on
    /// this node (monotonic, kept under the expansion lease): a later
    /// request for no more than that is answered without an RPC, so a
    /// delayed smaller request (another pod sharing the volume) can never
    /// shrink a quota-style driver's volume. Dropped once the volume is
    /// unstaged or gone from the node.
    expanded: BTreeMap<UniqueVolumeName, i64>,
    // RC16FC-05-R10-05. The node runs one serial inventory loop. Only
    // candidates in its snapshot, still in the same ownership generation,
    // may gain release permission. None for synchronous, exhaustive callers.
    inventory: Option<BTreeSet<UniqueVolumeName>>,
    population: Population,
    /// Journal changes overlapping a reconstruction pass. A cancelled
    /// scan drops its collection without leaving a growing change log.
    scanning: std::sync::Weak<Mutex<BTreeSet<UniqueVolumeName>>>,
    /// A hold or pending-orphan read can overlap a full reconstruction.
    hold_scan: std::sync::Weak<Mutex<BTreeSet<UniqueVolumeName>>>,
    /// Volumes the last successful node status update reported in use
    /// ([`VolumeManager::mark_volumes_reported_in_use`], upstream
    /// `MarkVolumesAsReportedInUse`): an attachable volume is staged only
    /// while in this set (rc17 audit2 r10 (A), RC16FC-05-R9-02).
    reported: BTreeSet<UniqueVolumeName>,
    /// A reconstruction pass ran ([`VolumeManager::reconstruct`]).
    scanned: bool,
    /// The last reconstruction pass was incomplete: why, as an operator
    /// hint naming the failed path (rc17 audit2 r10 (A), RC16FC-05-R9-01).
    scan_hint: Option<String>,
    /// Pods the kubelet removed explicitly ([`VolumeManager::remove_pod`])
    /// since they were last added: their reconstructed publications and
    /// stage pins may be released before the whole desired state is
    /// populated, so one pod's deletion never waits on another pod that
    /// was not re-added yet (or is temporarily unplannable). Entries leave
    /// once the pod is added again or holds nothing any more.
    released: BTreeSet<PodUid>,
    /// Only a subset has been refreshed since reconstruction.
    partial: BTreeSet<PodUid>,
    /// Keep the exact teardown record across RPC failures and retries.
    unstaging: BTreeMap<UniqueVolumeName, VolData>,
    /// Per-slot retry back-off (rc17 audit2 RC16FC-05-K, -05-L): a slot in
    /// back-off is skipped when its turn comes; nothing else waits on it.
    backoff: BTreeMap<(UniqueVolumeName, Slot), SlotBackoff>,
    /// Per-volume round-robin cursor: the last slot that had a turn.
    cursor: BTreeMap<UniqueVolumeName, Slot>,
    /// Shared retry token bucket.
    retries: RetryBudget,
    /// Mounted global stage directories reconstruction found without a
    /// global journal, by `(driver, sha256(volume handle))` (rc17 audit2
    /// RC16FC-05-D-journal, r7 I3): never unstaged or removed; a desired
    /// volume of the same driver and handle hash adopts one
    /// ([`adopt_unrecorded`]).
    unrecorded: BTreeMap<(String, String), PathBuf>,
    /// Per-target holds (`pod_uid -> {spec_name}`) applied when kubelet
    /// resolution fails or waits for a CSI volume (PR52-A2-04-R4-01,
    /// PR52-A2-04-R4-02). While held, neither first setup nor republish runs
    /// (including in-flight async preflights) and backoff is not accelerated,
    /// while existing desired membership, pins, and uncertain publications
    /// stay intact until resumed with fresh inputs or torn down.
    held_targets: BTreeMap<PodUid, BTreeSet<String>>,
    /// Global monotonic counter for [`Self::target_epoch`].
    next_epoch: u64,
    /// Per-target mutation epoch `(pod, spec_name) -> epoch`, bumped on every
    /// `add_pod_with_holds`, `update_pod_volumes_with_holds`,
    /// `hold_pod_targets`, and cleared on `remove_pod` (REFRESH-MGR-19FC-01).
    target_epoch: BTreeMap<(PodUid, String), u64>,
    closed: bool,
}

impl State {
    fn is_target_held(&self, pod: &PodUid, spec_name: &str) -> bool {
        self.held_targets
            .get(pod)
            .is_some_and(|names| names.contains(spec_name))
    }

    fn target_epoch_of(&self, pod: &PodUid, spec_name: &str) -> u64 {
        self.target_epoch
            .get(&(pod.clone(), spec_name.to_owned()))
            .copied()
            .unwrap_or(0)
    }

    fn bump_target_epoch(&mut self, pod: &PodUid, spec_name: &str) {
        self.next_epoch = self.next_epoch.saturating_add(1);
        self.target_epoch
            .insert((pod.clone(), spec_name.to_owned()), self.next_epoch);
    }

    fn remove_pod_epochs(&mut self, pod: &PodUid) {
        self.target_epoch.retain(|(p, _), _| p != pod);
    }
}

/// Snapshot captured atomically under `st` lock inside [`begin`] and
/// rechecked synchronously immediately before CSI RPC dispatch (with zero
/// intervening `.await`) so a concurrent hold, removal, newer spec, or
/// hold-then-release cancels stale dispatch without marking a driver call,
/// losing prior pins/obligations, or charging a fresh plan
/// (REFRESH-MGR-19FC-01).
#[derive(Clone, Debug, Default)]
struct BeginGuard {
    publish_epoch: u64,
    publish_was_undispatched: bool,
    publish_prev_state: Option<PodMountState>,
    stage_source: Option<(PodUid, String, u64)>,
    stage_consumers: Vec<(PodUid, String, u64)>,
    stage_was_dispatched: bool,
    stage_had_pv: bool,
    stage_mount_group_cap: bool,
}

struct Shared<B> {
    config: VolumeManagerConfig,
    paths: KubeletPaths,
    root: File,
    backend: B,
    mounts: Arc<dyn MountInfoSource>,
    /// Zero-cache journal directory-chain `fsync`er (+ test fault hooks).
    durable: DurableDirs,
    runtime: tokio::runtime::Handle,
    /// Serializes [`check_unresolved_holds`] passes (unstages and the hold
    /// re-scanner), so two scans never apply stale filesystem reads over
    /// each other's results.
    scan: tokio::sync::Mutex<()>,
    state: Mutex<State>,
    changed: watch::Sender<u64>,
    /// Bumped whenever an ownerless reconstructed stage needs the caller's
    /// complete pod list again ([`VolumeManager::reconcile_signal`]).
    reconcile: watch::Sender<u64>,
    /// Per-manager seed of the retry jitter.
    jitter: std::collections::hash_map::RandomState,
}

/// Kubelet volume manager (see the module docs).
pub struct VolumeManager<B: VolumeBackend> {
    shared: Arc<Shared<B>>,
}

impl<B: VolumeBackend> std::fmt::Debug for VolumeManager<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VolumeManager")
            .field("root", &self.shared.paths.root())
            .finish_non_exhaustive()
    }
}

/// One planned step.
#[derive(Clone, Debug)]
enum Op {
    Capabilities {
        driver: String,
    },
    Stage {
        spec: CsiVolumeSpec,
        /// The desired pods the stage is for (the backend resolves the
        /// stage's inputs through one of them; never journaled).
        consumers: Vec<PodUid>,
        /// `volume_mount_group` (driver has `VOLUME_MOUNT_GROUP`).
        mount_group: Option<u32>,
        /// A stage verify ([`ActualVolume::stage_verify`]): the volume stays
        /// `Staged` throughout, and a confirmed loss demotes it.
        verify: bool,
    },
    Unstage {
        csi: CsiIdentity,
    },
    Publish {
        pod: PodUid,
        /// The pod's own desired mount (its own spec / publish settings).
        mount: DesiredMount,
        staged: bool,
        mount_group: bool,
        /// How an existing target is treated ([`Live`]).
        live: Live,
        /// The publication completed before ([`ActualPodMount::completed_once`]):
        /// this setup never walks ownership (rc17 audit2 r8 S2).
        completed_once: bool,
    },
    Unpublish {
        pod: PodUid,
        plugin: VolumePlugin,
        csi: Option<CsiIdentity>,
        undispatched: bool,
        journal_pv: Option<String>,
        journal_pv_uid: Option<String>,
        dir_name: String,
    },
    /// Recreates the absent global record of a `Staged` stage from the
    /// identity that proved it ([`crate::ActualVolume::unrecorded`]) and an
    /// intact stage (rc17 audit2 r8 S1, RC16FC-05-D-adopt / I3).
    Restore {
        csi: CsiIdentity,
        pv_name: String,
        pv_uid: String,
    },
}

/// How a CSI publish treats its existing target ([`publish_csi`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Live {
    /// A first setup: `pending` journal (ownership owed), bind, walk.
    No,
    /// A republish of a live publication (recovered at startup, or
    /// `requiresRepublish`): the journal stays `complete` and no ownership
    /// is ever applied, while its target is still mounted.
    Yes,
    /// A confirmed-lost target ([`ActualPodMount::lost`]): a first setup
    /// (journal `pending` first) whatever `requiresRepublish` says; only
    /// its ownership walk follows the pod's runtime use (in use: none, no
    /// sandbox: walked, unknown: held; rc17 audit2 RC16FC-05-J-repair).
    Lost(RuntimeUse),
}

enum Plan {
    Exit,
    Idle,
    /// The op, and the slot whose turn it takes.
    Run(Box<Op>, Slot),
}

/// How a CSI publish of `dm` treats `have`, the existing publication at
/// its target ([`Live`]).
fn live_kind(have: Option<&ActualPodMount>, dm: &DesiredMount) -> Live {
    match have {
        Some(m) if m.lost => Live::Lost(dm.runtime_use),
        Some(m)
            if (m.recovered && m.state == PodMountState::Publishing)
                || (m.remount && m.state == PodMountState::Published) =>
        {
            Live::Yes
        }
        _ => Live::No,
    }
}

/// How a publish treated as `how` (after its target's observation, see
/// [`settle_live`]) proceeds: `(live, owed)`, whether it republishes the
/// existing target without a walk, and whether a first setup owes the
/// ownership walk the `fsGroup` policy asks for (`walk`).
///
/// A confirmed-lost target (rc17 audit2 RC16FC-05-J-repair) is a first
/// setup whose walk follows the pod's runtime use (upstream `local`
/// `SetUpAt`: a volume in use keeps its ownership). A legacy (rc16)
/// journal is never classified here: it is foreign and held (rc17 audit2
/// r10 (E)).
///
/// rc17 audit2 r8 S2: `walk` is owed only by a publication's first-ever
/// completion ([`ActualPodMount::completed_once`], the sticky
/// `rkEverCompleted` of its pod journal). A re-setup, repair or rebind of
/// a publication that completed before never walks, whatever its runtime
/// use (RC16FC-05-I-restart: a target lost before a restart is set up
/// again without changing the files a running container may still use).
/// [parity] Upstream re-applies ownership on every `SetUp`; this is the
/// conservative difference: ownership is applied once per publication.
///
/// # Errors
/// A lost target that would owe a walk while its pod's runtime use is
/// unknown (held).
fn publish_decision(how: Live, walk: bool, target: &Path) -> Result<(bool, bool)> {
    match how {
        Live::Yes => Ok((true, false)),
        // Only the walk needs the pod's runtime use: with nothing to walk
        // the lost target is set up again at once.
        Live::Lost(RuntimeUse::Unknown) if walk => Err(lost_held(target)),
        Live::Lost(RuntimeUse::InUse) => Ok((false, false)),
        Live::No | Live::Lost(RuntimeUse::NotInUse | RuntimeUse::Unknown) => Ok((false, walk)),
    }
}

/// Whether `slot` of `key` may run its op (`unpublish`: a target's
/// teardown) at `now`: not backing off.
fn slot_ready(
    st: &State,
    key: &UniqueVolumeName,
    slot: &Slot,
    unpublish: bool,
    now: Instant,
) -> bool {
    !st.backoff
        .get(&(key.clone(), slot.clone()))
        .is_some_and(|b| b.unpublish == unpublish && b.until > now)
}

/// Whether `slot` of `key` is currently a held desired target.
fn is_slot_held(st: &State, key: &UniqueVolumeName, slot: &Slot) -> bool {
    match slot {
        Slot::Target(pod, dir) => st
            .dsw
            .volume(key)
            .and_then(|d| d.pods.get(pod))
            .is_some_and(|dm| dm.dir_name == *dir && st.is_target_held(pod, &dm.spec_name)),
        _ => false,
    }
}

/// Whether `op` is blocked by per-target holds (first setup, republish, stage,
/// or stage verification whose every desired consumer is held).
fn is_op_held(st: &State, key: &UniqueVolumeName, op: &Op) -> bool {
    match op {
        Op::Publish { pod, mount, .. } => st.is_target_held(pod, &mount.spec_name),
        Op::Stage { .. } => st.dsw.volume(key).is_some_and(|d| {
            !d.pods.is_empty()
                && d.pods
                    .iter()
                    .all(|(p, dm)| st.is_target_held(p, &dm.spec_name))
        }),
        _ => false,
    }
}

/// The earliest end of a back-off of `key` after `now`.
fn next_retry(st: &State, key: &UniqueVolumeName, now: Instant) -> Option<Instant> {
    st.backoff
        .iter()
        .filter(|((k, slot), b)| {
            k == key && b.until > now && (b.unpublish || !is_slot_held(st, key, slot))
        })
        .map(|(_, b)| b.until)
        .min()
}

/// The slot `op` (planned in the turn of `turn`) is charged to, and
/// whether it is a teardown: a capability probe or stage a publish needs
/// first is the volume's own step.
fn charge(op: &Op, turn: &Slot) -> (Slot, bool) {
    match op {
        Op::Capabilities { .. } => (Slot::Caps, false),
        Op::Stage { verify: false, .. } => (Slot::Stage, false),
        Op::Stage { verify: true, .. } => (Slot::Verify, false),
        Op::Unstage { .. } => (Slot::Unstage, false),
        Op::Restore { .. } => (Slot::Restore, false),
        Op::Unpublish { .. } => (turn.clone(), true),
        Op::Publish { .. } => (turn.clone(), false),
    }
}

/// Whether `op` ends its slot's turn (the cursor moves past it): target
/// operations and the stage verify do; a prerequisite (capabilities, a
/// first stage) keeps the publish's turn.
fn ends_turn(op: &Op) -> bool {
    matches!(
        op,
        Op::Publish { .. } | Op::Unpublish { .. } | Op::Stage { verify: true, .. }
    )
}

/// What remains to be reconciled after withdrawing a queued operation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CancelledIntent {
    /// No earlier intent, and nothing left to remove.
    Absent,
    /// The just-created journal is gone. Cleanup must retry without an RPC.
    Layout,
    /// An earlier operation, replacement, mount or uncertain read still
    /// requires the normal identity-checked teardown.
    Retained,
}

enum Outcome {
    Done,
    Caps(NodeCapabilities),
    /// A stage verify (or a record restore) found the stage lost: recorded
    /// as a mount point, no longer one (or another root is there).
    StageLost,
    /// A completed stage: whether it is a mount point, its root, and whether
    /// its committed global journal holds an established `rkPvUID`.
    Staged(bool, Option<Root>, bool),
    /// A completed CSI publish and the root its target opens to.
    Published(Root),
    /// Pre-dispatch cancellation after `begin()` when a hold, removal, newer
    /// spec, or hold-then-release superseded the planned operation
    /// (REFRESH-MGR-19FC-01).
    Cancelled {
        intent: CancelledIntent,
        /// Whether `stage_pv` was already populated before `begin()` (never
        /// clear an earlier PV identity on rollback).
        stage_had_pv: bool,
        /// Previous `ActualPodMount::state` before `begin()` so a cancelled
        /// non-live republish never leaves an intact `Published` mount stuck
        /// in `Publishing`.
        publish_prev_state: Option<PodMountState>,
    },
}

fn csi_identity(spec: &CsiVolumeSpec) -> CsiIdentity {
    CsiIdentity {
        driver: spec.driver.clone(),
        volume_handle: spec.volume_handle.clone(),
        ephemeral: spec.ephemeral,
    }
}

/// Next step for `key` at `now` (pure; see the module docs). `only`:
/// re-plan just that slot (a selected op keeps its turn through its
/// preflight). Otherwise an absent global record is recreated first, then
/// target
/// slots take turns round-robin after the volume's cursor, a slot in
/// back-off being skipped; with nothing left to publish, the unstage.
fn plan(st: &State, key: &UniqueVolumeName, now: Instant, only: Option<&Slot>) -> Plan {
    let desired = st.dsw.volume(key);
    let actual = st.asw.volume(key);
    if desired.is_none() && actual.is_none() {
        return Plan::Exit;
    }
    // rc17 audit2 r10 (E): a volume with a foreign-format record is held
    // whole (never staged, published, unpublished or unstaged); its hint is
    // its reported error.
    if actual.is_some_and(|a| a.foreign.is_some()) {
        return Plan::Idle;
    }
    let ready = |slot: &Slot, unpublish: bool| slot_ready(st, key, slot, unpublish, now);
    if only.is_none() {
        if let Some(op) = actual.and_then(restore_step) {
            // Nothing else runs on the volume (no setup, no teardown of a
            // publication attributing the stage) before its record is
            // settled.
            return if ready(&Slot::Restore, false) {
                Plan::Run(Box::new(op), Slot::Restore)
            } else {
                Plan::Idle
            };
        }
    }
    let turns = match only {
        Some(slot) => vec![slot.clone()],
        None => rotation(candidates(desired, actual), st.cursor.get(key)),
    };
    for turn in turns {
        let Some(op) = slot_op(st, desired, actual, &turn) else {
            continue;
        };
        let (slot, unpublish) = charge(&op, &turn);
        if ready(&slot, unpublish) {
            return Plan::Run(Box::new(op), turn);
        }
    }
    if only.is_some() {
        return Plan::Idle;
    }
    unstage_step(st, desired, actual, |s| ready(s, false))
}

/// Every slot of `key` that may take a turn, in order: the stage verify,
/// then each target (duplicate, primary or desired) by `(pod, directory)`.
fn candidates(desired: Option<&DesiredVolume>, actual: Option<&ActualVolume>) -> BTreeSet<Slot> {
    let mut out = BTreeSet::new();
    if let Some(a) = actual {
        if a.stage_verify && desired.is_some() {
            out.insert(Slot::Verify);
        }
        out.extend(
            a.duplicates
                .keys()
                .map(|(p, d)| Slot::Target(p.clone(), d.clone())),
        );
        out.extend(
            a.pods
                .iter()
                .map(|(p, m)| Slot::Target(p.clone(), m.dir_name.clone())),
        );
    }
    if let Some(d) = desired {
        out.extend(
            d.pods
                .iter()
                .map(|(p, m)| Slot::Target(p.clone(), m.dir_name.clone())),
        );
    }
    out
}

/// `slots` starting right after `cursor` (round-robin).
fn rotation(slots: BTreeSet<Slot>, cursor: Option<&Slot>) -> Vec<Slot> {
    let Some(c) = cursor else {
        return slots.into_iter().collect();
    };
    let (before, after): (Vec<Slot>, Vec<Slot>) = slots.into_iter().partition(|s| s <= c);
    after.into_iter().chain(before).collect()
}

/// What `turn` asks for now, ignoring back-off: a teardown of a
/// publication no longer wanted there, else (a prerequisite of) its
/// desired setup, or the stage verify.
fn slot_op(
    st: &State,
    desired: Option<&DesiredVolume>,
    actual: Option<&ActualVolume>,
    turn: &Slot,
) -> Option<Op> {
    let (pod, dir) = match turn {
        Slot::Verify => return verify_op(st, desired?, actual?),
        Slot::Target(pod, dir) => (pod, dir.as_str()),
        _ => return None,
    };
    let want = desired
        .and_then(|d| d.pods.get(pod))
        .filter(|dm| dm.dir_name == dir);
    if let Some(a) = actual {
        // A duplicate (another directory of a pod that already has one)
        // goes unless the pod wants this very directory (its primary
        // elsewhere is unpublished and it takes its place); a primary goes
        // once its pod no longer wants it there.
        let stale = a
            .duplicates
            .get(&(pod.clone(), dir.to_owned()))
            .or_else(|| a.pods.get(pod).filter(|m| m.dir_name == dir))
            .filter(|m| want.is_none() && may_release(st, pod, m.reconstructed));
        if let Some(m) = stale {
            return Some(Op::Unpublish {
                undispatched: m.undispatched,
                journal_pv: m.journal_pv.clone(),
                journal_pv_uid: m.journal_pv_uid.clone(),
                pod: pod.clone(),
                plugin: a.plugin,
                csi: a.csi.clone(),
                dir_name: dir.to_owned(),
            });
        }
    }
    setup_op(st, desired?, actual, pod, want?)
}

/// The setup `pod` (desired mount `dm`) needs: the driver's capabilities
/// and the stage first, then its publish when it is not `Published`
/// (`requiresRepublish` and changed built-in payloads included).
fn setup_op(
    st: &State,
    d: &DesiredVolume,
    actual: Option<&ActualVolume>,
    pod: &PodUid,
    dm: &DesiredMount,
) -> Option<Op> {
    if st.is_target_held(pod, &dm.spec_name) {
        return None;
    }
    let mut staged = false;
    let mut mount_group = false;
    // REFRESH-MGR-19FC-02: derive CSI capabilities and stage spec from this
    // current unheld mount (`dm.spec`), never from volume-wide `d.spec` which
    // a held sibling may have overwritten with cached inputs.
    if let VolumeSpec::Csi(c) = &*dm.spec {
        // Reconstructed volumes know `stage_required` from their journals
        // but always re-probe (`VOLUME_MOUNT_GROUP` may have changed).
        let caps = actual.and_then(|a| Some((a.stage_required?, a.mount_group?)));
        let Some((stage_required, mg)) = caps else {
            return Some(Op::Capabilities {
                driver: c.driver.clone(),
            });
        };
        mount_group = mg;
        let global = actual.map_or(GlobalMountState::NotStaged, |a| a.global);
        if stage_required && !c.ephemeral {
            if global != GlobalMountState::Staged {
                return Some(stage_op(st, d, c, mg, false));
            }
            staged = true;
        }
    }
    let is_csi = dm.spec.as_csi().is_some();
    let have = actual.and_then(|a| a.pods.get(pod));
    let needs = match have {
        None => true,
        // A (reconstructed) publication at another directory is never
        // overwritten: its own slot unpublishes it first (once the DSW is
        // populated), then this pod publishes at its desired target.
        Some(m) if m.dir_name != dm.dir_name => return None,
        Some(m) => {
            m.state != PodMountState::Published
                // `requiresRepublish` (one path, two triggers, one
                // `NodePublishVolume` per pass): the kubelet re-processed the
                // pod (upstream `MarkRemountRequired`), or the desired publish
                // spec differs from the applied one (rotated `tokenRequests`,
                // `podInfoOnMount`, a refresh generation).
                || (is_csi && m.remount)
                || (is_csi
                    && dm.spec.as_csi().is_some_and(|c| c.requires_republish)
                    && m.applied.as_ref().is_none_or(|ap| **ap != *dm.spec))
                // Built-in payloads are rewritten when content changes
                // (or after a restart, when the applied spec is unknown).
                || (!is_csi && match dm.payload_digest {
                    Some(digest) => m.applied_payload_digest != Some(digest),
                    None => m.applied.as_ref().is_none_or(|ap| **ap != *dm.spec),
                })
        }
    };
    needs.then(|| Op::Publish {
        pod: pod.clone(),
        mount: dm.clone(),
        staged,
        mount_group,
        live: live_kind(have.filter(|_| is_csi), dm),
        completed_once: have.is_some_and(|m| m.completed_once),
    })
}

/// The `NodeStageVolume` of `d` (spec `c`, always derived from an unheld mount)
/// for every current unheld desired pod (REFRESH-MGR-19FC-02).
fn stage_op(
    st: &State,
    d: &DesiredVolume,
    c: &CsiVolumeSpec,
    mount_group: bool,
    verify: bool,
) -> Op {
    let consumers = d
        .pods
        .iter()
        .filter(|(p, dm)| !st.is_target_held(p, &dm.spec_name))
        .map(|(p, _)| p.clone())
        .collect();
    Op::Stage {
        spec: c.clone(),
        consumers,
        mount_group: if mount_group {
            d.pods
                .iter()
                .filter(|(p, dm)| !st.is_target_held(p, &dm.spec_name))
                .filter_map(|(_, m)| m.fs_group)
                .min()
        } else {
            None
        },
        verify,
    }
}

/// The stage verify of a staged volume ([`ActualVolume::stage_verify`]),
/// always derived from a current unheld CSI mount (REFRESH-MGR-19FC-01,
/// REFRESH-MGR-19FC-02).
fn verify_op(st: &State, d: &DesiredVolume, a: &ActualVolume) -> Option<Op> {
    let c = d.pods.iter().find_map(|(p, dm)| {
        (!st.is_target_held(p, &dm.spec_name))
            .then(|| dm.spec.as_csi())
            .flatten()
    })?;
    let staged = a.stage_verify
        && a.global == GlobalMountState::Staged
        && a.stage_required == Some(true)
        && !c.ephemeral;
    staged.then(|| stage_op(st, d, c, a.mount_group == Some(true), true))
}

/// [RC16FC-05-R9-03] Use the same decision at planning and dispatch.
/// Completing inventory never overrides a later pass that revokes the
/// permission to unstage, including during retry back-off.
fn may_unstage(st: &State, v: &ActualVolume) -> bool {
    !v.reconstructed || v.unowned_confirmed || st.population == Population::AllRegistered
}

/// With every target settled: the unstage of a stage nobody wants or
/// publishes any more (`ready`: the unstage slot is not backing off), or
/// the actor's exit. Its owners are derived (rc17 audit2 r8 S1): no desired
/// pod and no publication in any state (each backed by its pod journal),
/// behind a synced desired state for the volume: the desired state was
/// populated ([`VolumeManager::mark_desired_state_populated`]: every pod
/// source processed since start), or a complete pod list taken after it
/// lost its last holder confirmed it unowned
/// ([`VolumeManager::confirm_unowned_stages`]), or this process staged it
/// with no reconstructed attribution merged into it (a pod not populated
/// yet has no journal, so no publication to strand). `NodeUnstageVolume`
/// itself still requires a matching global record ([`unstage`]) and waits
/// for every unresolved hold and for any publication a re-scan adopts.
fn unstage_step(
    st: &State,
    desired: Option<&DesiredVolume>,
    actual: Option<&ActualVolume>,
    ready: impl Fn(&Slot) -> bool,
) -> Plan {
    let Some(a) = actual else {
        return if desired.is_some() {
            Plan::Idle
        } else {
            Plan::Exit
        };
    };
    if desired.is_some() || a.has_publications() {
        return Plan::Idle;
    }
    if a.global == GlobalMountState::NotStaged {
        return Plan::Exit;
    }
    let releasable = may_unstage(st, a);
    match &a.csi {
        Some(csi) if releasable && ready(&Slot::Unstage) => {
            Plan::Run(Box::new(Op::Unstage { csi: csi.clone() }), Slot::Unstage)
        }
        _ => Plan::Idle,
    }
}

/// The [`Op::Restore`] a `Staged` volume without its global record owes.
fn restore_step(a: &ActualVolume) -> Option<Op> {
    let pv_name = a.unrecorded.as_ref()?;
    let csi = a.csi.as_ref().filter(|c| !c.ephemeral)?;
    (a.global == GlobalMountState::Staged).then(|| Op::Restore {
        csi: csi.clone(),
        pv_name: pv_name.clone(),
        pv_uid: a.stage_pv_uid.clone(),
    })
}

/// Whether the synced pass's `wanted` names the stage of `v`: its handle
/// through its verified PV, or through any PV while that is unknown.
fn wants_stage(wanted: &BTreeSet<(String, String)>, v: &ActualVolume) -> bool {
    let Some(csi) = v.csi.as_ref() else {
        return false;
    };
    wanted
        .iter()
        .any(|(h, pv)| *h == csi.volume_handle && (v.stage_pv.is_empty() || *pv == v.stage_pv))
}

/// Stages a first complete inventory confirms as unowned, or why it must wait
/// ([`VolumeManager::complete_population`], rc17 audit2 PR52-A2-07-R2-01):
/// a reconstructed publication of a pod neither added again nor removed,
/// or an ownerless reconstructed stage the synced pass still wants.
fn population_ready(
    st: &State,
    wanted: &BTreeSet<(String, String)>,
) -> std::result::Result<Vec<UniqueVolumeName>, String> {
    let mut unowned = Vec::new();
    for (key, v) in st.asw.iter() {
        let waiting = v.publications().find(|(pod, m)| {
            m.reconstructed && !st.dsw.has_pod(pod) && !st.released.contains(*pod)
        });
        if let Some((pod, _)) = waiting {
            return Err(format!(
                "the reconstructed publication of {} for pod {} waits for that pod to be added or removed",
                key.as_str(),
                pod.as_str()
            ));
        }
        let ownerless = v.reconstructed
            && v.global != GlobalMountState::NotStaged
            && !v.has_publications()
            && st.dsw.volume(key).is_none()
            && v.csi.as_ref().is_some_and(|c| !c.ephemeral);
        if !ownerless {
            continue;
        }
        if st
            .inventory
            .as_ref()
            .is_some_and(|pass| !pass.contains(key))
        {
            return Err(format!("{} awaits a fresh stage inventory", key.as_str()));
        }
        if wants_stage(wanted, v) {
            return Err(format!(
                "the reconstructed stage of {} is wanted by a pod not added yet",
                key.as_str()
            ));
        }
        if !v.unowned_confirmed {
            unowned.push(key.clone());
        }
    }
    Ok(unowned)
}

/// Whether a (possibly reconstructed) publication of `pod` may be torn
/// down: always for one this manager made; for a reconstructed one once the
/// desired state is populated or the kubelet removed that pod explicitly.
fn may_release(st: &State, pod: &PodUid, reconstructed: bool) -> bool {
    !reconstructed
        || st.released.contains(pod)
        || (st.population != Population::Pending && !st.partial.contains(pod))
}

fn capture_stage_guard(
    st: &State,
    key: &UniqueVolumeName,
    spec: &CsiVolumeSpec,
    consumers: &[PodUid],
    v: &ActualVolume,
) -> BeginGuard {
    let mut guard = BeginGuard {
        stage_was_dispatched: v.stage_dispatched,
        stage_had_pv: !v.stage_pv.is_empty(),
        stage_mount_group_cap: v.mount_group == Some(true),
        ..BeginGuard::default()
    };
    if let Some(d) = st.dsw.volume(key) {
        guard.stage_consumers = consumers
            .iter()
            .filter_map(|p| {
                let dm = d.pods.get(p)?;
                Some((
                    p.clone(),
                    dm.spec_name.clone(),
                    st.target_epoch_of(p, &dm.spec_name),
                ))
            })
            .collect();
        guard.stage_source = d.pods.iter().find_map(|(p, dm)| {
            (consumers.contains(p)
                && !st.is_target_held(p, &dm.spec_name)
                && dm.spec.as_csi() == Some(spec))
            .then(|| {
                (
                    p.clone(),
                    dm.spec_name.clone(),
                    st.target_epoch_of(p, &dm.spec_name),
                )
            })
        });
    }
    guard
}

fn capture_publish_guard(
    epoch: u64,
    spec: &VolumeSpec,
    existing: Option<&ActualPodMount>,
) -> BeginGuard {
    BeginGuard {
        publish_epoch: epoch,
        publish_prev_state: existing.map(|m| m.state),
        publish_was_undispatched: existing.map_or(spec.as_csi().is_some(), |m| {
            m.undispatched
                && !m.reconstructed
                && !m.completed_once
                && m.root.is_none()
                && m.applied.is_none()
                && !m.lost
        }),
        ..BeginGuard::default()
    }
}

fn begin_stage(
    st: &mut State,
    key: &UniqueVolumeName,
    spec: &CsiVolumeSpec,
    consumers: &[PodUid],
    verify: bool,
) -> BeginGuard {
    // rc17 audit2 r10 (D), RC16FC-05-R9-09: the requested verified PV is the
    // stage's before anything is dispatched, an older known one kept; a failed
    // or refused stage still tears down (or refuses to) as this PV's.
    let holds_empty = st.holds.is_empty();
    st.asw
        .entry(key, VolumePlugin::Csi, Some(csi_identity(spec)));
    let guard = st.asw.volume(key).map_or_else(BeginGuard::default, |v| {
        capture_stage_guard(st, key, spec, consumers, v)
    });
    let v = st
        .asw
        .entry(key, VolumePlugin::Csi, Some(csi_identity(spec)));
    v.block = spec.block;
    // A stage verify keeps the stage `Staged`: siblings keep publishing through it.
    if !verify {
        v.global = GlobalMountState::Staging;
    }
    let had_stage_pv = !v.stage_pv.is_empty();
    let spec_pv = spec.pv_name.as_deref().unwrap_or("");
    let spec_uid = spec.pv_uid.as_deref().unwrap_or("");
    let can_seed = v.foreign.is_none()
        && !v.stage_uid_conflict
        && !(v.reconstructed && v.stage_dispatched)
        && (!v.reconstructed
            || check_absent_stage_publications_compat(
                holds_empty,
                v,
                Path::new(""),
                spec_pv,
                spec_uid,
            )
            .is_ok());
    if can_seed && !had_stage_pv {
        if let Some(pv) = spec.pv_name.as_ref().filter(|p| !p.is_empty()) {
            v.stage_pv.clone_from(pv);
        }
    }
    if can_seed && !had_stage_pv && v.stage_pv_uid.is_empty() {
        if let Some(uid) = spec.pv_uid.as_ref().filter(|u| !u.is_empty()) {
            v.stage_pv_uid.clone_from(uid);
        }
    }
    guard
}

/// Marks the transitional ASW state for `op`.
fn begin(st: &mut State, key: &UniqueVolumeName, op: &Op) -> BeginGuard {
    let mut guard = BeginGuard::default();
    if !matches!(op, Op::Unstage { .. } | Op::Capabilities { .. }) {
        invalidate_inventory(st, key);
    }
    for changes in [&st.scanning, &st.hold_scan]
        .into_iter()
        .filter_map(std::sync::Weak::upgrade)
    {
        changes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone());
    }
    match op {
        Op::Capabilities { .. } | Op::Restore { .. } => {}
        Op::Stage {
            spec,
            consumers,
            verify,
            ..
        } => {
            guard = begin_stage(st, key, spec, consumers, *verify);
        }
        Op::Unstage { .. } => {
            if let Some(v) = st.asw.volume_mut(key) {
                v.global = GlobalMountState::Unstaging;
            }
        }
        Op::Publish {
            pod, mount, live, ..
        } => {
            let epoch = st.target_epoch_of(pod, &mount.spec_name);
            let spec = &mount.spec;
            let v = st
                .asw
                .entry(key, spec.plugin(), spec.as_csi().map(csi_identity));
            v.block = spec.as_csi().is_some_and(|c| c.block);
            guard = capture_publish_guard(epoch, spec, v.pods.get(pod));
            let m = v.pods.entry(pod.clone()).or_insert_with(|| ActualPodMount {
                journal_pv: spec.as_csi().map(|c| c.pv_name.clone().unwrap_or_default()),
                journal_pv_uid: spec.as_csi().map(|c| c.pv_uid.clone().unwrap_or_default()),
                dir_name: mount.dir_name.clone(),
                spec_name: mount.spec_name.clone(),
                state: PodMountState::Publishing,
                applied: None,
                applied_payload_digest: None,
                reconstructed: false,
                recovered: false,
                remount: false,
                root: None,
                lost: false,
                refreshing: false,
                completed_once: false,
                undispatched: spec.as_csi().is_some(),
            });
            // The planner never retargets an existing publication (its
            // directory is the only record of where it is mounted).
            debug_assert_eq!(m.dir_name, mount.dir_name);
            if m.journal_pv.is_none() {
                m.journal_pv = spec.as_csi().map(|c| c.pv_name.clone().unwrap_or_default());
                m.journal_pv_uid = spec.as_csi().map(|c| c.pv_uid.clone().unwrap_or_default());
            } else if v.foreign.is_none() && !v.stage_uid_conflict {
                if let Some(c) = spec.as_csi().filter(|c| !c.ephemeral) {
                    let spec_pv = c.pv_name.as_deref().unwrap_or("");
                    let spec_uid = c.pv_uid.as_deref().unwrap_or("");
                    if !spec_pv.is_empty()
                        && !spec_uid.is_empty()
                        && (v.global == GlobalMountState::NotStaged || v.stage_pv == spec_pv)
                        && (v.stage_pv_uid.is_empty() || v.stage_pv_uid == spec_uid)
                        && m.journal_pv.as_deref() == Some(spec_pv)
                        && m.journal_pv_uid.as_deref().unwrap_or("").is_empty()
                    {
                        m.journal_pv_uid = Some(spec_uid.to_owned());
                    }
                }
            }
            m.spec_name.clone_from(&mount.spec_name);
            // A `requiresRepublish` republish keeps counting as mounted
            // (its handoff withheld while the root may change under it).
            if *live == Live::Yes && m.state == PodMountState::Published {
                m.refreshing = true;
            } else {
                m.state = PodMountState::Publishing;
            }
        }
        Op::Unpublish { pod, dir_name, .. } => {
            if let Some(m) = st
                .asw
                .volume_mut(key)
                .and_then(|v| v.publication_mut(pod, dir_name))
            {
                m.state = PodMountState::Unpublishing;
                m.recovered = false;
                m.remount = false;
            }
        }
    }
    guard
}

/// Records the outcome of `op`.
fn complete(st: &mut State, key: &UniqueVolumeName, op: &Op, result: &Result<Outcome>) {
    let cancelled = matches!(result, Ok(Outcome::Cancelled { .. }));
    if !cancelled && result.is_ok() && matches!(op, Op::Stage { .. } | Op::Unstage { .. }) {
        st.unstaging.remove(key);
    }
    let holds_empty = st.holds.is_empty();
    complete_entry(st, key, op, result);
    let Some(v) = st.asw.volume_mut(key) else {
        return;
    };
    complete_volume(v, op, result, holds_empty);
    if cancelled {
        return;
    }
    record_result(v, op, result);
    if let (Op::Publish { pod, mount, .. }, Ok(_)) = (op, result) {
        if let Some(digest) = mount.payload_digest {
            st.dsw.release_applied_payload(key, pod, digest);
        }
    }
}

/// The parts of an outcome that create or settle an entry before it is
/// looked up: a capability probe and a settled unrecorded stage.
fn complete_entry(st: &mut State, key: &UniqueVolumeName, op: &Op, result: &Result<Outcome>) {
    if let Op::Capabilities { driver } = op {
        // Always materialize the entry so a failed probe (e.g. driver not yet
        // registered) is visible through `last_error` / `failures`.
        let identity = st
            .dsw
            .volume(key)
            .and_then(|d| {
                d.pods
                    .iter()
                    .find_map(|(p, dm)| {
                        (!st.is_target_held(p, &dm.spec_name))
                            .then(|| dm.spec.as_csi().map(csi_identity))
                            .flatten()
                    })
                    .or_else(|| d.spec.as_csi().map(csi_identity))
            })
            .unwrap_or_else(|| CsiIdentity {
                driver: driver.clone(),
                volume_handle: String::new(),
                ephemeral: false,
            });
        let v = st.asw.entry(key, VolumePlugin::Csi, Some(identity));
        if let Ok(Outcome::Caps(caps)) = result {
            v.stage_required = Some(caps.contains(NodeCapabilities::STAGE_UNSTAGE_VOLUME));
            v.mount_group = Some(caps.contains(NodeCapabilities::VOLUME_MOUNT_GROUP));
        }
    }
    if let (Op::Restore { csi, .. }, Ok(_)) = (op, result) {
        // Settled either way: recreated, or the stage was lost.
        st.unrecorded.remove(&(
            csi.driver.clone(),
            crate::paths::sha256_hex(csi.volume_handle.as_bytes()),
        ));
    }
}

fn complete_stage_identity(
    v: &mut ActualVolume,
    spec: &CsiVolumeSpec,
    was_reconstructed_stage: bool,
    uid_durable: bool,
) {
    let had_named_stage = !v.stage_pv.is_empty();
    if v.stage_pv.is_empty() && !was_reconstructed_stage {
        if let Some(pv) = spec.pv_name.as_ref().filter(|p| !p.is_empty()) {
            v.stage_pv.clone_from(pv);
        }
    }
    if !v.stage_uid_conflict
        && !v.stage_pv.is_empty()
        && (!was_reconstructed_stage || had_named_stage)
        && spec.pv_name.as_deref() == Some(v.stage_pv.as_str())
    {
        if let Some(uid) = spec.pv_uid.as_ref().filter(|u| !u.is_empty()) {
            if v.stage_pv_uid.is_empty() {
                v.stage_pv_uid.clone_from(uid);
                v.stage_pv_uid_durable = uid_durable;
            } else if v.stage_pv_uid == *uid {
                v.stage_pv_uid_durable = uid_durable;
            }
        } else if !uid_durable {
            v.stage_pv_uid_durable = false;
        }
    }
}

/// Applies a pre-dispatch cancellation after `begin()` (REFRESH-MGR-19FC-01)
/// without marking a driver call, losing prior pins/obligations, or clobbering
/// newer intents.
fn complete_cancelled(
    v: &mut ActualVolume,
    op: &Op,
    intent: CancelledIntent,
    stage_had_pv: bool,
    publish_prev_state: Option<PodMountState>,
) {
    match op {
        Op::Stage { verify: false, .. } => {
            if intent == CancelledIntent::Retained || v.stage_dispatched {
                // The global journal itself creates an obligation, even
                // if this particular attempt made no driver call. A later
                // pre-dispatch failure must not erase that evidence.
                v.stage_dispatched = true;
                v.stage_layout = StageLayout::Clean;
                return;
            }
            if intent == CancelledIntent::Layout {
                v.stage_layout = StageLayout::Retry;
            } else {
                v.global = GlobalMountState::NotStaged;
                v.stage_layout = StageLayout::Clean;
            }
            if !stage_had_pv && !v.has_publications() {
                v.stage_pv.clear();
                v.stage_pv_uid.clear();
                v.stage_pv_uid_durable = false;
            }
        }
        Op::Publish { pod, .. } => {
            if intent == CancelledIntent::Absent
                && v.pods.get(pod).is_some_and(|m| {
                    !m.reconstructed
                        && !m.completed_once
                        && m.root.is_none()
                        && m.applied.is_none()
                        && !m.lost
                })
            {
                v.pods.remove(pod);
            } else if let Some(m) = v.pods.get_mut(pod) {
                m.refreshing = false;
                // A retained journal may precede this attempt. It must
                // pass normal identity checks before the driver is called.
                // Only the layout left without a journal is filesystem-only.
                m.undispatched = intent == CancelledIntent::Layout;
                if !m.lost
                    && m.state == PodMountState::Publishing
                    && publish_prev_state == Some(PodMountState::Published)
                {
                    m.state = PodMountState::Published;
                }
            }
        }
        _ => {}
    }
}

/// Applies an outcome to its volume's actual state.
fn complete_volume(v: &mut ActualVolume, op: &Op, result: &Result<Outcome>, holds_empty: bool) {
    if let Ok(Outcome::Cancelled {
        intent,
        stage_had_pv,
        publish_prev_state,
    }) = result
    {
        complete_cancelled(v, op, *intent, *stage_had_pv, *publish_prev_state);
        return;
    }
    match (op, result) {
        // Confirmed loss: re-staged as a first stage.
        (Op::Stage { verify: true, .. }, Ok(Outcome::StageLost)) => demote_stage(v),
        (Op::Stage { verify, spec, .. }, Ok(outcome)) => {
            let was_reconstructed_stage = v.reconstructed && v.stage_dispatched;
            v.global = GlobalMountState::Staged;
            v.stage_verify = false;
            v.stage_dispatched = true;
            v.stage_layout = StageLayout::Clean;
            if let Outcome::Staged(mounted, root, uid_durable) = outcome {
                complete_stage_identity(v, spec, was_reconstructed_stage, *uid_durable);
                // A completed stage of another root than the rejected one.
                v.foreign_root = None;
                v.stage_mounted = Some(*mounted);
                v.mount_proven |= *mounted;
                if !*verify || v.stage_root.is_none() {
                    v.stage_root.clone_from(root);
                }
            }
        }
        // rc17 audit2 r9 R9-1 (RC16FC-05-D-before-intent): a first stage
        // that failed before anything was dispatched (no record renamed into
        // place, no RPC) and had no earlier intent rolls back to absent,
        // with nothing scheduled. Any other failure leaves it staging
        // (uncertain), reported until it is unstaged.
        (Op::Stage { verify: false, .. }, Err(e)) => {
            if e.is_pre_dispatch() && !v.stage_dispatched {
                if v.stage_layout != StageLayout::Retry {
                    v.global = GlobalMountState::NotStaged;
                    v.stage_layout = StageLayout::Sweep;
                }
                if v.reconstructed {
                    v.stage_pv.clear();
                    v.stage_pv_uid.clear();
                    v.stage_pv_uid_durable = false;
                }
            } else {
                v.stage_dispatched = true;
                v.stage_layout = StageLayout::Clean;
            }
        }
        // A teardown superseded by a newer desire before its intent was
        // written (r9 R9-2): the stage was never touched, and is staged
        // again first (an idempotent `NodeStageVolume`) before any publish.
        (Op::Unstage { .. }, Err(e)) if e.is_pre_dispatch() => {
            v.global = GlobalMountState::Staging;
        }
        (Op::Unstage { .. }, Ok(_)) => {
            // Unstage *and* the global dir cleanup succeeded (or a lost,
            // unrecorded stage was cleaned up only).
            reset_stage_state(v);
            v.foreign_root = None;
            if v.foreign.is_none() && !v.has_publications() {
                v.reconstructed = false;
                v.unowned_confirmed = false;
            }
        }
        (Op::Restore { .. }, Ok(Outcome::StageLost)) => {
            // Nothing left to attribute: the record stays absent (cleanup
            // only) and the volume's publications may be torn down.
            reset_stage_state(v);
            v.stage_verify = false;
            if v.foreign.is_none() && !v.has_publications() {
                v.reconstructed = false;
                v.unowned_confirmed = false;
            }
        }
        (Op::Restore { .. }, Ok(_)) => v.unrecorded = None,
        (
            Op::Publish {
                pod, mount, staged, ..
            },
            Ok(outcome),
        ) => {
            // An inline key is scoped to the pod and directory. Only the
            // verified driver response can supersede a repaired handle.
            if let Some(c) = mount.spec.as_csi().filter(|c| c.ephemeral) {
                v.csi = Some(csi_identity(c));
            }
            conserve_published_uid(v, pod, mount, *staged);
            if let Some(m) = v.pods.get_mut(pod) {
                m.state = PodMountState::Published;
                if let Some(digest) = mount.payload_digest {
                    m.applied = None;
                    m.applied_payload_digest = Some(digest);
                } else {
                    m.applied = Some(Arc::clone(&mount.spec));
                    m.applied_payload_digest = None;
                }
                m.reconstructed = false;
                m.recovered = false;
                m.remount = false;
                m.lost = false;
                m.refreshing = false;
                m.completed_once = true;
                if let Outcome::Published(root) = outcome {
                    m.root = Some(root.clone());
                }
            }
        }
        (Op::Publish { pod, .. }, Err(_)) if v.pods.get(pod).is_some_and(|m| m.refreshing) => {
            if let Some(m) = v.pods.get_mut(pod) {
                m.refreshing = false;
            }
            if let Err(e) = result {
                if e.grpc_status()
                    .is_some_and(|s| s.code() == Code::FailedPrecondition)
                    && matches!(op, Op::Publish { staged: true, .. })
                {
                    v.stage_verify = true;
                }
            }
        }
        (Op::Publish { staged: true, .. }, Err(e))
            if e.grpc_status()
                .is_some_and(|s| s.code() == Code::FailedPrecondition) =>
        {
            // Maybe the stage, maybe this target (see the module docs):
            // the stage is verified on its own turn, nothing is demoted.
            v.stage_verify = true;
        }
        (Op::Unpublish { pod, dir_name, .. }, Ok(_)) => {
            v.remove_publication(pod, dir_name);
            if holds_empty {
                clear_absent_stage_if_empty(v);
            }
        }
        _ => {}
    }
}

fn clear_absent_stage_if_empty(v: &mut ActualVolume) {
    if v.global == GlobalMountState::NotStaged
        && v.reconstructed
        && !v.stage_dispatched
        && v.foreign.is_none()
        && !v.has_publications()
    {
        reset_stage_state(v);
        v.foreign_root = None;
        v.reconstructed = false;
        v.unowned_confirmed = false;
    }
}

/// Records an outcome's error (or clears it) and its failure count.
fn reset_stage_state(v: &mut ActualVolume) {
    v.global = GlobalMountState::NotStaged;
    v.stage_mounted = None;
    v.stage_root = None;
    v.unrecorded = None;
    v.stage_dispatched = false;
    v.stage_layout = StageLayout::Clean;
    v.mount_proven = false;
    v.stage_pv.clear();
    v.stage_pv_uid.clear();
    v.stage_pv_uid_durable = false;
    v.stage_uid_conflict = false;
}

fn conserve_published_uid(v: &mut ActualVolume, pod: &PodUid, mount: &DesiredMount, staged: bool) {
    let Some(c) = mount.spec.as_csi().filter(|c| !c.ephemeral) else {
        return;
    };
    let spec_pv = c.pv_name.as_deref().unwrap_or("");
    let spec_uid = c.pv_uid.as_deref().unwrap_or("");
    if spec_pv.is_empty() || spec_uid.is_empty() {
        return;
    }
    if staged && v.stage_pv_uid.is_empty() && !v.stage_uid_conflict && v.stage_pv == spec_pv {
        spec_uid.clone_into(&mut v.stage_pv_uid);
        v.stage_pv_uid_durable = true;
    }
    if let Some(m) = v.pods.get_mut(pod) {
        if m.journal_pv_uid.as_deref().unwrap_or("").is_empty()
            && m.journal_pv.as_deref() == Some(spec_pv)
        {
            m.journal_pv_uid = Some(spec_uid.to_owned());
        }
    }
}

fn rollback_empty_stage_dir<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    st: Option<&mut State>,
    dir: &Path,
    driver: &str,
    volume_handle: &str,
) {
    if let Err(err) = remove_empty_layout(dir, crate::paths::CSI_GLOBAL_MOUNT_DIR, true) {
        if err.kind() == ErrorKind::Io {
            let entry = (
                driver.to_owned(),
                crate::paths::sha256_hex(volume_handle.as_bytes()),
            );
            if let Some(st) = st {
                st.stale_globals.insert(entry);
                ensure_hold_rescanner(shared, st);
            } else {
                let mut guard = shared.lock();
                guard.stale_globals.insert(entry);
                ensure_hold_rescanner(shared, &mut guard);
            }
        }
    }
}

fn record_result(v: &mut ActualVolume, op: &Op, result: &Result<Outcome>) {
    match result {
        Ok(_) => {
            v.failures = 0;
            v.last_error = None;
        }
        Err(e) => {
            v.failures = v.failures.saturating_add(1);
            v.last_error = Some(e.to_string());
        }
    }
    if matches!(
        (op, result),
        (
            Op::Restore { .. } | Op::Unstage { .. },
            Ok(Outcome::StageLost)
        )
    ) {
        v.last_error = Some(
            "the stage was lost while its global record was absent: the record stays absent and \
             its directory was cleaned up only"
                .to_owned(),
        );
    }
}

/// A confirmed stage loss: re-staged as a first stage (journal first),
/// every staged publish waiting for it. Its mount proof
/// ([`ActualVolume::mount_proven`]) and intent stay (r9 R9-5, R9-1).
fn demote_stage(v: &mut ActualVolume) {
    v.global = GlobalMountState::Staging;
    v.stage_verify = false;
    v.stage_mounted = None;
    v.stage_root = None;
}

async fn blocking<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Error::new(ErrorKind::Runtime, format!("blocking task failed: {e}")))?
}

impl<B: VolumeBackend> Shared<B> {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn bump(&self) {
        self.changed.send_modify(|g| *g = g.wrapping_add(1));
    }

    fn backoff(&self, failures: u32) -> Duration {
        let shift = failures.saturating_sub(1).min(20);
        self.config
            .initial_backoff
            .saturating_mul(1u32 << shift)
            .min(self.config.max_backoff)
    }

    /// Records the outcome of `slot`'s op (`unpublish`: a teardown) of
    /// `key`: a failure (or hold) backs off that slot only, with a jittered
    /// delay (never above its cap: the target cap for targets, the volume
    /// cap otherwise); a success clears it.
    fn record_slot(
        &self,
        st: &mut State,
        key: &UniqueVolumeName,
        slot: &Slot,
        unpublish: bool,
        ok: bool,
    ) {
        let k = (key.clone(), slot.clone());
        if ok {
            st.backoff.remove(&k);
            return;
        }
        let failures = st
            .backoff
            .get(&k)
            .filter(|b| b.unpublish == unpublish)
            .map_or(0, |b| b.failures)
            .saturating_add(1);
        let cap = match slot {
            Slot::Target(..) => self.config.max_target_backoff,
            _ => self.config.max_backoff,
        };
        let delay = self.backoff(failures).min(cap);
        // Staggered within [80 %, 100 %] of the delay.
        let salt = self.jitter.hash_one((key.as_str(), slot, failures));
        let spread =
            delay.mul_f64(0.2 * (f64::from(u32::try_from(salt % 1024).unwrap_or(0)) / 1024.0));
        st.backoff.insert(
            k,
            SlotBackoff {
                unpublish,
                failures,
                until: Instant::now() + delay.saturating_sub(spread),
                granted: false,
                waiting_report: false,
            },
        );
    }

    fn snapshot_mounts(&self) -> Result<MountTable> {
        self.mounts.snapshot().map_err(Error::from)
    }

    fn global_journal(&self, spec: &CsiVolumeSpec) -> VolData {
        VolData {
            driver_name: spec.driver.clone(),
            volume_handle: spec.volume_handle.clone(),
            node_name: self.config.node_name.clone(),
            pv_name: spec.pv_name.clone().unwrap_or_default(),
            pv_uid: spec.pv_uid.clone().unwrap_or_default(),
            volume_lifecycle_mode: "Persistent".to_owned(),
            state: JournalState::Pending,
            block: spec.block,
            ..VolData::default()
        }
    }

    /// Host path of a pod's actual mount (publish target or built-in dir).
    fn mount_path(&self, pod: &PodUid, plugin: VolumePlugin, dir_name: &str) -> PathBuf {
        if plugin == VolumePlugin::Csi {
            self.paths.csi_publish_target(pod, dir_name)
        } else {
            self.paths.pod_volume_dir(pod, plugin, dir_name)
        }
    }
}

/// Ops that must not overlap a `NodeExpandVolume` of the same volume (they
/// create, change or remove the staging path / a publish target of the
/// volume it operates on).
fn excludes_expansion(op: &Op) -> bool {
    matches!(
        op,
        Op::Stage { .. }
            | Op::Unstage { .. }
            | Op::Publish { .. }
            | Op::Unpublish { .. }
            | Op::Restore { .. }
    )
}

/// The live publication a `NodeExpandVolume` targets (see
/// [`VolumeManager::expand_pod_volume`]).
struct ExpandTarget {
    /// The spec the publication was applied with (the desired one for a
    /// reconstructed publication of the same driver / handle / directory).
    spec: CsiVolumeSpec,
    /// Directory of the live publication.
    dir_name: String,
    /// Published through the global stage (`STAGE_UNSTAGE_VOLUME`).
    staged: bool,
}

/// The desired mount of `pod`'s volume `spec_name` and its live
/// publication ([`live_publication`]).
fn publication_target(
    st: &State,
    pod: &PodUid,
    spec_name: &str,
) -> Result<(UniqueVolumeName, ExpandTarget)> {
    let found = st.dsw.pod_volumes(pod).iter().find_map(|k| {
        st.dsw
            .volume(k)
            .and_then(|d| d.pods.get(pod))
            .filter(|m| m.spec_name == spec_name)
            .map(|m| (k, m))
    });
    let Some((key, mount)) = found else {
        return Err(Error::new(
            ErrorKind::InvalidSpec,
            format!("NodeExpandVolume: pod {pod} has no desired volume {spec_name:?}"),
        ));
    };
    let desired = match &*mount.spec {
        VolumeSpec::Csi(c) if !c.ephemeral && c.pv_name.is_some() => &**c,
        _ => {
            return Err(Error::new(
                ErrorKind::Unsupported,
                format!(
                    "NodeExpandVolume: volume {spec_name:?} of pod {pod} is not a \
                     PersistentVolume-backed CSI volume"
                ),
            ));
        }
    };
    let target = live_publication(st, key, pod, mount, desired)?;
    Ok((key.clone(), target))
}

/// Exclusive right to run `NodeExpandVolume` on one volume (an entry in
/// `State::expanding`); dropping it (also on cancellation) releases the
/// volume's actor and any waiting expansion.
struct ExpansionLease<B: VolumeBackend> {
    shared: Arc<Shared<B>>,
    key: UniqueVolumeName,
}

impl<B: VolumeBackend> ExpansionLease<B> {
    /// This node's largest successful expansion of the leased volume.
    fn expanded(&self) -> Option<i64> {
        self.shared.lock().expanded.get(&self.key).copied()
    }

    /// Records a successful expansion to `bytes` (never lowering it).
    fn record_expanded(&self, bytes: i64) {
        let mut st = self.shared.lock();
        let done = st.expanded.entry(self.key.clone()).or_insert(bytes);
        *done = (*done).max(bytes);
    }
}

impl<B: VolumeBackend> Drop for ExpansionLease<B> {
    fn drop(&mut self) {
        {
            let mut st = self.shared.lock();
            st.expanding.remove(&self.key);
            if let Some(a) = st.actors.get(&self.key) {
                a.notify.notify_one();
            } else if !matches!(plan(&st, &self.key, Instant::now(), None), Plan::Idle) {
                ensure_actor(&self.shared, &mut st, &self.key);
            }
        }
        self.shared.bump();
    }
}

/// Re-checks, under the state lock, that `pod`'s publication of `key` is
/// the live, driver-confirmed one the desired mount `dm` (spec `desired`)
/// describes: `Published` at the desired directory (never a reconstructed
/// alias elsewhere), same driver / handle as the actual volume, and, for a
/// staged driver, a `Staged` global mount.
fn live_publication(
    st: &State,
    key: &UniqueVolumeName,
    pod: &PodUid,
    dm: &DesiredMount,
    desired: &CsiVolumeSpec,
) -> Result<ExpandTarget> {
    let not_published = |why: String| {
        Error::new(
            ErrorKind::NotPublished,
            format!(
                "NodeExpandVolume: volume {:?} of pod {pod}: {why}",
                dm.spec_name
            ),
        )
    };
    let actual = st.asw.volume(key);
    let Some((a, m)) = actual.and_then(|a| a.pods.get(pod).map(|m| (a, m))) else {
        return Err(not_published("not published yet".to_owned()));
    };
    if m.state != PodMountState::Published {
        return Err(not_published(format!("publication is {:?}", m.state)));
    }
    if m.dir_name != dm.dir_name {
        return Err(not_published(format!(
            "published at {:?}, not the desired {:?}",
            m.dir_name, dm.dir_name
        )));
    }
    let applied = match m.applied.as_deref() {
        Some(VolumeSpec::Csi(c)) => &**c,
        Some(other) => {
            return Err(not_published(format!(
                "publication is a {:?} volume",
                other.plugin()
            )));
        }
        None => desired,
    };
    let same = |c: &CsiVolumeSpec| {
        a.csi.as_ref().is_some_and(|id| {
            !id.ephemeral && id.driver == c.driver && id.volume_handle == c.volume_handle
        })
    };
    if !same(applied) || !same(desired) {
        return Err(not_published(format!(
            "live publication {:?} is not {}^{}",
            a.csi, desired.driver, desired.volume_handle
        )));
    }
    let staged = match a.stage_required {
        Some(true) if a.global == GlobalMountState::Staged => true,
        Some(true) => return Err(not_published(format!("global mount is {:?}", a.global))),
        Some(false) => false,
        None => return Err(not_published("driver capabilities unknown".to_owned())),
    };
    Ok(ExpandTarget {
        spec: applied.clone(),
        dir_name: m.dir_name.clone(),
        staged,
    })
}

/// Ensures `key` has an actor and nudges it.
fn ensure_actor<B: VolumeBackend>(shared: &Arc<Shared<B>>, st: &mut State, key: &UniqueVolumeName) {
    if st.closed {
        return;
    }
    if let Some(a) = st.actors.get(key) {
        a.notify.notify_one();
        return;
    }
    let notify = Arc::new(Notify::new());
    let task = shared.runtime.spawn(run_actor(
        Arc::clone(shared),
        key.clone(),
        Arc::clone(&notify),
    ));
    st.actors.insert(
        key.clone(),
        ActorEntry {
            notify,
            abort: task.abort_handle(),
        },
    );
}

/// Release a repeated, already-applied built-in payload without writing it
/// again. Recheck the digest in the DSW before discarding any bytes.
fn release_unchanged_payloads(st: &mut State, key: &UniqueVolumeName) {
    let Some(actual) = st.asw.volume(key) else {
        return;
    };
    let matched: Vec<_> = st
        .dsw
        .volume(key)
        .into_iter()
        .flat_map(|d| d.pods.iter())
        .filter_map(|(pod, dm)| {
            let digest = dm.payload_digest?;
            let mount = actual.pods.get(pod)?;
            (mount.state == PodMountState::Published
                && mount.dir_name == dm.dir_name
                && mount.applied_payload_digest == Some(digest))
            .then(|| (pod.clone(), digest))
        })
        .collect();
    for (pod, digest) in matched {
        st.dsw.release_applied_payload(key, &pod, digest);
    }
}

async fn run_actor<B: VolumeBackend>(
    shared: Arc<Shared<B>>,
    key: UniqueVolumeName,
    notify: Arc<Notify>,
) {
    loop {
        let now = Instant::now();
        let (step, wake) = {
            let mut st = shared.lock();
            drop_stale_backoff(&mut st, &key);
            match plan_paced(&shared, &mut st, &key, now) {
                // Never prune or run any journal-touching actor op while an
                // out-of-lock legacy journal conservation holds `key`; its
                // guard wakes this actor on every release (success or error).
                Plan::Exit | Plan::Run(_, _) if st.conserving.contains(&key) => (None, None),
                Plan::Exit => {
                    // Under the lock, so no new actor of this volume can
                    // prepare its stage meanwhile (r9 R9-1): two `rmdir`s of
                    // empty directories, on this rare path only.
                    if let Some((driver, handle)) = st
                        .asw
                        .volume(&key)
                        .filter(|v| {
                            v.stage_layout == StageLayout::Sweep
                                && v.global == GlobalMountState::NotStaged
                        })
                        .and_then(|v| v.csi.as_ref())
                        .map(|c| (c.driver.clone(), c.volume_handle.clone()))
                    {
                        let dir = shared.paths.csi_global_dir(&driver, &handle);
                        rollback_empty_stage_dir(&shared, Some(&mut st), &dir, &driver, &handle);
                    }
                    st.asw.prune(&key);
                    st.actors.remove(&key);
                    st.expanded.remove(&key);
                    st.backoff.retain(|(k, _), _| *k != key);
                    st.cursor.remove(&key);
                    drop(st);
                    shared.bump();
                    return;
                }
                Plan::Idle => {
                    release_unchanged_payloads(&mut st, &key);
                    // Back-off deadlines and outstanding holds need a wakeup.
                    // An idle volume with no such obligation needs no task:
                    // a new registration, release or population starts one.
                    let retry = next_retry(&st, &key, now);
                    if retry.is_none() && st.holds.is_empty() && !st.conserving.contains(&key) {
                        st.actors.remove(&key);
                        return;
                    }
                    (None, retry)
                }
                // Never (re)stage, publish or tear down under an in-flight
                // `NodeExpandVolume`; its lease wakes this actor when done.
                Plan::Run(op, _) if st.expanding.contains(&key) && excludes_expansion(&op) => {
                    (None, None)
                }
                Plan::Run(op, turn) if refresh_request(&op).is_some() => {
                    (Some(Step::Refresh(op, turn)), None)
                }
                Plan::Run(op, turn) => {
                    let guard = begin(&mut st, &key, &op);
                    if excludes_expansion(&op) {
                        st.exclusive.insert(key.clone());
                    }
                    (Some(Step::Begun(op, turn, None, Box::new(guard))), None)
                }
            }
        };
        let (op, turn, fresh, guard) = match step {
            None => {
                match wake {
                    Some(at) => drop(tokio::time::timeout_at(at, notify.notified()).await),
                    None => notify.notified().await,
                }
                continue;
            }
            Some(Step::Begun(op, turn, fresh, guard)) => (*op, turn, fresh.map(|f| *f), *guard),
            Some(Step::Refresh(op, turn)) => match observe_first(&shared, &key, &op, &turn).await {
                // Local evidence first (rc17 audit2 r7 R1): a loss or an
                // unreadable root is acted on before any API preflight.
                Before::Replan => {
                    shared.bump();
                    continue;
                }
                Before::Proceed => match preflight(&shared, &key, *op, turn).await {
                    Preflight::Begun(op, turn, fresh, guard) => {
                        (*op, turn, fresh.map(|f| *f), *guard)
                    }
                    // Held (its own slot backs off) or moved: plan again.
                    Preflight::Replan => {
                        shared.bump();
                        continue;
                    }
                },
            },
        };
        shared.bump();
        let result = execute(&shared, &key, &op, fresh.as_ref(), &guard).await;
        {
            let mut st = shared.lock();
            complete(&mut st, &key, &op, &result);
            if result.is_ok()
                && matches!(op, Op::Unpublish { .. })
                && awaits_confirmation(&st, &key)
            {
                // The last publication of an undesired reconstructed stage
                // went: the caller confirms it again (level-triggered).
                shared.reconcile.send_modify(|n| *n = n.wrapping_add(1));
            }
            st.exclusive.remove(&key);
            if result.is_ok() && matches!(op, Op::Unstage { .. }) {
                st.expanded.remove(&key);
            }
            // Pre-dispatch cancellation never charges backoff, verify cooldown,
            // or the round-robin cursor so a fresh v2 intent runs immediately
            // (REFRESH-MGR-19FC-01).
            if !matches!(result, Ok(Outcome::Cancelled { .. })) {
                let (slot, unpublish) = charge(&op, &turn);
                shared.record_slot(&mut st, &key, &slot, unpublish, result.is_ok());
                if result.is_ok() && slot == Slot::Verify {
                    // A verified stage is not re-verified for a while, however
                    // often a target-specific refusal repeats.
                    st.backoff.insert(
                        (key.clone(), Slot::Verify),
                        SlotBackoff {
                            unpublish: false,
                            failures: 0,
                            until: Instant::now()
                                + shared.config.max_target_backoff.saturating_mul(6),
                            granted: false,
                            waiting_report: false,
                        },
                    );
                }
                if ends_turn(&op) {
                    st.cursor.insert(key.clone(), turn);
                }
            }
        }
        shared.bump();
    }
}

/// [`plan`] under the shared retry budget: a planned retry (its slot
/// failed before) without a token is deferred to the next token (its
/// failure count kept) and the next slot is planned instead.
fn plan_paced<B: VolumeBackend>(
    shared: &Shared<B>,
    st: &mut State,
    key: &UniqueVolumeName,
    now: Instant,
) -> Plan {
    loop {
        let planned = plan(st, key, now, None);
        let charged = match &planned {
            Plan::Run(op, turn) => Some(charge(op, turn)),
            Plan::Exit | Plan::Idle => None,
        };
        let Some((slot, unpublish)) = charged else {
            return planned;
        };
        let k = (key.clone(), slot);
        let Some(b) = st
            .backoff
            .get_mut(&k)
            .filter(|b| b.unpublish == unpublish && b.failures > 0)
        else {
            return planned;
        };
        if b.granted {
            // Its reserved time came: it runs without drawing again.
            b.granted = false;
            return planned;
        }
        let cfg = &shared.config;
        match st.retries.reserve(now, cfg.retry_rate, cfg.retry_burst) {
            Ok(()) => return planned,
            Err(at) => {
                if let Some(b) = st.backoff.get_mut(&k) {
                    b.until = at.max(now + Duration::from_micros(1));
                    b.granted = true;
                }
            }
        }
    }
}

/// What [`observe_first`] decided for a planned stage / publish.
enum Before {
    /// Nothing local stands in the way: the API preflight may run.
    Proceed,
    /// The state moved (a loss was recorded) or the op is held: plan again.
    Replan,
}

/// A local observation and how it applies.
enum Seen {
    /// Nothing to observe (no root recorded on purpose: a stage its record
    /// says is not a mount point, a first setup).
    NotApplicable,
    Observed(Observed),
}

fn remember_desired_pod_uids(st: &mut State, pod: &PodUid, keys: &[UniqueVolumeName]) {
    for key in keys {
        let Some(dm) = st.dsw.volume(key).and_then(|d| d.pods.get(pod)) else {
            continue;
        };
        let Some(spec) = dm.spec.as_csi().filter(|c| !c.ephemeral) else {
            continue;
        };
        let spec_pv = spec.pv_name.as_deref().unwrap_or("");
        let spec_uid = spec.pv_uid.as_deref().unwrap_or("");
        if spec_pv.is_empty() || spec_uid.is_empty() {
            continue;
        }
        let Some(v) = st.asw.volume_mut(key) else {
            continue;
        };
        if v.foreign.is_some()
            || v.stage_uid_conflict
            || (v.global != GlobalMountState::NotStaged
                && (v.stage_pv.is_empty() || v.stage_pv != spec_pv))
        {
            continue;
        }
        if !v.stage_pv_uid.is_empty() && v.stage_pv_uid != spec_uid {
            continue;
        }
        let mut updated = false;
        if let Some(m) = v.pods.get_mut(pod).filter(|m| m.dir_name == dm.dir_name) {
            if m.journal_pv.as_deref() == Some(spec_pv)
                && m.journal_pv_uid.as_deref().unwrap_or("").is_empty()
            {
                m.journal_pv_uid = Some(spec_uid.to_owned());
                updated = true;
            }
        } else if v.global != GlobalMountState::NotStaged
            && !v.has_publications()
            && !v.stage_pv.is_empty()
            && v.stage_pv == spec_pv
            && v.stage_pv_uid.is_empty()
        {
            spec_uid.clone_into(&mut v.stage_pv_uid);
            v.stage_pv_uid_durable = false;
        }
        if updated {
            reconcile_stage_uid_from_publications(v);
        }
    }
}

fn legacy_conserve_flags(
    st: &State,
    key: &UniqueVolumeName,
    spec_pv: &str,
    spec_uid: &str,
    pod_mount: Option<(&PodUid, &DesiredMount)>,
) -> (bool, bool, bool) {
    st.asw.volume(key).map_or((false, false, false), |v| {
        let base = v.foreign.is_none()
            && !v.stage_uid_conflict
            && (v.global == GlobalMountState::NotStaged
                || (!v.stage_pv.is_empty() && v.stage_pv == spec_pv))
            && (v.stage_pv_uid.is_empty() || v.stage_pv_uid == spec_uid);
        let pod_ok = base
            && pod_mount.is_some_and(|(pod, mount)| {
                v.pods.get(pod).is_some_and(|m| {
                    m.reconstructed
                        && m.dir_name == mount.dir_name
                        && m.journal_pv.as_deref() == Some(spec_pv)
                })
            });
        let stage_only_ok = base
            && v.reconstructed
            && v.global != GlobalMountState::NotStaged
            && !v.has_publications()
            && !v.stage_pv.is_empty()
            && v.stage_pv == spec_pv
            && !v.stage_pv_uid_durable;
        (
            pod_ok,
            stage_only_ok && st.holds.is_empty(),
            stage_only_ok && !st.holds.is_empty(),
        )
    })
}

async fn conserve_held_legacy_identities<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    op: &Op,
) {
    let (spec, pod_mount) = match op {
        Op::Publish { pod, mount, .. } => (mount.spec.as_csi(), Some((pod, mount))),
        Op::Stage { spec, .. } => (Some(spec), None),
        _ => return,
    };
    let Some(spec) = spec.filter(|c| !c.ephemeral) else {
        return;
    };
    let spec_pv = spec.pv_name.as_deref().unwrap_or("");
    let spec_uid = spec.pv_uid.as_deref().unwrap_or("");
    if spec_pv.is_empty() || spec_uid.is_empty() {
        return;
    }
    let (promote_pod, promote_global, pending_global, mut guard) = {
        let mut st = shared.lock();
        if st.exclusive.contains(key) || st.conserving.contains(key) {
            return;
        }
        let (pod_ok, global_ok, pending_ok) =
            legacy_conserve_flags(&st, key, spec_pv, spec_uid, pod_mount);
        if !pod_ok && !global_ok && !pending_ok {
            return;
        }
        mark_conserving(&mut st, key);
        drop(st);
        (
            pod_ok,
            global_ok,
            pending_ok,
            ConserveGuard {
                shared: shared.as_ref(),
                keys: vec![key.clone()],
                reg: None,
            },
        )
    };
    if promote_pod {
        if let Some((pod, mount)) = pod_mount {
            let dir = shared
                .paths
                .pod_volume_dir(pod, VolumePlugin::Csi, &mount.dir_name);
            let want = pending_journal(
                &shared.config.node_name,
                pod,
                spec,
                mount,
                String::new(),
                false,
                false,
            );
            let s = Arc::clone(shared);
            drop(
                blocking(move || {
                    VolData::check_and_promote_uid(
                        &dir,
                        &want,
                        false,
                        true,
                        s.paths.root(),
                        &s.durable,
                    )
                    .map(|_| ())
                })
                .await,
            );
        }
    }
    if promote_global || pending_global {
        let dir = shared
            .paths
            .csi_global_dir(&spec.driver, &spec.volume_handle);
        let want = record_identity(&csi_identity(spec), spec_pv, spec_uid);
        let s = Arc::clone(shared);
        let promoted = blocking(move || {
            if promote_global {
                VolData::check_and_promote_uid(&dir, &want, false, true, s.paths.root(), &s.durable)
            } else {
                VolData::record_pending_pv_uid(&dir, &want, s.paths.root(), &s.durable)
            }
        })
        .await;
        if matches!(promoted, Ok(true)) {
            let mut st = shared.lock();
            let durable = promote_global && st.holds.is_empty();
            if let Some(v) = st.asw.volume_mut(key) {
                if v.foreign.is_none()
                    && !v.stage_uid_conflict
                    && v.stage_pv == spec_pv
                    && (v.stage_pv_uid.is_empty() || v.stage_pv_uid == spec_uid)
                {
                    spec_uid.clone_into(&mut v.stage_pv_uid);
                    v.stage_pv_uid_durable |= durable;
                }
            }
            guard.release_under(&mut st);
        }
    }
    drop(guard);
}

/// rc17 audit2 r7 R1: before any API preflight of a stage-dependent
/// publish, a refresh or a stage verify, the stage (and then an existing
/// target) is observed locally. A confirmed stage loss demotes the stage
/// (re-staged first, every staged publish waiting for it, rc17 audit2
/// RC16FC-05-L-loss); a confirmed target loss turns the publication into a
/// first setup ([`Live::Lost`], RC16FC-05-J-repair); anything unreadable
/// holds the op on its own slot. Siblings on an intact stage go on.
async fn observe_first<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    op: &Op,
    turn: &Slot,
) -> Before {
    conserve_held_legacy_identities(shared, key, op).await;
    let (stage, target) = match op {
        Op::Stage { verify: true, .. } => (true, None),
        Op::Publish {
            pod,
            mount,
            staged,
            live,
            ..
        } => {
            let existing = *live == Live::Yes;
            (
                *staged,
                existing.then(|| (pod.clone(), mount.dir_name.clone())),
            )
        }
        _ => return Before::Proceed,
    };
    if stage {
        match observe_stage(shared, key).await {
            Seen::NotApplicable | Seen::Observed(Observed::Intact) => {}
            Seen::Observed(Observed::Lost(why)) => {
                let mut st = shared.lock();
                if let Some(v) = st.asw.volume_mut(key) {
                    if v.global == GlobalMountState::Staged {
                        demote_stage(v);
                        v.last_error =
                            Some(format!("the stage was lost ({why}): staged again first"));
                    }
                }
                return Before::Replan;
            }
            Seen::Observed(Observed::Unknown(why)) => {
                hold_op(
                    shared,
                    key,
                    op,
                    turn,
                    &format!("the stage cannot be observed: {why}"),
                );
                return Before::Replan;
            }
        }
    }
    let Some((pod, dir)) = target else {
        return Before::Proceed;
    };
    match observe_target(shared, key, &pod, &dir).await {
        Seen::NotApplicable | Seen::Observed(Observed::Intact) => Before::Proceed,
        Seen::Observed(Observed::Lost(why)) => {
            mark_target_lost(&mut shared.lock(), key, &pod, &dir, None, &why);
            Before::Replan
        }
        Seen::Observed(Observed::Unknown(why)) => {
            hold_op(
                shared,
                key,
                op,
                turn,
                &format!("the target cannot be observed: {why}"),
            );
            Before::Replan
        }
    }
}

/// Records a local hold of `op` on its own slot (its turn ends).
fn hold_op<B: VolumeBackend>(
    shared: &Shared<B>,
    key: &UniqueVolumeName,
    op: &Op,
    turn: &Slot,
    why: &str,
) {
    let mut st = shared.lock();
    if let Some(v) = st.asw.volume_mut(key) {
        v.failures = v.failures.saturating_add(1);
        v.last_error = Some(why.to_owned());
    }
    let (slot, unpublish) = charge(op, turn);
    shared.record_slot(&mut st, key, &slot, unpublish, false);
    if ends_turn(op) {
        st.cursor.insert(key.clone(), turn.clone());
    }
}

/// Observes the stage of `key` against its recorded root. Only a stage
/// whose record says it is not a mount point (or a driver without
/// `STAGE_UNSTAGE_VOLUME`) is not observed; never inferred from an absent
/// mount.
async fn observe_stage<B: VolumeBackend>(shared: &Arc<Shared<B>>, key: &UniqueVolumeName) -> Seen {
    let (staging, root, block) = {
        let st = shared.lock();
        let Some(v) = st.asw.volume(key) else {
            return Seen::NotApplicable;
        };
        let Some(csi) = v.csi.as_ref() else {
            return Seen::NotApplicable;
        };
        let staged = matches!(
            v.global,
            GlobalMountState::Staged | GlobalMountState::Unstaging
        );
        if v.stage_required == Some(false) || !staged {
            return Seen::NotApplicable;
        }
        if v.stage_mounted == Some(false) {
            return Seen::NotApplicable;
        }
        (
            shared
                .paths
                .csi_staging_path(&csi.driver, &csi.volume_handle),
            v.stage_root.clone(),
            v.block,
        )
    };
    let s = Arc::clone(shared);
    let seen = blocking(move || {
        let mounted = s.mounts.snapshot().map(|t| {
            if block {
                observe::is_block_path(&staging)
            } else {
                t.is_mount_point(&staging)
            }
        });
        let now_mounted = matches!(mounted, Ok(true));
        let seen = observe::observe(&staging, root.as_ref(), mounted);
        // rc17 audit2 r10 (E), RC16FC-05-R9-11: a loss with a mount still
        // there is a conflicting root, not a missing one: its generation is
        // kept as rejected evidence for every later re-stage.
        let rejected = (matches!(seen, Observed::Lost(_)) && now_mounted)
            .then(|| {
                csi_block::capture_stage(&staging, block)
                    .ok()
                    .map(|r| r.generation())
            })
            .flatten();
        Ok((seen, rejected))
    })
    .await;
    match seen {
        Ok((seen, rejected)) => {
            if let Some(g) = rejected {
                if let Some(v) = shared.lock().asw.volume_mut(key) {
                    v.foreign_root = Some(g);
                }
            }
            Seen::Observed(seen)
        }
        Err(e) => Seen::Observed(Observed::Unknown(e.to_string())),
    }
}

/// Observes the existing publication of `pod` at `dir` against its root.
async fn observe_target<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    pod: &PodUid,
    dir: &str,
) -> Seen {
    let Some(root) = shared
        .lock()
        .asw
        .volume(key)
        .and_then(|v| v.pods.get(pod))
        .filter(|m| m.dir_name == dir)
        .map(|m| m.root.clone())
    else {
        return Seen::NotApplicable;
    };
    let target = shared.paths.csi_publish_target(pod, dir);
    let s = Arc::clone(shared);
    let seen = blocking(move || {
        let mounted = s.mounts.snapshot().map(|t| t.is_mount_point(&target));
        Ok(observe::observe(&target, root.as_ref(), mounted))
    })
    .await;
    Seen::Observed(seen.unwrap_or_else(|e| Observed::Unknown(e.to_string())))
}

/// A publication root that cannot be handed over.
#[cold]
#[inline(never)]
fn unverified_root(spec_name: &str, pod: &PodUid, path: &Path, why: &str) -> Error {
    Error::new(
        ErrorKind::NotPublished,
        format!(
            "volume {spec_name:?} of pod {pod}: {} {why}",
            path.display()
        ),
    )
}

fn invalidate_inventory(st: &mut State, key: &UniqueVolumeName) {
    if let Some(pass) = &mut st.inventory {
        pass.remove(key);
    }
}

/// The desired pods of `keys` changed (added, updated or removed):
/// level-triggered ownership reconciliation (rc17 audit2
/// RC16FC-05-D-reconcile, r7 R3). A volume desired again loses an earlier
/// "confirmed unowned" verdict; a reconstructed stage that nobody wants or
/// publishes any more asks the caller for its complete pod list again
/// ([`VolumeManager::reconcile_signal`]). A desired volume of an
/// unrecorded stage's driver and handle hash adopts it.
fn desires_changed<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    st: &mut State,
    keys: &[UniqueVolumeName],
) {
    let mut ask = false;
    for key in keys {
        invalidate_inventory(st, key);
        let desired = st.dsw.volume(key).is_some_and(|d| !d.pods.is_empty());
        if desired {
            adopt_unrecorded(shared, st, key);
        }
        let Some(v) = st.asw.volume_mut(key) else {
            continue;
        };
        if desired {
            v.unowned_confirmed = false;
        }
        ask |= awaits_confirmation(st, key);
    }
    if ask {
        shared.reconcile.send_modify(|n| *n = n.wrapping_add(1));
    }
}

/// Whether the reconstructed stage of `key` waits for the caller's synced
/// desired state ([`VolumeManager::confirm_unowned_stages`]): undesired,
/// with no publication left, not yet confirmed.
fn awaits_confirmation(st: &State, key: &UniqueVolumeName) -> bool {
    let desired = st.dsw.volume(key).is_some_and(|d| !d.pods.is_empty());
    st.asw.volume(key).is_some_and(|v| {
        !desired
            && v.reconstructed
            && v.global != GlobalMountState::NotStaged
            && !v.has_publications()
            && !v.unowned_confirmed
    })
}

/// rc17 r7 I3: an unrecorded mounted stage of the desired volume `key`
/// (same driver, `sha256(volume handle)` naming its directory) is adopted:
/// the registration proves its identity, so it becomes a reconstructed
/// `Staged` volume whose root is recorded now, and its global record is
/// recreated from that proof and an intact stage ([`Op::Restore`]) before
/// anything else runs on it. The unresolved entry is cleared only once
/// that restore settles. An unreadable root leaves it unrecorded (held).
fn adopt_unrecorded<B>(shared: &Shared<B>, st: &mut State, key: &UniqueVolumeName) {
    let Some(csi) = st
        .dsw
        .volume(key)
        .and_then(|d| {
            d.pods
                .iter()
                .find_map(|(p, dm)| {
                    (!st.is_target_held(p, &dm.spec_name))
                        .then(|| dm.spec.as_csi())
                        .flatten()
                })
                .or_else(|| d.spec.as_csi())
        })
        .filter(|c| !c.ephemeral && c.pv_name.is_some())
    else {
        return;
    };
    let id = (
        csi.driver.clone(),
        crate::paths::sha256_hex(csi.volume_handle.as_bytes()),
    );
    let merged = st
        .asw
        .volume(key)
        .is_some_and(|v| v.global != GlobalMountState::NotStaged);
    if !st.unrecorded.contains_key(&id) || merged {
        return;
    }
    let staging = shared
        .paths
        .csi_staging_path(&csi.driver, &csi.volume_handle);
    let Ok(root) = csi_block::capture_stage(&staging, csi.block) else {
        return;
    };
    let identity = csi_identity(csi);
    let pv_name = csi.pv_name.clone().unwrap_or_default();
    let pv_uid = csi.pv_uid.clone().unwrap_or_default();
    let v = st.asw.entry(key, VolumePlugin::Csi, Some(identity));
    v.block = csi.block;
    v.global = GlobalMountState::Staged;
    v.stage_required = Some(true);
    v.reconstructed = true;
    v.stage_mounted = Some(true);
    v.stage_root = Some(root);
    v.stage_dispatched = true;
    v.mount_proven = true;
    v.stage_pv.clone_from(&pv_name);
    v.stage_pv_uid = pv_uid;
    v.unrecorded = Some(pv_name);
}

/// A confirmed loss of `pod`'s target at `dir` (`root`: only while the
/// publication still records that root, so a newer setup is never
/// undone): withheld and set up again as a first setup.
fn mark_target_lost(
    st: &mut State,
    key: &UniqueVolumeName,
    pod: &PodUid,
    dir: &str,
    root: Option<&Root>,
    why: &str,
) -> bool {
    let Some(v) = st.asw.volume_mut(key) else {
        return false;
    };
    let Some(m) = v.pods.get_mut(pod).filter(|m| m.dir_name == dir) else {
        return false;
    };
    if root.is_some_and(|r| m.root.as_ref() != Some(r)) {
        return false;
    }
    m.lost = true;
    m.state = PodMountState::Publishing;
    m.root = None;
    m.recovered = false;
    m.remount = false;
    m.refreshing = false;
    v.last_error = Some(format!("the target was lost ({why}): set up again first"));
    true
}

/// Drops retry state that can no longer apply (rc17 audit2
/// RC16FC-05-retry-state): a publish back-off of a target its pod no
/// longer wants there, and an unpublish back-off of a target with no
/// publication left. Pending unpublish retries stay.
fn drop_stale_backoff(st: &mut State, key: &UniqueVolumeName) {
    let State {
        backoff, dsw, asw, ..
    } = st;
    let desired = dsw.volume(key);
    let actual = asw.volume(key);
    backoff.retain(|(k, slot), b| {
        let Slot::Target(pod, dir) = slot else {
            return true;
        };
        if k != key {
            return true;
        }
        if b.unpublish {
            actual.is_some_and(|a| {
                a.duplicates.contains_key(&(pod.clone(), dir.clone()))
                    || a.pods.get(pod).is_some_and(|m| m.dir_name == *dir)
            })
        } else {
            desired
                .and_then(|d| d.pods.get(pod))
                .is_some_and(|m| m.dir_name == *dir)
        }
    });
}

/// What the actor's planning step hands on.
enum Step {
    /// [`begin`] already ran under the planning lock (with the refreshed
    /// CSI spec, if any, and its [`BeginGuard`]), in the turn of the slot.
    Begun(Box<Op>, Slot, Option<Box<CsiVolumeSpec>>, Box<BeginGuard>),
    /// A CSI stage / publish whose spec is re-derived first ([`preflight`]).
    Refresh(Box<Op>, Slot),
}

enum Preflight {
    /// The op passed re-planning and [`begin`] ran; the refreshed spec the
    /// RPCs use instead of the planned one (kept out of the actual state:
    /// `applied` records the desired spec, and a refreshed spec may carry
    /// secrets).
    Begun(Box<Op>, Slot, Option<Box<CsiVolumeSpec>>, Box<BeginGuard>),
    /// The backend held the operation (its slot backs off, its turn ends)
    /// or the state moved while the backend was asked: plan again.
    Replan,
}

/// Target epochs participating in `op`, captured before async `preflight` and
/// rechecked before `begin()` so a hold-then-release with identical spec forces
/// a fresh preflight (REFRESH-MGR-19FC-01).
fn op_epochs(st: &State, key: &UniqueVolumeName, op: &Op) -> Vec<(PodUid, String, u64)> {
    match op {
        Op::Publish { pod, mount, .. } => vec![(
            pod.clone(),
            mount.spec_name.clone(),
            st.target_epoch_of(pod, &mount.spec_name),
        )],
        Op::Stage { consumers, .. } => st.dsw.volume(key).map_or_else(Vec::new, |d| {
            consumers
                .iter()
                .filter_map(|p| {
                    let dm = d.pods.get(p)?;
                    Some((
                        p.clone(),
                        dm.spec_name.clone(),
                        st.target_epoch_of(p, &dm.spec_name),
                    ))
                })
                .collect()
        }),
        _ => Vec::new(),
    }
}

/// The [`VolumeBackend::refresh_spec`] request of a CSI stage / publish
/// (the RPC name, the operation and the planned spec).
fn refresh_request(op: &Op) -> Option<(&'static str, CsiOperation, &CsiVolumeSpec)> {
    match op {
        Op::Stage {
            spec, consumers, ..
        } => Some((
            "NodeStageVolume",
            CsiOperation::Stage {
                consumers: consumers.clone(),
            },
            spec,
        )),
        Op::Publish {
            pod, mount, live, ..
        } => match &*mount.spec {
            VolumeSpec::Csi(c) => Some((
                "NodePublishVolume",
                CsiOperation::Publish {
                    pod: pod.clone(),
                    live: *live == Live::Yes,
                },
                &**c,
            )),
            _ => None,
        },
        _ => None,
    }
}

/// Whether a re-planned op is still the one the refresh was asked for.
fn same_op(a: &Op, b: &Op) -> bool {
    match (a, b) {
        (
            Op::Stage {
                spec,
                consumers,
                mount_group,
                verify,
            },
            Op::Stage {
                spec: s2,
                consumers: c2,
                mount_group: m2,
                verify: v2,
            },
        ) => spec == s2 && consumers == c2 && mount_group == m2 && verify == v2,
        (
            Op::Publish {
                pod,
                mount,
                staged,
                mount_group,
                live,
                completed_once,
            },
            Op::Publish {
                pod: p2,
                mount: d2,
                staged: s2,
                mount_group: m2,
                live: l2,
                completed_once: c2,
            },
        ) => {
            pod == p2
                && mount == d2
                && staged == s2
                && mount_group == m2
                && live == l2
                && completed_once == c2
        }
        _ => false,
    }
}

/// Re-derives a CSI stage / publish from current state *before* [`begin`]
/// marks anything in flight: a hold (`refresh_spec` refusal) only records
/// the error on the volume and backs off the op's own slot (the pod can
/// still be torn down without an unstage / unpublish of something that
/// never happened). The op keeps its turn: re-planning (under the lock
/// again) re-checks only its own slot, and the refreshed spec is used (for
/// the RPCs only) if that yields the same op. A hold of a target that is
/// no longer desired records nothing (rc17 audit2 RC16FC-05-retry-state).
async fn preflight<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    op: Op,
    turn: Slot,
) -> Preflight {
    let Some((name, request, spec)) = refresh_request(&op) else {
        return Preflight::Replan;
    };
    // RC16FC-05-R10-01/02. Attachment evidence from a lookup started
    // before the report does not authorize new device use. Check both
    // sides of the lookup, before creating any uncertain publication.
    let first_use = !matches!(
        op,
        Op::Publish {
            live: Live::Yes,
            ..
        }
    );
    let (reported, held, epochs_before) = {
        let st = shared.lock();
        (
            st.reported.contains(key),
            is_op_held(&st, key, &op),
            op_epochs(&st, key, &op),
        )
    };
    if held {
        return Preflight::Replan;
    }
    let refreshed = shared.backend.refresh_spec(request, spec).await;
    let outcome = {
        let mut st = shared.lock();
        // Both success and failure belong to the registration we looked
        // up. A stale refusal must not delay its replacement or overwrite
        // the error of a newer target, even for shared stage verification.
        let Plan::Run(again, _) = plan(&st, key, Instant::now(), Some(&turn)) else {
            return Preflight::Replan;
        };
        if !same_op(&op, &again)
            || op_epochs(&st, key, &again) != epochs_before
            || st.expanding.contains(key)
            || st.conserving.contains(key)
        {
            return Preflight::Replan;
        }
        let mut waiting_report = false;
        let refreshed = refreshed.and_then(|fresh| {
            let current = fresh.as_ref().unwrap_or(spec);
            if first_use
                && current.attachable == Some(true)
                && (!reported || !st.reported.contains(key))
            {
                let v = st
                    .asw
                    .entry(key, VolumePlugin::Csi, Some(csi_identity(spec)));
                waiting_report = true;
                v.attachable = Some(true);
                return Err(rk_csi_node::Status::new(
                    rk_csi_node::Code::Unavailable,
                    not_reported(key).to_string(),
                ));
            }
            Ok(fresh)
        });
        match refreshed {
            Err(status) => {
                let identity = csi_identity(spec);
                let v = st.asw.entry(key, VolumePlugin::Csi, Some(identity));
                v.failures = v.failures.saturating_add(1);
                v.last_error = Some(Error::csi(name, status).to_string());
                let (slot, unpublish) = charge(&op, &turn);
                shared.record_slot(&mut st, key, &slot, unpublish, false);
                if waiting_report {
                    if let Some(b) = st.backoff.get_mut(&(key.clone(), slot)) {
                        b.waiting_report = true;
                    }
                }
                if ends_turn(&op) {
                    st.cursor.insert(key.clone(), turn);
                }
                None
            }
            Ok(r) => {
                let op = *again;
                if let Err(err) =
                    check_publish_preflight_stage(&shared.paths, &st, key, &op, r.as_ref())
                {
                    let v = st
                        .asw
                        .entry(key, VolumePlugin::Csi, Some(csi_identity(spec)));
                    v.failures = v.failures.saturating_add(1);
                    v.last_error = Some(err.to_string());
                    let (slot, unpublish) = charge(&op, &turn);
                    shared.record_slot(&mut st, key, &slot, unpublish, false);
                    if ends_turn(&op) {
                        st.cursor.insert(key.clone(), turn);
                    }
                    Some(Preflight::Replan)
                } else {
                    let guard = begin(&mut st, key, &op);
                    st.exclusive.insert(key.clone());
                    Some(Preflight::Begun(
                        Box::new(op),
                        turn,
                        r.map(Box::new),
                        Box::new(guard),
                    ))
                }
            }
        }
    };
    match outcome {
        Some(res) => res,
        None => {
            conserve_held_legacy_identities(shared, key, &op).await;
            Preflight::Replan
        }
    }
}

fn remove_empty_layout(dir: &Path, leaf: &str, rollback: bool) -> Result<()> {
    let files = if rollback {
        &[VOL_DATA_TMP_FILE][..]
    } else {
        &[]
    };
    if !dir.try_exists()? {
        return Ok(());
    }
    if fsops::is_symlink(dir) || !fsops::has_only_manager_layout(dir, &[leaf], files)? {
        return Err(record_held(dir, "unexpected directory contents"));
    }
    if rollback {
        if let Err(e) = std::fs::remove_file(dir.join(VOL_DATA_TMP_FILE)) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(e.into());
            }
        }
    }
    for path in [dir.join(leaf), dir.to_owned()] {
        if let Err(e) = std::fs::remove_dir(path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(e.into());
            }
        }
    }
    Ok(())
}

async fn execute<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    op: &Op,
    fresh: Option<&CsiVolumeSpec>,
    guard: &BeginGuard,
) -> Result<Outcome> {
    match op {
        Op::Capabilities { driver } => shared
            .backend
            .node_capabilities(driver)
            .await
            .map(Outcome::Caps)
            .map_err(|s| Error::csi("NodeGetCapabilities", s)),
        Op::Stage {
            spec,
            mount_group,
            verify,
            ..
        } => {
            if *verify
                && matches!(
                    observe_stage(shared, key).await,
                    Seen::Observed(Observed::Lost(_))
                )
            {
                return Ok(Outcome::StageLost);
            }
            stage(
                shared,
                key,
                spec,
                fresh.unwrap_or(spec),
                *mount_group,
                *verify,
                guard,
            )
            .await
        }
        Op::Unstage { csi } => unstage(shared, csi).await,
        Op::Publish {
            pod,
            mount,
            staged,
            mount_group,
            live,
            completed_once,
        } => match &*mount.spec {
            VolumeSpec::Csi(c) => {
                let how = PublishHow {
                    staged: *staged,
                    mount_group: *mount_group,
                    live: *live,
                    completed_once: *completed_once,
                };
                publish_csi(shared, key, pod, fresh.unwrap_or(c), mount, how, guard).await
            }
            _ => {
                let s = Arc::clone(shared);
                let (pod, mount) = (pod.clone(), mount.clone());
                blocking(move || {
                    fsops::setup_builtin(
                        &s.root,
                        &s.paths,
                        &pod,
                        &mount.dir_name,
                        &mount.spec,
                        mount.fs_group,
                        s.config.memory_policy(),
                    )
                })
                .await
                .map(|()| Outcome::Done)
            }
        },
        Op::Unpublish {
            pod,
            plugin,
            csi,
            journal_pv,
            journal_pv_uid,
            undispatched,
            dir_name,
        } => match csi {
            Some(_) if *undispatched => {
                let s = Arc::clone(shared);
                let dir = s.paths.pod_volume_dir(pod, VolumePlugin::Csi, dir_name);
                blocking(move || {
                    if !s.snapshot_mounts()?.mounts_under(&dir).is_empty()
                        || VolData::load(&dir)?.is_some()
                    {
                        return Err(record_held(&dir, "cannot prove absence of publication"));
                    }
                    remove_empty_layout(&dir, CSI_MOUNT_DIR, true)?;
                    Ok(Outcome::Done)
                })
                .await
            }
            Some(csi) => unpublish_csi(
                shared,
                pod,
                csi,
                dir_name,
                journal_pv.as_deref(),
                journal_pv_uid.as_deref(),
            )
            .await
            .map(|()| Outcome::Done),
            None => {
                let s = Arc::clone(shared);
                let (pod, plugin, name) = (pod.clone(), *plugin, dir_name.clone());
                blocking(move || {
                    let mounts = s.snapshot_mounts()?;
                    fsops::teardown_builtin(&s.root, &s.paths, &mounts, &pod, plugin, &name)
                })
                .await
                .map(|()| Outcome::Done)
            }
        },
        Op::Restore {
            csi,
            pv_name,
            pv_uid,
        } => restore_record(shared, key, csi, pv_name, pv_uid).await,
    }
}

/// The global record a proven stage is recreated with (rc17 audit2 r8
/// S1): its identity, `state`, and a mount point with the recorded root.
fn proven_record<B>(
    shared: &Shared<B>,
    csi: &CsiIdentity,
    pv_name: &str,
    pv_uid: &str,
    root: Option<&Root>,
    state: JournalState,
    block: bool,
) -> VolData {
    VolData {
        driver_name: csi.driver.clone(),
        volume_handle: csi.volume_handle.clone(),
        node_name: shared.config.node_name.clone(),
        pv_name: pv_name.to_owned(),
        pv_uid: pv_uid.to_owned(),
        volume_lifecycle_mode: "Persistent".to_owned(),
        state,
        stage_mounted: true,
        stage_mount_required: true,
        stage_generation: root.map(Root::generation),
        block,
        ..VolData::default()
    }
}

/// The verified identity a present global record must carry: driver and
/// volume handle (and the PV / UID, when known on both sides).
fn record_identity(csi: &CsiIdentity, pv_name: &str, pv_uid: &str) -> VolData {
    VolData {
        driver_name: csi.driver.clone(),
        volume_handle: csi.volume_handle.clone(),
        pv_name: pv_name.to_owned(),
        pv_uid: pv_uid.to_owned(),
        ..VolData::default()
    }
}

fn scrub_csi_status(
    status: rk_csi_node::Status,
    secrets: &BTreeMap<String, String>,
    extra: Option<&str>,
) -> rk_csi_node::Status {
    let msg = status.message();
    let needs_scrub = secrets
        .values()
        .any(|v| !v.is_empty() && msg.contains(v.as_str()))
        || extra.is_some_and(|v| !v.is_empty() && msg.contains(v));
    if !needs_scrub {
        return status;
    }
    let mut scrubbed = msg.to_owned();
    for val in secrets.values().filter(|v| !v.is_empty()) {
        if scrubbed.contains(val.as_str()) {
            scrubbed = scrubbed.replace(val.as_str(), "[REDACTED]");
        }
    }
    if let Some(val) = extra.filter(|v| !v.is_empty()) {
        if scrubbed.contains(val) {
            scrubbed = scrubbed.replace(val, "[REDACTED]");
        }
    }
    rk_csi_node::Status::new(status.code(), scrubbed)
}

/// A stage whose record cannot be settled: held, with the reason.
#[cold]
#[inline(never)]
fn record_held(dir: &Path, why: &str) -> Error {
    Error::new(
        ErrorKind::NotPublished,
        format!(
            "the global stage record in {} is absent and {why}: held",
            dir.display()
        ),
    )
}

/// [`Op::Restore`]: recreates the absent global record of a `Staged` stage
/// from the identity that proved it (a pod journal naming its directory,
/// or a registration) and the stage observed intact now (rc17 audit2 r8
/// S1, RC16FC-05-D-adopt, I3/I4; [`settle_record`]). A record present by
/// now is only checked against that identity and synced. A lost stage
/// leaves nothing to attribute: the record stays absent and its directory
/// is cleaned up only ([`Outcome::StageLost`]); an unreadable one holds.
async fn restore_record<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    csi: &CsiIdentity,
    pv_name: &str,
    pv_uid: &str,
) -> Result<Outcome> {
    // A present record is checked and synced again (r9 R9-3): the hold is
    // released only behind a durable record.
    if settle_record(shared, key, csi, pv_name, pv_uid, false).await? {
        return Ok(Outcome::Done);
    }
    let s = Arc::clone(shared);
    let csi = csi.clone();
    blocking(move || {
        let mounts = s.snapshot_mounts()?;
        let dir = s.paths.csi_global_dir(&csi.driver, &csi.volume_handle);
        if !mounts.mounts_under(&dir).is_empty() {
            return Err(record_held(&dir, "mount appeared during cleanup"));
        }
        remove_empty_layout(&dir, crate::paths::CSI_GLOBAL_MOUNT_DIR, false)
    })
    .await?;
    Ok(Outcome::StageLost)
}

/// `NodeStageVolume` of `spec` behind its durable intent record.
///
/// rc17 audit2 r9 R9-1 (RC16FC-05-D-before-intent): an intent that could
/// not be recorded, with no record there afterwards, failed before any
/// dispatch: the directories it created are removed if empty (never
/// anything else) and the error says so, so a first stage rolls back to
/// absent ([`complete`]).
///
/// rc17 audit2 RC16FC-05-L-restage (r8 S3, r9 R9-5): a stage once proven
/// a mount point ([`ActualVolume::mount_proven`] in actor state, or the
/// record's [`VolData::mount_required`]) completes only as a verifiable
/// mount again; an idempotent `NodeStageVolume` that left the path bare
/// (or a mount gone before this snapshot) is retried, never recorded
/// mountless. The actor's proof is carried into every re-prepared intent.
///
/// rc17 audit2 r9 R9-4 (RC16FC-05-D-identity): the completion is recorded
/// only in a record of this very volume ([`VolData::set_stage_complete`]).
fn check_absent_stage_publications_compat(
    holds_empty: bool,
    v: &ActualVolume,
    dir: &Path,
    spec_pv: &str,
    spec_uid: &str,
) -> Result<()> {
    if !holds_empty {
        return Err(record_held(
            dir,
            "unreadable recovery holds block staging a reconstructed volume",
        ));
    }
    if !v.has_publications() {
        return Ok(());
    }
    let mut pvs: BTreeSet<&str> = BTreeSet::new();
    let mut uids: BTreeSet<&str> = BTreeSet::new();
    for (_, m) in v.publications() {
        let pv = m.journal_pv.as_deref().unwrap_or("");
        if pv.is_empty() {
            return Err(record_held(
                dir,
                "unnamed surviving pod publication blocks staging",
            ));
        }
        pvs.insert(pv);
        if let Some(uid) = m.journal_pv_uid.as_deref().filter(|u| !u.is_empty()) {
            uids.insert(uid);
        }
    }
    if pvs.len() > 1 || uids.len() > 1 {
        return Err(record_held(dir, "conflicting stage PV UID evidence"));
    }
    if let Some(&pv) = pvs.first() {
        if spec_pv != pv {
            return Err(record_held(dir, "stage PV name mismatch"));
        }
    }
    if let Some(&uid) = uids.first() {
        if spec_uid != uid {
            return Err(record_held(dir, "stage PV UID mismatch"));
        }
    }
    Ok(())
}

async fn prepare_stage_record<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    spec: &CsiVolumeSpec,
    dir: &Path,
    proven: bool,
) -> Result<Option<fsops::NewIntent>> {
    let s = Arc::clone(shared);
    let mut journal = shared.global_journal(spec);
    journal.stage_mount_required |= proven;
    let dir = dir.to_path_buf();
    let key = UniqueVolumeName::csi(&journal.driver_name, &journal.volume_handle);
    {
        let st = shared.lock();
        if let Some(v) = st.asw.volume(&key) {
            if v.reconstructed && v.stage_dispatched && v.stage_pv.is_empty() {
                return Err(
                    record_held(&dir, "unnamed legacy stage cannot be restaged").before_dispatch()
                );
            }
            if v.reconstructed && !v.stage_dispatched {
                check_absent_stage_publications_compat(
                    st.holds.is_empty(),
                    v,
                    &dir,
                    &journal.pv_name,
                    &journal.pv_uid,
                )
                .map_err(Error::before_dispatch)?;
            }
            if v.stage_uid_conflict {
                return Err(
                    record_held(&dir, "conflicting stage PV UID evidence").before_dispatch()
                );
            }
            if !journal.pv_uid.is_empty()
                && !v.stage_pv_uid.is_empty()
                && v.stage_pv_uid != journal.pv_uid
            {
                return Err(record_held(&dir, "stage PV UID mismatch").before_dispatch());
            }
        }
    }
    blocking(move || {
        check_stage_root(
            &s,
            &dir,
            &journal.driver_name,
            &journal.volume_handle,
            false,
        )
        .map_err(Error::before_dispatch)?;
        let key = UniqueVolumeName::csi(&journal.driver_name, &journal.volume_handle);
        let (prior, allow_uid_promote) = {
            let st = s.lock();
            (
                st.unstaging.get(&key).cloned(),
                st.holds.is_empty() || !st.asw.volume(&key).is_some_and(|v| v.reconstructed),
            )
        };
        let created = fsops::prepare_stage(
            &s.root,
            &s.paths,
            &s.durable,
            &journal,
            prior.as_ref(),
            allow_uid_promote,
            || {
                s.lock().unstaging.remove(&key);
            },
        )
        .map_err(|e| {
            if matches!(VolData::load(&dir), Ok(None)) {
                rollback_empty_stage_dir(
                    &s,
                    None,
                    &dir,
                    &journal.driver_name,
                    &journal.volume_handle,
                );
                e.before_dispatch()
            } else {
                e
            }
        })?;
        check_stage_root(
            &s,
            &dir,
            &journal.driver_name,
            &journal.volume_handle,
            false,
        )?;
        Ok(created)
    })
    .await
}

/// Synchronously rechecks under `st` lock (with zero intervening `.await`
/// before `NodeStageVolume`) that the stage's selected unheld source mount,
/// unheld consumer set, and unheld `mount_group` chosen at `begin()` are still
/// current (REFRESH-MGR-19FC-01, REFRESH-MGR-19FC-02).
fn stage_dispatch_still_current(
    st: &State,
    key: &UniqueVolumeName,
    planned_spec: &CsiVolumeSpec,
    planned_mount_group: Option<u32>,
    guard: &BeginGuard,
) -> bool {
    let Some(d) = st.dsw.volume(key) else {
        return false;
    };
    let Some((src_pod, src_name, src_epoch)) = &guard.stage_source else {
        return false;
    };
    let Some(src_dm) = d.pods.get(src_pod) else {
        return false;
    };
    if src_dm.spec_name != *src_name
        || st.is_target_held(src_pod, &src_dm.spec_name)
        || st.target_epoch_of(src_pod, &src_dm.spec_name) != *src_epoch
        || src_dm.spec.as_csi() != Some(planned_spec)
    {
        return false;
    }
    if guard.stage_consumers.is_empty() {
        return false;
    }
    for (p, name, epoch) in &guard.stage_consumers {
        let Some(dm) = d.pods.get(p) else {
            return false;
        };
        if dm.spec_name != *name
            || st.is_target_held(p, &dm.spec_name)
            || st.target_epoch_of(p, &dm.spec_name) != *epoch
        {
            return false;
        }
    }
    let current_mount_group = if guard.stage_mount_group_cap {
        d.pods
            .iter()
            .filter(|(p, dm)| !st.is_target_held(p, &dm.spec_name))
            .filter_map(|(_, m)| m.fs_group)
            .min()
    } else {
        None
    };
    current_mount_group == planned_mount_group
}

/// Before preparation, a first attempt owns nothing. Prove the directory
/// absent outside the state lock before forgetting it. Any existing entry
/// must be reconciled by the volume actor.
async fn before_prepare_cancel(dir: &Path, first: bool) -> CancelledIntent {
    if !first {
        return CancelledIntent::Retained;
    }
    let dir = dir.to_path_buf();
    blocking(move || Ok(cancelled_layout(&dir)))
        .await
        .unwrap_or(CancelledIntent::Retained)
}

fn cancelled_layout(dir: &Path) -> CancelledIntent {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => CancelledIntent::Absent,
        Ok(meta)
            if meta.is_dir()
                && matches!(
                    std::fs::symlink_metadata(dir.join(crate::paths::VOL_DATA_FILE)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                ) =>
        {
            CancelledIntent::Layout
        }
        _ => CancelledIntent::Retained,
    }
}

fn cleanup_unlinked(dir: &Path, leaf: &str) -> CancelledIntent {
    if remove_empty_layout(dir, leaf, false).is_ok() {
        CancelledIntent::Absent
    } else {
        CancelledIntent::Layout
    }
}

/// Only this attempt's pending journal can be rolled back. Retain the
/// actor's cleanup obligation if removing even the empty layout failed.
async fn cancel_prepared<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    dir: &Path,
    leaf: &'static str,
    created: Option<fsops::NewIntent>,
) -> CancelledIntent {
    let Some(intent) = created else {
        return CancelledIntent::Retained;
    };
    let s = Arc::clone(shared);
    let dir = dir.to_path_buf();
    blocking(move || {
        if !s.snapshot_mounts()?.mounts_under(&dir).is_empty() || !intent.discard(&dir, leaf)? {
            return Ok(CancelledIntent::Retained);
        }
        Ok(cleanup_unlinked(&dir, leaf))
    })
    .await
    .unwrap_or(CancelledIntent::Retained)
}

fn cancelled_stage(intent: CancelledIntent, guard: &BeginGuard) -> Outcome {
    Outcome::Cancelled {
        intent,
        stage_had_pv: guard.stage_had_pv,
        publish_prev_state: None,
    }
}

#[allow(clippy::too_many_lines)]
async fn stage<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    planned_spec: &CsiVolumeSpec,
    spec: &CsiVolumeSpec,
    mount_group: Option<u32>,
    verify: bool,
    guard: &BeginGuard,
) -> Result<Outcome> {
    let staging = shared
        .paths
        .csi_staging_path(&spec.driver, &spec.volume_handle);
    let dir = shared
        .paths
        .csi_global_dir(&spec.driver, &spec.volume_handle);
    // rc17 audit2 r10 (A), RC16FC-05-R9-02 (upstream `waitForVolumeAttach`
    // skips an attachable volume until `ReportedInUse`): an attachable
    // volume is staged only once a node status update reporting it in use
    // succeeded. Its `VolumeAttachment` was re-checked attached by the
    // backend's refresh right before this (the spec's publish context).
    let current = {
        let mut st = shared.lock();
        if stage_dispatch_still_current(&st, key, planned_spec, mount_group, guard) {
            if let Some(v) = st.asw.volume_mut(key) {
                if spec.attachable.is_some() {
                    v.attachable = spec.attachable;
                }
            }
            if spec.attachable == Some(true) && !st.reported.contains(key) {
                return Err(not_reported(key).before_dispatch());
            }
            Some(st.asw.volume(key).map_or((false, None, false), |v| {
                (
                    v.mount_proven,
                    v.foreign_root,
                    v.reconstructed && !v.stage_dispatched,
                )
            }))
        } else {
            None
        }
    };
    let Some((proven, rejected, absent_reconstructed)) = current else {
        let intent = before_prepare_cancel(&dir, !verify && !guard.stage_was_dispatched).await;
        return Ok(cancelled_stage(intent, guard));
    };
    let created = prepare_stage_record(shared, spec, &dir, proven).await?;
    let req = NodeStageVolumeRequest {
        volume_id: spec.volume_handle.clone(),
        publish_context: spec.publish_context.clone(),
        staging_target_path: staging.to_string_lossy().into_owned(),
        volume_capability: Some(spec.capability(mount_group)),
        secrets: spec.stage_secrets.clone(),
        volume_context: spec.volume_attributes.clone(),
    };
    let secret_bearing = !req.secrets.is_empty();
    // REFRESH-MGR-19FC-01: recheck selected unheld mounts and spec
    // synchronously immediately before dispatch, with zero intervening `.await`.
    let current = {
        let st = shared.lock();
        stage_dispatch_still_current(&st, key, planned_spec, mount_group, guard)
    };
    if !current {
        let intent = if verify || proven || guard.stage_was_dispatched {
            CancelledIntent::Retained
        } else {
            cancel_prepared(shared, &dir, crate::paths::CSI_GLOBAL_MOUNT_DIR, created).await
        };
        return Ok(cancelled_stage(intent, guard));
    }
    shared
        .backend
        .node_stage_volume(&spec.driver, req)
        .await
        .map_err(|s| {
            let s = scrub_csi_status(s, &spec.stage_secrets, None);
            csi_op_error("NodeStageVolume", s, secret_bearing)
        })?;
    let want = record_identity(
        &csi_identity(spec),
        spec.pv_name.as_deref().unwrap_or(""),
        spec.pv_uid.as_deref().unwrap_or(""),
    );
    let s = Arc::clone(shared);
    let block = spec.block;
    let (mounted, root, uid_durable) = blocking(move || {
        let root = if block {
            match csi_block::entry_exists(&staging) {
                Ok(true) => Some(capture_stage(&s, &dir, &staging, &want, true)?),
                Ok(false) => None,
                Err(e) => {
                    return Err(record_held(&dir, &format!("cannot stat stage path: {e}")));
                }
            }
        } else if s.snapshot_mounts()?.is_mount_point(&staging) {
            Some(capture_stage(&s, &dir, &staging, &want, false)?)
        } else {
            None
        };
        let mounted = root.is_some();
        // ... nor adopted because `NodeStageVolume` returned OK over it.
        if rejected.is_some_and(|g| root.as_ref().is_some_and(|r| r.generation() == g)) {
            return Err(rejected_root_held(&staging, true));
        }
        let required = proven || VolData::load(&dir)?.is_some_and(|j| j.mount_required());
        if required && root.is_none() {
            return Err(Error::new(
                ErrorKind::NotPublished,
                format!(
                    "{} was a mount point before and NodeStageVolume left no verifiable mount \
                     there: not staged (retried)",
                    staging.display()
                ),
            ));
        }
        let generation = root.as_ref().map(Root::generation);
        let key = UniqueVolumeName::csi(&want.driver_name, &want.volume_handle);
        let uid_mode = {
            let st = s.lock();
            if st.holds.is_empty() || !st.asw.volume(&key).is_some_and(|v| v.reconstructed) {
                crate::journal::StageUidMode::Promote
            } else if absent_reconstructed {
                crate::journal::StageUidMode::DemoteUncompleted
            } else {
                crate::journal::StageUidMode::HoldProvisional
            }
        };
        let uid_durable = VolData::set_stage_complete_with(
            &dir,
            &want,
            mounted,
            generation,
            uid_mode,
            s.paths.root(),
            &s.durable,
        )?;
        Ok((mounted, root, uid_durable))
    })
    .await?;
    Ok(Outcome::Staged(mounted, root, uid_durable))
}

fn capture_stage<B: VolumeBackend>(
    s: &Shared<B>,
    dir: &Path,
    staging: &Path,
    want: &VolData,
    block: bool,
) -> Result<Root> {
    let key = UniqueVolumeName::csi(&want.driver_name, &want.volume_handle);
    if let Some(v) = s.lock().asw.volume_mut(&key) {
        v.mount_proven = true;
    }
    match csi_block::capture_stage(staging, block) {
        Ok(root) => Ok(root),
        Err(e) => {
            if let Some(mut j) = VolData::load(dir)? {
                fsops::check_record_identity(dir, &j, want)?;
                if j.state == JournalState::Pending && !j.mount_required() {
                    j.stage_mount_required = true;
                    j.store_durable(dir, s.paths.root(), &s.durable)?;
                }
            }
            Err(record_held(dir, &format!("stage root unreadable: {e}")))
        }
    }
}

/// An attachable volume no successful node status update reported in use
/// yet: its stage waits ([`VolumeManager::mark_volumes_reported_in_use`]).
#[cold]
#[inline(never)]
fn not_reported(key: &UniqueVolumeName) -> Error {
    Error::new(
        ErrorKind::NotPublished,
        format!(
            "new device use waits: {key} is attachable and not yet reported in use in the \
             node's status"
        ),
    )
}

fn reconcile_stage_uid_from_publications(v: &mut ActualVolume) {
    if v.foreign.is_some()
        || v.global == GlobalMountState::NotStaged
        || v.csi.as_ref().is_none_or(|c| c.ephemeral)
    {
        return;
    }
    let mut conflict = v.stage_uid_conflict;
    let mut sole_uid: Option<String> = None;
    for (_, m) in v.publications() {
        let mpv = m.journal_pv.as_deref().unwrap_or("");
        let muid = m.journal_pv_uid.as_deref().unwrap_or("");
        if v.stage_pv.is_empty() || mpv.is_empty() || mpv != v.stage_pv {
            conflict = true;
        }
        if !muid.is_empty() {
            if !v.stage_pv_uid.is_empty() && v.stage_pv_uid != muid {
                conflict = true;
            }
            if sole_uid.as_deref().is_some_and(|u| u != muid) {
                conflict = true;
            } else {
                sole_uid = Some(muid.to_owned());
            }
        }
    }
    if conflict {
        v.stage_uid_conflict = true;
        if !v.stage_pv_uid_durable {
            v.stage_pv_uid.clear();
        }
    } else if v.stage_pv_uid.is_empty() {
        if let Some(uid) = sole_uid {
            v.stage_pv_uid = uid;
            v.stage_pv_uid_durable = false;
        }
    }
}

fn merge_recovered(v: &mut ActualVolume, vol: &ActualVolume) {
    // An earlier pass may have read only the pod side.
    // Keep live target state, and never replace a stage
    // that a running actor already owns.
    if vol.foreign.is_some() {
        v.foreign.clone_from(&vol.foreign);
        v.last_error.clone_from(&vol.foreign);
    }
    if v.global == GlobalMountState::NotStaged && vol.global != GlobalMountState::NotStaged {
        v.global = vol.global;
        v.stage_required = vol.stage_required;
        v.stage_mounted = vol.stage_mounted;
        v.stage_root.clone_from(&vol.stage_root);
        v.stage_pv.clone_from(&vol.stage_pv);
        v.stage_pv_uid.clone_from(&vol.stage_pv_uid);
        v.stage_pv_uid_durable = vol.stage_pv_uid_durable;
        v.stage_dispatched = vol.stage_dispatched;
        v.unrecorded.clone_from(&vol.unrecorded);
        v.foreign_root = vol.foreign_root;
        v.unowned_confirmed = false;
    }
    if vol.stage_pv_uid_durable
        && !vol.stage_pv_uid.is_empty()
        && !v.stage_pv.is_empty()
        && v.stage_pv == vol.stage_pv
        && (!v.stage_pv_uid_durable || v.stage_pv_uid.is_empty())
    {
        v.stage_pv_uid.clone_from(&vol.stage_pv_uid);
        v.stage_pv_uid_durable = true;
    }
    v.stage_uid_conflict |= vol.stage_uid_conflict;
    if v.stage_uid_conflict && !v.stage_pv_uid_durable {
        v.stage_pv_uid.clear();
    } else if !v.stage_uid_conflict
        && v.stage_pv_uid.is_empty()
        && !vol.stage_pv_uid.is_empty()
        && !v.stage_pv.is_empty()
        && v.stage_pv == vol.stage_pv
    {
        v.stage_pv_uid.clone_from(&vol.stage_pv_uid);
        v.stage_pv_uid_durable = vol.stage_pv_uid_durable;
    }
    if v.reconstructed
        && v.global == GlobalMountState::Staged
        && v.stage_root.is_none()
        && v.stage_pv == vol.stage_pv
        && (v.stage_pv_uid.is_empty()
            || vol.stage_pv_uid.is_empty()
            || v.stage_pv_uid == vol.stage_pv_uid)
        && v.stage_mounted == Some(true)
    {
        if vol.foreign_root.is_some() {
            v.foreign_root = vol.foreign_root;
            v.global = GlobalMountState::Staging;
        } else if vol.global == GlobalMountState::Staged {
            v.stage_root.clone_from(&vol.stage_root);
        } else if vol.global == GlobalMountState::Staging {
            demote_stage(v);
        }
    }
    v.reconstructed |= vol.reconstructed;
    v.mount_proven |= vol.mount_proven;
    for (pod, m) in vol.publications() {
        if let Some(old) = v.publication_mut(pod, &m.dir_name) {
            if old.journal_pv_uid.as_deref().unwrap_or("").is_empty()
                && m.journal_pv_uid.as_deref().is_some_and(|u| !u.is_empty())
                && old.journal_pv == m.journal_pv
            {
                old.journal_pv_uid.clone_from(&m.journal_pv_uid);
            }
            if old.reconstructed
                && old.state == PodMountState::Publishing
                && !old.lost
                && old.root.is_none()
                && old.journal_pv == m.journal_pv
                && (old.journal_pv_uid.as_deref().unwrap_or("").is_empty()
                    || m.journal_pv_uid.as_deref().unwrap_or("").is_empty()
                    || old.journal_pv_uid == m.journal_pv_uid)
                && (m.recovered || (m.lost && old.recovered))
            {
                old.root.clone_from(&m.root);
                old.recovered = m.recovered;
                old.lost = m.lost;
                old.completed_once |= m.completed_once;
            }
        } else {
            v.adopt(pod.clone(), m.clone());
        }
    }
    reconcile_stage_uid_from_publications(v);
}

/// The operator hint of an incomplete reconstruction pass (rc17 audit2
/// r10 (A)): its first failed path.
fn scan_hint(report: &ReconstructionReport) -> Option<String> {
    let first = report.errors.first().cloned().or_else(|| {
        report
            .unreadable_dirs
            .first()
            .map(|d| format!("{}: unreadable", d.display()))
    })?;
    Some(format!(
        "CSI volume reconstruction is incomplete ({first}): the node keeps reporting every \
         volume it reported in use before. Hint: repair or remove that path; the scan is retried"
    ))
}

/// RC16FC-05-R10-07. A change from one rejected root to another
/// cannot establish identity. Only the recorded generation (including
/// teardown retries after restart), or an absent mount, clears the hold.
fn check_stage_root<B: VolumeBackend>(
    shared: &Shared<B>,
    dir: &Path,
    driver: &str,
    handle: &str,
    teardown: bool,
) -> Result<()> {
    let key = UniqueVolumeName::csi(driver, handle);
    let (trusted, conflict, live_block) =
        shared
            .lock()
            .asw
            .volume(&key)
            .map_or((None, false, false), |v| {
                (
                    v.stage_root.as_ref().map(Root::generation),
                    v.foreign_root.is_some()
                        || (teardown && v.mount_proven && v.stage_root.is_none()),
                    v.block,
                )
            });
    let record = VolData::load(dir)?;
    let block = live_block || record.as_ref().is_some_and(|j| j.block);
    let stamp = record.as_ref().and_then(|j| j.stage_generation);
    let mountless = record.is_some_and(|j| j.completed_once() && !j.mount_required());
    if !conflict && trusted.is_none() && stamp.is_none() && !mountless {
        return Ok(());
    }
    let at = shared.paths.csi_staging_path(driver, handle);
    let present = if block {
        observe::is_block_path(&at)
    } else {
        shared.snapshot_mounts()?.is_mount_point(&at)
    };
    if !present {
        return Ok(());
    }
    let root = csi_block::capture_stage(&at, block).map_err(|cause| {
        record_held(dir, &format!("cannot verify mounted stage root ({cause})"))
    })?;
    let current = root.generation();
    if (stamp.is_none() && trusted.is_none())
        || stamp.is_some_and(|g| g != current)
        || trusted.is_some_and(|g| g != current)
    {
        return Err(rejected_root_held(&at, false));
    }
    if teardown && stamp == Some(current) {
        if let Some(v) = shared.lock().asw.volume_mut(&key) {
            v.stage_root = Some(root);
            v.stage_mounted = Some(true);
        }
    }
    Ok(())
}

/// A staging path that still shows the root rejected as not this stage's
/// ([`ActualVolume::foreign_root`]): held while it remains.
#[cold]
#[inline(never)]
fn rejected_root_held(staging: &Path, after: bool) -> Error {
    let when = if after {
        "NodeStageVolume returned OK, but the staging path"
    } else {
        "the staging path"
    };
    Error::new(
        ErrorKind::NotPublished,
        format!(
            "{when} {} still shows the mount rejected as not this stage's: held (not staged \
             or recorded) while it remains",
            staging.display()
        ),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StaleGlobalProbe {
    Retire,
    Ready,
    Retry,
}

type RescannedHolds = (
    MountTable,
    Vec<(PathBuf, Rescan)>,
    Vec<(PodUid, String, PathBuf, Rescan)>,
    Vec<(String, String, StaleGlobalProbe)>,
);

fn probe_stale_global<B>(
    s: &Shared<B>,
    mounts: &MountTable,
    driver: &str,
    hash: &str,
) -> StaleGlobalProbe {
    let dir = s.paths.csi_plugins_dir().join(driver).join(hash);
    match dir.try_exists() {
        Ok(false) => return StaleGlobalProbe::Retire,
        Err(_) => return StaleGlobalProbe::Retry,
        Ok(true) => {}
    }
    if !mounts.mounts_under(&dir).is_empty() {
        return StaleGlobalProbe::Retry;
    }
    match VolData::load_classified(&dir) {
        Ok(Ok(None)) => {}
        Ok(Ok(Some(_)) | Err(_)) => return StaleGlobalProbe::Retire,
        Err(_) => return StaleGlobalProbe::Retry,
    }
    if fsops::is_symlink(&dir) {
        return StaleGlobalProbe::Retire;
    }
    match fsops::has_only_manager_layout(
        &dir,
        &[crate::paths::CSI_GLOBAL_MOUNT_DIR],
        &[VOL_DATA_TMP_FILE],
    ) {
        Ok(true) => StaleGlobalProbe::Ready,
        Ok(false) => StaleGlobalProbe::Retire,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => StaleGlobalProbe::Retire,
        Err(_) => StaleGlobalProbe::Retry,
    }
}

async fn read_candidates<B: VolumeBackend>(
    s: Arc<Shared<B>>,
    unreadable: Vec<PathBuf>,
    pending: Vec<(PodUid, String, PathBuf)>,
    stale_globals: Vec<(String, String)>,
) -> Result<RescannedHolds> {
    blocking(move || {
        let mounts = s.snapshot_mounts()?;
        let rescans: Vec<_> = unreadable
            .into_iter()
            .map(|dir| {
                let r = rescan_pod_tree(&s.root, &s.paths, &s.durable, &mounts, &dir);
                (dir, r)
            })
            .collect();
        let pending: Vec<_> = pending
            .into_iter()
            .map(|(pod, name, dir)| {
                let r = rescan_pod_tree(&s.root, &s.paths, &s.durable, &mounts, &dir);
                (pod, name, dir, r)
            })
            .collect();
        let globals: Vec<_> = stale_globals
            .into_iter()
            .map(|(driver, hash)| {
                let probe = probe_stale_global(&s, &mounts, &driver, &hash);
                (driver, hash, probe)
            })
            .collect();
        Ok((mounts, rescans, pending, globals))
    })
    .await
}

fn track_hold_scan(st: &mut State) -> Arc<Mutex<BTreeSet<UniqueVolumeName>>> {
    let active = st
        .exclusive
        .iter()
        .filter(|k| st.asw.volume(k).is_some_and(ActualVolume::has_publications))
        .cloned()
        .collect();
    let changes = Arc::new(Mutex::new(active));
    st.hold_scan = Arc::downgrade(&changes);
    changes
}

fn check_snapshot(found: &ActualStateOfWorld, busy: &BTreeSet<UniqueVolumeName>) -> Result<()> {
    if found.iter().any(|(key, _)| busy.contains(key)) {
        return Err(Error::new(
            ErrorKind::StillMounted,
            "publication changed during hold scan",
        ));
    }
    Ok(())
}

/// Adopts the publications a successful re-scan of a previously unreadable
/// `pods/` directory discovered, without ever replacing an in-memory
/// publication of the same pod at the same directory. A staged journal it
/// found attributes the stage ([`ActualVolume::reconstructed`]). Returns
/// the touched volume keys.
fn adopt_rescanned(
    st: &mut State,
    found: &ActualStateOfWorld,
    volumes: &[crate::reconstruct::RecoveredVolume],
) -> Vec<UniqueVolumeName> {
    let mut touched = Vec::new();
    for (key, fv) in found.iter() {
        let v = st.asw.entry(key, fv.plugin, fv.csi.clone());
        if v.stage_required.is_none() {
            v.stage_required = fv.stage_required;
        }
        let mut changed = false;
        if fv.stage_uid_conflict && !v.stage_uid_conflict {
            v.stage_uid_conflict = true;
            changed = true;
        }
        for (pod, m) in fv.publications() {
            changed |= v.adopt(pod.clone(), m.clone());
        }
        if fv.reconstructed && !v.reconstructed {
            v.reconstructed = true;
            changed = true;
        }
        reconcile_stage_uid_from_publications(v);
        if changed {
            invalidate_inventory(st, key);
            touched.push(key.clone());
        }
    }
    if !volumes.is_empty() {
        st.rescanned_volumes.extend(volumes.iter().cloned());
    }
    touched
}

/// State of the in-memory publication (if any) owning the pod CSI volume
/// directory `name` of `pod`.
fn csi_dir_owner(st: &State, pod: &PodUid, name: &str) -> Option<PodMountState> {
    st.asw
        .iter()
        .filter(|(_, v)| v.plugin == VolumePlugin::Csi)
        .flat_map(|(_, v)| v.publications())
        .find(|(p, m)| *p == pod && m.dir_name == name)
        .map(|(_, m)| {
            if confirmed(m) {
                PodMountState::Published
            } else {
                m.state
            }
        })
}

/// RC16FC-05-R10-09. The directory alone cannot identify an inline
/// publication. Its pod-scoped key, driver and handle all have to match.
fn published_as(
    st: &State,
    pod: &PodUid,
    driver: &str,
    handle: &str,
    dir: &str,
    ephemeral: bool,
) -> bool {
    let key = if ephemeral {
        UniqueVolumeName::pod_scoped(VolumePlugin::Csi, pod, dir)
    } else {
        UniqueVolumeName::csi(driver, handle)
    };
    st.asw.volume(&key).is_some_and(|v| {
        v.foreign.is_none()
            && v.csi.as_ref().is_some_and(|c| {
                c.ephemeral == ephemeral && c.driver == driver && c.volume_handle == handle
            })
            && v.publications()
                .any(|(p, m)| p == pod && m.dir_name == dir && confirmed(m))
    })
}

/// A driver-confirmed publication: `Published`, or a recovered one (its
/// `complete` journal was driver-confirmed before the restart) awaiting
/// its republish. Only these attribute a live mount.
fn confirmed(m: &ActualPodMount) -> bool {
    m.state == PodMountState::Published || (m.recovered && m.state == PodMountState::Publishing)
}

/// `requiresRepublish` (upstream `MarkRemountRequired` when the kubelet
/// re-processes a pod): every `Published` CSI publication of `pod` whose
/// desired spec asks for it is published again, unless its target is
/// explicitly held (in which case any pending remount is cleared).
fn mark_remount_required(st: &mut State, pod: &PodUid, keys: &[UniqueVolumeName]) {
    let State {
        dsw,
        asw,
        held_targets,
        ..
    } = st;
    let held = held_targets.get(pod);
    for key in keys {
        let Some(want) = dsw.volume(key).and_then(|d| d.pods.get(pod)) else {
            continue;
        };
        if held.is_some_and(|names| names.contains(&want.spec_name)) {
            if let Some(m) = asw.volume_mut(key).and_then(|v| v.pods.get_mut(pod)) {
                if m.dir_name == want.dir_name {
                    m.remount = false;
                }
            }
            continue;
        }
        if !want.spec.as_csi().is_some_and(|c| c.requires_republish) {
            continue;
        }
        if let Some(m) = asw.volume_mut(key).and_then(|v| v.pods.get_mut(pod)) {
            if m.state == PodMountState::Published && m.dir_name == want.dir_name {
                m.remount = true;
            }
        }
    }
}

/// Clears any pending `remount` bit on every currently held desired target of
/// `pod` so a newly applied hold suppresses stale queued republishes.
fn clear_held_remounts(st: &mut State, pod: &PodUid) {
    let State {
        dsw,
        asw,
        held_targets,
        ..
    } = st;
    let Some(held) = held_targets.get(pod) else {
        return;
    };
    for key in dsw.pod_volumes(pod) {
        let Some(want) = dsw.volume(key).and_then(|d| d.pods.get(pod)) else {
            continue;
        };
        if !held.contains(&want.spec_name) {
            continue;
        }
        if let Some(m) = asw.volume_mut(key).and_then(|v| v.pods.get_mut(pod)) {
            if m.dir_name == want.dir_name {
                m.remount = false;
            }
        }
    }
}

/// Makes non-held, non-granted publish target retries of `pod` in `keys`
/// eligible immediately (still paced by the shared retry budget).
fn wake_pod_targets(st: &mut State, pod: &PodUid, keys: &[UniqueVolumeName]) {
    let now = Instant::now();
    let State {
        dsw,
        backoff,
        held_targets,
        ..
    } = st;
    let held = held_targets.get(pod);
    for ((k, slot), b) in backoff {
        if matches!(slot, Slot::Target(p, _) if p == pod)
            && !b.unpublish
            && !b.granted
            && keys.contains(k)
        {
            let target_held = match slot {
                Slot::Target(p, dir) => {
                    dsw.volume(k).and_then(|d| d.pods.get(p)).is_some_and(|dm| {
                        dm.dir_name == *dir && held.is_some_and(|h| h.contains(&dm.spec_name))
                    })
                }
                _ => false,
            };
            if !target_held {
                b.until = b.until.min(now);
            }
        }
    }
}

/// The pod CSI volume directory `(pod, name)` that `path` is (or is the
/// `mount` publish target of), if any.
fn csi_volume_dir_of(paths: &KubeletPaths, path: &Path) -> Option<(PodUid, String)> {
    let rel = path.strip_prefix(paths.pods_dir()).ok()?;
    let parts: Vec<&str> = rel
        .components()
        .map(|c| c.as_os_str().to_str())
        .collect::<Option<_>>()?;
    let (uid, name) = match parts.as_slice() {
        [uid, _, plugin, name] | [uid, _, plugin, name, CSI_MOUNT_DIR]
            if VolumePlugin::from_dir_name(plugin) == Some(VolumePlugin::Csi) =>
        {
            (*uid, *name)
        }
        _ => return None,
    };
    let pod = PodUid::new(uid.to_owned()).ok()?;
    (paths.pod_volume_dir(&pod, VolumePlugin::Csi, name) == path
        || paths.csi_publish_target(&pod, name) == path)
        .then(|| (pod, name.to_owned()))
}

/// `NodeUnstageVolume` is held while reconstruction found an unattributed
/// live pod mount (or an unreadable pod dir) that is not resolved yet.
///
/// * Only a driver-confirmed (`Published`) publication attributes a held
///   mount: a `Publishing` intent (inserted before `NodePublishVolume`
///   even ran, or still failing) never does.
/// * An [`HoldKind::Unreadable`] hold stays until a re-scan of that
///   directory completes without an I/O error. The re-scan then loads the
///   journals it was hiding and adopts their publications (so a mounted
///   publication of a deleted pod is unpublished by its actor); only then
///   is the hold checked against the mount table like a
///   [`HoldKind::Mount`] hold. While it survives (still unreadable, or an
///   orphaned journal-less directory beneath it is not removed yet) it
///   always holds `NodeUnstageVolume`.
/// * Pending orphans ([`State::pending_orphans`]) hold it only while
///   something unattributed is mounted beneath one or its removal failed.
///
/// Holds with nothing unattributed mounted beneath them are dropped (an
/// unowned pod CSI volume directory becomes a pending orphan). Passes are
/// serialized ([`Shared::scan`]) and a pass never returns `Ok(())` while
/// any hold is left in the state.
///
/// Runs before every `NodeUnstageVolume` *and* on every tick of the hold
/// re-scanner ([`run_hold_rescanner`]), so a publication hidden by an
/// unreadable directory / journal is adopted (and a deleted pod's mount
/// unpublished) even when no volume ever needs unstaging.
type HoldCandidates = (
    Vec<(PathBuf, HoldKind)>,
    Vec<(PodUid, String, PathBuf)>,
    Vec<(String, String)>,
    u64,
    Arc<Mutex<BTreeSet<UniqueVolumeName>>>,
);

fn collect_hold_candidates<B: VolumeBackend>(
    shared: &Shared<B>,
    st: &mut State,
) -> Option<HoldCandidates> {
    if !needs_rescanner(st) {
        return None;
    }
    let holds = st.holds.iter().map(|(p, k)| (p.clone(), *k)).collect();
    let pending = st
        .pending_orphans
        .iter()
        .map(|(pod, name)| {
            let dir = shared.paths.pod_volume_dir(pod, VolumePlugin::Csi, name);
            (pod.clone(), name.clone(), dir)
        })
        .collect();
    let stale_globals = if st.population != Population::Pending {
        st.stale_globals
            .iter()
            .filter(|(driver, hash)| !has_global_actor(st, driver, hash))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let changes = track_hold_scan(st);
    Some((holds, pending, stale_globals, st.hold_epoch, changes))
}

struct HoldRescanOutcome {
    holds_cleared: bool,
    holds_changed: bool,
    rescanned_any: bool,
    touched_any: bool,
    removed_orphan: bool,
    reason: Option<String>,
}

fn apply_hold_rescan<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    holds: Vec<(PathBuf, HoldKind)>,
    epoch: u64,
    changes: &Mutex<BTreeSet<UniqueVolumeName>>,
    results: RescannedHolds,
) -> Result<HoldRescanOutcome> {
    let (mounts, rescans, pending, probed_globals) = results;
    let mut st = shared.lock();
    {
        let busy = changes.lock().unwrap_or_else(PoisonError::into_inner);
        for found in rescans
            .iter()
            .map(|(_, r)| &r.asw)
            .chain(pending.iter().map(|(_, _, _, r)| &r.asw))
        {
            check_snapshot(found, &busy)?;
        }
    }
    settle_stale_globals(shared, &mut st, probed_globals);
    let holds_before = st.holds.clone();
    let pending_before = st.pending_orphans.clone();
    let mut reason: Option<String> = None;
    let mut readable: BTreeSet<PathBuf> = BTreeSet::new();
    // Still-unreadable children of a re-scanned hold: the hold narrows down
    // to them (its readable siblings' journals are adopted right away).
    let mut narrowed: Vec<PathBuf> = Vec::new();
    let mut mounted_gaps = Vec::new();
    let mut touched: Vec<UniqueVolumeName> = Vec::new();
    let mut removed_orphan = false;
    let mut rescanned_any = false;
    for (dir, r) in rescans {
        rescanned_any |= !r.report.volumes.is_empty();
        touched.extend(adopt_rescanned(&mut st, &r.asw, &r.report.volumes));
        mounted_gaps.extend(r.mounted_gaps);
        let mut resolved = true;
        for bad in &r.report.unreadable_dirs {
            reason.get_or_insert_with(|| {
                format!("pod directory {} still cannot be re-scanned", bad.display())
            });
            if *bad == dir {
                resolved = false;
            } else {
                narrowed.push(bad.clone());
            }
        }
        for (pod, name) in &r.orphans {
            match settle_orphan(shared, &st, &mounts, pod, name) {
                OrphanFate::Removed => removed_orphan = true,
                OrphanFate::Settled => {}
                // Wanted but not owned by any publication yet: tracked on
                // its own (non-blocking unless mounted) so the hold can
                // resolve while cleanup after the pod's deletion stays
                // guaranteed.
                OrphanFate::Desired => {
                    st.pending_orphans.insert((pod.clone(), name.clone()));
                }
                // Retried by the next re-scan of the still-held `dir`
                // (which keeps holding every unstage meanwhile).
                OrphanFate::Wait | OrphanFate::Failed => resolved = false,
            }
        }
        if resolved {
            readable.insert(dir);
        }
    }
    // Pending orphans re-read like a hold: a journal that appeared is
    // adopted, a still-unreadable one becomes an unreadable hold again.
    for (_, _, _, r) in &pending {
        rescanned_any |= !r.report.volumes.is_empty();
        touched.extend(adopt_rescanned(&mut st, &r.asw, &r.report.volumes));
    }
    // Attribution is computed *after* adoption: a re-scanned, confirmed
    // publication owns its live mount.
    let attributed = attributed_mounts(shared, &st);
    update_holds(
        shared,
        &mut st,
        &mounts,
        &attributed,
        holds,
        &readable,
        epoch,
        &mut reason,
    );
    // A repair can span several passes. Keep re-reading only the
    // unaccounted mounted children, even after their parent is readable.
    // A mount-only hold would never see a restored journal.
    narrowed.extend(mounted_gaps.into_iter().filter(|dir| {
        mounts
            .mounts_under(dir)
            .into_iter()
            .any(|m| !attributed.contains(m))
    }));
    for bad in narrowed {
        st.holds.insert(bad, HoldKind::Unreadable);
    }
    removed_orphan |=
        recheck_pending_orphans(shared, &mut st, &mounts, &attributed, pending, &mut reason);
    let reason = reason.or_else(|| hold_left_reason(&st));
    ensure_hold_rescanner(shared, &mut st);
    touched.sort();
    touched.dedup();
    for key in &touched {
        ensure_actor(shared, &mut st, key);
    }
    let holds_cleared = !holds_before.is_empty() && st.holds.is_empty();
    let holds_changed = st.holds != holds_before || st.pending_orphans != pending_before;
    if holds_cleared {
        for (_, v) in st.asw.iter_mut() {
            clear_absent_stage_if_empty(v);
        }
        for actor in st.actors.values() {
            actor.notify.notify_one();
        }
    }
    Ok(HoldRescanOutcome {
        holds_cleared,
        holds_changed,
        rescanned_any,
        touched_any: !touched.is_empty(),
        removed_orphan,
        reason,
    })
}

async fn check_unresolved_holds<B: VolumeBackend>(shared: &Arc<Shared<B>>) -> Result<()> {
    let _scan = shared.scan.lock().await;
    let Some((holds, pending, stale_globals, epoch, changes)) =
        collect_hold_candidates(shared, &mut shared.lock())
    else {
        return Ok(());
    };
    let unreadable: Vec<PathBuf> = holds
        .iter()
        .filter(|(_, k)| *k == HoldKind::Unreadable)
        .map(|(p, _)| p.clone())
        .collect();
    let s = Arc::clone(shared);
    let results = read_candidates(s, unreadable, pending, stale_globals).await?;
    let outcome = apply_hold_rescan(shared, holds, epoch, &changes, results)?;
    if outcome.holds_cleared || shared.lock().retry_pending_promotion {
        promote_clean_pending_globals(shared).await;
    }
    if outcome.rescanned_any || outcome.touched_any || outcome.holds_cleared {
        shared.reconcile.send_modify(|n| *n = n.wrapping_add(1));
    }
    if outcome.touched_any || outcome.holds_changed || outcome.removed_orphan {
        shared.bump();
    }
    match outcome.reason {
        Some(reason) => Err(Error::new(
            ErrorKind::StillMounted,
            format!("NodeUnstageVolume held: {reason} may still use a staged volume"),
        )),
        None => Ok(()),
    }
}

async fn promote_clean_pending_globals<B: VolumeBackend>(shared: &Arc<Shared<B>>) {
    let candidates: Vec<(UniqueVolumeName, CsiIdentity, String, String, u64)> = {
        let mut st = shared.lock();
        if !st.holds.is_empty() || st.closed {
            return;
        }
        st.retry_pending_promotion = false;
        let epoch = st.hold_epoch;
        st.asw
            .iter()
            .filter_map(|(key, v)| {
                let csi = v.csi.as_ref().filter(|c| !c.ephemeral)?;
                if v.reconstructed
                    && v.foreign.is_none()
                    && !v.stage_uid_conflict
                    && v.global != GlobalMountState::NotStaged
                    && !v.has_publications()
                    && !v.stage_pv.is_empty()
                    && !v.stage_pv_uid.is_empty()
                    && !v.stage_pv_uid_durable
                {
                    Some((
                        key.clone(),
                        csi.clone(),
                        v.stage_pv.clone(),
                        v.stage_pv_uid.clone(),
                        epoch,
                    ))
                } else {
                    None
                }
            })
            .collect()
    };
    let mut promoted_any = false;
    for (key, csi, pv_name, pv_uid, epoch) in candidates {
        let mut guard = {
            let mut st = shared.lock();
            let eligible = !st.closed
                && st.holds.is_empty()
                && st.hold_epoch == epoch
                && st.asw.volume(&key).is_some_and(|v| {
                    v.reconstructed
                        && v.foreign.is_none()
                        && !v.stage_uid_conflict
                        && v.global != GlobalMountState::NotStaged
                        && !v.has_publications()
                        && v.stage_pv == pv_name
                        && v.stage_pv_uid == pv_uid
                        && !v.stage_pv_uid_durable
                });
            if !eligible {
                continue;
            }
            if st.exclusive.contains(&key) || st.conserving.contains(&key) {
                st.retry_pending_promotion = true;
                ensure_hold_rescanner(shared, &mut st);
                continue;
            }
            mark_conserving(&mut st, &key);
            ConserveGuard {
                shared: shared.as_ref(),
                keys: vec![key.clone()],
                reg: None,
            }
        };
        let dir = shared.paths.csi_global_dir(&csi.driver, &csi.volume_handle);
        let want = record_identity(&csi, &pv_name, &pv_uid);
        let s = Arc::clone(shared);
        let res = blocking(move || {
            VolData::promote_pending_pv_uid(&dir, &want, s.paths.root(), &s.durable)
        })
        .await;
        {
            let mut st = shared.lock();
            guard.release_under(&mut st);
            if res.as_ref().is_err_and(|e| e.kind() == ErrorKind::Io) {
                st.retry_pending_promotion = true;
                ensure_hold_rescanner(shared, &mut st);
            }
            if matches!(res, Ok(true)) && st.holds.is_empty() && st.hold_epoch == epoch {
                if let Some(v) = st.asw.volume_mut(&key) {
                    if v.foreign.is_none()
                        && !v.stage_uid_conflict
                        && v.stage_pv == pv_name
                        && v.stage_pv_uid == pv_uid
                        && !v.has_publications()
                    {
                        v.stage_pv_uid_durable = true;
                        let mut pv_names = BTreeSet::new();
                        pv_names.insert(pv_name);
                        let mut pv_uids = BTreeSet::new();
                        pv_uids.insert(pv_uid);
                        st.rescanned_volumes
                            .push(crate::reconstruct::RecoveredVolume {
                                driver: csi.driver,
                                volume_handle: csi.volume_handle,
                                pv_names,
                                pv_uids,
                                pending_pv_uids: BTreeSet::new(),
                                pods: BTreeSet::new(),
                                unnamed_pods: BTreeSet::new(),
                                unnamed: false,
                                unnamed_stage: false,
                            });
                        promoted_any = true;
                    }
                }
            }
        }
    }
    if promoted_any {
        shared.reconcile.send_modify(|n| *n = n.wrapping_add(1));
        shared.bump();
    }
}

fn has_global_actor(st: &State, driver: &str, hash: &str) -> bool {
    st.actors.keys().any(|k| {
        let Some((d, h)) = k
            .as_str()
            .strip_prefix("kubernetes.io/csi/")
            .and_then(|n| n.split_once('^'))
        else {
            return false;
        };
        driver == d && crate::paths::sha256_hex(h.as_bytes()) == hash
    })
}

/// Runtime scans only nominate candidates. Filesystem probing ran outside the
/// state lock; here we re-check actor ownership and retire vanished/foreign/
/// removed entries while keeping retryable failures for backoff.
fn settle_stale_globals<B>(
    shared: &Shared<B>,
    st: &mut State,
    probed: Vec<(String, String, StaleGlobalProbe)>,
) {
    if st.population == Population::Pending {
        return;
    }
    for (driver, hash, probe) in probed {
        match probe {
            StaleGlobalProbe::Retire => {
                st.stale_globals.remove(&(driver, hash));
            }
            StaleGlobalProbe::Retry => {}
            StaleGlobalProbe::Ready => {
                if has_global_actor(st, &driver, &hash) {
                    continue;
                }
                let dir = shared.paths.csi_plugins_dir().join(&driver).join(&hash);
                match remove_empty_layout(&dir, crate::paths::CSI_GLOBAL_MOUNT_DIR, true) {
                    Ok(()) => {
                        st.stale_globals.remove(&(driver, hash));
                    }
                    Err(e) if e.kind() == ErrorKind::NotPublished => {
                        // Unexpected content appeared between probe and removal:
                        // leave untouched and retire.
                        st.stale_globals.remove(&(driver, hash));
                    }
                    Err(_) => {
                        // Transient unlink/rmdir error: retain for next backoff tick.
                    }
                }
            }
        }
    }
}

/// Degrades re-scanned-clean [`HoldKind::Unreadable`] holds (`readable`)
/// to [`HoldKind::Mount`] holds and drops every [`HoldKind::Mount`] hold
/// with nothing unattributed mounted beneath it; a dropped hold on an
/// unowned pod CSI volume directory (or its `mount` target) becomes a
/// pending orphan, so the directory is still removed once its pod is gone.
/// A live unattributed mount, or *any* surviving unreadable hold, sets
/// `reason` (holding every `NodeUnstageVolume`).
///
/// A hold whose *current* kind is [`HoldKind::Unreadable`] is never
/// degraded or dropped from a snapshot that does not reflect it: one taken
/// while the hold was still a [`HoldKind::Mount`] hold, or any snapshot
/// taken (at [`State::hold_epoch`] `epoch`) before a concurrent
/// `reconstruct()` re-recorded an unreadable hold.
#[allow(clippy::too_many_arguments)]
fn update_holds<B: VolumeBackend>(
    shared: &Shared<B>,
    st: &mut State,
    mounts: &MountTable,
    attributed: &BTreeSet<PathBuf>,
    holds: Vec<(PathBuf, HoldKind)>,
    readable: &BTreeSet<PathBuf>,
    epoch: u64,
    reason: &mut Option<String>,
) {
    let stale = st.hold_epoch != epoch;
    for (hold, kind) in holds {
        if st.holds.get(&hold) == Some(&HoldKind::Unreadable)
            && (kind != HoldKind::Unreadable || stale)
        {
            // Upgraded (or re-recorded) after this pass's snapshot: the
            // next pass re-scans it; until then it holds every unstage.
            reason.get_or_insert_with(|| {
                format!("pod directory {} is not resolved yet", hold.display())
            });
            continue;
        }
        let kind = if kind == HoldKind::Unreadable && !readable.contains(&hold) {
            HoldKind::Unreadable
        } else {
            HoldKind::Mount
        };
        let live = if kind == HoldKind::Mount {
            mounts
                .mounts_under(&hold)
                .into_iter()
                .find(|m| !attributed.contains(*m))
                .map(Path::to_path_buf)
        } else {
            None
        };
        if let Some(m) = &live {
            reason.get_or_insert_with(|| unattributed_reason(m));
        }
        if kind == HoldKind::Unreadable {
            // Any surviving unreadable hold (still unreadable, or a
            // journal-less directory beneath it whose removal is not done
            // yet) holds every unstage: it may hide a live mount.
            reason.get_or_insert_with(|| {
                format!(
                    "pod directory {} is not resolved yet (unreadable, or an orphaned volume directory beneath it is not removed yet)",
                    hold.display()
                )
            });
        }
        if kind == HoldKind::Unreadable || live.is_some() {
            if let Some(k) = st.holds.get_mut(&hold) {
                *k = kind;
            }
        } else {
            st.holds.remove(&hold);
            if let Some((pod, name)) = csi_volume_dir_of(&shared.paths, &hold) {
                // Same rule as `recheck_pending_orphans`: only a
                // driver-confirmed (`Published`) owner takes the directory
                // over; under a mere `Publishing` / `Unpublishing` intent it
                // stays a pending orphan (re-checked for a returning mount).
                if csi_dir_owner(st, &pod, &name) != Some(PodMountState::Published) {
                    st.pending_orphans.insert((pod, name));
                }
            }
        }
    }
}

/// Mount paths of every driver-confirmed (`Published`) publication: only
/// those attribute a live mount (a `Publishing` intent never does).
fn attributed_mounts<B: VolumeBackend>(shared: &Shared<B>, st: &State) -> BTreeSet<PathBuf> {
    st.asw
        .iter()
        .flat_map(|(_, v)| {
            v.publications()
                .filter(|(_, m)| confirmed(m))
                .map(move |(p, m)| shared.mount_path(p, v.plugin, &m.dir_name))
        })
        .collect()
}

/// A hold-check pass never returns `Ok(())` while any hold is left in the
/// state (e.g. an unreadable-dir hold recorded by another path after this
/// pass took its snapshot): the first one left is reported.
fn hold_left_reason(st: &State) -> Option<String> {
    let (hold, kind) = st.holds.iter().next()?;
    Some(match kind {
        HoldKind::Unreadable => format!("pod directory {} is not resolved yet", hold.display()),
        HoldKind::Mount => unattributed_reason(hold),
    })
}

/// Re-checks the pending orphans (see [`State::pending_orphans`]) after
/// their re-scan, under the state lock and after adoption. A live mount
/// on / beneath one that no `Published` publication accounts for is checked
/// *first*: it becomes a [`HoldKind::Mount`] hold (a `Publishing` intent
/// never releases it). Otherwise an entry is dropped once (a) a `Published`
/// publication owns its directory, or (b) its pod no longer wants it and it
/// was removed (or is gone / not ours). A live unattributed mount, or a
/// failed removal, sets `reason` (and holds every unstage). Returns whether
/// a directory was removed.
fn recheck_pending_orphans<B: VolumeBackend>(
    shared: &Shared<B>,
    st: &mut State,
    mounts: &MountTable,
    attributed: &BTreeSet<PathBuf>,
    pending: Vec<(PodUid, String, PathBuf, Rescan)>,
    reason: &mut Option<String>,
) -> bool {
    let mut removed = false;
    for (pod, name, dir, r) in pending {
        let entry = (pod, name);
        let (pod, name) = (&entry.0, &entry.1);
        let live = mounts
            .mounts_under(&dir)
            .into_iter()
            .find(|m| !attributed.contains(*m));
        let keep = if let Some(m) = live {
            // Something is mounted on it without a confirmed publication:
            // held as an unattributed mount (back to a pending orphan once
            // the mount is gone, see `update_holds`).
            reason.get_or_insert_with(|| unattributed_reason(m));
            if r.mounted_gaps.is_empty() && r.report.unreadable_dirs.is_empty() {
                st.holds.entry(dir.clone()).or_insert(HoldKind::Mount);
            } else {
                st.holds.insert(dir.clone(), HoldKind::Unreadable);
            }
            false
        } else if let Some(owner) = csi_dir_owner(st, pod, name) {
            // (a) A publication took ownership of the directory: its own
            // unpublish removes it. Kept (re-checked for a live mount with
            // a fresh mount table) until the driver confirms it: this pass's
            // table may predate a mount that appeared before the intent.
            owner != PodMountState::Published
        } else if !r.report.unreadable_dirs.is_empty() {
            // Its journal cannot be read (again): an unreadable hold
            // re-scans (and, if still journal-less, re-finds) it.
            reason.get_or_insert_with(|| {
                format!("pod directory {} still cannot be re-scanned", dir.display())
            });
            for bad in &r.report.unreadable_dirs {
                st.holds.insert(bad.clone(), HoldKind::Unreadable);
            }
            false
        } else if r.orphans.contains(&entry) {
            match settle_orphan(shared, st, mounts, pod, name) {
                // (b) Not wanted any more and removed / gone / foreign.
                OrphanFate::Removed => {
                    removed = true;
                    false
                }
                OrphanFate::Settled => false,
                OrphanFate::Desired | OrphanFate::Wait => true,
                OrphanFate::Failed => {
                    reason.get_or_insert_with(|| {
                        format!(
                            "orphaned pod volume directory {} could not be removed",
                            dir.display()
                        )
                    });
                    true
                }
            }
        } else {
            // Gone, or its (adopted) journal now accounts for it.
            false
        };
        if !keep {
            st.pending_orphans.remove(&entry);
        }
    }
    removed
}

fn unattributed_reason(m: &Path) -> String {
    format!(
        "unattributed live pod mount {} (no readable vol_data.json, or not yet confirmed published)",
        m.display()
    )
}

/// What [`settle_orphan`] decided for a journal-less pod CSI volume
/// directory found by a re-scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OrphanFate {
    /// Removed (unmounted manager-owned layout nobody wants).
    Removed,
    /// Nothing left to do: an in-memory publication owns the directory, it
    /// is gone, or it is not exactly the manager-owned layout (left
    /// untouched, like startup reconstruction does).
    Settled,
    /// Its pod still desires it but no publication owns it yet: tracked as
    /// a pending orphan (see [`State::pending_orphans`]).
    Desired,
    /// Not decidable yet (desired state not populated, or a journal
    /// appeared meanwhile): retried.
    Wait,
    /// Something is mounted beneath it, or its removal failed: retried, and
    /// every `NodeUnstageVolume` is held meanwhile.
    Failed,
}

/// Decides about (and removes) an unmounted, journal-less pod CSI volume
/// directory a re-scan found ([`crate::reconstruct::Rescan::orphans`]: a
/// crash between creating it and writing its journal, hidden at startup by
/// an unreadable parent), exactly like startup reconstruction does, so
/// [`VolumeManager::is_pod_unmounted`] can become `true`.
///
/// Runs under the state lock, which every publish takes (`begin`) before
/// it creates its directory, so it never races one: a directory with an
/// in-memory publication is [`OrphanFate::Settled`] (its unpublish owns
/// it), one the pod still desires without such a publication is
/// [`OrphanFate::Desired`] (never removed, never forgotten). Before the
/// desired state is populated nothing is removed.
fn settle_orphan<B: VolumeBackend>(
    shared: &Shared<B>,
    st: &State,
    mounts: &MountTable,
    pod: &PodUid,
    name: &str,
) -> OrphanFate {
    if csi_dir_owner(st, pod, name).is_some() {
        return OrphanFate::Settled;
    }
    let desired = st.dsw.pod_volumes(pod).iter().any(|key| {
        st.dsw
            .volume(key)
            .and_then(|d| d.pods.get(pod))
            .is_some_and(|w| w.dir_name == name)
    });
    if desired {
        return OrphanFate::Desired;
    }
    if st.population == Population::Pending && !st.released.contains(pod) {
        return OrphanFate::Wait;
    }
    let dir = shared.paths.pod_volume_dir(pod, VolumePlugin::Csi, name);
    if !mounts.mounts_under(&dir).is_empty() {
        return OrphanFate::Failed;
    }
    if !matches!(VolData::load_classified(&dir), Ok(Ok(None))) {
        return OrphanFate::Wait;
    }
    match fsops::has_only_manager_layout(&dir, &[CSI_MOUNT_DIR], &[VOL_DATA_TMP_FILE]) {
        Ok(true) => match fsops::cleanup_pod_volume(
            &shared.root,
            &shared.paths,
            mounts,
            pod,
            VolumePlugin::Csi,
            name,
        ) {
            Ok(()) => OrphanFate::Removed,
            Err(_) => OrphanFate::Failed,
        },
        Ok(false) => OrphanFate::Settled,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => OrphanFate::Settled,
        Err(_) => OrphanFate::Failed,
    }
}

/// Starts the hold re-scanner unless it runs already or there is nothing
/// to re-scan ([`needs_rescanner`]).
fn ensure_hold_rescanner<B: VolumeBackend>(shared: &Arc<Shared<B>>, st: &mut State) {
    if st.closed || st.rescanner.is_some() || !needs_rescanner(st) {
        return;
    }
    let task = shared.runtime.spawn(run_hold_rescanner(Arc::clone(shared)));
    st.rescanner = Some(task.abort_handle());
}

/// Any hold (of either kind) or pending orphan left to re-check: a
/// [`HoldKind::Mount`] hold (e.g. a pending orphan that acquired an
/// unattributed mount) must be re-checked once its mount is gone even when
/// no `NodeUnstageVolume` ever runs, so its directory becomes a pending
/// orphan again and is removed.
fn needs_rescanner(st: &State) -> bool {
    st.retry_pending_promotion
        || !st.pending_orphans.is_empty()
        || !st.holds.is_empty()
        || !st.stale_globals.is_empty()
}

/// Reconciler-driven re-scan of [`HoldKind::Unreadable`] holds: on every
/// tick (rate-limited by the operation backoff, capped at
/// `max_backoff`) it runs [`check_unresolved_holds`], which re-reads the
/// unreadable directories / journals and adopts the publications they were
/// hiding, so their actors plan the `NodeUnpublishVolume` of a deleted pod
/// as soon as access recovers, even when no volume ever reaches
/// `NodeUnstageVolume` (a stage kept alive by a surviving pod, or a
/// publish-only driver). It also re-checks pending orphans (see
/// [`State::pending_orphans`]) and [`HoldKind::Mount`] holds (a dropped one
/// on an unowned pod CSI volume directory becomes a pending orphan again).
/// Exits when there are no holds, orphan cleanups or pending syncs left.
async fn run_hold_rescanner<B: VolumeBackend>(shared: Arc<Shared<B>>) {
    let mut tick: u32 = 0;
    loop {
        tick = tick.saturating_add(1);
        tokio::time::sleep(shared.backoff(tick)).await;
        // An error only reports a hold that is still pending: the next
        // tick re-scans it again.
        drop(check_unresolved_holds(&shared).await);
        let mut st = shared.lock();
        if st.closed || !needs_rescanner(&st) {
            st.rescanner = None;
            return;
        }
    }
}

/// The global record of `csi`'s stage, settled before anything depends on
/// it (`Ok(true)`), or a stage proven lost while its record is absent
/// (`Ok(false)`: nothing left to attribute, cleanup only).
///
/// * A present record must name this volume (driver, handle, and `pv` when
///   known on both sides: rc17 audit2 r9 R9-4); it is refused unchanged
///   otherwise. `teardown` writes its `tearingDown` intent; either way its
///   directory chain is `fsync`ed again now, also when nothing changes
///   (r9 R9-3, RC16FC-05-D-durability).
/// * An absent record is recreated durably only from proof: this actor's
///   identity (it staged the volume, reconstructed it from its record, or
///   took it from a pod journal or registration) and the stage observed
///   intact now (I4), with the verified `pv` (r9 R9-4). An unreadable stage
///   holds.
async fn settle_record<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    csi: &CsiIdentity,
    pv: &str,
    pv_uid: &str,
    teardown: bool,
) -> Result<bool> {
    let dir = shared.paths.csi_global_dir(&csi.driver, &csi.volume_handle);
    let want = record_identity(csi, pv, pv_uid);
    let present = {
        let (s, dir) = (Arc::clone(shared), dir.clone());
        blocking(move || {
            let (root, dirs) = (s.paths.root(), &s.durable);
            if teardown {
                check_stage_root(&s, &dir, &want.driver_name, &want.volume_handle, true)?;
                match VolData::load(&dir)? {
                    Some(have) => {
                        let key = UniqueVolumeName::csi(&want.driver_name, &want.volume_handle);
                        let (replaced, clear_pending) = {
                            let st = s.lock();
                            let replaced =
                                st.unstaging.get(&key).is_some_and(|prior| *prior != have);
                            let clear_pending = want.pv_uid.is_empty()
                                && st.asw.volume(&key).is_some_and(|v| v.stage_uid_conflict);
                            (replaced, clear_pending)
                        };
                        if replaced {
                            return Err(record_held(&dir, "unstage intent was replaced"));
                        }
                        VolData::set_unstaging_with(&dir, &want, clear_pending, root, dirs)
                            .map(|()| true)
                    }
                    None => Ok(false),
                }
            } else {
                VolData::check_and_promote_uid(&dir, &want, false, true, root, dirs)
            }
        })
        .await?
    };
    if present {
        return Ok(true);
    }
    match observe_stage(shared, key).await {
        Seen::Observed(Observed::Intact) => {
            let root = shared
                .lock()
                .asw
                .volume(key)
                .and_then(|v| v.stage_root.clone());
            let state = if teardown {
                JournalState::TearingDown
            } else {
                JournalState::Complete
            };
            // Absence is recoverable only behind this intact root. Reuse
            // the exact intent so a failed directory sync can retry it.
            let prior = shared.lock().unstaging.get(key).cloned();
            let record = match prior {
                Some(mut p) => {
                    if p.pv_uid.is_empty()
                        && !pv_uid.is_empty()
                        && !p.pv_name.is_empty()
                        && p.pv_name == pv
                    {
                        pv_uid.clone_into(&mut p.pv_uid);
                    }
                    p
                }
                None => {
                    let block = shared.lock().asw.volume(key).is_some_and(|v| v.block);
                    proven_record(shared, csi, pv, pv_uid, root.as_ref(), state, block)
                }
            };
            let s = Arc::clone(shared);
            blocking(move || {
                if VolData::load(&dir)?.is_some() {
                    return Err(record_held(&dir, "journal appeared during recovery"));
                }
                record.store_durable(&dir, s.paths.root(), &s.durable)
            })
            .await?;
            Ok(true)
        }
        Seen::Observed(Observed::Lost(_)) => Ok(false),
        Seen::Observed(Observed::Unknown(why)) => Err(record_held(
            &dir,
            &format!("its stage cannot be observed ({why})"),
        )),
        Seen::NotApplicable => Err(record_held(&dir, "its stage has no verifiable root")),
    }
}

async fn unstage<B: VolumeBackend>(shared: &Arc<Shared<B>>, csi: &CsiIdentity) -> Result<Outcome> {
    check_unresolved_holds(shared).await?;
    // A re-scan may just have adopted a publication of this very volume:
    // it is unpublished first (the planner re-plans after this error).
    let key = UniqueVolumeName::csi(&csi.driver, &csi.volume_handle);
    if shared
        .lock()
        .asw
        .volume(&key)
        .is_some_and(ActualVolume::has_publications)
    {
        return Err(Error::new(
            ErrorKind::StillMounted,
            format!("NodeUnstageVolume held: {key} still has a pod publication to unpublish first"),
        ));
    }
    // rc17 audit2 r9 R9-2 (RC16FC-05-D-sync): the last check before the
    // teardown is committed, under the manager lock: a desire that arrived
    // since this unstage was planned supersedes it, untouched.
    let (pv, pv_uid) = unstage_decision(shared, &key)?;
    let staging = shared
        .paths
        .csi_staging_path(&csi.driver, &csi.volume_handle);
    // rc17 audit2 RC16FC-05-D-unstage: `NodeUnstageVolume` runs only behind
    // a durable teardown intent in a record of this very volume. A lost
    // stage whose record is absent is cleaned up only, with no RPC.
    let dir = shared.paths.csi_global_dir(&csi.driver, &csi.volume_handle);
    // A cancelled first stage never had a verified root. Only a
    // positively identified, undispatched layout can skip the ordinary
    // stage observation. A journal or mount appearing here blocks removal.
    let layout_only = shared.lock().asw.volume(&key).is_some_and(|v| {
        v.stage_layout == StageLayout::Retry
            && !v.stage_dispatched
            && v.stage_root.is_none()
            && !v.mount_proven
            && v.foreign_root.is_none()
    });
    if layout_only || !settle_record(shared, &key, csi, &pv, &pv_uid, true).await? {
        let s = Arc::clone(shared);
        let csi = csi.clone();
        blocking(move || {
            let mounts = s.snapshot_mounts()?;
            let dir = s.paths.csi_global_dir(&csi.driver, &csi.volume_handle);
            if !mounts.mounts_under(&dir).is_empty() {
                return Err(record_held(&dir, "mount appeared during cleanup"));
            }
            if VolData::load(&dir)?.is_some() {
                return Err(record_held(&dir, "journal appeared during cleanup"));
            }
            remove_empty_layout(&dir, crate::paths::CSI_GLOBAL_MOUNT_DIR, false)
        })
        .await?;
        return Ok(Outcome::StageLost);
    }
    if !pv_uid.is_empty() {
        if let Some(v) = shared.lock().asw.volume_mut(&key) {
            if !v.stage_uid_conflict
                && !v.stage_pv.is_empty()
                && v.stage_pv == pv
                && (v.stage_pv_uid.is_empty() || v.stage_pv_uid == pv_uid)
            {
                v.stage_pv_uid.clone_from(&pv_uid);
                v.stage_pv_uid_durable = true;
            }
        }
    }
    // rc17 audit2 r10 (B), RC16FC-05-R9-03: the latest decision is checked
    // once more after the durable intent, right before dispatch: a newer
    // pass or desire that wants the stage supersedes it here too. The
    // written intent stays (no RPC ran); the idempotent re-stage that comes
    // first completes the record again.
    let s = Arc::clone(shared);
    let expected = record_identity(csi, &pv, &pv_uid);
    let intent = blocking(move || {
        let dir = s
            .paths
            .csi_global_dir(&expected.driver_name, &expected.volume_handle);
        let have =
            VolData::load(&dir)?.ok_or_else(|| record_held(&dir, "teardown record disappeared"))?;
        fsops::check_record_identity(&dir, &have, &expected)?;
        check_stage_root(
            &s,
            &dir,
            &expected.driver_name,
            &expected.volume_handle,
            true,
        )?;
        if have.state != JournalState::TearingDown {
            return Err(record_held(&dir, "unstage intent changed"));
        }
        Ok(have)
    })
    .await?;
    shared.lock().unstaging.insert(key.clone(), intent.clone());
    unstage_decision(shared, &key)?;
    let req = NodeUnstageVolumeRequest {
        volume_id: csi.volume_handle.clone(),
        staging_target_path: staging.to_string_lossy().into_owned(),
    };
    shared
        .backend
        .node_unstage_volume(&csi.driver, req)
        .await
        .map_err(|s| Error::csi("NodeUnstageVolume", s))?;
    let s = Arc::clone(shared);
    let csi = csi.clone();
    blocking(move || {
        let mounts = s.snapshot_mounts()?;
        if dir.try_exists()? && VolData::load(&dir)?.as_ref() != Some(&intent) {
            return Err(record_held(&dir, "unstage intent was replaced"));
        }
        fsops::cleanup_stage(&s.root, &s.paths, &mounts, &csi.driver, &csi.volume_handle)
    })
    .await
    .map(|()| Outcome::Done)
}

/// The last decision on a planned unstage, under the manager lock (rc17
/// audit2 r9 R9-2; r10 (B), RC16FC-05-R9-03): a desire that arrived since,
/// or the loss of a reconstructed stage's synced-state permission,
/// supersedes it before anything is dispatched. Returns the stage's PV.
fn unstage_decision<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
) -> Result<(String, String)> {
    let st = shared.lock();
    let v = st.asw.volume(key);
    let releasable = v.is_some_and(|v| may_unstage(&st, v));
    if st.dsw.volume(key).is_some() || !releasable || v.is_some_and(ActualVolume::has_publications)
    {
        return Err(Error::new(
            ErrorKind::NotPublished,
            format!("NodeUnstageVolume superseded: a pod wants {key} again"),
        )
        .before_dispatch());
    }
    Ok(v.map(|v| (v.stage_pv.clone(), v.stage_pv_uid.clone()))
        .unwrap_or_default())
}

/// How [`publish_csi`] publishes (see [`Op::Publish`]).
#[derive(Clone, Copy)]
struct PublishHow {
    staged: bool,
    mount_group: bool,
    live: Live,
    completed_once: bool,
}

/// A confirmed-lost target whose pod's runtime use is unknown: held (its
/// first setup's ownership walk cannot be decided).
#[cold]
#[inline(never)]
fn lost_held(target: &Path) -> Error {
    Error::new(
        ErrorKind::NotPublished,
        format!(
            "{} was lost and the pod's runtime use is unknown: held (no publish, no ownership \
             change)",
            target.display()
        ),
    )
}

/// The `pending` journal a publish of `mount` records before its bind.
fn pending_journal(
    node_name: &str,
    pod: &PodUid,
    spec: &CsiVolumeSpec,
    mount: &DesiredMount,
    staging_path: String,
    ownership_owed: bool,
    ever_completed: bool,
) -> VolData {
    VolData {
        driver_name: spec.driver.clone(),
        volume_handle: spec.volume_handle.clone(),
        spec_vol_id: mount.dir_name.clone(),
        pod_uid: pod.as_str().to_owned(),
        node_name: node_name.to_owned(),
        volume_lifecycle_mode: lifecycle_mode(spec.ephemeral).to_owned(),
        pv_name: spec.pv_name.clone().unwrap_or_default(),
        pv_uid: spec.pv_uid.clone().unwrap_or_default(),
        pending_pv_uid: String::new(),
        state: JournalState::Pending,
        staging_path,
        alias: mount.spec_name.clone(),
        format: crate::journal::RECORD_FORMAT,
        // Durable before the first bind: a crash before or during the walk
        // never loses it (cleared only by the `complete` record).
        ownership_owed,
        // Sticky across every re-setup (rc17 audit2 r8 S2).
        ever_completed,
        stage_mounted: false,
        stage_mount_required: false,
        stage_generation: None,
        block: spec.block,
    }
}

fn check_live_record(dir: &Path, want: &VolData) -> Result<()> {
    let have =
        VolData::load(dir)?.ok_or_else(|| record_held(dir, "missing live publication journal"))?;
    fsops::check_record_identity(dir, &have, want)?;
    if have.state != JournalState::Complete {
        return Err(record_held(dir, "incomplete live publication journal"));
    }
    Ok(())
}

fn promote_live_record(dir: &Path, want: &VolData, root: &Path, dirs: &DurableDirs) -> Result<()> {
    if !VolData::check_and_promote_uid(dir, want, true, true, root, dirs)? {
        return Err(record_held(dir, "missing live publication journal"));
    }
    Ok(())
}

fn record_durable_pod_uid_value<B: VolumeBackend>(
    shared: &Shared<B>,
    key: &UniqueVolumeName,
    pod: &PodUid,
    pv_name: &str,
    pv_uid: &str,
) {
    if pv_name.is_empty() || pv_uid.is_empty() {
        return;
    }
    if let Some(m) = shared
        .lock()
        .asw
        .volume_mut(key)
        .and_then(|v| v.pods.get_mut(pod))
    {
        if m.journal_pv_uid.as_deref().unwrap_or("").is_empty()
            && m.journal_pv.as_deref() == Some(pv_name)
        {
            m.journal_pv_uid = Some(pv_uid.to_owned());
        }
    }
}

struct PublishJournalTarget<'a> {
    key: &'a UniqueVolumeName,
    pod: &'a PodUid,
    spec: &'a CsiVolumeSpec,
    dir_name: &'a str,
    dir: &'a Path,
    target: &'a Path,
}

async fn prepare_publish_journal<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    at: &PublishJournalTarget<'_>,
    fresh: VolData,
    live: bool,
) -> Result<(bool, Option<fsops::NewIntent>)> {
    if live {
        let s = Arc::clone(shared);
        let dir = at.dir.to_path_buf();
        blocking(move || promote_live_record(&dir, &fresh, s.paths.root(), &s.durable)).await?;
        if !at.spec.ephemeral {
            record_durable_pod_uid_value(
                shared,
                at.key,
                at.pod,
                at.spec.pv_name.as_deref().unwrap_or(""),
                at.spec.pv_uid.as_deref().unwrap_or(""),
            );
        }
        return Ok((false, None));
    }
    // The `pending` journal of a first setup is durable before its
    // `NodePublishVolume`: it is what attributes the stage to the pod
    // (rc17 audit2 r8 S1). A journal on disk that shows an earlier
    // completion keeps this setup walk-free (S2).
    let s = Arc::clone(shared);
    let (owner, name, target) = (
        at.pod.clone(),
        at.dir_name.to_owned(),
        at.target.to_path_buf(),
    );
    let block = at.spec.block;
    let prepared = blocking(move || {
        // r9 R9-6: a target already showing a publication without a
        // journal is never a first-ever completion.
        let live = s.snapshot_mounts()?.is_mount_point(&target)
            || fsops::is_symlink(&target)
            || (block && csi_block::node_present(&target));
        fsops::prepare_publish(&s.root, &s.paths, &s.durable, &owner, &name, fresh, live)
    })
    .await;
    // A prior publication, an unreadable record or a rename followed
    // by a failed sync cannot be rolled back as an empty first attempt.
    let dir = at.dir.to_path_buf();
    let loaded = if prepared.is_ok() {
        None
    } else {
        Some(blocking(move || VolData::load(&dir)).await)
    };
    let present = prepared.is_ok() || !matches!(loaded, Some(Ok(None)));
    if present {
        if let Some(m) = shared
            .lock()
            .asw
            .volume_mut(at.key)
            .and_then(|v| v.pods.get_mut(at.pod))
        {
            m.undispatched = false;
        }
        if !at.spec.ephemeral {
            if prepared.is_ok() {
                record_durable_pod_uid_value(
                    shared,
                    at.key,
                    at.pod,
                    at.spec.pv_name.as_deref().unwrap_or(""),
                    at.spec.pv_uid.as_deref().unwrap_or(""),
                );
            } else if let Some(Ok(Some(d))) = loaded {
                record_durable_pod_uid_value(shared, at.key, at.pod, &d.pv_name, &d.pv_uid);
            }
        }
    }
    prepared
}

/// The projected service-account tokens key (`CSIDriver.spec.tokenRequests`).
const TOKENS_ATTR: &str = "csi.storage.k8s.io/serviceAccount.tokens";

/// The journal's `volumeLifecycleMode` (upstream `vol_data.json`).
fn lifecycle_mode(ephemeral: bool) -> &'static str {
    if ephemeral { "Ephemeral" } else { "Persistent" }
}

/// The `NodePublishVolume` volume context of `spec`: its PV attributes
/// overlaid with the per-pod publish attributes (podInfoOnMount,
/// tokenRequests, the inline ephemeral flag), which reach
/// `NodePublishVolume` only, never the global `NodeStageVolume`.
fn publish_volume_context(spec: &CsiVolumeSpec) -> BTreeMap<String, String> {
    let mut context = spec.volume_attributes.clone();
    for (k, v) in &spec.publish_attributes {
        context.insert(k.clone(), v.clone());
    }
    context
}

fn check_stage_in_memory_compat(
    dir: &Path,
    v: &ActualVolume,
    spec_pv: &str,
    spec_uid: &str,
    live: bool,
) -> Result<()> {
    if v.stage_uid_conflict && !(live && v.stage_pv.is_empty()) {
        return Err(record_held(dir, "conflicting stage PV UID evidence"));
    }
    if !spec_pv.is_empty() && !v.stage_pv.is_empty() && v.stage_pv != spec_pv {
        return Err(record_held(dir, "stage PV name mismatch"));
    }
    if !spec_uid.is_empty() && !v.stage_pv_uid.is_empty() && v.stage_pv_uid != spec_uid {
        return Err(record_held(dir, "stage PV UID mismatch"));
    }
    Ok(())
}

fn check_publish_preflight_stage(
    paths: &KubeletPaths,
    st: &State,
    key: &UniqueVolumeName,
    op: &Op,
    fresh: Option<&CsiVolumeSpec>,
) -> Result<()> {
    let Op::Publish {
        mount,
        staged: true,
        live,
        ..
    } = op
    else {
        return Ok(());
    };
    let Some(spec) = fresh
        .or_else(|| mount.spec.as_csi())
        .filter(|c| !c.ephemeral)
    else {
        return Ok(());
    };
    let Some(v) = st.asw.volume(key) else {
        return Ok(());
    };
    let dir = paths.csi_global_dir(&spec.driver, &spec.volume_handle);
    check_stage_in_memory_compat(
        &dir,
        v,
        spec.pv_name.as_deref().unwrap_or(""),
        spec.pv_uid.as_deref().unwrap_or(""),
        *live == Live::Yes,
    )
}

async fn check_stage_record<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    spec: &CsiVolumeSpec,
    promote: bool,
    live: bool,
) -> Result<()> {
    let s = Arc::clone(shared);
    let dir = shared
        .paths
        .csi_global_dir(&spec.driver, &spec.volume_handle);
    let spec_pv = spec.pv_name.as_deref().unwrap_or("");
    let spec_uid = spec.pv_uid.as_deref().unwrap_or("");
    let key = UniqueVolumeName::csi(&spec.driver, &spec.volume_handle);
    let promote = {
        let st = shared.lock();
        if let Some(v) = st.asw.volume(&key) {
            check_stage_in_memory_compat(&dir, v, spec_pv, spec_uid, live)?;
            promote
                && !v.stage_uid_conflict
                && st.holds.is_empty()
                && !v.stage_pv.is_empty()
                && v.stage_pv == spec_pv
        } else {
            promote && st.holds.is_empty()
        }
    };
    let want = record_identity(&csi_identity(spec), spec_pv, spec_uid);
    blocking(move || {
        if promote {
            VolData::check_and_promote_uid(&dir, &want, false, true, s.paths.root(), &s.durable)
                .map(|_| ())
        } else {
            match VolData::load(&dir)? {
                Some(have) => fsops::check_record_identity(&dir, &have, &want),
                None => Ok(()),
            }
        }
    })
    .await
}

/// Synchronously rechecks under `st` lock (with zero intervening `.await`
/// before `NodePublishVolume`) that the exact unheld desired mount chosen at
/// `begin()` is still current (REFRESH-MGR-19FC-01).
fn publish_dispatch_still_current(
    st: &State,
    key: &UniqueVolumeName,
    pod: &PodUid,
    mount: &DesiredMount,
    guard: &BeginGuard,
) -> bool {
    let Some(current) = st.dsw.volume(key).and_then(|d| d.pods.get(pod)) else {
        return false;
    };
    !st.is_target_held(pod, &current.spec_name)
        && current == mount
        && st.target_epoch_of(pod, &current.spec_name) == guard.publish_epoch
}

fn cancelled_publish(intent: CancelledIntent, guard: &BeginGuard) -> Outcome {
    Outcome::Cancelled {
        intent,
        stage_had_pv: false,
        publish_prev_state: guard.publish_prev_state,
    }
}

async fn publish_csi<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    pod: &PodUid,
    spec: &CsiVolumeSpec,
    mount: &DesiredMount,
    how: PublishHow,
    guard: &BeginGuard,
) -> Result<Outcome> {
    let target = shared.paths.csi_publish_target(pod, &mount.dir_name);
    let dir = shared
        .paths
        .pod_volume_dir(pod, VolumePlugin::Csi, &mount.dir_name);
    let staging = if how.staged {
        shared
            .paths
            .csi_staging_path(&spec.driver, &spec.volume_handle)
            .to_string_lossy()
            .into_owned()
    } else {
        String::new()
    };
    let fs_group = spec.local_fs_group(mount.fs_group, how.mount_group);
    // rc17 audit2 r8 S2: only a publication's first-ever completion walks.
    let walk = fs_group.is_some() && !how.completed_once;
    let settled = settle_live(shared, key, pod, mount, how.live).await?;
    let (live, mut owed) = publish_decision(settled, walk, &target)?;
    if how.staged {
        // Check stage identity before creating or mutating any pod journal on disk.
        check_stage_record(shared, spec, false, live).await?;
    }
    // Avoid writing a new journal if the target was already held, removed, or
    // superseded during `settle_live` / `check_stage_record`.
    if !publish_dispatch_still_current(&shared.lock(), key, pod, mount, guard) {
        let intent = before_prepare_cancel(&dir, !live && guard.publish_was_undispatched).await;
        return Ok(cancelled_publish(intent, guard));
    }
    let fresh = pending_journal(
        &shared.config.node_name,
        pod,
        spec,
        mount,
        staging.clone(),
        owed,
        how.completed_once,
    );
    let (prepared_before, created) = prepare_publish_journal(
        shared,
        &PublishJournalTarget {
            key,
            pod,
            spec,
            dir_name: &mount.dir_name,
            dir: &dir,
            target: &target,
        },
        fresh,
        live,
    )
    .await?;
    if !live {
        owed &= !prepared_before;
    }
    let group = mount.fs_group.filter(|_| how.mount_group);
    let volume_context = publish_volume_context(spec);
    let req = NodePublishVolumeRequest {
        volume_id: spec.volume_handle.clone(),
        publish_context: spec.publish_context.clone(),
        staging_target_path: staging,
        target_path: target.to_string_lossy().into_owned(),
        volume_capability: Some(spec.capability(group)),
        readonly: spec.read_only,
        secrets: spec.publish_secrets.clone(),
        volume_context,
    };
    let token_val = spec.publish_attributes.get(TOKENS_ATTR).map(String::as_str);
    // Projected tokens in the volume context are credentials too.
    let secret_bearing = !req.secrets.is_empty() || token_val.is_some();
    if how.staged {
        // rc17 audit2 r9 R9-4 (RC16FC-05-D-identity): a stage record that
        // changed (or was recovered) since the stage must still name this
        // volume; another volume's record is refused unchanged (held).
        check_stage_record(shared, spec, false, live).await?;
        // rc17 audit2 RC16FC-05-L-preflight (r8 S3): the stage is observed
        // against its recorded generation right before the dispatch, after
        // every API preflight and the durable setup.
        stage_gate(shared, key, None).await?;
    }
    // REFRESH-MGR-19FC-01: recheck selected unheld desired mount and spec
    // synchronously immediately before dispatch, with zero intervening `.await`.
    let current = publish_dispatch_still_current(&shared.lock(), key, pod, mount, guard);
    if !current {
        let intent = if guard.publish_was_undispatched {
            cancel_prepared(shared, &dir, CSI_MOUNT_DIR, created).await
        } else {
            CancelledIntent::Retained
        };
        return Ok(cancelled_publish(intent, guard));
    }
    shared
        .backend
        .node_publish_volume(&spec.driver, req)
        .await
        .map_err(|s| {
            let s = scrub_csi_status(s, &spec.publish_secrets, token_val);
            csi_op_error("NodePublishVolume", s, secret_bearing)
        })?;
    if how.staged {
        // ... and again after it: a stage that changed during the RPC
        // withholds the completion (the target is set up again once the
        // stage is).
        stage_gate(shared, key, Some((pod, &mount.dir_name))).await?;
    }
    let (root, fd) = capture_publication(shared, spec, &target).await?;
    if how.staged {
        check_stage_record(shared, spec, true, live).await?;
    }
    if live {
        let s = Arc::clone(shared);
        let want = pending_journal(
            &shared.config.node_name,
            pod,
            spec,
            mount,
            String::new(),
            false,
            true,
        );
        blocking(move || promote_live_record(&dir, &want, s.paths.root(), &s.durable)).await?;
        // Content refresh only: never an ownership change of a volume in use.
        return Ok(Outcome::Published(root));
    }
    let first = FirstSetup {
        key,
        pod,
        mount,
        target: &target,
        fs_group: fs_group.filter(|_| owed),
        root: &root,
    };
    finish_first_setup(shared, spec, first, dir, fd).await?;
    Ok(Outcome::Published(root))
}

/// The root a target opens to right after its `NodePublishVolume`, and the
/// `O_PATH` descriptor it was read from: the only root a handoff may pin
/// (rc17 audit2 r7 R2) and the only tree an owed walk may change. It must
/// be the driver's publication (rc17 audit2 RC16FC-05-J-capture): a mount
/// point whose mount ID in the mount table is the descriptor's own, or a
/// symlink whose text is the source the driver itself reports for this
/// very publication ([`VolumeBackend::publication_link`]). Anything else,
/// or an unreadable target, fails the publish (retried; nothing is handed
/// over or walked meanwhile).
async fn capture_publication<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    spec: &CsiVolumeSpec,
    target: &Path,
) -> Result<(Root, OwnedFd)> {
    let s = Arc::clone(shared);
    let t = target.to_path_buf();
    let (driver, volume, block) = (spec.driver.clone(), spec.volume_handle.clone(), spec.block);
    blocking(move || {
        let captured = if block {
            csi_block::capture_publication(&t)
        } else {
            let mount_id = s.snapshot_mounts()?.mount_id_at(&t);
            let link = s.backend.publication_link(&driver, &volume, &t);
            let allow_dir = s.backend.allows_directory_publication(&driver);
            observe::capture_publication(&t, mount_id, link.as_deref(), allow_dir)
        };
        captured.map_err(|why| {
            Error::new(
                ErrorKind::NotPublished,
                format!("{} after NodePublishVolume: {why}", t.display()),
            )
        })
    })
    .await
}

/// rc17 audit2 r7 R1: a live publication (recovered or
/// `requiresRepublish`) republishes only while its target still opens to the
/// recorded root. A confirmed loss makes it a first setup now
/// ([`Live::Lost`]); an unreadable target holds the publish.
async fn settle_live<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    pod: &PodUid,
    mount: &DesiredMount,
    live: Live,
) -> Result<Live> {
    if live != Live::Yes {
        return Ok(live);
    }
    match observe_target(shared, key, pod, &mount.dir_name).await {
        Seen::NotApplicable | Seen::Observed(Observed::Intact) => Ok(live),
        Seen::Observed(Observed::Lost(why)) => {
            mark_target_lost(&mut shared.lock(), key, pod, &mount.dir_name, None, &why);
            Err(unverified_root(
                &mount.spec_name,
                pod,
                &shared.paths.csi_publish_target(pod, &mount.dir_name),
                &why,
            ))
        }
        Seen::Observed(Observed::Unknown(why)) => Err(Error::new(
            ErrorKind::NotPublished,
            format!(
                "{} cannot be observed: {why}: held (no publish, no ownership change)",
                shared
                    .paths
                    .csi_publish_target(pod, &mount.dir_name)
                    .display()
            ),
        )),
    }
}

/// rc17 audit2 RC16FC-05-L-preflight (r8 S3): the stage of `key` still
/// opens to its recorded generation. A confirmed loss demotes it (staged
/// again first); an unreadable stage holds. `after`: the publication whose
/// `NodePublishVolume` just ran: its completion is withheld, and a
/// confirmed loss marks its target lost (set up again after the stage, r8
/// P6). A mountless stage (its record says so) is not observed.
async fn stage_gate<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    after: Option<(&PodUid, &String)>,
) -> Result<()> {
    let (lost, why) = match observe_stage(shared, key).await {
        Seen::NotApplicable | Seen::Observed(Observed::Intact) => return Ok(()),
        Seen::Observed(Observed::Lost(why)) => (true, why),
        Seen::Observed(Observed::Unknown(why)) => (false, why),
    };
    if lost {
        let mut st = shared.lock();
        if let Some((pod, dir)) = after {
            mark_target_lost(&mut st, key, pod, dir, None, &why);
        }
        if let Some(v) = st.asw.volume_mut(key) {
            if v.global == GlobalMountState::Staged {
                demote_stage(v);
            }
        }
    }
    Err(stage_gate_error(after.is_some(), lost, &why))
}

/// A staged publish whose stage no longer opens to its recorded generation.
#[cold]
#[inline(never)]
fn stage_gate_error(after: bool, lost: bool, why: &str) -> Error {
    let when = if after {
        "changed during NodePublishVolume"
    } else {
        "is not intact before NodePublishVolume"
    };
    let then = match (after, lost) {
        (false, true) => "staged again first, nothing published",
        (false, false) => "held, nothing published",
        (true, true) => "completion withheld, staged and published again",
        (true, false) => "completion withheld",
    };
    Error::new(
        ErrorKind::NotPublished,
        format!("the stage {when} ({why}): {then}"),
    )
}

/// What [`finish_first_setup`] completes.
struct FirstSetup<'a> {
    key: &'a UniqueVolumeName,
    pod: &'a PodUid,
    mount: &'a DesiredMount,
    target: &'a Path,
    /// The owed walk's group (`None`: nothing owed).
    fs_group: Option<u32>,
    /// The captured root ([`capture_publication`]).
    root: &'a Root,
}

/// The local steps after a first setup's `NodePublishVolume`: the owed
/// ownership walk (`fs_group`), then the completion record. A crash in
/// between leaves a `pending` journal (ownership still owed) that
/// reconstruction re-runs.
///
/// rc17 audit2 RC16FC-05-J-capture: the walk runs on the captured
/// descriptor (reopened `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`), never on
/// the path again, and the target must still open to the captured root
/// right before the completion is recorded. If it does not, the
/// completion is withheld (r8 P6): the journal stays `pending` (a later
/// first completion may walk), a confirmed loss marks the target lost, and
/// the publish fails (retried).
async fn finish_first_setup<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    spec: &CsiVolumeSpec,
    first: FirstSetup<'_>,
    dir: PathBuf,
    fd: OwnedFd,
) -> Result<()> {
    let s = Arc::clone(shared);
    let fs_group = first.fs_group;
    // Upstream `local`: ownership only while no other pod mounts the
    // volume. The actor serializes this volume's operations, so the set of
    // other publications cannot change before the walk below.
    let others = if spec.fs_group_policy == FsGroupPolicy::LocalVolume && fs_group.is_some() {
        Some(other_references(
            shared,
            spec,
            first.pod,
            &first.mount.dir_name,
        ))
    } else {
        None
    };
    let read_only = spec.read_only;
    let policy = first.mount.fs_group_change_policy;
    let target = first.target.to_path_buf();
    let expected = first.root.clone();
    // rc17 audit2 r10 (D), RC16FC-05-R9-08: the completion names the
    // expected pod and volume; another one's journal found here is refused
    // unchanged and nothing is handed off.
    let want = pending_journal(
        &s.config.node_name,
        first.pod,
        spec,
        first.mount,
        String::new(),
        false,
        false,
    );
    let withheld = blocking(move || {
        let have =
            VolData::load(&dir)?.ok_or_else(|| record_held(&dir, "publication disappeared"))?;
        fsops::check_record_identity(&dir, &have, &want)?;
        if let Some(gid) = fs_group {
            let walk = match &others {
                None => true,
                Some(others) => match others.sharing(&s.snapshot_mounts()?, &target) {
                    Sharing::Unshared => true,
                    // Upstream: another live reference, no ownership change.
                    Sharing::Verified => false,
                    Sharing::Uncertain(why) => return Err(owed_walk_held(&target, &why)),
                },
            };
            // [parity] Upstream `SetVolumeOwnership` walks with
            // `filepath.Walk`, which never descends a symlink root: the
            // driver's symlink publication keeps its source's ownership.
            if walk && !expected.is_link() {
                fsops::apply_fs_group_to_root(&fd, gid, read_only, policy)?;
            }
        }
        let mounted = s.mounts.snapshot().map(|t| t.is_mount_point(&target));
        if let Err(seen) = observe::pin(&target, Some(&expected), mounted) {
            return Ok(Some(seen));
        }
        fsops::set_journal_complete(&s.paths, &s.durable, &dir, &want)?;
        Ok(None)
    })
    .await?;
    let why = match withheld {
        None => return Ok(()),
        Some(Observed::Lost(why)) => {
            let dir_name = &first.mount.dir_name;
            mark_target_lost(
                &mut shared.lock(),
                first.key,
                first.pod,
                dir_name,
                None,
                &why,
            );
            why
        }
        Some(Observed::Unknown(why)) => why,
        Some(Observed::Intact) => "withheld".to_owned(),
    };
    Err(completion_withheld(first.target, &why))
}

/// A first setup whose target no longer opens to the captured root before
/// its completion: the journal stays `pending` and the publish is retried.
#[cold]
#[inline(never)]
fn completion_withheld(target: &Path, why: &str) -> Error {
    Error::new(
        ErrorKind::NotPublished,
        format!(
            "{} changed before its completion was recorded ({why}): completion withheld",
            target.display()
        ),
    )
}

/// An owed ownership walk whose sharing state is uncertain: the journal
/// stays `pending` (still owed) and the publish is retried.
#[cold]
#[inline(never)]
fn owed_walk_held(target: &Path, why: &str) -> Error {
    Error::new(
        ErrorKind::NotPublished,
        format!(
            "fsGroup ownership of {} is owed but held: {why}",
            target.display()
        ),
    )
}

/// [`Error::csi`], or [`Error::csi_redacted`] when the request carried node
/// secrets (the driver's message may echo one).
#[cold]
#[inline(never)]
fn csi_op_error(op: &str, status: Status, secret_bearing: bool) -> Error {
    if secret_bearing {
        Error::csi_redacted(op, &status)
    } else {
        Error::csi(op, status)
    }
}

/// The other mount references of a volume upstream `local` `SetUpAt`
/// counts before `SetVolumeOwnership` (`GetMountRefs` of the device),
/// collected under the state lock: every other publication of the same
/// volume in the actual state of the world (other pods and duplicate
/// directories, reconstructed ones included), and every unresolved hold
/// outside this publication's own volume directory.
struct OtherReferences {
    driver: String,
    volume_handle: String,
    /// `(publish target, pod volume directory)` of each other publication.
    targets: Vec<(PathBuf, PathBuf)>,
    /// Unresolved holds outside this publication's own directory.
    holds: Vec<(PathBuf, HoldKind)>,
}

/// What [`OtherReferences::sharing`] found.
enum Sharing {
    /// Nobody else uses the volume: the (owed) walk runs.
    Unshared,
    /// Another verified, started publication mounts the volume.
    Verified,
    /// A mount that may be another use of the volume cannot be attributed.
    Uncertain(String),
}

impl OtherReferences {
    /// Whether the publication at `own` shares its volume, from a mount
    /// table taken after its own `NodePublishVolume`.
    ///
    /// * Another publication whose target is mounted is a verified user,
    ///   unless its own journal is a `pending` first bind of this volume
    ///   with ownership still owed: that pod never started a container on
    ///   it (only `Published` releases a pod), so it does not count.
    /// * An unresolved hold never counts as this publication (its own
    ///   pending bind after a crash): only holds outside its directory are
    ///   collected. A live mount beneath one is skipped when it is another
    ///   pod's owed first bind of this volume, or when the mount table
    ///   proves it a disjoint filesystem tree ([`disjoint`]) from this
    ///   target; anything else (including an unreadable directory) is
    ///   uncertain.
    fn sharing(&self, mounts: &MountTable, own: &Path) -> Sharing {
        for (target, dir) in &self.targets {
            if mounts.is_mount_point(target) && !self.unstarted(dir) {
                return Sharing::Verified;
            }
        }
        let own_source = mount_source(mounts, own);
        for (hold, kind) in &self.holds {
            if *kind == HoldKind::Unreadable {
                return Sharing::Uncertain(format!(
                    "pod directory {} cannot be read and may hide another use of the volume",
                    hold.display()
                ));
            }
            for point in mounts.mounts_under(hold) {
                if point == own || self.targets.iter().any(|(t, _)| t == point) {
                    continue;
                }
                if point.parent().is_some_and(|d| self.unstarted(d)) {
                    continue;
                }
                if disjoint(own_source, mount_source(mounts, point)) {
                    continue;
                }
                return Sharing::Uncertain(format!(
                    "{} is mounted and may use the same volume",
                    point.display()
                ));
            }
        }
        Sharing::Unshared
    }

    /// Whether `dir` holds another pod's `pending` first bind of this
    /// volume with ownership still owed.
    fn unstarted(&self, dir: &Path) -> bool {
        matches!(
            VolData::load(dir),
            Ok(Some(j)) if j.state == JournalState::Pending
                && j.ownership_owed
                && j.driver_name == self.driver
                && j.volume_handle == self.volume_handle
        )
    }
}

/// Whether two mounted trees (`major:minor`, root) provably share no
/// file: other devices, or roots on the same device neither of which
/// contains the other. Unknown is never disjoint.
fn disjoint(a: Option<(&str, &Path)>, b: Option<(&str, &Path)>) -> bool {
    match (a, b) {
        (Some((da, ra)), Some((db, rb))) => da != db || !(ra.starts_with(rb) || rb.starts_with(ra)),
        _ => false,
    }
}

/// The filesystem tree mounted at `point` (`major:minor` and root of the
/// topmost mount there), if the table knows it.
fn mount_source<'a>(mounts: &'a MountTable, point: &Path) -> Option<(&'a str, &'a Path)> {
    mounts
        .entries()
        .iter()
        .rev()
        .find(|e| e.mount_point == point)
        .map(|e| (e.major_minor.as_str(), e.root.as_path()))
}

fn other_references<B: VolumeBackend>(
    shared: &Shared<B>,
    spec: &CsiVolumeSpec,
    pod: &PodUid,
    dir_name: &str,
) -> OtherReferences {
    let key = UniqueVolumeName::csi(&spec.driver, &spec.volume_handle);
    let own_dir = shared
        .paths
        .pod_volume_dir(pod, VolumePlugin::Csi, dir_name);
    let st = shared.lock();
    let mut targets = Vec::new();
    let mut push = |p: &PodUid, d: &str| {
        targets.push((
            shared.paths.csi_publish_target(p, d),
            shared.paths.pod_volume_dir(p, VolumePlugin::Csi, d),
        ));
    };
    if let Some(v) = st.asw.volume(&key) {
        for (p, m) in &v.pods {
            if p != pod || m.dir_name != dir_name {
                push(p, &m.dir_name);
            }
        }
        for (p, d) in v.duplicates.keys() {
            if p != pod || d != dir_name {
                push(p, d);
            }
        }
    }
    let holds = st
        .holds
        .iter()
        .filter(|(h, _)| !h.starts_with(&own_dir))
        .map(|(h, k)| (h.clone(), *k))
        .collect();
    OtherReferences {
        driver: spec.driver.clone(),
        volume_handle: spec.volume_handle.clone(),
        targets,
        holds,
    }
}

struct LastStageProbe<'a> {
    key: &'a UniqueVolumeName,
    pod: &'a PodUid,
    csi: &'a CsiIdentity,
    dir_name: &'a str,
    dir: &'a Path,
    journal_pv: Option<&'a str>,
    journal_pv_uid: Option<&'a str>,
}

fn pod_record_identity(
    pod: &PodUid,
    csi: &CsiIdentity,
    dir_name: &str,
    pv_name: &str,
    pv_uid: &str,
) -> VolData {
    let mut want = record_identity(csi, pv_name, pv_uid);
    pod.as_str().clone_into(&mut want.pod_uid);
    dir_name.clone_into(&mut want.spec_vol_id);
    want.volume_lifecycle_mode = lifecycle_mode(csi.ephemeral).into();
    want
}

async fn resolve_last_stage_identity<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    probe: &LastStageProbe<'_>,
) -> Result<Option<(String, String)>> {
    let info = {
        let st = shared.lock();
        let has_holds = !st.holds.is_empty();
        st.asw
            .volume(probe.key)
            .filter(|v| {
                !probe.csi.ephemeral
                    && v.stage_required == Some(true)
                    && v.global != GlobalMountState::NotStaged
                    && !v
                        .publications()
                        .any(|(p, m)| p != probe.pod || m.dir_name != probe.dir_name)
            })
            .map(|v| {
                (
                    v.stage_pv.clone(),
                    v.stage_pv_uid.clone(),
                    v.stage_pv_uid_durable,
                    v.stage_uid_conflict,
                    has_holds,
                )
            })
    };
    let Some((stage_pv, stage_pv_uid, durable, conflict, has_holds)) = info else {
        return Ok(None);
    };
    if conflict {
        return Ok(Some((
            stage_pv,
            if durable { stage_pv_uid } else { String::new() },
        )));
    }
    if durable && !stage_pv_uid.is_empty() {
        return Ok(Some((stage_pv, stage_pv_uid)));
    }
    let mut candidate = if !stage_pv_uid.is_empty() {
        stage_pv_uid
    } else if !stage_pv.is_empty() && probe.journal_pv == Some(stage_pv.as_str()) {
        probe.journal_pv_uid.unwrap_or_default().to_owned()
    } else {
        String::new()
    };
    let mut pod_needs_promote = false;
    if !stage_pv.is_empty() {
        let at = probe.dir.to_path_buf();
        let expected_pod = pod_record_identity(
            probe.pod,
            probe.csi,
            probe.dir_name,
            probe.journal_pv.unwrap_or_default(),
            probe.journal_pv_uid.unwrap_or_default(),
        );
        if let Some(d) = blocking(move || VolData::load(&at)).await? {
            fsops::check_record_identity(probe.dir, &d, &expected_pod)?;
            if d.pv_name.is_empty() || d.pv_name != stage_pv {
                return Ok(Some((stage_pv, String::new())));
            }
            if !d.pv_uid.is_empty() {
                if !candidate.is_empty() && candidate != d.pv_uid {
                    return Ok(Some((stage_pv, String::new())));
                }
                candidate = d.pv_uid;
            } else if !candidate.is_empty() && has_holds {
                pod_needs_promote = true;
            }
        }
    }
    if !candidate.is_empty() && has_holds {
        if pod_needs_promote {
            let at = probe.dir.to_path_buf();
            let want =
                pod_record_identity(probe.pod, probe.csi, probe.dir_name, &stage_pv, &candidate);
            let s = Arc::clone(shared);
            blocking(move || {
                VolData::check_and_promote_uid(&at, &want, false, true, s.paths.root(), &s.durable)
                    .map(|_| ())
            })
            .await?;
        }
        return Err(record_held(
            probe.dir,
            "unresolved holds remain before promoting legacy stage PV UID",
        ));
    }
    Ok(Some((stage_pv, candidate)))
}

async fn unpublish_csi<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    pod: &PodUid,
    csi: &CsiIdentity,
    dir_name: &str,
    journal_pv: Option<&str>,
    journal_pv_uid: Option<&str>,
) -> Result<()> {
    let dir = shared
        .paths
        .pod_volume_dir(pod, VolumePlugin::Csi, dir_name);
    let target = shared.paths.csi_publish_target(pod, dir_name);
    // rc17 audit2 r9 R9-8 (RC16FC-05-D-recreate): the last publication of a
    // stage carries its final pod journal, the stage's last attribution
    // besides the global record. Before it can go, the record must be
    // there: verified and synced if present, durably recreated from the
    // known identity if the stage is intact, kept (this pod journal held,
    // nothing unpublished) while the stage cannot be observed; a stage
    // proven lost leaves nothing to attribute (cleanup only, later).
    let key = UniqueVolumeName::csi(&csi.driver, &csi.volume_handle);
    let last = resolve_last_stage_identity(
        shared,
        &LastStageProbe {
            key: &key,
            pod,
            csi,
            dir_name,
            dir: &dir,
            journal_pv,
            journal_pv_uid,
        },
    )
    .await?;
    if let Some((pv, pv_uid)) = &last {
        let settled = settle_record(shared, &key, csi, pv, pv_uid, false).await?;
        if settled && !pv_uid.is_empty() {
            if let Some(v) = shared.lock().asw.volume_mut(&key) {
                if !v.stage_uid_conflict
                    && !v.stage_pv.is_empty()
                    && v.stage_pv == *pv
                    && (v.stage_pv_uid.is_empty() || v.stage_pv_uid == *pv_uid)
                {
                    v.stage_pv_uid.clone_from(pv_uid);
                    v.stage_pv_uid_durable = true;
                }
            }
        }
    }
    // The pod journal is the pod's only attribution of the stage (rc17
    // audit2 r8 S1): it goes only after the unpublish, and the planner never
    // runs this while the volume's global record is unsettled
    // ([`Op::Restore`]).
    let s = Arc::clone(shared);
    if csi.ephemeral && csi.volume_handle != crate::types::inline_handle(pod, dir_name) {
        return Err(record_held(&dir, "inline identity mismatch"));
    }
    let orphan = journal_pv.is_none();
    let want = pod_record_identity(
        pod,
        csi,
        dir_name,
        journal_pv.unwrap_or_default(),
        journal_pv_uid.unwrap_or_default(),
    );
    let (dir, want) = blocking(move || {
        fsops::check_unpublish(&dir, &want, orphan, Some((&s.paths, &s.durable)))?;
        fsops::check_unpublish(&dir, &want, orphan, None)?;
        Ok((dir, want))
    })
    .await?;
    let req = NodeUnpublishVolumeRequest {
        volume_id: csi.volume_handle.clone(),
        target_path: target.to_string_lossy().into_owned(),
    };
    shared
        .backend
        .node_unpublish_volume(&csi.driver, req)
        .await
        .map_err(|s| Error::csi("NodeUnpublishVolume", s))?;
    // rc17 audit2 r10 (D), RC16FC-05-R9-07: the record may have gone while
    // the RPC ran. It is revalidated (or durably recreated from the intact
    // stage) once more before the final pod journal is erased; on unknown
    // evidence the journal stays (`TearingDown`: the retry re-unpublishes
    // idempotently).
    if let Some((pv, pv_uid)) = &last {
        settle_record(shared, &key, csi, pv, pv_uid, false).await?;
    }
    let s = Arc::clone(shared);
    let (pod, name, target) = (pod.clone(), dir_name.to_owned(), target.clone());
    blocking(move || {
        let mounts = s.snapshot_mounts()?;
        fsops::check_unpublish(&dir, &want, orphan, None)?;
        if VolData::load(&dir)?.is_some_and(|j| j.block) {
            csi_block::remove_published_target(&target, &mounts)?;
        }
        fsops::cleanup_pod_volume(&s.root, &s.paths, &mounts, &pod, VolumePlugin::Csi, &name)
    })
    .await
}

enum LegacyConserveKind {
    Pod {
        dir_name: String,
        pv_name: String,
        pv_uid: String,
        want: VolData,
    },
    Global {
        pv_name: String,
        pv_uid: String,
        want: VolData,
        promote: bool,
    },
}

struct LegacyConserveOp {
    key: UniqueVolumeName,
    dir: PathBuf,
    kind: LegacyConserveKind,
}

struct ConserveGuard<'a, B: VolumeBackend> {
    shared: &'a Shared<B>,
    keys: Vec<UniqueVolumeName>,
    reg: Option<(PodUid, u64)>,
}

impl<B: VolumeBackend> ConserveGuard<'_, B> {
    fn release_under(&mut self, st: &mut State) -> bool {
        for k in self.keys.drain(..) {
            st.conserving.remove(&k);
            if let Some(actor) = st.actors.get(&k) {
                actor.notify.notify_one();
            }
        }
        self.reg
            .take()
            .and_then(|reg| st.in_flight_regs.remove(&reg))
            .unwrap_or(false)
    }
}

impl<B: VolumeBackend> Drop for ConserveGuard<'_, B> {
    fn drop(&mut self) {
        if !self.keys.is_empty() || self.reg.is_some() {
            let mut st = self.shared.lock();
            self.release_under(&mut st);
        }
    }
}

fn mark_conserving(st: &mut State, key: &UniqueVolumeName) {
    st.conserving.insert(key.clone());
    for changes in [&st.scanning, &st.hold_scan]
        .into_iter()
        .filter_map(std::sync::Weak::upgrade)
    {
        changes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone());
    }
}

fn register_in_flight(st: &mut State, pod: &PodUid) -> u64 {
    st.reg_seq = st.reg_seq.wrapping_add(1);
    let token = st.reg_seq;
    st.in_flight_regs.insert((pod.clone(), token), false);
    token
}

fn supersede_in_flight_pod(st: &mut State, pod: &PodUid) {
    for ((p, _), superseded) in &mut st.in_flight_regs {
        if p == pod {
            *superseded = true;
        }
    }
}

fn plan_legacy_conservation<B: VolumeBackend>(
    shared: &Shared<B>,
    st: &mut State,
    pod: &PodVolumes,
    keys: &[UniqueVolumeName],
) -> Result<(Vec<LegacyConserveOp>, Vec<UniqueVolumeName>, u64)> {
    let mut ops = Vec::new();
    let mut reserved = Vec::new();
    let holds_empty = st.holds.is_empty();
    let hold_epoch = st.hold_epoch;
    for (v, key) in pod.volumes.iter().zip(keys) {
        let Some(spec) = v.spec.as_csi().filter(|c| !c.ephemeral) else {
            continue;
        };
        let spec_pv = spec.pv_name.as_deref().unwrap_or("");
        let spec_uid = spec.pv_uid.as_deref().unwrap_or("");
        if spec_pv.is_empty() || spec_uid.is_empty() {
            continue;
        }
        let dir_name = v.spec.dir_name(&v.name);
        let Some(actual) = st.asw.volume(key) else {
            continue;
        };
        if !actual.reconstructed
            || actual.foreign.is_some()
            || actual.stage_uid_conflict
            || (actual.global != GlobalMountState::NotStaged
                && (actual.stage_pv.is_empty() || actual.stage_pv != spec_pv))
            || (!actual.stage_pv_uid.is_empty() && actual.stage_pv_uid != spec_uid)
        {
            continue;
        }
        let pod_eligible = actual.pods.get(&pod.uid).is_some_and(|m| {
            m.reconstructed
                && m.dir_name == dir_name
                && m.journal_pv.as_deref() == Some(spec_pv)
                && m.journal_pv_uid.as_deref().unwrap_or("").is_empty()
        });
        let stage_only_eligible = actual.global != GlobalMountState::NotStaged
            && !actual.has_publications()
            && !actual.stage_pv.is_empty()
            && actual.stage_pv == spec_pv
            && !actual.stage_pv_uid_durable;
        if !pod_eligible && !stage_only_eligible {
            continue;
        }
        if st.exclusive.contains(key) || st.conserving.contains(key) {
            for k in reserved {
                st.conserving.remove(&k);
                if let Some(actor) = st.actors.get(&k) {
                    actor.notify.notify_one();
                }
            }
            return Err(Error::new(
                ErrorKind::NotPublished,
                format!("legacy volume {key} is busy; retry registration"),
            ));
        }
        mark_conserving(st, key);
        reserved.push(key.clone());
        if pod_eligible {
            let dir = shared
                .paths
                .pod_volume_dir(&pod.uid, VolumePlugin::Csi, dir_name);
            let want =
                pod_record_identity(&pod.uid, &csi_identity(spec), dir_name, spec_pv, spec_uid);
            ops.push(LegacyConserveOp {
                key: key.clone(),
                dir,
                kind: LegacyConserveKind::Pod {
                    dir_name: dir_name.to_owned(),
                    pv_name: spec_pv.to_owned(),
                    pv_uid: spec_uid.to_owned(),
                    want,
                },
            });
        } else {
            let dir = shared
                .paths
                .csi_global_dir(&spec.driver, &spec.volume_handle);
            let want = record_identity(&csi_identity(spec), spec_pv, spec_uid);
            ops.push(LegacyConserveOp {
                key: key.clone(),
                dir,
                kind: LegacyConserveKind::Global {
                    pv_name: spec_pv.to_owned(),
                    pv_uid: spec_uid.to_owned(),
                    want,
                    promote: holds_empty,
                },
            });
        }
    }
    Ok((ops, reserved, hold_epoch))
}

fn prevalidate_legacy_conservation(ops: &[LegacyConserveOp]) -> Result<()> {
    for op in ops {
        let Some(have) = VolData::load(&op.dir)? else {
            continue;
        };
        let want = match &op.kind {
            LegacyConserveKind::Pod { want, .. } | LegacyConserveKind::Global { want, .. } => want,
        };
        fsops::check_record_identity(&op.dir, &have, want)?;
    }
    Ok(())
}

fn persist_legacy_conservation<B: VolumeBackend>(
    shared: &Shared<B>,
    ops: &[LegacyConserveOp],
) -> (Vec<bool>, Result<()>) {
    if let Err(e) = prevalidate_legacy_conservation(ops) {
        return (Vec::new(), Err(e));
    }
    let root = shared.paths.root();
    let durable = &shared.durable;
    let mut wrote = Vec::with_capacity(ops.len());
    for op in ops {
        let res = match &op.kind {
            LegacyConserveKind::Pod { want, .. } => {
                VolData::check_and_promote_uid(&op.dir, want, false, true, root, durable)
            }
            LegacyConserveKind::Global {
                want,
                promote: true,
                ..
            } => VolData::check_and_promote_uid(&op.dir, want, false, true, root, durable),
            LegacyConserveKind::Global {
                want,
                promote: false,
                ..
            } => VolData::record_pending_pv_uid(&op.dir, want, root, durable),
        };
        match res {
            Ok(ok) => wrote.push(ok),
            Err(e) => return (wrote, Err(e)),
        }
    }
    (wrote, Ok(()))
}

fn finish_legacy_conservation<B: VolumeBackend>(
    st: &mut State,
    guard: &mut ConserveGuard<'_, B>,
    pod: &PodUid,
    hold_epoch: u64,
    ops: &[LegacyConserveOp],
    wrote: &[bool],
    persist_res: Result<()>,
) -> Result<()> {
    let superseded = guard.release_under(st);
    if wrote.iter().any(|&ok| ok) {
        apply_legacy_conservation(st, pod, hold_epoch, ops, wrote);
    }
    persist_res?;
    if st.closed {
        return Err(Error::new(
            ErrorKind::Runtime,
            "volume manager is shut down",
        ));
    }
    if superseded {
        return Err(Error::new(
            ErrorKind::NotPublished,
            "pod registration superseded during legacy conservation",
        ));
    }
    Ok(())
}

fn apply_legacy_conservation(
    st: &mut State,
    pod: &PodUid,
    hold_epoch: u64,
    ops: &[LegacyConserveOp],
    wrote: &[bool],
) {
    let clean_holds = st.holds.is_empty() && st.hold_epoch == hold_epoch;
    for (op, &ok) in ops.iter().zip(wrote) {
        if !ok {
            continue;
        }
        let Some(v) = st.asw.volume_mut(&op.key) else {
            continue;
        };
        if v.foreign.is_some() || v.stage_uid_conflict {
            continue;
        }
        match &op.kind {
            LegacyConserveKind::Pod {
                dir_name,
                pv_name,
                pv_uid,
                ..
            } => {
                if let Some(m) = v.pods.get_mut(pod).filter(|m| m.dir_name == *dir_name) {
                    if m.journal_pv.as_deref() == Some(pv_name.as_str())
                        && m.journal_pv_uid.as_deref().unwrap_or("").is_empty()
                    {
                        m.journal_pv_uid = Some(pv_uid.clone());
                        reconcile_stage_uid_from_publications(v);
                    }
                }
            }
            LegacyConserveKind::Global {
                pv_name,
                pv_uid,
                promote,
                ..
            } => {
                if v.global != GlobalMountState::NotStaged
                    && v.stage_pv == *pv_name
                    && (v.stage_pv_uid.is_empty() || v.stage_pv_uid == *pv_uid)
                {
                    v.stage_pv_uid.clone_from(pv_uid);
                    if *promote && clean_holds && !v.has_publications() {
                        v.stage_pv_uid_durable = true;
                    } else if v.has_publications() {
                        reconcile_stage_uid_from_publications(v);
                    }
                }
            }
        }
    }
}

fn check_update_published(st: &State, pod: &PodVolumes) -> Result<()> {
    for v in &pod.volumes {
        if let Some(c) = v.spec.as_csi() {
            if !published_as(
                st,
                &pod.uid,
                &c.driver,
                &c.volume_handle,
                v.spec.dir_name(&v.name),
                c.ephemeral,
            ) {
                return Err(Error::new(
                    ErrorKind::NotPublished,
                    "CSI publication changed during refresh",
                ));
            }
        }
    }
    Ok(())
}

fn merge_pod_volumes(
    st: &State,
    pod: &PodVolumes,
) -> (PodVolumes, BTreeMap<UniqueVolumeName, [u8; 32]>) {
    let mut merged = pod.clone();
    let mut retained = BTreeMap::new();
    for key in st.dsw.pod_volumes(&pod.uid) {
        let Some(dm) = st.dsw.volume(key).and_then(|d| d.pods.get(&pod.uid)) else {
            continue;
        };
        if !merged.volumes.iter().any(|v| v.name == dm.spec_name) {
            // Applied payloads retain their digest after dropping the raw
            // bytes. Only explicitly supplied specs represent new content.
            if let Some(digest) = dm.payload_digest {
                retained.insert(key.clone(), digest);
            }
            merged.volumes.push(crate::types::PodVolume {
                name: dm.spec_name.clone(),
                spec: Arc::clone(&dm.spec),
            });
        }
    }
    (merged, retained)
}

impl<B: VolumeBackend> VolumeManager<B> {
    /// Creates a manager over `config.kubelet_root` (created if missing and
    /// canonicalized so paths match `/proc/self/mountinfo`).
    ///
    /// # Errors
    /// [`ErrorKind::Runtime`] outside a Tokio runtime; [`ErrorKind::Io`] if
    /// the root cannot be created / opened.
    pub fn new(
        mut config: VolumeManagerConfig,
        backend: B,
        mounts: Arc<dyn MountInfoSource>,
    ) -> Result<Self> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|e| {
            Error::new(
                ErrorKind::Runtime,
                format!("VolumeManager needs a Tokio runtime: {e}"),
            )
        })?;
        std::fs::create_dir_all(&config.kubelet_root)?;
        config.kubelet_root = std::fs::canonicalize(&config.kubelet_root)?;
        let root = File::open(&config.kubelet_root)?;
        let (changed, _) = watch::channel(0);
        let (reconcile, _) = watch::channel(0);
        Ok(Self {
            shared: Arc::new(Shared {
                paths: KubeletPaths::new(config.kubelet_root.clone()),
                config,
                root,
                backend,
                mounts,
                durable: DurableDirs::default(),
                runtime,
                scan: tokio::sync::Mutex::new(()),
                state: Mutex::new(State {
                    population: Population::AllRegistered,
                    ..State::default()
                }),
                changed,
                reconcile,
                jitter: std::collections::hash_map::RandomState::new(),
            }),
        })
    }

    /// Directory layout.
    #[must_use]
    pub fn paths(&self) -> &KubeletPaths {
        &self.shared.paths
    }

    /// The backend.
    #[must_use]
    pub fn backend(&self) -> &B {
        &self.shared.backend
    }

    /// Drains recovered volume identities discovered by runtime hold re-scans
    /// since the last drain, so callers (such as the CSI gate) can merge newly
    /// visible holders, UIDs, or unnamed-holder constraints immediately.
    #[must_use]
    pub fn take_rescanned_volumes(&self) -> Vec<crate::reconstruct::RecoveredVolume> {
        std::mem::take(&mut self.shared.lock().rescanned_volumes)
    }

    /// Rebuilds the ASW from journals + mount table after a (crash) restart
    /// and starts actors for every discovered volume. Until
    /// [`Self::mark_desired_state_populated`] is called, reconstructed
    /// volumes are only ever set up further, never torn down.
    ///
    /// # Errors
    /// Mount table read failures.
    pub async fn reconstruct(&self) -> Result<ReconstructionReport> {
        let s = Arc::clone(&self.shared);
        let (changes, rescan) = {
            let mut st = self.shared.lock();
            if st.scanning.upgrade().is_some() {
                return Err(Error::new(
                    ErrorKind::Io,
                    "reconstruction already in progress",
                ));
            }
            let mut active = st.exclusive.clone();
            active.extend(st.conserving.iter().cloned());
            let changes = Arc::new(Mutex::new(active));
            st.scanning = Arc::downgrade(&changes);
            (changes, st.scanned || !st.actors.is_empty())
        };
        let (
            Rescan {
                asw,
                mut report,
                orphans,
                ..
            },
            globals,
        ) = blocking(move || {
            let mounts = s.snapshot_mounts()?;
            Ok(reconstruct(&s.root, &s.paths, &s.durable, &mounts, rescan))
        })
        .await?;
        let mut st = self.shared.lock();
        st.scanning = std::sync::Weak::new();
        let busy = changes.lock().unwrap_or_else(PoisonError::into_inner);
        // RC16FC-05-R10-03: never revive evidence predating an overlapping
        // operation. Retry the scan and retain the stored in-use report.
        if let Some((key, _)) = asw.iter().find(|(k, _)| busy.contains(*k)) {
            report
                .errors
                .push(format!("{} changed during reconstruction", key.as_str()));
        }
        if let Some(pass) = &mut st.inventory {
            pass.clear();
        }
        st.population = Population::Pending;
        st.scanned = true;
        st.pending_orphans.extend(orphans);
        st.stale_globals.extend(globals);
        st.scan_hint = scan_hint(&report);
        let mut upgraded = false;
        for path in &report.unresolved_mounts {
            let kind = if report.unreadable_dirs.contains(path) {
                HoldKind::Unreadable
            } else {
                HoldKind::Mount
            };
            let k = st.holds.entry(path.clone()).or_insert(kind);
            if kind == HoldKind::Unreadable {
                *k = kind;
                upgraded = true;
            }
        }
        if upgraded {
            st.hold_epoch = st.hold_epoch.wrapping_add(1);
        }
        for dir in &report.unrecorded_stages {
            let names = (dir.parent().and_then(Path::file_name), dir.file_name());
            if let (Some(driver), Some(hash)) = names {
                st.unrecorded.insert(
                    (
                        driver.to_string_lossy().into_owned(),
                        hash.to_string_lossy().into_owned(),
                    ),
                    dir.clone(),
                );
            }
        }
        let keys: Vec<UniqueVolumeName> = asw.iter().map(|(k, _)| k.clone()).collect();
        for (key, vol) in asw.iter() {
            if busy.contains(key) {
                continue;
            }
            match st.asw.volume_mut(key) {
                None => *st.asw.entry(key, vol.plugin, vol.csi.clone()) = vol.clone(),
                // A repeated pass (an earlier one was incomplete, rc17 audit2
                // r10 (A)) adds what it found, never replacing anything.
                Some(v) => {
                    merge_recovered(v, vol);
                }
            }
        }
        for key in &keys {
            ensure_actor(&self.shared, &mut st, key);
        }
        ensure_hold_rescanner(&self.shared, &mut st);
        drop(st);
        self.shared.bump();
        Ok(report)
    }

    /// Declares that every pod assigned to this node has been added; allows
    /// teardown of reconstructed volumes no pod wants.
    pub fn mark_desired_state_populated(&self) {
        let mut st = self.shared.lock();
        st.population = Population::AllRegistered;
        ensure_hold_rescanner(&self.shared, &mut st);
        let now = Instant::now();
        let keys: Vec<_> = st
            .asw
            .iter()
            .filter(|(key, _)| {
                !st.actors.contains_key(*key) && !matches!(plan(&st, key, now, None), Plan::Idle)
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            ensure_actor(&self.shared, &mut st, &key);
        }
        for a in st.actors.values() {
            a.notify.notify_one();
        }
    }

    /// Journal directory-chain `fsync`er (fault injection / tracing in
    /// tests: [`DurableDirs::inject_failure`], [`DurableDirs::trace_into`]).
    #[doc(hidden)]
    #[must_use]
    pub fn durable_dirs(&self) -> &DurableDirs {
        &self.shared.durable
    }

    /// Unresolved holds from reconstruction (unattributed live pod mounts,
    /// unreadable pod directories) that currently block every
    /// `NodeUnstageVolume`. A hold disappears once nothing unattributed is
    /// mounted beneath it any more.
    #[must_use]
    pub fn unresolved_mounts(&self) -> Vec<PathBuf> {
        self.shared.lock().holds.keys().cloned().collect()
    }

    /// Mounted global stage directories found without a global journal
    /// that no desired volume has adopted yet (rc17 audit2
    /// RC16FC-05-D-journal): held (never unstaged or removed) and reserved
    /// by their driver and volume handle hash.
    #[must_use]
    pub fn unrecorded_stages(&self) -> Vec<PathBuf> {
        self.shared.lock().unrecorded.values().cloned().collect()
    }

    /// Changes whenever a reconstructed stage nobody wants or publishes
    /// needs [`Self::confirm_unowned_stages`] with a complete pod list
    /// again: its last desire went away (rc17 audit2
    /// RC16FC-05-D-reconcile). Level-triggered: the caller re-runs its
    /// reconciliation on every change, besides its periodic pass.
    #[must_use]
    pub fn reconcile_signal(&self) -> watch::Receiver<u64> {
        self.shared.reconcile.subscribe()
    }

    /// Adds or updates a pod's desired volumes.
    ///
    /// # Errors
    /// [`ErrorKind::InvalidSpec`] (state unchanged) or [`ErrorKind::Runtime`]
    /// after shutdown.
    pub fn add_pod(&self, pod: &PodVolumes) -> Result<()> {
        self.add_pod_with_holds(pod, &BTreeSet::new())
    }

    /// [`Self::add_pod`] with explicit per-target holds (`pod.spec.volumes[].name`)
    /// applied atomically under the state lock (PR52-A2-04-R4-01,
    /// PR52-A2-04-R4-02): targets listed in `held` keep their desired entry and
    /// pinned mount without being marked for remount or having retries
    /// accelerated, while targets omitted from `held` have any prior hold
    /// cleared atomically with their fresh desired spec.
    ///
    /// # Errors
    /// [`ErrorKind::InvalidSpec`] (state unchanged) or [`ErrorKind::Runtime`]
    /// after shutdown.
    pub fn add_pod_with_holds(&self, pod: &PodVolumes, held: &BTreeSet<String>) -> Result<()> {
        let mut st = self.shared.lock();
        if st.closed {
            return Err(Error::new(
                ErrorKind::Runtime,
                "volume manager is shut down",
            ));
        }
        let keys = st.dsw.validate_pod(pod)?;
        let (ops, reserved, hold_epoch) =
            plan_legacy_conservation(&self.shared, &mut st, pod, &keys)?;
        if !ops.is_empty() {
            let reg_token = register_in_flight(&mut st, &pod.uid);
            drop(st);
            let mut guard = ConserveGuard {
                shared: &self.shared,
                keys: reserved,
                reg: Some((pod.uid.clone(), reg_token)),
            };
            let (wrote, persist_res) = persist_legacy_conservation(&self.shared, &ops);
            st = self.shared.lock();
            let applied = wrote.iter().any(|&ok| ok);
            let done = finish_legacy_conservation(
                &mut st,
                &mut guard,
                &pod.uid,
                hold_epoch,
                &ops,
                &wrote,
                persist_res,
            );
            if let Err(e) = done {
                drop(st);
                if applied {
                    self.shared.bump();
                }
                return Err(e);
            }
        }
        let mut touched = st.dsw.add_pod(pod)?;
        supersede_in_flight_pod(&mut st, &pod.uid);
        let desired_names: BTreeSet<&str> = pod.volumes.iter().map(|v| v.name.as_str()).collect();
        st.target_epoch
            .retain(|(p, name), _| p != &pod.uid || desired_names.contains(name.as_str()));
        for v in &pod.volumes {
            st.bump_target_epoch(&pod.uid, &v.name);
        }
        for name in held {
            st.bump_target_epoch(&pod.uid, name);
        }
        if held.is_empty() {
            st.held_targets.remove(&pod.uid);
        } else {
            st.held_targets.insert(pod.uid.clone(), held.clone());
        }
        if st.partial.remove(&pod.uid) {
            touched.extend(
                st.asw
                    .iter()
                    .filter(|(_, v)| v.holds_pod(&pod.uid))
                    .map(|(k, _)| k.clone()),
            );
        }
        st.released.remove(&pod.uid);
        desires_changed(&self.shared, &mut st, &touched);
        mark_remount_required(&mut st, &pod.uid, &touched);
        remember_desired_pod_uids(&mut st, &pod.uid, &touched);
        // A kubelet sync makes the pod's non-held publish targets eligible at
        // once (still a retry: the shared retry budget paces it). A retry
        // that already holds a budget reservation keeps its reserved time:
        // spending it early would let a resync jump the queue and overrun
        // the shared rate (rc17 audit2 RC16FC-05-rate-fairness).
        wake_pod_targets(&mut st, &pod.uid, &touched);
        for key in &touched {
            ensure_actor(&self.shared, &mut st, key);
        }
        drop(st);
        self.shared.bump();
        Ok(())
    }

    /// Adds or updates only the volumes of `pod` (its pod-level settings
    /// apply), keeping every other desired volume of the pod as it is: a
    /// refresh of some publications while another volume of the pod waits
    /// (rc17 audit2 RC16FC-06-D). Only the given volumes are marked for a
    /// `requiresRepublish` republish.
    ///
    /// # Errors
    /// As [`Self::add_pod`] (state unchanged).
    pub fn update_pod_volumes(&self, pod: &PodVolumes) -> Result<()> {
        self.update_pod_volumes_with_holds(pod, &BTreeSet::new())
    }

    /// [`Self::update_pod_volumes`] with explicit per-target holds
    /// (`pod.spec.volumes[].name`) updated atomically under the state lock
    /// (PR52-A2-04-R4-01, PR52-A2-04-R4-02): clears holds only for targets
    /// present in `pod.volumes` and not in `held`, inserts every target in
    /// `held`, and preserves existing holds on any other desired target of
    /// `pod` omitted from `pod.volumes`.
    ///
    /// # Errors
    /// As [`Self::add_pod`] (state unchanged).
    pub fn update_pod_volumes_with_holds(
        &self,
        pod: &PodVolumes,
        held: &BTreeSet<String>,
    ) -> Result<()> {
        let mut st = self.shared.lock();
        if st.closed {
            return Err(Error::new(
                ErrorKind::Runtime,
                "volume manager is shut down",
            ));
        }
        // A teardown between host filtering and registration cannot
        // turn this fallback into a new first publication.
        check_update_published(&st, pod)?;
        let (mut merged, mut retained) = merge_pod_volumes(&st, pod);
        let keys = st.dsw.validate_pod(&merged)?;
        let (ops, reserved, hold_epoch) =
            plan_legacy_conservation(&self.shared, &mut st, &merged, &keys)?;
        if !ops.is_empty() {
            let reg_token = register_in_flight(&mut st, &pod.uid);
            drop(st);
            let mut guard = ConserveGuard {
                shared: &self.shared,
                keys: reserved,
                reg: Some((pod.uid.clone(), reg_token)),
            };
            let (wrote, persist_res) = persist_legacy_conservation(&self.shared, &ops);
            st = self.shared.lock();
            let applied = wrote.iter().any(|&ok| ok);
            let done = finish_legacy_conservation(
                &mut st,
                &mut guard,
                &pod.uid,
                hold_epoch,
                &ops,
                &wrote,
                persist_res,
            )
            .and_then(|()| check_update_published(&st, pod));
            if let Err(e) = done {
                drop(st);
                if applied {
                    self.shared.bump();
                }
                return Err(e);
            }
            (merged, retained) = merge_pod_volumes(&st, pod);
        }
        let given: Vec<UniqueVolumeName> = pod
            .volumes
            .iter()
            .map(|v| v.spec.unique_name(&pod.uid, &v.name))
            .collect();
        let first = !st.dsw.has_pod(&pod.uid);
        let touched = st.dsw.add_merged_pod(&merged, &retained)?;
        supersede_in_flight_pod(&mut st, &pod.uid);
        for v in &pod.volumes {
            st.bump_target_epoch(&pod.uid, &v.name);
        }
        for name in held {
            st.bump_target_epoch(&pod.uid, name);
        }
        {
            let entry = st.held_targets.entry(pod.uid.clone()).or_default();
            for v in &pod.volumes {
                if !held.contains(&v.name) {
                    entry.remove(&v.name);
                }
            }
            entry.extend(held.iter().cloned());
            if entry.is_empty() {
                st.held_targets.remove(&pod.uid);
            }
        }
        if first {
            st.partial.insert(pod.uid.clone());
        }
        st.released.remove(&pod.uid);
        desires_changed(&self.shared, &mut st, &touched);
        clear_held_remounts(&mut st, &pod.uid);
        mark_remount_required(&mut st, &pod.uid, &given);
        remember_desired_pod_uids(&mut st, &pod.uid, &touched);
        wake_pod_targets(&mut st, &pod.uid, &given);
        for key in &touched {
            ensure_actor(&self.shared, &mut st, key);
        }
        drop(st);
        self.shared.bump();
        Ok(())
    }

    /// Records explicit per-target holds (`pod.spec.volumes[].name`) for `pod`
    /// without removing desired volumes, pins, or uncertain publications
    /// (PR52-A2-04-R4-01, PR52-A2-04-R4-02).
    ///
    /// Holds applied here suppress both first setup and republish (including
    /// in-flight async preflights) until fresh inputs resume the target via
    /// [`Self::add_pod_with_holds`] or [`Self::update_pod_volumes_with_holds`],
    /// or the pod is removed.
    pub fn hold_pod_targets(&self, pod: &PodUid, held: &BTreeSet<String>) {
        if held.is_empty() {
            return;
        }
        let mut st = self.shared.lock();
        if st.closed {
            return;
        }
        for name in held {
            st.bump_target_epoch(pod, name);
        }
        st.held_targets
            .entry(pod.clone())
            .or_default()
            .extend(held.iter().cloned());
        clear_held_remounts(&mut st, pod);
        drop(st);
        self.shared.bump();
    }

    /// Whether `pod` has an existing publication of CSI volume `driver` /
    /// `volume_handle` at directory `dir_name`: driver-confirmed
    /// (`Published`), or found live at startup (recovered, awaiting its
    /// republish).
    #[must_use]
    pub fn has_csi_publication(
        &self,
        pod: &PodUid,
        driver: &str,
        volume_handle: &str,
        dir_name: &str,
        ephemeral: bool,
    ) -> bool {
        published_as(
            &self.shared.lock(),
            pod,
            driver,
            volume_handle,
            dir_name,
            ephemeral,
        )
    }

    /// The server path's synced desired state (rc17 audit2 RC16FC-05-D, r8
    /// S1; r9 R9-2, RC16FC-05-D-sync): the caller completed one
    /// desired-state population pass over a complete list of this node's
    /// pods, taken now, and `wanted` holds every `(volume handle, PV name)`
    /// those pods name (upstream `HasAddedPods` once the sources are ready,
    /// `reconstruct.go` / `desired_state_of_world_populator.go`), including
    /// a pod between its stage and its first publication and a new UID of
    /// the same pod name, whether or not its worker registered it yet.
    /// Every reconstructed stage that has no publication left (no pod
    /// journal attributes it), no desired pod and is not wanted (its handle
    /// through its verified PV, or through any PV while that is unknown)
    /// is confirmed unowned: its own unstage may release it
    /// ([`unstage_step`]), behind a matching global record, and only after
    /// a last check under the manager lock that no newer desire arrived
    /// ([`unstage`]). Its reservation stays until that unstage and its
    /// cleanup succeed. A pod that wants it later stages it again; one
    /// that uses it has a publication, which holds it. A stage this pass
    /// owns (wanted, desired or published) loses any earlier pass's
    /// confirmation (rc17 audit2 r10, RC16FC-05-R9-03). Returns each newly
    /// confirmed `(driver, volume handle)`.
    pub fn confirm_unowned_stages(
        &self,
        wanted: &BTreeSet<(String, String)>,
    ) -> Vec<(String, String)> {
        let mut st = self.shared.lock();
        let mut confirmed = Vec::new();
        let mut keys = Vec::new();
        {
            let State {
                asw,
                dsw,
                inventory,
                ..
            } = &mut *st;
            for (key, v) in asw.iter_mut() {
                let Some(csi) = v.csi.as_ref().filter(|c| !c.ephemeral) else {
                    continue;
                };
                let owned =
                    v.has_publications() || dsw.volume(key).is_some() || wants_stage(wanted, v);
                // rc17 audit2 r10 (B), RC16FC-05-R9-03: every complete pass
                // decides both ways; a stage this pass wants loses an earlier
                // pass's permission (and [`unstage`] re-checks it after its
                // durable intent).
                if owned || inventory.as_ref().is_some_and(|pass| !pass.contains(key)) {
                    v.unowned_confirmed = false;
                } else if v.reconstructed
                    && v.global != GlobalMountState::NotStaged
                    && !v.unowned_confirmed
                {
                    confirmed.push((csi.driver.clone(), csi.volume_handle.clone()));
                    v.unowned_confirmed = true;
                    keys.push(key.clone());
                }
            }
        }
        for key in &keys {
            ensure_actor(&self.shared, &mut st, key);
        }
        drop(st);
        if !keys.is_empty() {
            self.shared.bump();
        }
        confirmed
    }

    /// Completes the server path's desired-state population (rc17 audit2
    /// PR52-A2-07-R2-01; upstream `HasAddedPods` once the pod sources are
    /// ready): called after [`Self::confirm_unowned_stages`] with the same
    /// complete pass's `wanted`. Recovered stages still need the latest
    /// pass's confirmation before each unstage attempt. Population
    /// completes only once that is safe:
    ///
    /// * the reconstruction synced ([`Self::reconstruction_synced`]: a
    ///   complete scan, no unreadable journal or directory);
    /// * every reconstructed publication belongs to a pod the kubelet added
    ///   again or removed explicitly ([`Self::remove_pod`]): a pod neither
    ///   added nor removed yet (one the kubelet's orphan sweep has not
    ///   reached) keeps population pending, so such a publication is only
    ///   ever released by its own pod's removal;
    /// * no reconstructed stage without a publication or a desired pod is
    ///   wanted by the pass (a pod not added yet, or an unresolved claim
    ///   that might own it).
    ///
    /// Returns whether this call completed it. Undone only by a new
    /// reconstruction pass, which never runs once it synced.
    ///
    /// # Errors
    /// Why population cannot complete yet (nothing changed; the caller
    /// retries with its next pass).
    pub fn complete_population(
        &self,
        wanted: &BTreeSet<(String, String)>,
    ) -> std::result::Result<bool, String> {
        let mut st = self.shared.lock();
        if st.population != Population::Pending {
            return Ok(false);
        }
        if !st.scanned {
            return Err("CSI volume reconstruction has not completed yet".to_owned());
        }
        if let Some(hint) = &st.scan_hint {
            return Err(hint.clone());
        }
        // Commit only after the entire pass validated, under the same
        // lock. Later passes can revoke each stage independently.
        for key in population_ready(&st, wanted)? {
            if let Some(v) = st.asw.volume_mut(&key) {
                v.unowned_confirmed = true;
            }
        }
        st.population = Population::Inventory;
        ensure_hold_rescanner(&self.shared, &mut st);
        let keys: Vec<UniqueVolumeName> = st.asw.iter().map(|(k, _)| k.clone()).collect();
        for key in &keys {
            ensure_actor(&self.shared, &mut st, key);
        }
        for a in st.actors.values() {
            a.notify.notify_one();
        }
        drop(st);
        self.shared.bump();
        Ok(true)
    }

    /// The `(volume handle, PV)` of every reconstructed stage that has no
    /// publication and no desired pod (the PV empty while unknown): the
    /// stages a synced pass may confirm unowned
    /// ([`Self::confirm_unowned_stages`]), which the caller keeps wanted
    /// while a claim that might own them is unresolved (rc17 audit2 r10
    /// (B), RC16FC-05-R9-05).
    #[must_use]
    pub fn unowned_stage_candidates(&self) -> Vec<(String, String)> {
        let mut st = self.shared.lock();
        let mut pass = BTreeSet::new();
        let candidates = st
            .asw
            .iter()
            .filter(|(key, v)| {
                v.reconstructed
                    && v.global != GlobalMountState::NotStaged
                    && !v.has_publications()
                    && st.dsw.volume(key).is_none()
            })
            .filter_map(|(key, v)| {
                let csi = v.csi.as_ref().filter(|c| !c.ephemeral)?;
                pass.insert(key.clone());
                Some((csi.volume_handle.clone(), v.stage_pv.clone()))
            })
            .collect();
        st.inventory = Some(pass);
        candidates
    }

    /// Every non-ephemeral CSI volume with anything left on this node, by
    /// `(driver, volume handle)`, with the pods holding it: a publication
    /// in any state (duplicates included) or a desired pod (the derived
    /// owners, rc17 audit2 r8 S1). A pod leaves this set only once its own
    /// teardown succeeded, and a volume only once its unstage and cleanup
    /// did: reservations of recovered identities follow it (rc17 audit2
    /// RC16FC-05-D, -02-C).
    #[must_use]
    pub fn csi_holders(&self) -> BTreeMap<(String, String), BTreeSet<PodUid>> {
        let st = self.shared.lock();
        let mut out: BTreeMap<(String, String), BTreeSet<PodUid>> = BTreeMap::new();
        for (_, v) in st.asw.iter() {
            let Some(csi) = v.csi.as_ref().filter(|c| !c.ephemeral) else {
                continue;
            };
            if v.is_empty() {
                continue;
            }
            let holders = out
                .entry((csi.driver.clone(), csi.volume_handle.clone()))
                .or_default();
            holders.extend(v.publications().map(|(p, _)| p.clone()));
            let key = UniqueVolumeName::csi(&csi.driver, &csi.volume_handle);
            if let Some(d) = st.dsw.volume(&key) {
                holders.extend(d.pods.keys().cloned());
            }
        }
        out
    }

    /// Removes a pod from the desired state; its volumes are torn down
    /// asynchronously (see [`Self::is_pod_unmounted`]).
    pub fn remove_pod(&self, pod: &PodUid) {
        let mut st = self.shared.lock();
        supersede_in_flight_pod(&mut st, pod);
        let keys = st.dsw.remove_pod(pod);
        st.partial.remove(pod);
        st.held_targets.remove(pod);
        st.remove_pod_epochs(pod);
        // Also wake actors of reconstructed volumes the pod never re-added.
        let extra: Vec<UniqueVolumeName> = st
            .asw
            .iter()
            .filter(|(_, v)| v.holds_pod(pod))
            .map(|(k, _)| k.clone())
            .collect();
        desires_changed(&self.shared, &mut st, &keys);
        // rc17 audit2 r9 R9-1: the pod is released once its own publications
        // are torn down (upstream `podVolumesExist`); a stage it was the last
        // user of never holds it, and stays reported by itself
        // ([`Self::csi_holders`], [`Self::csi_volumes_in_use`]) until its
        // unstage and cleanup succeed.
        let State { released, asw, .. } = &mut *st;
        released.retain(|p| asw.pod_has_volumes(p));
        if !extra.is_empty() {
            released.insert(pod.clone());
        }
        for key in keys.iter().chain(&extra) {
            ensure_actor(&self.shared, &mut st, key);
        }
        drop(st);
        self.shared.bump();
    }

    /// `true` once every volume of `pod` is fully torn down: no publication
    /// in any state (including uncertain) and no volume directory left
    /// under `pods/<uid>/volumes` (an unreadable tree counts as "left"). The
    /// kubelet must not delete the pod (or its directory) before this is
    /// `true`. A stage is not the pod's (rc17 audit2 r9 R9-1, upstream
    /// `podVolumesExist` / `UnmountDevice`): it is unstaged independently
    /// afterwards and stays reported in [`Self::csi_holders`] and
    /// [`Self::csi_volumes_in_use`] until its unstage and cleanup succeed.
    #[must_use]
    pub fn is_pod_unmounted(&self, pod: &PodUid) -> bool {
        if self.shared.lock().asw.pod_has_volumes(pod) {
            return false;
        }
        !fsops::pod_volume_dirs_remaining(&self.shared.paths, pod)
    }

    /// Whether the actual state still holds anything of `pod` (a
    /// publication in any state), e.g. one reconstructed
    /// after a restart that the kubelet never added again.
    #[must_use]
    pub fn pod_has_actual_volumes(&self, pod: &PodUid) -> bool {
        self.shared.lock().asw.pod_has_volumes(pod)
    }

    /// Hands a released pod's orphan publication to the manager (rc17
    /// audit2 r10 (C), RC16FC-05-R9-06): a target an in-tree driver still
    /// records under `pods/<pod>/volumes/kubernetes.io~csi/<dir_name>` whose
    /// pod journal is gone. It becomes an uncertain reconstructed
    /// publication of `driver^volume_handle`, torn down by the volume's own
    /// actor (journaled `NodeUnpublishVolume`), and its stage stays the
    /// manager's: unstaged only behind the synced desired state, the global
    /// intent and every hold, never by the caller. An in-memory publication
    /// of the same pod at the same directory is kept as it is. Returns
    /// whether the pod now holds the publication.
    pub fn adopt_orphan_publication(
        &self,
        pod: &PodUid,
        driver: &str,
        volume_handle: &str,
        dir_name: &str,
    ) -> bool {
        let key = UniqueVolumeName::csi(driver, volume_handle);
        let mut st = self.shared.lock();
        let identity = CsiIdentity {
            driver: driver.to_owned(),
            volume_handle: volume_handle.to_owned(),
            ephemeral: false,
        };
        invalidate_inventory(&mut st, &key);
        let v = st.asw.entry(&key, VolumePlugin::Csi, Some(identity));
        if v.foreign.is_some() {
            return false;
        }
        v.adopt(
            pod.clone(),
            ActualPodMount {
                journal_pv: None,
                journal_pv_uid: None,
                dir_name: dir_name.to_owned(),
                spec_name: dir_name.to_owned(),
                state: PodMountState::Publishing,
                applied: None,
                applied_payload_digest: None,
                reconstructed: true,
                recovered: false,
                remount: false,
                root: None,
                lost: false,
                refreshing: false,
                completed_once: true,
                undispatched: false,
            },
        );
        let held = v
            .publications()
            .any(|(p, m)| p == pod && m.dir_name == dir_name);
        st.released.insert(pod.clone());
        ensure_actor(&self.shared, &mut st, &key);
        drop(st);
        self.shared.bump();
        held
    }

    /// Waits until [`Self::is_pod_unmounted`] (`false` on timeout or shutdown).
    pub async fn wait_for_pod_volumes_torn_down(&self, pod: &PodUid, timeout: Duration) -> bool {
        let mut rx = self.shared.changed.subscribe();
        let wait = async {
            loop {
                if self.is_pod_unmounted(pod) {
                    return true;
                }
                if self.shared.lock().closed {
                    return false;
                }
                if rx.changed().await.is_err() {
                    return false;
                }
            }
        };
        tokio::time::timeout(timeout, wait).await.unwrap_or(false)
    }

    fn pod_mounted(&self, pod: &PodUid) -> Result<bool> {
        let mounted = {
            let st = self.shared.lock();
            st.dsw.has_pod(pod).then(|| {
                // Published *at the desired directory*: a reconstructed
                // publication at another directory (e.g. alias-named) does
                // not make the desired target ready.
                st.dsw.pod_volumes(pod).iter().all(|key| {
                    let want = st.dsw.volume(key).and_then(|d| d.pods.get(pod));
                    let have = st.asw.volume(key);
                    match (want, have) {
                        // A `requiresRepublish` refresh in flight is waited
                        // for: its root may change under the handoff.
                        (Some(w), Some(v)) => v.publications().any(|(p, m)| {
                            p == pod
                                && m.state == PodMountState::Published
                                && !m.refreshing
                                && m.dir_name == w.dir_name
                                && (st.is_target_held(pod, &w.spec_name)
                                    || !w.spec.as_csi().is_some_and(|c| c.requires_republish)
                                    || m.applied.as_deref() == Some(w.spec.as_ref()))
                        }),
                        _ => false,
                    }
                })
            })
        };
        mounted.ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidSpec,
                format!("pod {pod} is not in the desired state of world"),
            )
        })
    }

    /// Waits until every desired volume of `pod` is `Published`.
    ///
    /// # Errors
    /// [`ErrorKind::Timeout`] carrying the last per-volume errors, or
    /// [`ErrorKind::InvalidSpec`] if the pod is not desired.
    pub async fn wait_for_pod_volumes_mounted(
        &self,
        pod: &PodUid,
        timeout: Duration,
    ) -> Result<()> {
        let mut rx = self.shared.changed.subscribe();
        let wait = async {
            loop {
                if self.pod_mounted(pod)? {
                    return Ok(());
                }
                if self.shared.lock().closed {
                    return Err(Error::new(ErrorKind::Runtime, "volume manager shut down"));
                }
                if rx.changed().await.is_err() {
                    return Err(Error::new(ErrorKind::Runtime, "volume manager dropped"));
                }
            }
        };
        match tokio::time::timeout(timeout, wait).await {
            Ok(r) => r,
            Err(_elapsed) => {
                let raw: Vec<(UniqueVolumeName, String)> = {
                    let st = self.shared.lock();
                    st.dsw
                        .pod_volumes(pod)
                        .iter()
                        .filter_map(|k| {
                            st.asw
                                .volume(k)
                                .and_then(|v| v.last_error.clone().map(|e| (k.clone(), e)))
                        })
                        .collect()
                };
                let errors: Vec<String> = raw.iter().map(|(k, e)| format!("{k}: {e}")).collect();
                Err(Error::new(
                    ErrorKind::Timeout,
                    format!(
                        "timed out waiting for volumes of pod {pod} to mount: [{}]",
                        errors.join("; ")
                    ),
                ))
            }
        }
    }

    /// Online / on-mount CSI node expansion of `pod`'s published volume
    /// `spec_name` to `required_bytes` (upstream kubelet
    /// `csiPlugin.nodeExpandWithClient`):
    ///
    /// * only PV-backed (never inline ephemeral) CSI volumes are expanded,
    ///   and only through their *live* publication for `pod`, re-checked
    ///   under the state lock: `Published` at the desired directory (a
    ///   reconstructed alias elsewhere is refused), the actual volume's
    ///   driver / handle equal to the applied and the desired spec, and a
    ///   `Staged` global mount for a staging driver
    ///   ([`ErrorKind::NotPublished`] otherwise, retried by the caller);
    /// * the volume is leased for the whole call: the lease is only taken
    ///   while no stage, unstage, publish or unpublish of the volume is
    ///   running, its actor starts none until the lease ends (also when
    ///   this future is dropped), and a concurrent expansion of the same
    ///   volume (another pod sharing it) waits for this one;
    /// * a request for no more than this node's largest successful
    ///   expansion of the volume (kept until it is unstaged / gone) is
    ///   answered [`NodeExpansion::Expanded`] without an RPC, so a delayed
    ///   smaller request never shrinks it;
    /// * a driver without the node `EXPAND_VOLUME` capability gets no RPC
    ///   ([`NodeExpansion::NotSupported`]);
    /// * `NodeExpandVolumeRequest`: `volume_id` = volume handle,
    ///   `volume_path` = this pod's publish target
    ///   (`pods/<uid>/volumes/kubernetes.io~csi/<pv>/mount`, upstream
    ///   `DeviceMountPath`), `staging_target_path` = the global staging
    ///   path only when the volume is staged (`STAGE_UNSTAGE_VOLUME`; empty
    ///   otherwise, as upstream `csiDriverClient.NodeExpandVolume`),
    ///   `capacity_range.required_bytes` = `required_bytes` (no limit), the
    ///   `volume_capability` the volume was published with (access mode,
    ///   `fsType` / raw block, mount flags) minus `volume_mount_group`, and
    ///   `secrets` = the resolved `nodeExpandSecretRef` (the caller fails
    ///   closed when a configured reference cannot be resolved).
    ///
    /// # Errors
    /// [`ErrorKind::InvalidSpec`] (`required_bytes <= 0`, unknown pod or
    /// volume), [`ErrorKind::Unsupported`] (not a PV-backed CSI volume),
    /// [`ErrorKind::NotPublished`], [`ErrorKind::Runtime`] (shut down), or
    /// [`ErrorKind::Csi`] carrying the driver's gRPC status
    /// ([`Error::grpc_status`]).
    pub async fn expand_pod_volume(
        &self,
        pod: &PodUid,
        spec_name: &str,
        required_bytes: i64,
        secrets: BTreeMap<String, String>,
    ) -> Result<NodeExpansion> {
        if required_bytes <= 0 {
            return Err(Error::new(
                ErrorKind::InvalidSpec,
                format!(
                    "NodeExpandVolume of {pod}/{spec_name}: required bytes {required_bytes} \
                     must be > 0"
                ),
            ));
        }
        let (target, lease) = self.lease_expansion(pod, spec_name).await?;
        if let Some(done) = lease.expanded().filter(|&done| done >= required_bytes) {
            // Already expanded at least this far on this node (e.g. by a
            // larger request of another pod sharing the volume): a stale,
            // smaller `NodeExpandVolume` must never reach the driver.
            return Ok(NodeExpansion::Expanded {
                capacity_bytes: u64::try_from(done).ok(),
            });
        }
        let spec = &target.spec;
        let caps = self
            .shared
            .backend
            .node_capabilities(&spec.driver)
            .await
            .map_err(|s| Error::csi("NodeGetCapabilities", s))?;
        if !caps.contains(NodeCapabilities::EXPAND_VOLUME) {
            return Ok(NodeExpansion::NotSupported);
        }
        let paths = &self.shared.paths;
        let req = NodeExpandVolumeRequest {
            volume_id: spec.volume_handle.clone(),
            volume_path: paths
                .csi_publish_target(pod, &target.dir_name)
                .to_string_lossy()
                .into_owned(),
            capacity_range: Some(CapacityRange {
                required_bytes,
                limit_bytes: 0,
            }),
            staging_target_path: if target.staged {
                paths
                    .csi_staging_path(&spec.driver, &spec.volume_handle)
                    .to_string_lossy()
                    .into_owned()
            } else {
                String::new()
            },
            volume_capability: Some(spec.capability(None)),
            secrets,
        };
        let reported = self
            .shared
            .backend
            .node_expand_volume(&spec.driver, req)
            .await
            .map_err(|s| Error::csi("NodeExpandVolume", s))?;
        lease.record_expanded(required_bytes.max(reported));
        drop(lease);
        Ok(NodeExpansion::Expanded {
            capacity_bytes: u64::try_from(reported).ok().filter(|&b| b > 0),
        })
    }

    /// Whether the driver of `pod`'s live publication of `spec_name` (see
    /// [`Self::expand_pod_volume`]) advertises the node `EXPAND_VOLUME`
    /// capability: lets the caller skip resolving `nodeExpandSecretRef`
    /// for a driver that never expands on the node.
    ///
    /// # Errors
    /// As [`Self::expand_pod_volume`] (no expansion lease is taken).
    pub async fn node_expand_supported(&self, pod: &PodUid, spec_name: &str) -> Result<bool> {
        let driver = {
            let st = self.shared.lock();
            publication_target(&st, pod, spec_name)?.1.spec.driver
        };
        let caps = self
            .shared
            .backend
            .node_capabilities(&driver)
            .await
            .map_err(|s| Error::csi("NodeGetCapabilities", s))?;
        Ok(caps.contains(NodeCapabilities::EXPAND_VOLUME))
    }

    /// Waits for (and takes) the expansion lease of `pod`'s volume
    /// `spec_name`, then returns its live publication
    /// ([`Self::expand_pod_volume`] preconditions, checked again after
    /// every wait).
    async fn lease_expansion(
        &self,
        pod: &PodUid,
        spec_name: &str,
    ) -> Result<(ExpandTarget, ExpansionLease<B>)> {
        let mut rx = self.shared.changed.subscribe();
        loop {
            if let Some(leased) = self.try_lease_expansion(pod, spec_name)? {
                return Ok(leased);
            }
            if rx.changed().await.is_err() {
                return Err(Error::new(
                    ErrorKind::Runtime,
                    "NodeExpandVolume: volume manager shut down",
                ));
            }
        }
    }

    /// One [`Self::lease_expansion`] attempt (`Ok(None)`: another
    /// expansion, or a stage / unstage / publish / unpublish, of the volume
    /// is in flight).
    fn try_lease_expansion(
        &self,
        pod: &PodUid,
        spec_name: &str,
    ) -> Result<Option<(ExpandTarget, ExpansionLease<B>)>> {
        let mut st = self.shared.lock();
        if st.closed {
            return Err(Error::new(
                ErrorKind::Runtime,
                "NodeExpandVolume: volume manager shut down",
            ));
        }
        let (key, target) = publication_target(&st, pod, spec_name)?;
        if st.exclusive.contains(&key) || !st.expanding.insert(key.clone()) {
            return Ok(None);
        }
        drop(st);
        let lease = ExpansionLease {
            shared: Arc::clone(&self.shared),
            key,
        };
        Ok(Some((target, lease)))
    }

    /// Lifecycle state of `pod`'s volume `spec_name`.
    #[must_use]
    pub fn mount_state(&self, pod: &PodUid, spec_name: &str) -> MountState {
        let st = self.shared.lock();
        let desired_key = st.dsw.pod_volumes(pod).iter().find(|k| {
            st.dsw
                .volume(k)
                .and_then(|d| d.pods.get(pod))
                .is_some_and(|m| m.spec_name == spec_name)
        });
        if let Some(key) = desired_key {
            return st.asw.mount_state(key, pod, true);
        }
        let actual_key = st.asw.iter().find_map(|(k, v)| {
            v.pods
                .get(pod)
                .is_some_and(|m| m.spec_name == spec_name)
                .then_some(k)
        });
        actual_key.map_or(MountState::TornDown, |k| st.asw.mount_state(k, pod, false))
    }

    /// Host path to bind into the pod's containers for `spec_name` (CSI
    /// publish target, built-in volume dir, or the `hostPath` itself).
    #[must_use]
    pub fn pod_volume_path(&self, pod: &PodUid, spec_name: &str) -> Option<PathBuf> {
        let st = self.shared.lock();
        let dm = st.dsw.pod_volumes(pod).iter().find_map(|k| {
            st.dsw
                .volume(k)
                .and_then(|d| d.pods.get(pod))
                .filter(|m| m.spec_name == spec_name)
        })?;
        Some(match &*dm.spec {
            VolumeSpec::HostPath { path, .. } => PathBuf::from(path),
            other => self.shared.mount_path(pod, other.plugin(), &dm.dir_name),
        })
    }

    /// Host paths for every desired volume of `pod` in a single lock acquisition
    /// and traversal (keyed by pod volume `spec_name`).
    #[must_use]
    pub fn pod_volume_paths(&self, pod: &PodUid) -> BTreeMap<String, PathBuf> {
        let st = self.shared.lock();
        let mut out = BTreeMap::new();
        for k in st.dsw.pod_volumes(pod) {
            let Some(dm) = st.dsw.volume(k).and_then(|d| d.pods.get(pod)) else {
                continue;
            };
            let path = match &*dm.spec {
                VolumeSpec::HostPath { path, .. } => PathBuf::from(path),
                other => self.shared.mount_path(pod, other.plugin(), &dm.dir_name),
            };
            out.insert(dm.spec_name.clone(), path);
        }
        out
    }

    /// Whether the persistent CSI volume `(driver, volume_handle)` has a
    /// live publication for a pod other than `pod` (upstream volume
    /// manager `actualStateOfWorld.IsVolumeMountedElsewhere`). Used to
    /// enforce `ReadWriteOncePod` on the same node before publishing.
    #[must_use]
    pub fn csi_volume_published_elsewhere(
        &self,
        driver: &str,
        volume_handle: &str,
        pod: &PodUid,
    ) -> bool {
        let st = self.shared.lock();
        st.asw.iter().any(|(_, vol)| {
            vol.plugin == VolumePlugin::Csi
                && vol.csi.as_ref().is_some_and(|c| {
                    !c.ephemeral && c.driver == driver && c.volume_handle == volume_handle
                })
                && vol.publications().any(|(owner, _)| owner != pod)
        })
    }

    /// The verified publication root of `pod`'s volume `spec_name`: its
    /// path and an `O_PATH` descriptor of that root, checked against the
    /// publication and generation its last setup recorded (rc17 audit2
    /// RC16FC-05-J, r7 R2): the publication is `Published` (its last setup,
    /// ownership and journal steps completed, no refresh in flight), its
    /// target is still a mount point and the descriptor opened from it has
    /// the recorded device, inode and mount ID (and, for a driver's
    /// symlink, the recorded destination). The caller hands over this
    /// descriptor and never reopens the path. A target confirmed lost is
    /// invalidated and set up again first; an unreadable one is withheld.
    /// Either way the caller keeps any root it already pinned.
    ///
    /// Non-CSI volumes answer their directory, opened `O_PATH`.
    ///
    /// # Errors
    /// [`ErrorKind::NotPublished`] for an unverified publication,
    /// [`ErrorKind::InvalidSpec`] for an unknown volume, or an open failure
    /// of a non-CSI volume.
    pub fn pin_published(&self, pod: &PodUid, spec_name: &str) -> Result<(PathBuf, OwnedFd)> {
        let (path, key, dir, root, want) = {
            let st = self.shared.lock();
            let found = st.dsw.pod_volumes(pod).iter().find_map(|k| {
                st.dsw
                    .volume(k)
                    .and_then(|d| d.pods.get(pod))
                    .filter(|m| m.spec_name == spec_name)
                    .map(|m| (k, m))
            });
            let Some((key, dm)) = found else {
                return Err(Error::new(
                    ErrorKind::InvalidSpec,
                    format!("pod {pod} has no desired volume {spec_name:?}"),
                ));
            };
            let plain = match &*dm.spec {
                VolumeSpec::HostPath { path, .. } => Some(PathBuf::from(path)),
                VolumeSpec::Csi(_) => None,
                other => Some(self.shared.mount_path(pod, other.plugin(), &dm.dir_name)),
            };
            if let Some(path) = plain {
                drop(st);
                let fd = observe::open_path(&path)
                    .map_err(|e| Error::new(ErrorKind::Io, format!("{}: {e}", path.display())))?;
                return Ok((path, fd));
            }
            let target = self.shared.paths.csi_publish_target(pod, &dm.dir_name);
            let m = st.asw.volume(key).and_then(|v| {
                v.publications()
                    .find(|(p, m)| *p == pod && m.dir_name == dm.dir_name)
                    .map(|(_, m)| m)
            });
            let verified =
                m.filter(|m| m.state == PodMountState::Published && !m.lost && !m.refreshing);
            let Some(m) = verified else {
                return Err(unverified_root(
                    spec_name,
                    pod,
                    &target,
                    "is not published (verified) yet",
                ));
            };
            let spec = dm
                .spec
                .as_csi()
                .ok_or_else(|| unverified_root(spec_name, pod, &target, "missing CSI identity"))?;
            let want = pending_journal(
                &self.shared.config.node_name,
                pod,
                spec,
                dm,
                String::new(),
                false,
                true,
            );
            (
                target,
                key.clone(),
                dm.dir_name.clone(),
                m.root.clone(),
                want,
            )
        };
        let mounted = self
            .shared
            .mounts
            .snapshot()
            .map(|t| t.is_mount_point(&path));
        match observe::pin(&path, root.as_ref(), mounted) {
            Ok(fd) => {
                let parent = path.parent().ok_or_else(|| {
                    unverified_root(spec_name, pod, &path, "missing publication directory")
                })?;
                check_live_record(parent, &want)?;
                Ok((path, fd))
            }
            Err(Observed::Lost(why)) => {
                let mut st = self.shared.lock();
                // Only the generation just observed is invalidated.
                if root.is_some() && mark_target_lost(&mut st, &key, pod, &dir, root.as_ref(), &why)
                {
                    ensure_actor(&self.shared, &mut st, &key);
                    drop(st);
                    self.shared.bump();
                }
                Err(unverified_root(
                    spec_name,
                    pod,
                    &path,
                    &format!("is no longer the recorded publication ({why}): set up again first"),
                ))
            }
            Err(Observed::Unknown(why)) => Err(unverified_root(
                spec_name,
                pod,
                &path,
                &format!("cannot be verified ({why}): withheld"),
            )),
            Err(Observed::Intact) => Err(unverified_root(spec_name, pod, &path, "withheld")),
        }
    }

    /// Status of one actual volume.
    #[must_use]
    pub fn volume_status(&self, key: &UniqueVolumeName) -> Option<VolumeStatus> {
        let st = self.shared.lock();
        st.asw.volume(key).map(|v| self.status_of(&st, key, v))
    }

    /// Status of every actual volume.
    #[must_use]
    pub fn volumes(&self) -> Vec<VolumeStatus> {
        let st = self.shared.lock();
        st.asw
            .iter()
            .map(|(k, v)| self.status_of(&st, k, v))
            .collect()
    }

    /// Counts volumes in DSW and ASW by full qualified plugin name
    /// (`kubernetes.io/csi:<driver>` for CSI, [`VolumePlugin::name`] for built-ins).
    #[must_use]
    pub fn volume_plugin_counts(&self) -> crate::state::VolumePluginCounts {
        fn csi_label(driver: &str) -> String {
            format!("kubernetes.io/csi:{driver}")
        }
        fn plugin_label(spec: &VolumeSpec) -> String {
            match spec.as_csi() {
                Some(csi) => csi_label(&csi.driver),
                None => spec.plugin().name().to_owned(),
            }
        }
        fn key_csi_driver(key: &UniqueVolumeName) -> Option<&str> {
            key.as_str()
                .strip_prefix("kubernetes.io/csi/")?
                .split_once('^')
                .map(|(driver, _)| driver)
        }
        let st = self.shared.lock();
        let mut out = crate::state::VolumePluginCounts::default();
        for key in st.dsw.volume_keys() {
            let Some(desired) = st.dsw.volume(key) else {
                continue;
            };
            let label = plugin_label(&desired.spec);
            *out.desired_state_of_world.entry(label).or_insert(0) += 1;
        }
        for (key, actual) in st.asw.iter() {
            let label = match &actual.csi {
                Some(identity) => csi_label(&identity.driver),
                None if actual.plugin == VolumePlugin::Csi => key_csi_driver(key)
                    .map_or_else(|| VolumePlugin::Csi.name().to_owned(), csi_label),
                None => actual.plugin.name().to_owned(),
            };
            *out.actual_state_of_world.entry(label).or_insert(0) += 1;
        }
        out
    }

    /// CSI unique volume names (`kubernetes.io/csi/<driver>^<handle>`) in
    /// use on this node, sorted and deduplicated (rc17 audit2 r10 (A),
    /// upstream `GetVolumesInUse`, `volume_manager.go`: desired attachable
    /// volumes and attached ones): every desired PV-backed volume not known
    /// to be unattachable, from the start of desire (before its stage), and
    /// every volume with anything actually on the node (staged, published,
    /// uncertain, held or mid-teardown) until its unstage and cleanup
    /// succeed. [parity] Actual volumes are reported whether attachable or
    /// not (stricter: an extra entry never permits a detach).
    #[must_use]
    pub fn csi_volumes_in_use(&self) -> Vec<String> {
        let st = self.shared.lock();
        let mut out: BTreeSet<String> = st
            .asw
            .iter()
            .filter(|(_, vol)| {
                vol.plugin == VolumePlugin::Csi
                    && !vol.is_empty()
                    && vol.csi.as_ref().is_some_and(|c| !c.ephemeral)
            })
            .map(|(key, _)| key.as_str().to_owned())
            .collect();
        for key in st.dsw.volume_keys() {
            let attachable = st.dsw.volume(key).is_some_and(|d| {
                d.pods.values().any(|dm| {
                    dm.spec
                        .as_csi()
                        .is_some_and(|c| !c.ephemeral && c.attachable != Some(false))
                }) || (d.pods.is_empty()
                    && d.spec
                        .as_csi()
                        .is_some_and(|c| !c.ephemeral && c.attachable != Some(false)))
            });
            let unattachable = st
                .asw
                .volume(key)
                .is_some_and(|v| v.attachable == Some(false));
            if attachable && !unattachable {
                out.insert(key.as_str().to_owned());
            }
        }
        out.into_iter().collect()
    }

    /// RC16FC-05-R10-04. Retain stored CSI names that identify a
    /// journal-less global mount. A failed mount read cannot prove loss.
    pub fn retain_unrecorded(&self, stored: &[String], out: &mut Vec<String>) {
        let unknown = self.shared.lock().unrecorded.clone();
        if unknown.is_empty() {
            return;
        }
        let mounts = self.shared.snapshot_mounts().ok();
        for name in stored {
            let Some((driver, handle)) = name
                .strip_prefix("kubernetes.io/csi/")
                .and_then(|s| s.split_once('^'))
            else {
                continue;
            };
            let key = (
                driver.to_owned(),
                crate::paths::sha256_hex(handle.as_bytes()),
            );
            if let Some(dir) = unknown.get(&key) {
                let path = dir.join(crate::paths::CSI_GLOBAL_MOUNT_DIR);
                if mounts.as_ref().is_none_or(|m| m.is_mount_point(&path)) {
                    out.push(name.clone());
                }
            }
        }
    }

    /// Whether the in-use report is complete (rc17 audit2 r10 (A),
    /// RC16FC-05-R9-01): a reconstruction pass ran and found every journal
    /// and directory readable. Until then (`Err`, an operator hint naming
    /// what failed) the node status writer keeps every volume it reported
    /// before alongside [`Self::csi_volumes_in_use`] (upstream sets
    /// `volumesInUse` only once the reconciler states have synced).
    ///
    /// # Errors
    /// The hint while reconstruction has not completed cleanly.
    pub fn reconstruction_synced(&self) -> std::result::Result<(), String> {
        let st = self.shared.lock();
        if !st.scanned {
            return Err("CSI volume reconstruction has not completed yet".to_owned());
        }
        st.scan_hint.clone().map_or(Ok(()), Err)
    }

    /// Records the volumes a node status update just reported in use
    /// (upstream `MarkVolumesAsReportedInUse`, called with
    /// `node.status.volumesInUse` after a successful update, or the
    /// fetched node when none was needed; rc17 audit2 r10 (A),
    /// RC16FC-05-R9-02). Replaces the earlier set: a volume no longer
    /// reported is no longer staged. A volume newly reported resumes a
    /// stage that waited for it.
    pub fn mark_volumes_reported_in_use(&self, names: &[String]) {
        let next: BTreeSet<UniqueVolumeName> = names
            .iter()
            .map(|n| UniqueVolumeName::new(n.as_str()))
            .collect();
        let mut st = self.shared.lock();
        let newly: Vec<UniqueVolumeName> = next.difference(&st.reported).cloned().collect();
        st.reported = next;
        for key in &newly {
            for ((k, _), b) in &mut st.backoff {
                if k == key && b.waiting_report && !b.granted {
                    b.until = Instant::now();
                    b.waiting_report = false;
                }
            }
            if let Some(a) = st.actors.get(key) {
                a.notify.notify_one();
            }
        }
        drop(st);
        if !newly.is_empty() {
            self.shared.bump();
        }
    }

    fn status_of(
        &self,
        st: &State,
        key: &UniqueVolumeName,
        v: &crate::state::ActualVolume,
    ) -> VolumeStatus {
        // The derived owners (rc17 audit2 r8 S1): desired pods and pods with
        // a publication.
        let mut consumers: BTreeSet<PodUid> = v.publications().map(|(p, _)| p.clone()).collect();
        if let Some(d) = st.dsw.volume(key) {
            consumers.extend(d.pods.keys().cloned());
        }
        VolumeStatus {
            key: key.clone(),
            global: v.global,
            pods: v.pods.iter().map(|(p, m)| (p.clone(), m.state)).collect(),
            last_error: v.last_error.clone(),
            failures: v.failures,
            staging_path: v
                .csi
                .as_ref()
                .filter(|_| v.stage_required == Some(true))
                .map(|c| {
                    self.shared
                        .paths
                        .csi_staging_path(&c.driver, &c.volume_handle)
                }),
            consumers,
            held: v.foreign.clone().or_else(|| {
                (!may_unstage(st, v) && awaits_confirmation(st, key)).then(|| {
                    "recovered from before the restart: kept staged until the synced desired \
                     state confirms that no pod uses it"
                        .to_owned()
                })
            }),
        }
    }

    /// Number of live per-volume actors.
    #[must_use]
    pub fn actor_count(&self) -> usize {
        self.shared.lock().actors.len()
    }

    /// Number of per-target retry entries held (publish and unpublish back-offs).
    /// For tests that bound retry state under consumer churn.
    #[doc(hidden)]
    #[must_use]
    pub fn target_retry_entries(&self) -> usize {
        let st = self.shared.lock();
        st.backoff
            .keys()
            .filter(|(_, s)| matches!(s, Slot::Target(..)))
            .count()
    }

    /// Stops every actor immediately (in-flight operations are abandoned
    /// exactly like a crash; the journals make that safe) and wakes any
    /// in-flight mount/teardown/expansion waiters so shutdown completes
    /// promptly.
    pub fn shutdown(&self) {
        {
            let mut st = self.shared.lock();
            st.closed = true;
            for (_, a) in std::mem::take(&mut st.actors) {
                a.abort.abort();
            }
            if let Some(r) = st.rescanner.take() {
                r.abort();
            }
        }
        self.shared.bump();
    }
}

impl<B: VolumeBackend> Drop for VolumeManager<B> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod mount_group_tests {
    use super::*;

    #[test]
    fn stage_op_mount_group_is_deterministic_for_shared_consumers() {
        let c = CsiVolumeSpec {
            driver: "d".into(),
            volume_handle: "h".into(),
            pv_name: Some("pv".into()),
            ..CsiVolumeSpec::default()
        };
        let dm = |gid: u32| DesiredMount {
            spec_name: "data".into(),
            dir_name: "pv".into(),
            spec: Arc::new(VolumeSpec::Csi(Box::new(c.clone()))),
            payload_digest: None,
            fs_group: Some(gid),
            fs_group_change_policy: crate::types::FsGroupChangePolicy::Always,
            pod_name: String::new(),
            pod_namespace: String::new(),
            runtime_use: RuntimeUse::Unknown,
        };
        for (a_gid, b_gid, want) in [(1001, 1002, 1001), (1002, 1001, 1001), (7, 7, 7)] {
            let d = DesiredVolume {
                spec: Arc::new(VolumeSpec::Csi(Box::new(c.clone()))),
                pods: BTreeMap::from([
                    (PodUid::new("a").unwrap(), dm(a_gid)),
                    (PodUid::new("b").unwrap(), dm(b_gid)),
                ]),
            };
            let Op::Stage { mount_group, .. } = stage_op(&State::default(), &d, &c, true, false)
            else {
                panic!("expected a stage op");
            };
            assert_eq!(mount_group, Some(want));
        }
    }
}

#[cfg(test)]
mod expansion_tests {
    use super::*;

    fn kind(r: Result<ExpandTarget>) -> Option<ErrorKind> {
        r.err().map(|e| e.kind())
    }

    fn with_volume(st: &State, key: &UniqueVolumeName, f: impl FnOnce(&mut ActualVolume)) -> State {
        let mut next = State {
            asw: st.asw.clone(),
            ..State::default()
        };
        if let Some(v) = next.asw.volume_mut(key) {
            f(v);
        }
        next
    }

    fn set_publication(v: &mut ActualVolume, f: impl Fn(&mut ActualPodMount)) {
        v.pods.values_mut().for_each(f);
    }

    #[test]
    fn expansion_targets_only_the_exact_live_publication() {
        let pod = PodUid::new("pod-1").expect("pod uid");
        let spec = CsiVolumeSpec {
            driver: "d".to_owned(),
            volume_handle: "h".to_owned(),
            pv_name: Some("pv".to_owned()),
            ..CsiVolumeSpec::default()
        };
        let other = CsiVolumeSpec {
            volume_handle: "other".to_owned(),
            ..spec.clone()
        };
        let dm = DesiredMount {
            spec_name: "data".to_owned(),
            dir_name: "pv".to_owned(),
            spec: Arc::new(VolumeSpec::Csi(Box::new(spec.clone()))),
            payload_digest: None,
            fs_group: None,
            fs_group_change_policy: crate::types::FsGroupChangePolicy::Always,
            pod_name: String::new(),
            pod_namespace: String::new(),
            runtime_use: RuntimeUse::Unknown,
        };
        let key = UniqueVolumeName::csi("d", "h");
        let check = |st: &State| live_publication(st, &key, &pod, &dm, &spec);
        let mut st = State::default();
        assert_eq!(kind(check(&st)), Some(ErrorKind::NotPublished));

        let v = st
            .asw
            .entry(&key, VolumePlugin::Csi, Some(csi_identity(&spec)));
        v.stage_required = Some(true);
        v.global = GlobalMountState::Staged;
        v.pods.insert(
            pod.clone(),
            ActualPodMount {
                journal_pv: None,
                journal_pv_uid: None,
                dir_name: "pv".to_owned(),
                spec_name: "data".to_owned(),
                state: PodMountState::Published,
                applied: None,
                applied_payload_digest: None,
                reconstructed: true,
                recovered: false,
                remount: false,
                root: None,
                lost: false,
                refreshing: false,
                completed_once: true,
                undispatched: false,
            },
        );
        let t = check(&st).expect("live publication");
        assert_eq!((t.dir_name.as_str(), t.staged), ("pv", true));
        assert_eq!(t.spec, spec);

        let refused = [
            // A reconstructed alias at another directory.
            with_volume(&st, &key, |v| {
                set_publication(v, |m| m.dir_name = "data".to_owned());
            }),
            with_volume(&st, &key, |v| {
                set_publication(v, |m| m.state = PodMountState::Publishing);
            }),
            with_volume(&st, &key, |v| {
                set_publication(v, |m| m.state = PodMountState::Unpublishing);
            }),
            with_volume(&st, &key, |v| v.global = GlobalMountState::Unstaging),
            with_volume(&st, &key, |v| v.stage_required = None),
            with_volume(&st, &key, |v| v.csi = Some(csi_identity(&other))),
            with_volume(&st, &key, |v| {
                set_publication(v, |m| {
                    m.applied = Some(Arc::new(VolumeSpec::Csi(Box::new(other.clone()))));
                });
            }),
        ];
        for (i, next) in refused.iter().enumerate() {
            assert_eq!(kind(check(next)), Some(ErrorKind::NotPublished), "case {i}");
        }

        // Publish-only driver: no staging path, whatever the global state.
        let next = with_volume(&st, &key, |v| {
            v.stage_required = Some(false);
            v.global = GlobalMountState::NotStaged;
        });
        assert!(!check(&next).expect("publish-only").staged);
    }

    #[test]
    fn volume_ops_exclude_expansion() {
        let csi = CsiIdentity {
            driver: "d".to_owned(),
            volume_handle: "h".to_owned(),
            ephemeral: false,
        };
        assert!(excludes_expansion(&Op::Unstage { csi }));
        let mount = DesiredMount {
            spec_name: "v".to_owned(),
            dir_name: "pv".to_owned(),
            spec: Arc::new(VolumeSpec::Csi(Box::default())),
            payload_digest: None,
            fs_group: None,
            fs_group_change_policy: crate::types::FsGroupChangePolicy::Always,
            pod_name: String::new(),
            pod_namespace: String::new(),
            runtime_use: RuntimeUse::Unknown,
        };
        assert!(excludes_expansion(&Op::Publish {
            pod: PodUid::new("p").expect("pod uid"),
            mount,
            staged: true,
            mount_group: false,
            live: Live::No,
            completed_once: false,
        }));
        assert!(!excludes_expansion(&Op::Capabilities {
            driver: "d".to_owned()
        }));
    }

    #[test]
    fn applied_payload_releases_raw_bytes_and_detects_changes() {
        use std::collections::BTreeMap;

        use rk_projected::FileProjection;

        use crate::types::{PayloadSpec, PodVolumes};

        let pod = PodUid::new("p1").expect("pod uid");
        let make_spec = |body: &[u8]| {
            let mut payload = BTreeMap::new();
            payload.insert("token".to_owned(), FileProjection::new(body, 0o600));
            VolumeSpec::Secret(PayloadSpec {
                payload,
                memory_backed: false,
            })
        };
        let mut st = State::default();
        let pv1 = PodVolumes::new(pod.clone(), "default", "web")
            .with_volume("sec", make_spec(b"super-secret-v1"));
        let keys = st.dsw.add_pod(&pv1).expect("add pod");
        let key = keys.first().expect("key").clone();
        let digest1 = st
            .dsw
            .volume(&key)
            .and_then(|v| v.pods.get(&pod))
            .and_then(|dm| dm.payload_digest)
            .expect("digest1");

        // Initial plan publishes the secret.
        let Plan::Run(op, _) = plan(&st, &key, Instant::now(), None) else {
            panic!("expected publish op");
        };
        begin(&mut st, &key, &op);
        complete(&mut st, &key, &op, &Ok(Outcome::Done));

        // After publish: ASW keeps only the 32-byte digest, DSW releases raw bytes.
        let m = st.asw.volume(&key).unwrap().pods.get(&pod).unwrap();
        assert!(m.applied.is_none());
        assert_eq!(m.applied_payload_digest, Some(digest1));
        let dm = st.dsw.volume(&key).unwrap().pods.get(&pod).unwrap();
        match &*dm.spec {
            VolumeSpec::Secret(p) => assert!(p.payload.is_empty(), "DSW raw bytes released"),
            other => panic!("unexpected spec {other:?}"),
        }
        assert!(matches!(plan(&st, &key, Instant::now(), None), Plan::Idle));

        // Updating content changes the digest and triggers a republish.
        let pv2 = PodVolumes::new(pod.clone(), "default", "web")
            .with_volume("sec", make_spec(b"super-secret-v2"));
        st.dsw.add_pod(&pv2).expect("update pod");
        assert!(matches!(
            plan(&st, &key, Instant::now(), None),
            Plan::Run(..)
        ));
    }
}

#[cfg(test)]
mod sharing_tests {
    use super::*;

    /// rc17 audit2 RC16FC-05-rate-fairness: the retry budget keeps
    /// fractional refill time. Asked every 0.4 ms at 1000/s without burst,
    /// each retry is scheduled exactly one millisecond after the previous
    /// one (none is lost to rounding, none races ahead), and an idle budget
    /// refills to its burst.
    #[test]
    fn retry_budget_keeps_fractional_refill_time() {
        let t0 = Instant::now();
        let mut b = RetryBudget::default();
        assert_eq!(b.reserve(t0, 1000, 1), Ok(()));
        for k in 1..=25_u32 {
            let asked = t0 + Duration::from_micros(400) * k;
            assert_eq!(
                b.reserve(asked, 1000, 1),
                Err(t0 + Duration::from_millis(1) * k),
                "retry {k}"
            );
        }
        let idle = t0 + Duration::from_secs(1);
        let mut b = RetryBudget::default();
        assert_eq!(b.reserve(t0, 1000, 3), Ok(()));
        for _ in 0..3 {
            assert_eq!(b.reserve(idle, 1000, 3), Ok(()));
        }
        assert!(b.reserve(idle, 1000, 3).is_err());
    }

    /// rc17 audit2 RC16FC-05-H: a live mount beneath an unresolved hold
    /// only stops counting as a possible other use of the volume when the
    /// mount table proves the trees disjoint; the same device with nested
    /// roots (a whole-filesystem mount containing the volume) or an
    /// unknown source stays uncertain, and another pod's owed first bind
    /// of this volume (never started) is not a user.
    #[test]
    fn sharing_needs_proof_before_an_unattributed_mount_is_ignored() {
        let tmp = tempfile::tempdir().unwrap();
        let csi = |p: &str, d: &str| {
            tmp.path()
                .join("pods")
                .join(p)
                .join("volumes/kubernetes.io~csi")
                .join(d)
        };
        let own = csi("a", "pv").join("mount");
        let hold = csi("x", "pv-z");
        let stray = hold.join("mount");
        let table = |dev: &str, root: &str| {
            MountTable::parse(&format!(
                "100 1 8:1 /data/vol {} rw - ext4 /dev/sda1 rw\n\
                 101 1 {dev} {root} {} rw - ext4 /dev/sdx rw\n",
                own.display(),
                stray.display()
            ))
        };
        let refs = OtherReferences {
            driver: "d".to_owned(),
            volume_handle: "h".to_owned(),
            targets: Vec::new(),
            holds: vec![(hold.clone(), HoldKind::Mount)],
        };
        let shares = |t: &MountTable| refs.sharing(t, &own);
        assert!(matches!(shares(&table("8:17", "/")), Sharing::Unshared));
        assert!(matches!(shares(&table("8:1", "/other")), Sharing::Unshared));
        for (dev, root) in [("8:1", "/"), ("8:1", "/data"), ("8:1", "/data/vol/sub")] {
            assert!(
                matches!(shares(&table(dev, root)), Sharing::Uncertain(_)),
                "{dev} {root}"
            );
        }
        let unknown = MountTable::from_mount_points([own.clone(), stray.clone()]);
        assert!(matches!(shares(&unknown), Sharing::Uncertain(_)));
        let unreadable = OtherReferences {
            holds: vec![(hold.clone(), HoldKind::Unreadable)],
            ..refs_clone(&refs)
        };
        assert!(matches!(
            unreadable.sharing(&table("8:17", "/"), &own),
            Sharing::Uncertain(_)
        ));

        // Another pod's owed first bind of this volume beneath the hold.
        let journal = VolData {
            driver_name: "d".to_owned(),
            volume_handle: "h".to_owned(),
            state: JournalState::Pending,
            ownership_owed: true,
            format: crate::journal::RECORD_FORMAT,
            ..VolData::default()
        };
        std::fs::create_dir_all(&hold).unwrap();
        std::fs::write(
            hold.join(crate::paths::VOL_DATA_FILE),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();
        assert!(matches!(shares(&table("8:1", "/")), Sharing::Unshared));
        // ... and as a recorded publication whose target is mounted.
        let started = OtherReferences {
            targets: vec![(stray.clone(), hold.clone())],
            holds: Vec::new(),
            ..refs_clone(&refs)
        };
        assert!(matches!(
            started.sharing(&table("8:1", "/"), &own),
            Sharing::Unshared
        ));
        let complete = VolData {
            state: JournalState::Complete,
            ownership_owed: false,
            ..journal
        };
        std::fs::write(
            hold.join(crate::paths::VOL_DATA_FILE),
            serde_json::to_vec(&complete).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            started.sharing(&table("8:1", "/"), &own),
            Sharing::Verified
        ));
    }

    fn refs_clone(r: &OtherReferences) -> OtherReferences {
        OtherReferences {
            driver: r.driver.clone(),
            volume_handle: r.volume_handle.clone(),
            targets: r.targets.clone(),
            holds: r.holds.clone(),
        }
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[test]
    fn r14_09_hold_snapshot_cannot_revive_removed_publication() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = File::open(tmp.path()).expect("open root");
        let paths = KubeletPaths::new(tmp.path());
        let pod = PodUid::new("p").expect("uid");
        let target = paths.csi_publish_target(&pod, "pv");
        let dir = target.parent().expect("directory");
        std::fs::create_dir_all(&target).expect("target");
        let journal = VolData {
            driver_name: "d".into(),
            volume_handle: "h".into(),
            pv_name: "pv".into(),
            pod_uid: "p".into(),
            spec_vol_id: "pv".into(),
            state: JournalState::Complete,
            ..VolData::default()
        };
        journal.store(dir).expect("repair");
        let mounts = MountTable::from_mount_points([target.clone()]);
        let mut st = State::default();
        let scan = track_hold_scan(&mut st);
        let durable = DurableDirs::default();
        let stale = rescan_pod_tree(&root, &paths, &durable, &mounts, dir);
        let key = UniqueVolumeName::csi("d", "h");
        let current = rescan_pod_tree(&root, &paths, &durable, &mounts, dir);
        st.asw = current.asw;
        let op = Op::Unpublish {
            pod,
            plugin: VolumePlugin::Csi,
            csi: st.asw.volume(&key).expect("visible").csi.clone(),
            dir_name: "pv".into(),
            journal_pv: Some("pv".into()),
            journal_pv_uid: Some(String::new()),
            undispatched: false,
        };
        begin(&mut st, &key, &op);
        std::fs::remove_dir_all(dir).expect("unpublish");
        complete(&mut st, &key, &op, &Ok(Outcome::Done));
        assert!(
            !st.asw
                .volume(&key)
                .is_some_and(ActualVolume::has_publications)
        );
        if check_snapshot(&stale.asw, &scan.lock().expect("scan")).is_ok() {
            adopt_rescanned(&mut st, &stale.asw, &stale.report.volumes);
        }
        assert!(
            !st.asw
                .volume(&key)
                .is_some_and(ActualVolume::has_publications),
            "hold snapshot revived publication"
        );
    }

    #[derive(Clone, Default)]
    struct StubBackend;
    impl VolumeBackend for StubBackend {
        async fn node_capabilities(
            &self,
            _: &str,
        ) -> std::result::Result<NodeCapabilities, rk_csi_node::Status> {
            Ok(NodeCapabilities::default())
        }
        async fn node_stage_volume(
            &self,
            _: &str,
            _: NodeStageVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            Ok(())
        }
        async fn node_unstage_volume(
            &self,
            _: &str,
            _: NodeUnstageVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            Ok(())
        }
        async fn node_publish_volume(
            &self,
            _: &str,
            _: NodePublishVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            Ok(())
        }
        async fn node_unpublish_volume(
            &self,
            _: &str,
            _: NodeUnpublishVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct StubMounts;
    impl MountInfoSource for StubMounts {
        fn snapshot(&self) -> std::io::Result<MountTable> {
            Ok(MountTable::default())
        }
    }

    #[tokio::test]
    async fn partial_refresh_preserves_released_payloads_but_accepts_explicit_empty() {
        use crate::types::PayloadSpec;
        use rk_projected::FileProjection;

        let tmp = tempfile::tempdir().unwrap();
        let cfg = VolumeManagerConfig::new(tmp.path(), "node");
        let mgr = VolumeManager::new(cfg, StubBackend, Arc::new(StubMounts)).unwrap();
        let uid = PodUid::new("partial").unwrap();
        let pod = || PodVolumes::new(uid.clone(), "default", "p");
        let payload = PayloadSpec {
            payload: BTreeMap::from([("key".to_owned(), FileProjection::new(b"value", 0o600))]),
            memory_backed: false,
        };
        let full = pod()
            .with_volume("secret", VolumeSpec::Secret(payload.clone()))
            .with_volume("config", VolumeSpec::ConfigMap(payload.clone()))
            .with_volume("projection", VolumeSpec::Projected(payload.clone()))
            .with_volume("downward", VolumeSpec::DownwardApi(payload));
        mgr.add_pod(&full).unwrap();
        mgr.wait_for_pod_volumes_mounted(&uid, Duration::from_secs(10))
            .await
            .unwrap();
        let empty = VolumeSpec::ConfigMap(PayloadSpec {
            payload: BTreeMap::new(),
            memory_backed: false,
        });
        let mut rx = mgr.shared.changed.subscribe();
        mgr.update_pod_volumes(&pod().with_volume("config", empty.clone()))
            .unwrap();

        // No yield since registration. The *next* operation for the three
        // omitted volumes must already be idle, even before actors run.
        {
            let st = mgr.shared.lock();
            for v in &full.volumes {
                let key = v.spec.unique_name(&uid, &v.name);
                let dm = &st.dsw.volume(&key).unwrap().pods[&uid];
                let changed = v.name == "config";
                let expected = if changed { &empty } else { v.spec.as_ref() };
                assert_eq!(
                    dm.payload_digest,
                    crate::state::payload_digest(expected),
                    "{}",
                    v.name
                );
                if changed {
                    assert!(matches!(
                        plan(&st, &key, Instant::now(), None),
                        Plan::Run(..)
                    ));
                } else {
                    assert_ne!(crate::state::payload_digest(&dm.spec), dm.payload_digest);
                    assert!(matches!(plan(&st, &key, Instant::now(), None), Plan::Idle));
                }
            }
        }
        let key = empty.unique_name(&uid, "config");
        let empty_digest = crate::state::payload_digest(&empty).unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let applied =
                    mgr.shared.lock().asw.volume(&key).unwrap().pods[&uid].applied_payload_digest;
                if applied == Some(empty_digest) {
                    break;
                }
                rx.changed().await.unwrap();
            }
        })
        .await
        .expect("explicitly empty payload must be applied");
        let removed = mgr.pod_volume_path(&uid, "config").unwrap().join("key");
        assert!(
            !removed.try_exists().unwrap(),
            "the previous key must be removed"
        );
        for name in ["secret", "projection", "downward"] {
            let key = mgr.pod_volume_path(&uid, name).unwrap().join("key");
            assert_eq!(std::fs::read(key).unwrap(), b"value", "{name}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r16_12_conserving_reservation_serializes_actor_and_wakes_on_release() {
        let tmp = tempfile::tempdir().expect("tmp");
        let cfg = VolumeManagerConfig::new(tmp.path(), "node");
        let mgr = VolumeManager::new(cfg, StubBackend, Arc::new(StubMounts)).unwrap();
        let k1 = UniqueVolumeName::csi("d", "h1");
        let k2 = UniqueVolumeName::csi("d", "h2");
        let g1 = mgr.paths().csi_global_dir("d", "h1");
        let g2 = mgr.paths().csi_global_dir("d", "h2");
        std::fs::create_dir_all(g1.join(crate::paths::CSI_GLOBAL_MOUNT_DIR)).unwrap();
        std::fs::create_dir_all(g2.join(crate::paths::CSI_GLOBAL_MOUNT_DIR)).unwrap();
        for (h, pv, dir) in [("h1", "pv-h1", &g1), ("h2", "pv-h2", &g2)] {
            VolData {
                driver_name: "d".into(),
                volume_handle: h.into(),
                pv_name: pv.into(),
                state: JournalState::Complete,
                ..VolData::default()
            }
            .store(dir)
            .unwrap();
        }
        let notify1 = Arc::new(Notify::new());
        {
            let mut st = mgr.shared.lock();
            for (k, h, pv) in [(&k1, "h1", "pv-h1"), (&k2, "h2", "pv-h2")] {
                let v = st.asw.entry(
                    k,
                    VolumePlugin::Csi,
                    Some(CsiIdentity {
                        driver: "d".into(),
                        volume_handle: h.into(),
                        ephemeral: false,
                    }),
                );
                v.global = GlobalMountState::Staged;
                v.stage_required = Some(true);
                v.reconstructed = true;
                v.stage_pv = pv.into();
            }
            st.actors.insert(
                k1.clone(),
                ActorEntry {
                    notify: Arc::clone(&notify1),
                    abort: tokio::spawn(std::future::pending::<()>()).abort_handle(),
                },
            );
            st.exclusive.insert(k2.clone());
        }
        let make_spec = |h: &str, pv: &str, uid: &str| {
            let mut c = crate::types::CsiVolumeSpec::from_persistent_volume(
                pv,
                &rk_api_core::CSIPersistentVolumeSource {
                    driver: "d".into(),
                    volume_handle: h.into(),
                    ..Default::default()
                },
                rk_csi_node::csi::AccessModeKind::SingleNodeWriter,
                &[],
                false,
            );
            c.pv_uid = Some(uid.into());
            VolumeSpec::Csi(Box::new(c))
        };
        let pod = PodVolumes::new(PodUid::new("p1").unwrap(), "p1", "default")
            .with_volume("v1", make_spec("h1", "pv-h1", "uid-1"))
            .with_volume("v2", make_spec("h2", "pv-h2", "uid-2"));

        // 1) Multi-volume contention: k2 busy in `exclusive` -> NotPublished,
        // rolls back k1's `conserving` reservation, wakes k1's actor, leaves disk untouched.
        let woke = notify1.notified();
        let err = mgr.add_pod(&pod).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotPublished);
        tokio::time::timeout(Duration::from_millis(200), woke)
            .await
            .expect("rollback woke k1 actor");
        assert!(mgr.shared.lock().conserving.is_empty());
        assert!(VolData::load(&g1).unwrap().unwrap().pv_uid.is_empty());

        // 2) Active `conserving` reservation rejects concurrent add_pod and
        // wakes actor on ConserveGuard drop (error/cancellation path).
        let woke2 = notify1.notified();
        {
            mgr.shared.lock().conserving.insert(k1.clone());
            let _guard = ConserveGuard {
                shared: &mgr.shared,
                keys: vec![k1.clone()],
                reg: None,
            };
            let p_one = PodVolumes::new(PodUid::new("p1").unwrap(), "p1", "default")
                .with_volume("v1", make_spec("h1", "pv-h1", "uid-1"));
            assert_eq!(
                mgr.add_pod(&p_one).unwrap_err().kind(),
                ErrorKind::NotPublished
            );
        }
        tokio::time::timeout(Duration::from_millis(200), woke2)
            .await
            .expect("ConserveGuard drop woke k1 actor");
        assert!(mgr.shared.lock().conserving.is_empty());
    }

    fn test_csi_spec(h: &str, pv: &str, uid: &str) -> VolumeSpec {
        let mut c = crate::types::CsiVolumeSpec::from_persistent_volume(
            pv,
            &rk_api_core::CSIPersistentVolumeSource {
                driver: "d".into(),
                volume_handle: h.into(),
                ..Default::default()
            },
            rk_csi_node::csi::AccessModeKind::SingleNodeWriter,
            &[],
            false,
        );
        c.pv_uid = Some(uid.into());
        VolumeSpec::Csi(Box::new(c))
    }

    fn seed_legacy_stage_only(
        mgr: &VolumeManager<StubBackend>,
        h: &str,
        pv: &str,
        pv_uid: &str,
    ) -> (UniqueVolumeName, PathBuf) {
        let key = UniqueVolumeName::csi("d", h);
        let dir = mgr.paths().csi_global_dir("d", h);
        std::fs::create_dir_all(dir.join(crate::paths::CSI_GLOBAL_MOUNT_DIR)).unwrap();
        VolData {
            driver_name: "d".into(),
            volume_handle: h.into(),
            pv_name: pv.into(),
            pv_uid: pv_uid.into(),
            state: JournalState::Complete,
            ..VolData::default()
        }
        .store(&dir)
        .unwrap();
        let mut st = mgr.shared.lock();
        let v = st.asw.entry(
            &key,
            VolumePlugin::Csi,
            Some(CsiIdentity {
                driver: "d".into(),
                volume_handle: h.into(),
                ephemeral: false,
            }),
        );
        v.global = GlobalMountState::Staged;
        v.stage_required = Some(true);
        v.reconstructed = true;
        v.stage_pv = pv.into();
        (key, dir)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r16_13_stale_registration_cannot_resurrect_or_overwrite() {
        let tmp = tempfile::tempdir().expect("tmp");
        let mgr = Arc::new(
            VolumeManager::new(
                VolumeManagerConfig::new(tmp.path(), "node"),
                StubBackend,
                Arc::new(StubMounts),
            )
            .unwrap(),
        );
        let (k1, g1) = seed_legacy_stage_only(&mgr, "h1", "pv-h1", "");
        let p1 = PodUid::new("p1").unwrap();
        let (arrived, release) = mgr.durable_dirs().pause_once(g1);
        let mgr_t = Arc::clone(&mgr);
        let pod1 = PodVolumes::new(p1.clone(), "p1", "default")
            .with_volume("v1", test_csi_spec("h1", "pv-h1", "uid-1"));
        let h_add = std::thread::spawn(move || mgr_t.add_pod(&pod1));
        arrived.recv_timeout(Duration::from_secs(2)).unwrap();
        mgr.remove_pod(&p1);
        release.send(()).unwrap();
        let err = h_add.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotPublished);
        {
            let st = mgr.shared.lock();
            assert!(!st.dsw.has_pod(&p1), "removed pod resurrected by stale add");
            assert!(st.conserving.is_empty() && st.in_flight_regs.is_empty());
            let v1 = st.asw.volume(&k1).unwrap();
            assert_eq!(v1.stage_pv_uid, "uid-1");
            assert!(v1.stage_pv_uid_durable);
        }

        // Concurrent newer add_pod for same pod must not be overwritten by paused older add_pod.
        let (_, g2) = seed_legacy_stage_only(&mgr, "h2", "pv-h2", "");
        let p2 = PodUid::new("p2").unwrap();
        let (arrived2, release2) = mgr.durable_dirs().pause_once(g2);
        let mgr_t2 = Arc::clone(&mgr);
        let old_pod2 = PodVolumes::new(p2.clone(), "p2", "default")
            .with_volume("v2", test_csi_spec("h2", "pv-h2", "uid-2"));
        let h_old = std::thread::spawn(move || mgr_t2.add_pod(&old_pod2));
        arrived2.recv_timeout(Duration::from_secs(2)).unwrap();
        let new_pod2 = PodVolumes::new(p2.clone(), "p2", "default")
            .with_volume("v_new", test_csi_spec("h_new", "pv-new", "uid-new"));
        mgr.add_pod(&new_pod2).unwrap();
        release2.send(()).unwrap();
        assert_eq!(
            h_old.join().unwrap().unwrap_err().kind(),
            ErrorKind::NotPublished
        );
        {
            let st = mgr.shared.lock();
            let vols = st.dsw.pod_volumes(&p2);
            assert_eq!(vols, vec![UniqueVolumeName::csi("d", "h_new")]);
            assert!(st.conserving.is_empty() && st.in_flight_regs.is_empty());
        }

        // Concurrent remove_pod while update_pod_volumes is paused must not resurrect pod.
        let (k3, _) = seed_legacy_stage_only(&mgr, "h3", "pv-h3", "");
        let p3 = PodUid::new("p3").unwrap();
        let p3_dir = mgr.paths().pod_volume_dir(&p3, VolumePlugin::Csi, "pv-h3");
        std::fs::create_dir_all(&p3_dir).unwrap();
        VolData {
            driver_name: "d".into(),
            volume_handle: "h3".into(),
            pod_uid: p3.as_str().into(),
            spec_vol_id: "pv-h3".into(),
            pv_name: "pv-h3".into(),
            state: JournalState::Complete,
            ..VolData::default()
        }
        .store(&p3_dir)
        .unwrap();
        {
            let mut st = mgr.shared.lock();
            st.asw.volume_mut(&k3).unwrap().pods.insert(
                p3.clone(),
                ActualPodMount {
                    journal_pv: Some("pv-h3".into()),
                    journal_pv_uid: Some(String::new()),
                    dir_name: "pv-h3".into(),
                    spec_name: "v3".into(),
                    state: PodMountState::Published,
                    applied: None,
                    applied_payload_digest: None,
                    reconstructed: true,
                    recovered: false,
                    remount: false,
                    root: None,
                    lost: false,
                    refreshing: false,
                    completed_once: true,
                    undispatched: false,
                },
            );
        }
        let (arrived3, release3) = mgr.durable_dirs().pause_once(p3_dir);
        let mgr_t3 = Arc::clone(&mgr);
        let upd = PodVolumes::new(p3.clone(), "p3", "default")
            .with_volume("v3", test_csi_spec("h3", "pv-h3", "uid-3"));
        let h_upd = std::thread::spawn(move || mgr_t3.update_pod_volumes(&upd));
        arrived3.recv_timeout(Duration::from_secs(2)).unwrap();
        mgr.remove_pod(&p3);
        release3.send(()).unwrap();
        assert_eq!(
            h_upd.join().unwrap().unwrap_err().kind(),
            ErrorKind::NotPublished
        );
        let st = mgr.shared.lock();
        assert!(
            !st.dsw.has_pod(&p3),
            "removed pod resurrected by stale update"
        );
        assert!(st.released.contains(&p3));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r16_13_multi_key_conservation_prevalidates_and_syncs_partial_io() {
        let tmp = tempfile::tempdir().expect("tmp");
        let mgr = VolumeManager::new(
            VolumeManagerConfig::new(tmp.path(), "node"),
            StubBackend,
            Arc::new(StubMounts),
        )
        .unwrap();
        let (k1, g1) = seed_legacy_stage_only(&mgr, "h1", "pv-h1", "");
        let (_, g2) = seed_legacy_stage_only(&mgr, "h2", "pv-h2", "uid-conflict");
        let p_bad = PodUid::new("p-bad").unwrap();
        let multi = PodVolumes::new(p_bad.clone(), "p-bad", "default")
            .with_volume("v1", test_csi_spec("h1", "pv-h1", "uid-1"))
            .with_volume("v2", test_csi_spec("h2", "pv-h2", "uid-2"));
        // 1) Prevalidation catches g2's on-disk UID conflict BEFORE mutating g1.
        assert!(mgr.add_pod(&multi).is_err());
        let g1_after = VolData::load(&g1).unwrap().unwrap();
        assert!(
            g1_after.pv_uid.is_empty() && g1_after.pending_pv_uid.is_empty(),
            "failed multi-key prevalidation mutated g1: {g1_after:?}"
        );
        assert!(!mgr.shared.lock().dsw.has_pod(&p_bad));

        // 2) Partial fsync failure on g2 after g1 wrote still syncs g1 into ASW and wakes k1 actor.
        let mut g2_clean = VolData::load(&g2).unwrap().unwrap();
        g2_clean.pv_uid.clear();
        g2_clean.store(&g2).unwrap();
        let notify1 = Arc::new(Notify::new());
        mgr.shared.lock().actors.insert(
            k1.clone(),
            ActorEntry {
                notify: Arc::clone(&notify1),
                abort: tokio::spawn(std::future::pending::<()>()).abort_handle(),
            },
        );
        mgr.durable_dirs().inject_failure(&g2, 1);
        let woke = notify1.notified();
        assert_eq!(mgr.add_pod(&multi).unwrap_err().kind(), ErrorKind::Io);
        tokio::time::timeout(Duration::from_millis(200), woke)
            .await
            .expect("k1 actor woken after partial multi-key fsync failure");
        assert_eq!(VolData::load(&g1).unwrap().unwrap().pv_uid, "uid-1");
        let st = mgr.shared.lock();
        assert!(!st.dsw.has_pod(&p_bad));
        assert!(st.conserving.is_empty() && st.in_flight_regs.is_empty());
        let v1 = st.asw.volume(&k1).unwrap();
        assert_eq!(v1.stage_pv_uid, "uid-1");
        assert!(v1.stage_pv_uid_durable);
    }

    #[derive(Clone, Default)]
    struct StageStubBackend {
        stages: Arc<std::sync::atomic::AtomicUsize>,
        fail_publish: bool,
        pause_first_stage: Option<(Arc<std::sync::atomic::AtomicBool>, Arc<Notify>, Arc<Notify>)>,
    }
    impl VolumeBackend for StageStubBackend {
        async fn node_capabilities(
            &self,
            _: &str,
        ) -> std::result::Result<NodeCapabilities, rk_csi_node::Status> {
            Ok(NodeCapabilities::STAGE_UNSTAGE_VOLUME)
        }
        async fn node_stage_volume(
            &self,
            _: &str,
            _: NodeStageVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            if let Some((first, started, resume)) = &self.pause_first_stage {
                if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    started.notify_one();
                    resume.notified().await;
                }
            }
            self.stages
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        async fn node_unstage_volume(
            &self,
            _: &str,
            _: NodeUnstageVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            Ok(())
        }
        async fn node_publish_volume(
            &self,
            _: &str,
            _: NodePublishVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            if self.fail_publish {
                return Err(rk_csi_node::Status::new(
                    rk_csi_node::Code::Unavailable,
                    "publish held",
                ));
            }
            Ok(())
        }
        async fn node_unpublish_volume(
            &self,
            _: &str,
            _: NodeUnpublishVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r16_18_absent_stage_conflict_begin_does_not_seed_identity() {
        let tmp = tempfile::tempdir().expect("tmp");
        let backend = StageStubBackend::default();
        let mgr = VolumeManager::new(
            VolumeManagerConfig::new(tmp.path(), "node"),
            backend.clone(),
            Arc::new(StubMounts),
        )
        .unwrap();
        let old = PodUid::new("old").unwrap();
        let pdir = mgr.paths().pod_volume_dir(&old, VolumePlugin::Csi, "pv-h1");
        std::fs::create_dir_all(&pdir).unwrap();
        VolData {
            driver_name: "d".into(),
            volume_handle: "h1".into(),
            pod_uid: old.as_str().into(),
            spec_vol_id: "pv-h1".into(),
            pv_name: "pv-h1".into(),
            pv_uid: "uid-1".into(),
            pending_pv_uid: "uid-1".into(),
            staging_path: mgr
                .paths()
                .csi_staging_path("d", "h1")
                .to_string_lossy()
                .into_owned(),
            state: JournalState::Complete,
            ..VolData::default()
        }
        .store(&pdir)
        .unwrap();
        mgr.reconstruct().await.unwrap();
        let key = UniqueVolumeName::csi("d", "h1");
        let gdir = mgr.paths().csi_global_dir("d", "h1");
        let new_pod = PodVolumes::new(PodUid::new("new").unwrap(), "new", "default")
            .with_volume("v", test_csi_spec("h1", "pv-h1", "uid-1"));
        mgr.add_pod(&new_pod).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if mgr.volume_status(&key).is_some_and(|s| {
                s.last_error
                    .as_deref()
                    .is_some_and(|e| e.contains("conflicting stage PV UID"))
            }) {
                break;
            }
            assert!(Instant::now() < deadline, "expected conflict refusal");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(backend.stages.load(std::sync::atomic::Ordering::SeqCst), 0);
        {
            let st = mgr.shared.lock();
            let v = st.asw.volume(&key).unwrap();
            assert!(
                v.stage_pv.is_empty(),
                "begin(Op::Stage) seeded stage_pv on conflict: {:?}",
                v.stage_pv
            );
            assert!(
                v.stage_pv_uid.is_empty(),
                "begin(Op::Stage) seeded stage_pv_uid on conflict: {:?}",
                v.stage_pv_uid
            );
            assert!(v.stage_uid_conflict);
            assert!(VolData::load(&gdir).unwrap().is_none());
        }

        // Arm 2: clean absent reconstructed stage seeds in begin(Op::Stage), then a
        // pre-dispatch refusal rolls back spec-seeded stage_pv/stage_pv_uid cleanly.
        let k2 = UniqueVolumeName::csi("d", "h2");
        let spec2 = test_csi_spec("h2", "pv-h2", "uid-2")
            .as_csi()
            .expect("csi spec")
            .clone();
        let op2 = Op::Stage {
            spec: spec2.clone(),
            consumers: vec![PodUid::new("p2").unwrap()],
            mount_group: None,
            verify: false,
        };
        let mut st = mgr.shared.lock();
        let v2 = st
            .asw
            .entry(&k2, VolumePlugin::Csi, Some(csi_identity(&spec2)));
        v2.reconstructed = true;
        v2.stage_dispatched = false;
        v2.global = GlobalMountState::NotStaged;
        begin(&mut st, &k2, &op2);
        assert_eq!(st.asw.volume(&k2).unwrap().stage_pv, "pv-h2");
        assert_eq!(st.asw.volume(&k2).unwrap().stage_pv_uid, "uid-2");
        complete(
            &mut st,
            &k2,
            &op2,
            &Err(Error::new(ErrorKind::NotPublished, "pre-dispatch").before_dispatch()),
        );
        let v2 = st.asw.volume(&k2).unwrap();
        assert!(v2.stage_pv.is_empty());
        assert!(v2.stage_pv_uid.is_empty());
        assert!(!v2.stage_pv_uid_durable);
        assert!(!v2.stage_uid_conflict);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r16_20_preexisting_pending_preserves_established_uid_across_hold_restage() {
        // Preexisting Pending global with established rkPvUID="uid-1", ever_completed=false
        // + unrelated unreadable hold: restage MUST preserve established rkPvUID on disk
        // and keep ASW stage_pv_uid_durable=true in sync.
        let tmp = tempfile::tempdir().expect("tmp");
        let backend = StageStubBackend {
            fail_publish: true,
            ..StageStubBackend::default()
        };
        let mgr = VolumeManager::new(
            VolumeManagerConfig::new(tmp.path(), "node"),
            backend.clone(),
            Arc::new(StubMounts),
        )
        .unwrap();
        let g1 = mgr.paths().csi_global_dir("d", "h1");
        std::fs::create_dir_all(g1.join(crate::paths::CSI_GLOBAL_MOUNT_DIR)).unwrap();
        VolData {
            driver_name: "d".into(),
            volume_handle: "h1".into(),
            pv_name: "pv-h1".into(),
            pv_uid: "uid-1".into(),
            state: JournalState::Pending,
            ever_completed: false,
            ..VolData::default()
        }
        .store(&g1)
        .unwrap();
        let pu_dir =
            mgr.paths()
                .pod_volume_dir(&PodUid::new("pu").unwrap(), VolumePlugin::Csi, "pv-u");
        std::fs::create_dir_all(pu_dir.join("vol_data.json")).unwrap();
        assert!(!mgr.reconstruct().await.unwrap().unreadable_dirs.is_empty());
        let k1 = UniqueVolumeName::csi("d", "h1");
        {
            let st = mgr.shared.lock();
            let v = st.asw.volume(&k1).unwrap();
            assert_eq!(v.stage_pv_uid, "uid-1");
            assert!(v.stage_pv_uid_durable);
        }
        mgr.add_pod(
            &PodVolumes::new(PodUid::new("p1").unwrap(), "p1", "default")
                .with_volume("v", test_csi_spec("h1", "pv-h1", "uid-1")),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if backend.stages.load(std::sync::atomic::Ordering::SeqCst) > 0
                && VolData::load(&g1)
                    .ok()
                    .flatten()
                    .is_some_and(|j| j.state == JournalState::Complete)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "preexisting Pending restage timed out"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let g1_now = VolData::load(&g1).unwrap().unwrap();
        assert_eq!(
            g1_now.pv_uid, "uid-1",
            "preexisting established Pending global lost rkPvUID on restage: {g1_now:?}"
        );
        assert!(g1_now.pending_pv_uid.is_empty());
        let st = mgr.shared.lock();
        let v = st.asw.volume(&k1).unwrap();
        assert_eq!(v.stage_pv_uid, "uid-1");
        assert!(v.stage_pv_uid_durable);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r16_20_absent_stage_rebuild_hold_syncs_asw_and_prepare_none() {
        // 1) Absent-stage rebuild + concurrent hold during NodeStageVolume: disk demotes
        // to rkPendingPvUID="uid-2" AND ASW stage_pv_uid_durable stays false in sync.
        let tmp2 = tempfile::tempdir().expect("tmp2");
        let started = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let backend2 = StageStubBackend {
            fail_publish: true,
            pause_first_stage: Some((
                Arc::new(std::sync::atomic::AtomicBool::new(true)),
                Arc::clone(&started),
                Arc::clone(&resume),
            )),
            ..StageStubBackend::default()
        };
        let mgr2 = VolumeManager::new(
            VolumeManagerConfig::new(tmp2.path(), "node"),
            backend2.clone(),
            Arc::new(StubMounts),
        )
        .unwrap();
        let p2 = PodUid::new("keep").unwrap();
        let p2_dir = mgr2.paths().pod_volume_dir(&p2, VolumePlugin::Csi, "pv-h2");
        std::fs::create_dir_all(&p2_dir).unwrap();
        VolData {
            driver_name: "d".into(),
            volume_handle: "h2".into(),
            pod_uid: p2.as_str().into(),
            spec_vol_id: "pv-h2".into(),
            pv_name: "pv-h2".into(),
            pv_uid: "uid-2".into(),
            staging_path: mgr2
                .paths()
                .csi_staging_path("d", "h2")
                .to_string_lossy()
                .into_owned(),
            state: JournalState::Complete,
            ..VolData::default()
        }
        .store(&p2_dir)
        .unwrap();
        mgr2.reconstruct().await.unwrap();
        mgr2.add_pod(
            &PodVolumes::new(p2.clone(), "keep", "default")
                .with_volume("v", test_csi_spec("h2", "pv-h2", "uid-2")),
        )
        .unwrap();
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("absent-stage NodeStageVolume started");
        let pu2 =
            mgr2.paths()
                .pod_volume_dir(&PodUid::new("pu2").unwrap(), VolumePlugin::Csi, "pv-u2");
        std::fs::create_dir_all(pu2.join("vol_data.json")).unwrap();
        assert!(!mgr2.reconstruct().await.unwrap().unreadable_dirs.is_empty());
        resume.notify_one();
        let g2 = mgr2.paths().csi_global_dir("d", "h2");
        let k2 = UniqueVolumeName::csi("d", "h2");
        let deadline2 = Instant::now() + Duration::from_secs(2);
        loop {
            if mgr2
                .shared
                .lock()
                .asw
                .volume(&k2)
                .is_some_and(|v| v.global == GlobalMountState::Staged)
            {
                break;
            }
            assert!(Instant::now() < deadline2, "absent-stage rebuild timed out");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let g2_now = VolData::load(&g2).unwrap().unwrap();
        assert!(g2_now.pv_uid.is_empty(), "{g2_now:?}");
        assert_eq!(g2_now.pending_pv_uid, "uid-2");
        {
            let st = mgr2.shared.lock();
            let v = st.asw.volume(&k2).unwrap();
            assert_eq!(v.stage_pv_uid, "uid-2");
            assert!(
                !v.stage_pv_uid_durable,
                "ASW stage_pv_uid_durable desynced from provisional disk record"
            );
        }

        // 3) Direct check of fsops::prepare_stage None branch with allow_uid_promote=false.
        let g3 = mgr2.paths().csi_global_dir("d", "h3");
        let j3 = VolData {
            driver_name: "d".into(),
            volume_handle: "h3".into(),
            pv_name: "pv-h3".into(),
            pv_uid: "uid-3".into(),
            state: JournalState::Pending,
            ..VolData::default()
        };
        fsops::prepare_stage(
            &mgr2.shared.root,
            &mgr2.shared.paths,
            &mgr2.shared.durable,
            &j3,
            None,
            false,
            || {},
        )
        .unwrap()
        .expect("new intent for absent stage");
        let g3_now = VolData::load(&g3).unwrap().unwrap();
        assert_eq!(g3_now.state, JournalState::Pending);
        assert!(g3_now.pv_uid.is_empty());
        assert_eq!(g3_now.pending_pv_uid, "uid-3");
    }

    /// A post-rename fsync failure must be retried before success is reported.
    #[tokio::test]
    async fn r16_sync_retry_registration_rechecks_renamed_record() {
        let tmp = tempfile::tempdir().expect("tmp");
        let mgr = VolumeManager::new(
            VolumeManagerConfig::new(tmp.path(), "node"),
            StubBackend,
            Arc::new(StubMounts),
        )
        .unwrap();
        let (key, dir) = seed_legacy_stage_only(&mgr, "h1", "pv-h1", "");
        let podid = PodUid::new("p").unwrap();
        let named = |identity| {
            PodVolumes::new(podid.clone(), "p", "default")
                .with_volume("data", test_csi_spec("h1", "pv-h1", identity))
        };
        mgr.durable_dirs().inject_failure(&dir, 2);
        for _ in 0..2 {
            assert_eq!(
                mgr.add_pod(&named("uid-1")).unwrap_err().kind(),
                ErrorKind::Io
            );
            assert_eq!(VolData::load(&dir).unwrap().unwrap().pv_uid, "uid-1");
            assert!(mgr.add_pod(&named("uid-2")).is_err());
            let st = mgr.shared.lock();
            assert!(!st.dsw.has_pod(&podid));
            assert!(!st.asw.volume(&key).unwrap().stage_pv_uid_durable);
            assert!(st.conserving.is_empty() && st.in_flight_regs.is_empty());
        }
        mgr.add_pod(&named("uid-1"))
            .expect("retry failed to make uid-1 durable");
        let st = mgr.shared.lock();
        let v = st.asw.volume(&key).unwrap();
        assert!(st.dsw.has_pod(&podid));
        assert_eq!(v.stage_pv_uid, "uid-1");
        assert!(v.stage_pv_uid_durable);
    }

    /// A hold-clear promotion that fails to sync has the same retry obligation.
    #[tokio::test]
    async fn r16_sync_retry_rescanner_rechecks_renamed_record() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = VolumeManager::new(
            VolumeManagerConfig::new(tmp.path(), "node"),
            StubBackend,
            Arc::new(StubMounts),
        )
        .unwrap();
        let (key, dir) = seed_legacy_stage_only(&mgr, "h2", "pv-h2", "");
        let mut rec = VolData::load(&dir).unwrap().unwrap();
        rec.pending_pv_uid = "uid-2".into();
        rec.store(&dir).unwrap();
        mgr.shared.lock().asw.volume_mut(&key).unwrap().stage_pv_uid = "uid-2".into();
        let trace = crate::journal::SyncTrace::default();
        mgr.durable_dirs().trace_into(trace.clone());
        mgr.durable_dirs().inject_failure(&dir, 2);
        // A concurrent volume operation owns the journal on the first pass.
        mgr.shared.lock().exclusive.insert(key.clone());
        promote_clean_pending_globals(&mgr.shared).await;
        assert!(VolData::load(&dir).unwrap().unwrap().pv_uid.is_empty());
        assert_eq!(mgr.durable_dirs().pending_failures(), 2);
        assert!(mgr.shared.lock().exclusive.remove(&key));
        let mut signal = mgr.reconcile_signal();
        promote_clean_pending_globals(&mgr.shared).await;
        assert_eq!(VolData::load(&dir).unwrap().unwrap().pv_uid, "uid-2");
        assert!(
            !mgr.shared
                .lock()
                .asw
                .volume(&key)
                .unwrap()
                .stage_pv_uid_durable
        );
        tokio::time::timeout(Duration::from_secs(5), signal.changed())
            .await
            .expect("post-rename failure was never retried")
            .expect("manager running");
        assert_eq!(mgr.durable_dirs().pending_failures(), 0);
        let synced: Vec<_> = trace
            .lock()
            .unwrap()
            .iter()
            .map(|entry| entry.dir.clone())
            .collect();
        let expected: Vec<_> = dir
            .ancestors()
            .take_while(|d| d.starts_with(tmp.path()))
            .map(Path::to_path_buf)
            .collect();
        assert_eq!(
            synced, expected,
            "retry must sync the whole directory chain"
        );
        let st = mgr.shared.lock();
        let v = st.asw.volume(&key).unwrap();
        assert_eq!(v.stage_pv_uid, "uid-2");
        assert!(
            v.stage_pv_uid_durable,
            "retry must confirm the renamed journal only after successful directory sync"
        );
        assert!(!needs_rescanner(&st));
        assert!(
            st.rescanned_volumes
                .iter()
                .any(|v| v.volume_handle == "h2" && v.pv_uids.contains("uid-2"))
        );
    }

    /// An unreadable journal may recover, but retrying the same malformed
    /// bytes cannot confirm the pending identity.
    #[tokio::test]
    async fn r16_sync_retry_stops_on_malformed_or_replaced_records() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = VolumeManager::new(
            VolumeManagerConfig::new(tmp.path(), "node"),
            StubBackend,
            Arc::new(StubMounts),
        )
        .unwrap();
        let (key, dir) = seed_legacy_stage_only(&mgr, "h3", "pv-h3", "");
        let mut rec = VolData::load(&dir).unwrap().unwrap();
        rec.pending_pv_uid = "uid-3".into();
        mgr.shared.lock().asw.volume_mut(&key).unwrap().stage_pv_uid = "uid-3".into();
        let file = dir.join(crate::paths::VOL_DATA_FILE);
        let mut foreign = rec.clone();
        foreign.format += 1;
        let mut other = rec.clone();
        other.pending_pv_uid = "uid-4".into();
        for bytes in [
            b"{".to_vec(),
            serde_json::to_vec(&foreign).unwrap(),
            serde_json::to_vec(&other).unwrap(),
        ] {
            std::fs::write(&file, &bytes).unwrap();
            promote_clean_pending_globals(&mgr.shared).await;
            assert_eq!(std::fs::read(&file).unwrap(), bytes);
            let st = mgr.shared.lock();
            assert!(
                !needs_rescanner(&st),
                "invalid record scheduled another background sync"
            );
            assert!(!st.asw.volume(&key).unwrap().stage_pv_uid_durable);
            assert!(st.rescanned_volumes.is_empty());
        }
        rec.store(&dir).unwrap();
        promote_clean_pending_globals(&mgr.shared).await;
        assert!(
            mgr.shared
                .lock()
                .asw
                .volume(&key)
                .unwrap()
                .stage_pv_uid_durable
        );
        assert_eq!(VolData::load(&dir).unwrap().unwrap().pv_uid, "uid-3");
    }

    #[derive(Clone, Default)]
    struct StageRecordBackend {
        teardown_calls: Arc<std::sync::atomic::AtomicUsize>,
        staged: Arc<Mutex<Vec<Option<String>>>>,
        reject_lookup: Option<Arc<(tokio::sync::Notify, tokio::sync::Notify)>>,
    }

    impl VolumeBackend for StageRecordBackend {
        async fn refresh_spec(
            &self,
            _: CsiOperation,
            _: &CsiVolumeSpec,
        ) -> std::result::Result<Option<CsiVolumeSpec>, rk_csi_node::Status> {
            if let Some(pair) = &self.reject_lookup {
                pair.0.notify_one();
                pair.1.notified().await;
                return Err(rk_csi_node::Status::new(
                    rk_csi_node::Code::Unavailable,
                    "lookup failed",
                ));
            }
            Ok(None)
        }
        async fn node_capabilities(
            &self,
            _: &str,
        ) -> std::result::Result<NodeCapabilities, rk_csi_node::Status> {
            Ok(NodeCapabilities::STAGE_UNSTAGE_VOLUME)
        }
        async fn node_stage_volume(
            &self,
            _: &str,
            req: NodeStageVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            self.staged
                .lock()
                .unwrap()
                .push(req.secrets.get("stage").cloned());
            std::fs::create_dir_all(&req.staging_target_path).unwrap();
            Ok(())
        }
        async fn node_unstage_volume(
            &self,
            _: &str,
            _: NodeUnstageVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            self.teardown_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
        async fn node_publish_volume(
            &self,
            _: &str,
            req: NodePublishVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            std::fs::create_dir_all(&req.target_path).unwrap();
            Ok(())
        }
        async fn node_unpublish_volume(
            &self,
            _: &str,
            _: NodeUnpublishVolumeRequest,
        ) -> std::result::Result<(), rk_csi_node::Status> {
            self.teardown_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
    }

    /// [REFRESH-MGR-19FC-01] Pausing first `NodeStageVolume` (`verify: false`)
    /// after `begin()` inside `prepare_stage_record`: (1) applying a hold
    /// cancels synchronously before `NodeStageVolume`, rolls back the
    /// undispatched `Pending` journal, clears `stage_pv`, and charges zero
    /// failures; (2) hold-then-release with fresh `v2` cancels stale `v1b` and
    /// immediately stages `v2`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refresh_mgr_19fc_01_post_begin_stage_prepare_pause_rolls_back_and_resumes_fresh() {
        let tmp = tempfile::tempdir().expect("tmp");
        let backend = StageRecordBackend::default();
        let mgr = VolumeManager::new(
            VolumeManagerConfig::new(tmp.path(), "node"),
            backend.clone(),
            Arc::new(StubMounts),
        )
        .unwrap();
        let p = PodUid::new("pod-stage-pause").unwrap();
        let key = UniqueVolumeName::csi("d", "h-stage");
        let gdir = mgr.paths().csi_global_dir("d", "h-stage");
        let held: BTreeSet<String> = ["data".to_owned()].into_iter().collect();
        let pod_with = |secret: &str| {
            let mut spec = test_csi_spec("h-stage", "pv-h-stage", "uid-stage");
            if let VolumeSpec::Csi(c) = &mut spec {
                c.stage_secrets
                    .insert("stage".to_owned(), secret.to_owned());
            }
            PodVolumes::new(p.clone(), "pod-stage-pause", "default").with_volume("data", spec)
        };

        // 1. Hold mid-prepare_stage_record: zero dispatch + clean rollback.
        let (arrived, release) = mgr.durable_dirs().pause_once(gdir.clone());
        mgr.add_pod(&pod_with("v1")).unwrap();
        arrived
            .recv_timeout(Duration::from_secs(5))
            .expect("paused inside prepare_stage_record");
        mgr.hold_pod_targets(&p, &held);
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let done = mgr
                .shared
                .lock()
                .asw
                .volume(&key)
                .is_some_and(|v| v.global == GlobalMountState::NotStaged);
            if done {
                break;
            }
            assert!(Instant::now() < deadline, "stage rollback timed out");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(backend.staged.lock().unwrap().is_empty());
        assert!(VolData::load(&gdir).unwrap().is_none());
        {
            let st = mgr.shared.lock();
            let v = st.asw.volume(&key).unwrap();
            assert!(!v.stage_dispatched);
            assert!(v.stage_pv.is_empty());
            assert_eq!(v.failures, 0);
        }

        // 2. Hold then release with fresh `v2` mid-prepare_stage_record:
        // stale `v1b` never dispatches; `v2` immediately stages to `Staged`.
        let (arrived2, release2) = mgr.durable_dirs().pause_once(gdir.clone());
        mgr.add_pod_with_holds(&pod_with("v1b"), &BTreeSet::new())
            .unwrap();
        arrived2
            .recv_timeout(Duration::from_secs(5))
            .expect("paused inside v1b prepare_stage_record");
        mgr.hold_pod_targets(&p, &held);
        mgr.add_pod_with_holds(&pod_with("v2"), &BTreeSet::new())
            .unwrap();
        release2.send(()).unwrap();
        let deadline2 = Instant::now() + Duration::from_secs(5);
        loop {
            let done = mgr
                .shared
                .lock()
                .asw
                .volume(&key)
                .is_some_and(|v| v.global == GlobalMountState::Staged);
            if done {
                break;
            }
            assert!(Instant::now() < deadline2, "fresh v2 stage timed out");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(*backend.staged.lock().unwrap(), vec![Some("v2".to_owned())]);
        assert!(
            VolData::load(&gdir)
                .unwrap()
                .is_some_and(|j| j.state == JournalState::Complete)
        );
        mgr.shutdown();
    }

    #[derive(Clone, Copy)]
    enum DuringSync {
        Replaced,
        Identical,
        ConcurrentWrite,
    }

    // Pause just after the journal rename, replace the pending identity,
    // then withdraw the operation before the driver call. Cancellation must
    // not delete another intent at the same location.
    async fn cancel_after_pending_replacement(stage: bool, change: DuringSync) {
        let tmp = tempfile::tempdir().expect("tmp");
        let backend = StageRecordBackend::default();
        let mgr = VolumeManager::new(
            VolumeManagerConfig::new(tmp.path(), "node"),
            backend.clone(),
            Arc::new(StubMounts),
        )
        .unwrap();
        let p = PodUid::new("withdrawn").unwrap();
        let key = UniqueVolumeName::csi("d", "h");
        let dir = if stage {
            mgr.paths().csi_global_dir("d", "h")
        } else {
            mgr.paths().pod_volume_dir(&p, VolumePlugin::Csi, "pv")
        };
        let pod = PodVolumes::new(p.clone(), "withdrawn", "default")
            .with_volume("data", test_csi_spec("h", "pv", "uid-original"));
        let (arrived, release) = mgr.durable_dirs().pause_once(dir.clone());
        mgr.add_pod(&pod).unwrap();
        arrived
            .recv_timeout(Duration::from_secs(5))
            .expect("journal renamed");
        let mut replacement = VolData::load(&dir).unwrap().expect("issued intent");
        assert_eq!(replacement.state, JournalState::Pending);
        assert_eq!(replacement.pv_uid, "uid-original");
        let temp = dir.join(crate::paths::VOL_DATA_TMP_FILE);
        match change {
            DuringSync::ConcurrentWrite => std::fs::write(&temp, b"in progress").unwrap(),
            DuringSync::Identical | DuringSync::Replaced => {
                if matches!(change, DuringSync::Replaced) {
                    replacement.pv_uid = "uid-replaced".into();
                }
                let d = dir.clone();
                let j = replacement.clone();
                tokio::task::spawn_blocking(move || j.store(&d))
                    .await
                    .unwrap()
                    .unwrap();
            }
        }
        mgr.hold_pod_targets(&p, &BTreeSet::from(["data".to_owned()]));
        assert!(mgr.shared.lock().exclusive.contains(&key));
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while mgr.shared.lock().exclusive.contains(&key) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancellation settled");
        assert_eq!(backend.staged.lock().unwrap().len(), usize::from(!stage));
        assert_eq!(
            VolData::load(&dir).unwrap(),
            Some(replacement.clone()),
            "cancelled operation removed a different pending identity"
        );
        if matches!(change, DuringSync::ConcurrentWrite) {
            assert_eq!(std::fs::read(&temp).unwrap(), b"in progress");
        }
        if stage && matches!(change, DuringSync::Replaced) {
            check_replaced_after_retry(&mgr, &p, &key, &dir, &replacement).await;
        }
        if stage {
            let st = mgr.shared.lock();
            let v = st.asw.volume(&key).expect("retained global journal");
            assert_ne!(v.global, GlobalMountState::NotStaged);
            assert!(
                v.stage_dispatched,
                "lost an uncertain intent on cancellation"
            );
        } else {
            assert!(mgr.pod_has_actual_volumes(&p));
            assert!(!mgr.is_pod_unmounted(&p));
        }
        mgr.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_preserves_replaced_stage_intent() {
        cancel_after_pending_replacement(true, DuringSync::Replaced).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_preserves_replaced_publication_intent() {
        cancel_after_pending_replacement(false, DuringSync::Replaced).await;
    }

    // The next stage attempt fails before the RPC because it asks for the
    // replacement UID. It cannot erase an obligation from a previous turn.
    async fn check_replaced_after_retry(
        mgr: &VolumeManager<StageRecordBackend>,
        p: &PodUid,
        key: &UniqueVolumeName,
        dir: &Path,
        replacement: &VolData,
    ) {
        let next = PodVolumes::new(p.clone(), "withdrawn", "default")
            .with_volume("data", test_csi_spec("h", "pv", "uid-replaced"));
        mgr.add_pod(&next).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if mgr.volume_status(key).is_some_and(|v| v.failures > 0) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the mismatching stage failed");
        mgr.remove_pod(p);
        // Wait for a refused unstage or the erroneous actor exit. Either
        // is observable, without assuming how long the actor takes.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let settled = {
                    let st = mgr.shared.lock();
                    !st.actors.contains_key(key)
                        || st.backoff.contains_key(&(key.clone(), Slot::Unstage))
                };
                if settled {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("settled retry or actor exit");
        assert_eq!(VolData::load(dir).unwrap().as_ref(), Some(replacement));
        assert!(
            mgr.volume_status(key).is_some(),
            "lost a retained global journal after a pre-dispatch error"
        );
        assert!(mgr.csi_volumes_in_use().iter().any(|x| x == key.as_str()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_preserves_identical_stage_replacement() {
        cancel_after_pending_replacement(true, DuringSync::Identical).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_preserves_identical_publish_replacement() {
        cancel_after_pending_replacement(false, DuringSync::Identical).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_preserves_competing_stage_write() {
        cancel_after_pending_replacement(true, DuringSync::ConcurrentWrite).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_preserves_competing_publish_write() {
        cancel_after_pending_replacement(false, DuringSync::ConcurrentWrite).await;
    }

    #[derive(Debug, Clone, Copy)]
    enum LookupChange {
        None,
        Held,
        Replaced,
        Reissued,
        Removed,
    }

    /// Drive just one actor turn. A rejected lookup may charge its own
    /// inputs, never a revision issued while the backend was suspended.
    async fn rejected_lookup(verify: bool, change: LookupChange) {
        let temp = tempfile::tempdir().unwrap();
        let pause = Arc::new((tokio::sync::Notify::new(), tokio::sync::Notify::new()));
        let backend = StageRecordBackend {
            reject_lookup: Some(Arc::clone(&pause)),
            ..StageRecordBackend::default()
        };
        let mgr = VolumeManager::new(
            VolumeManagerConfig::new(temp.path(), "node"),
            backend,
            Arc::new(StubMounts),
        )
        .unwrap();
        let key = UniqueVolumeName::csi("d", "h");
        let p = PodUid::new("waiting").unwrap();
        let pod_with = |generation| {
            let mut spec = test_csi_spec("h", "pv", "uid");
            if let VolumeSpec::Csi(c) = &mut spec {
                c.republish_generation = generation;
            }
            PodVolumes::new(p.clone(), "waiting", "default").with_volume("data", spec)
        };
        let (op, turn) = {
            let mut st = mgr.shared.lock();
            st.dsw.add_pod(&pod_with(1)).unwrap();
            st.bump_target_epoch(&p, "data");
            let v = st.asw.entry(&key, VolumePlugin::Csi, None);
            v.stage_required = Some(verify);
            v.mount_group = Some(false);
            v.stage_verify = verify;
            if verify {
                v.global = GlobalMountState::Staged;
            }
            let Plan::Run(op, turn) = plan(&st, &key, Instant::now(), None) else {
                panic!("expected a pending operation")
            };
            assert_eq!(matches!(*op, Op::Stage { verify: true, .. }), verify);
            assert_eq!(matches!(*op, Op::Publish { .. }), !verify);
            (op, turn)
        };
        let change_inputs = async {
            pause.0.notified().await;
            let mut st = mgr.shared.lock();
            match change {
                LookupChange::None => {}
                LookupChange::Held => {
                    st.held_targets
                        .insert(p.clone(), BTreeSet::from(["data".to_owned()]));
                    st.bump_target_epoch(&p, "data");
                }
                LookupChange::Replaced => {
                    st.dsw.add_pod(&pod_with(2)).unwrap();
                    st.bump_target_epoch(&p, "data");
                }
                LookupChange::Reissued => {
                    st.bump_target_epoch(&p, "data");
                }
                LookupChange::Removed => {
                    st.dsw.remove_pod(&p);
                    st.remove_pod_epochs(&p);
                }
            }
            pause.1.notify_one();
        };
        let (outcome, ()) = tokio::join!(
            preflight(&mgr.shared, &key, *op, turn.clone()),
            change_inputs
        );
        assert!(matches!(outcome, Preflight::Replan));
        let st = mgr.shared.lock();
        let v = st.asw.volume(&key).unwrap();
        let current = matches!(change, LookupChange::None);
        assert_eq!(v.failures, u32::from(current), "{change:?}");
        assert_eq!(v.last_error.is_some(), current, "{change:?}");
        assert_eq!(
            st.backoff.contains_key(&(key.clone(), turn)),
            current,
            "{change:?}"
        );
        assert_eq!(st.cursor.contains_key(&key), current, "{change:?}");
        assert_eq!(v.stage_verify, verify);
    }

    #[tokio::test]
    async fn stale_preflight_error_does_not_charge_publish() {
        for change in [
            LookupChange::None,
            LookupChange::Held,
            LookupChange::Replaced,
            LookupChange::Reissued,
            LookupChange::Removed,
        ] {
            rejected_lookup(false, change).await;
        }
    }

    #[tokio::test]
    async fn stale_preflight_error_does_not_charge_stage_verification() {
        for change in [
            LookupChange::None,
            LookupChange::Held,
            LookupChange::Replaced,
            LookupChange::Reissued,
            LookupChange::Removed,
        ] {
            rejected_lookup(true, change).await;
        }
    }

    /// Simulate a plan change between begin and the first filesystem
    /// preparation. There is no actor running during this manual turn.
    fn pending_turn(
        mgr: &VolumeManager<StageRecordBackend>,
        p: &PodUid,
        key: &UniqueVolumeName,
        stage: bool,
    ) -> (Box<Op>, BeginGuard) {
        let mut st = mgr.shared.lock();
        let spec = test_csi_spec("h", "pv", "uid-1");
        let identity = csi_identity(spec.as_csi().unwrap());
        let pod = PodVolumes::new(p.clone(), "held", "default").with_volume("data", spec);
        st.dsw.add_pod(&pod).unwrap();
        st.bump_target_epoch(p, "data");
        let v = st.asw.entry(key, VolumePlugin::Csi, Some(identity));
        v.stage_required = Some(stage);
        v.mount_group = Some(false);
        let Plan::Run(op, _) = plan(&st, key, Instant::now(), None) else {
            panic!("no setup turn");
        };
        assert_eq!(matches!(*op, Op::Stage { verify: false, .. }), stage);
        assert_eq!(matches!(*op, Op::Publish { .. }), !stage);
        let guard = begin(&mut st, key, &op);
        st.held_targets
            .insert(p.clone(), BTreeSet::from(["data".to_owned()]));
        st.bump_target_epoch(p, "data");
        (op, guard)
    }

    async fn early_cancel_with_record(stage: bool, rec: VolData, corrupt: bool) {
        let temp = tempfile::tempdir().unwrap();
        let mgr = VolumeManager::new(
            VolumeManagerConfig::new(temp.path(), "node"),
            StageRecordBackend::default(),
            Arc::new(StubMounts),
        )
        .unwrap();
        let p = PodUid::new("held").unwrap();
        let key = UniqueVolumeName::csi("d", "h");
        let (op, guard) = pending_turn(&mgr, &p, &key, stage);
        let dir = if stage {
            mgr.paths().csi_global_dir("d", "h")
        } else {
            mgr.paths().pod_volume_dir(&p, VolumePlugin::Csi, "pv")
        };
        let record = dir.join(crate::paths::VOL_DATA_FILE);
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = if corrupt {
            b"{".to_vec()
        } else {
            serde_json::to_vec(&rec).unwrap()
        };
        std::fs::write(&record, &bytes).unwrap();
        let outcome = execute(&mgr.shared, &key, &op, None, &guard).await;
        assert!(matches!(outcome, Ok(Outcome::Cancelled { .. })));
        complete(&mut mgr.shared.lock(), &key, &op, &outcome);
        assert_eq!(std::fs::read(&record).unwrap(), bytes);
        assert!(mgr.shared.backend.staged.lock().unwrap().is_empty());
        check_prior_intent(&mgr, &p, &key, stage);
        mgr.remove_pod(&p);
        if corrupt || !rec.is_current() || rec.pv_uid != "uid-1" {
            wait_for_cleanup_failure(&mgr, &key).await;
            assert_eq!(std::fs::read(&record).unwrap(), bytes);
            assert_eq!(
                mgr.shared
                    .backend
                    .teardown_calls
                    .load(std::sync::atomic::Ordering::Relaxed),
                0
            );
            assert!(mgr.csi_volumes_in_use().iter().any(|x| x == key.as_str()));
        } else {
            if !stage {
                assert!(
                    mgr.wait_for_pod_volumes_torn_down(&p, Duration::from_secs(3))
                        .await
                );
                assert!(mgr.is_pod_unmounted(&p));
            }
            wait_for_cleanup(&mgr, &key).await;
            assert!(!dir.exists());
            assert_eq!(
                mgr.shared
                    .backend
                    .teardown_calls
                    .load(std::sync::atomic::Ordering::Relaxed),
                1
            );
        }
        mgr.shutdown();
    }

    fn check_prior_intent(
        mgr: &VolumeManager<StageRecordBackend>,
        p: &PodUid,
        key: &UniqueVolumeName,
        stage: bool,
    ) {
        {
            let st = mgr.shared.lock();
            let v = st.asw.volume(key).unwrap();
            if stage {
                assert_eq!(v.global, GlobalMountState::Staging);
                assert!(v.stage_dispatched);
            } else {
                assert!(
                    !v.pods.get(p).expect("held publication").undispatched,
                    "a prior intent requires identity-checked teardown"
                );
            }
        }
        assert!(mgr.csi_volumes_in_use().iter().any(|x| x == key.as_str()));
    }

    async fn prior_intents(stage: bool) {
        use crate::journal::RECORD_FORMAT;
        let mut data = VolData {
            format: RECORD_FORMAT,
            driver_name: "d".into(),
            volume_handle: "h".into(),
            pv_name: "pv".into(),
            pv_uid: "uid-1".into(),
            state: JournalState::Pending,
            ..VolData::default()
        };
        if !stage {
            data.pod_uid = "held".into();
            data.spec_vol_id = "pv".into();
            data.alias = "data".into();
        }
        early_cancel_with_record(stage, data.clone(), false).await;
        data.ownership_owed = !stage;
        data.stage_mount_required = stage;
        early_cancel_with_record(stage, data.clone(), false).await;
        data.ownership_owed = false;
        data.ever_completed = true;
        early_cancel_with_record(stage, data.clone(), false).await;
        data.state = JournalState::Complete;
        early_cancel_with_record(stage, data.clone(), false).await;
        data.pv_uid = "changed".to_owned();
        early_cancel_with_record(stage, data.clone(), false).await;
        data.pv_uid = "uid-1".to_owned();
        data.format += 1;
        early_cancel_with_record(stage, data.clone(), false).await;
        early_cancel_with_record(stage, data, true).await;
    }

    #[tokio::test]
    async fn early_cancellation_tracks_preexisting_global_journals() {
        prior_intents(true).await;
    }

    #[tokio::test]
    async fn early_cancellation_tracks_and_releases_preexisting_pod_journals() {
        prior_intents(false).await;
    }

    async fn wait_for_cleanup_failure(
        mgr: &VolumeManager<StageRecordBackend>,
        key: &UniqueVolumeName,
    ) {
        let mut rx = mgr.shared.changed.subscribe();
        tokio::time::timeout(Duration::from_secs(4), async {
            while !mgr.volume_status(key).is_some_and(|v| v.failures > 0) {
                rx.changed().await.unwrap();
            }
        })
        .await
        .expect("cleanup obligation was forgotten");
    }

    async fn wait_for_cleanup(mgr: &VolumeManager<StageRecordBackend>, key: &UniqueVolumeName) {
        let mut rx = mgr.shared.changed.subscribe();
        tokio::time::timeout(Duration::from_secs(5), async {
            while mgr.volume_status(key).is_some() {
                rx.changed().await.unwrap();
            }
        })
        .await
        .expect("cleanup never completed");
    }

    /// The journal has gone but the target directory cannot yet be removed.
    /// Keep the volume visible and retry without a driver operation.
    async fn blocked_layout(stage: bool, early: bool) {
        let temp = tempfile::tempdir().unwrap();
        let mgr = VolumeManager::new(
            VolumeManagerConfig::new(temp.path(), "node"),
            StageRecordBackend::default(),
            Arc::new(StubMounts),
        )
        .unwrap();
        let p = PodUid::new("held").unwrap();
        let key = UniqueVolumeName::csi("d", "h");
        let (op, guard) = pending_turn(&mgr, &p, &key, stage);
        let (dir, leaf) = if stage {
            (
                mgr.paths().csi_global_dir("d", "h"),
                crate::paths::CSI_GLOBAL_MOUNT_DIR,
            )
        } else {
            (
                mgr.paths().pod_volume_dir(&p, VolumePlugin::Csi, "pv"),
                CSI_MOUNT_DIR,
            )
        };
        std::fs::create_dir_all(dir.join(leaf)).unwrap();
        let marker = dir.join(leaf).join("in-use");
        std::fs::write(&marker, b"keep").unwrap();
        let outcome = if early {
            execute(&mgr.shared, &key, &op, None, &guard).await
        } else {
            Ok(Outcome::Cancelled {
                intent: cleanup_unlinked(&dir, leaf),
                stage_had_pv: false,
                publish_prev_state: None,
            })
        };
        assert!(matches!(
            outcome,
            Ok(Outcome::Cancelled {
                intent: CancelledIntent::Layout,
                ..
            })
        ));
        complete(&mut mgr.shared.lock(), &key, &op, &outcome);
        mgr.remove_pod(&p);
        wait_for_cleanup_failure(&mgr, &key).await;
        assert_eq!(std::fs::read(&marker).unwrap(), b"keep");
        assert!(mgr.csi_volumes_in_use().iter().any(|x| x == key.as_str()));
        if !stage {
            assert!(mgr.pod_has_actual_volumes(&p));
            assert!(!mgr.is_pod_unmounted(&p));
        }
        std::fs::remove_file(&marker).unwrap();
        wait_for_cleanup(&mgr, &key).await;
        assert!(!dir.exists());
        assert!(mgr.is_pod_unmounted(&p));
        assert!(mgr.csi_volumes_in_use().is_empty());
        assert_eq!(
            mgr.shared
                .backend
                .teardown_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        mgr.shutdown();
    }

    #[tokio::test]
    async fn cancelled_cleanup_retries_stage_layout_without_unstage() {
        blocked_layout(true, false).await;
        blocked_layout(true, true).await;
    }

    #[tokio::test]
    async fn cancelled_cleanup_retries_target_layout_without_unpublish() {
        blocked_layout(false, false).await;
        blocked_layout(false, true).await;
    }
}
