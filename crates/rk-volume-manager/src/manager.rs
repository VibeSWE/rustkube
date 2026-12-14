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
//! from its pod-local volume alias. Pods are recorded as consumers of the
//! global stage in its journal *before* `NodeStageVolume` / each staged
//! `NodePublishVolume`; the last consumer(s) stay pinned
//! ([`VolumeManager::is_pod_unmounted`] is `false`) until the global unstage
//! and its cleanup succeed, across restarts.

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
use crate::error::{Error, ErrorKind, Result};
use crate::fsops::{self, MemoryBacking, MemoryPolicy};
use crate::journal::{DurableDirs, JournalState, VolData};
use crate::mountinfo::{MountInfoSource, MountTable};
use crate::observe::{self, Observed, Root};
use crate::paths::{CSI_MOUNT_DIR, KubeletPaths, VOL_DATA_TMP_FILE};
use crate::reconstruct::{ReconstructionReport, Rescan, reconstruct, rescan_pod_tree};
use crate::state::{
    ActualPodMount, ActualStateOfWorld, ActualVolume, CsiIdentity, DesiredMount,
    DesiredStateOfWorld, DesiredVolume, GlobalMountState, PodMountState, VolumeStatus,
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
    /// completes without an I/O error; that re-scan loads and
    /// adopts the journals it was hiding, and only then does the hold
    /// degrade to a [`HoldKind::Mount`] hold. An empty mount table alone
    /// never clears it.
    Unreadable,
}

/// One schedulable unit of a volume actor, with its own back-off.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Slot {
    /// The durable stage owner record ([`Op::Record`]).
    Record,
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
    /// The hold re-scanner task (see [`run_hold_rescanner`]), while any
    /// hold (of either kind) or pending orphan exists.
    rescanner: Option<AbortHandle>,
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
    /// Teardown of reconstructed state is allowed.
    populated: bool,
    /// Pods the kubelet removed explicitly ([`VolumeManager::remove_pod`])
    /// since they were last added: their reconstructed publications and
    /// stage pins may be released before the whole desired state is
    /// populated, so one pod's deletion never waits on another pod that
    /// was not re-added yet (or is temporarily unplannable). Entries leave
    /// once the pod is added again or holds nothing any more.
    released: BTreeSet<PodUid>,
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
    closed: bool,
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
        /// Pods the stage is for (journaled before the RPC).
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
    },
    Unpublish {
        pod: PodUid,
        plugin: VolumePlugin,
        csi: Option<CsiIdentity>,
        dir_name: String,
        /// The pod is a (still pinned) consumer of the global stage: it is
        /// persisted in the global journal before the pod journal goes.
        staged: bool,
    },
    /// Durably rewrites the stage owners in the global journal, in one
    /// atomic step: the desired pods not pinned yet (`pin`) and every
    /// in-memory owner (`keep`) added, the released ones
    /// ([`crate::ActualVolume::retiring`]) removed.
    Record {
        csi: CsiIdentity,
        pin: Vec<PodUid>,
        keep: Vec<PodUid>,
        retire: Vec<PodUid>,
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
    /// A legacy ambiguous publication ([`ActualPodMount::legacy`]),
    /// decided by the pod's runtime use.
    Legacy(RuntimeUse),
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
        Some(m) if m.legacy && m.state == PodMountState::Publishing => Live::Legacy(dm.runtime_use),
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
/// rc17 audit2 RC16FC-05-I (upstream `local` `SetUpAt`: a volume in use
/// keeps its ownership): an rc16 `pending` journal without
/// `rkOwnershipOwed` on a live target is republished without a walk while
/// the pod's sandbox runs, set up as a first bind only when no sandbox
/// exists, and held while that is unknown, whatever the current `fsGroup`
/// policy: the classification (in memory, and the untouched legacy journal
/// on disk) survives failed attempts and policy changes until a republish
/// verifies and finalizes it. A confirmed-lost target (rc17 audit2
/// RC16FC-05-J-repair) is a first setup whose walk follows the same rule.
///
/// # Errors
/// A legacy publication whose pod's runtime use is unknown, or a lost one
/// that would owe a walk (held).
fn publish_decision(how: Live, walk: bool, target: &Path) -> Result<(bool, bool)> {
    match how {
        Live::Yes | Live::Legacy(RuntimeUse::InUse) => Ok((true, false)),
        Live::Legacy(RuntimeUse::Unknown) => Err(legacy_held(target)),
        // Only the walk needs the pod's runtime use: with nothing to walk
        // the lost target is set up again at once.
        Live::Lost(RuntimeUse::Unknown) if walk => Err(lost_held(target)),
        Live::Lost(RuntimeUse::InUse) => Ok((false, false)),
        Live::No
        | Live::Legacy(RuntimeUse::NotInUse)
        | Live::Lost(RuntimeUse::NotInUse | RuntimeUse::Unknown) => Ok((false, walk)),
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

/// The earliest end of a back-off of `key` after `now`.
fn next_retry(st: &State, key: &UniqueVolumeName, now: Instant) -> Option<Instant> {
    st.backoff
        .iter()
        .filter(|((k, _), b)| k == key && b.until > now)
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
        Op::Record { .. } => (Slot::Record, false),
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

enum Outcome {
    Done,
    Caps(NodeCapabilities),
    /// A stage verify found the stage lost: recorded as a mount point,
    /// no longer one (or another root is there).
    StageLost,
    /// A completed stage: whether it is a mount point, and its root.
    Staged(bool, Option<Root>),
    /// A completed CSI publish and the root its target opens to.
    Published(Root),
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
/// preflight). Otherwise the stage owner record goes first, then target
/// slots take turns round-robin after the volume's cursor, a slot in
/// back-off being skipped; with nothing left to publish, the unstage.
fn plan(st: &State, key: &UniqueVolumeName, now: Instant, only: Option<&Slot>) -> Plan {
    let desired = st.dsw.volume(key);
    let actual = st.asw.volume(key);
    if desired.is_none() && actual.is_none() {
        return Plan::Exit;
    }
    let ready = |slot: &Slot, unpublish: bool| slot_ready(st, key, slot, unpublish, now);
    if only.is_none() {
        if let Some(op) = actual.and_then(|a| record_step(a, desired)) {
            if ready(&Slot::Record, false) {
                return Plan::Run(Box::new(op), Slot::Record);
            }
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
        Slot::Verify => return verify_op(desired?, actual?),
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
        if stale.is_some() {
            return Some(Op::Unpublish {
                pod: pod.clone(),
                plugin: a.plugin,
                csi: a.csi.clone(),
                dir_name: dir.to_owned(),
                staged: a.consumers.contains(pod),
            });
        }
    }
    setup_op(desired?, actual, pod, want?)
}

/// The setup `pod` (desired mount `dm`) needs: the driver's capabilities
/// and the stage first, then its publish when it is not `Published`
/// (`requiresRepublish` and changed built-in payloads included).
fn setup_op(
    d: &DesiredVolume,
    actual: Option<&ActualVolume>,
    pod: &PodUid,
    dm: &DesiredMount,
) -> Option<Op> {
    let mut staged = false;
    let mut mount_group = false;
    if let VolumeSpec::Csi(c) = &*d.spec {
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
                return Some(stage_op(d, c, mg, false));
            }
            staged = true;
        }
    }
    let is_csi = d.spec.as_csi().is_some();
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
                || (!is_csi && m.applied.as_ref().is_none_or(|ap| **ap != *dm.spec))
        }
    };
    needs.then(|| Op::Publish {
        pod: pod.clone(),
        mount: dm.clone(),
        staged,
        mount_group,
        live: live_kind(have.filter(|_| is_csi), dm),
    })
}

/// The `NodeStageVolume` of `d` (spec `c`) for every desired pod.
fn stage_op(d: &DesiredVolume, c: &CsiVolumeSpec, mount_group: bool, verify: bool) -> Op {
    Op::Stage {
        spec: c.clone(),
        consumers: d.pods.keys().cloned().collect(),
        mount_group: if mount_group {
            d.pods.values().find_map(|m| m.fs_group)
        } else {
            None
        },
        verify,
    }
}

/// The stage verify of a staged volume ([`ActualVolume::stage_verify`]).
fn verify_op(d: &DesiredVolume, a: &ActualVolume) -> Option<Op> {
    let VolumeSpec::Csi(c) = &*d.spec else {
        return None;
    };
    let staged = a.stage_verify
        && a.global == GlobalMountState::Staged
        && a.stage_required == Some(true)
        && !c.ephemeral;
    staged.then(|| stage_op(d, c, a.mount_group == Some(true), true))
}

/// With every target settled: the unstage of a stage nobody wants or
/// publishes any more (`ready`: the unstage slot is not backing off), or
/// the actor's exit. A reconstructed stage is released only once the
/// desired state is populated, or every pin on it belongs to a pod the
/// kubelet removed or that a complete pod list proved departed, or (no pin
/// at all) a complete pod list confirmed it unowned (rc17 audit2
/// RC16FC-05-D). `NodeUnstageVolume` itself still waits for every
/// unresolved hold and for any publication a re-scan adopts.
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
    let pinned = !a.consumers.is_empty();
    let releasable = st.populated
        || !a.reconstructed
        || (pinned
            && a.consumers
                .iter()
                .all(|c| st.released.contains(c) || a.departed.contains(c)))
        || (!pinned && a.unowned_confirmed);
    match &a.csi {
        Some(csi) if releasable && ready(&Slot::Unstage) => {
            Plan::Run(Box::new(Op::Unstage { csi: csi.clone() }), Slot::Unstage)
        }
        _ => Plan::Idle,
    }
}

/// The [`Op::Record`] of a staged volume's owner record: desired pods not
/// pinned yet (a successor is durable before any owner can be retired), and
/// released owners still listed (not re-added since). An owner is retired
/// only together with every remaining owner, in one atomic write.
fn record_step(a: &ActualVolume, desired: Option<&DesiredVolume>) -> Option<Op> {
    let csi = a.csi.as_ref().filter(|c| !c.ephemeral)?;
    let pin: Vec<PodUid> = match desired {
        Some(d) if a.global == GlobalMountState::Staged && a.stage_required == Some(true) => d
            .pods
            .keys()
            .filter(|p| !a.consumers.contains(*p))
            .cloned()
            .collect(),
        _ => Vec::new(),
    };
    let keep: Vec<PodUid> = a.consumers.iter().cloned().collect();
    let retire: Vec<PodUid> = if keep.is_empty() && pin.is_empty() {
        Vec::new()
    } else {
        a.retiring
            .iter()
            .filter(|p| !a.consumers.contains(*p))
            .cloned()
            .collect()
    };
    (!pin.is_empty() || !retire.is_empty()).then(|| Op::Record {
        csi: csi.clone(),
        pin,
        keep,
        retire,
    })
}

/// Whether a (possibly reconstructed) publication of `pod` may be torn
/// down: always for one this manager made; for a reconstructed one once the
/// desired state is populated or the kubelet removed that pod explicitly.
fn may_release(st: &State, pod: &PodUid, reconstructed: bool) -> bool {
    st.populated || !reconstructed || st.released.contains(pod)
}

/// Releases stage consumers that no longer need the stage while some other
/// pod still holds it (desired or publication present). The last holder(s)
/// stay pinned until the global unstage + cleanup succeed. Before the
/// desired state is populated only pods the kubelet removed explicitly are
/// released (a reconstructed consumer may still be re-added), so deleting
/// one pod never waits on another pod's reconstructed publication.
/// Returns whether anything changed.
fn prune_consumers(st: &mut State, key: &UniqueVolumeName) -> bool {
    let populated = st.populated;
    let released = &st.released;
    let desired = st.dsw.volume(key);
    let Some(v) = st.asw.volume_mut(key) else {
        return false;
    };
    let wanted = |p: &PodUid| desired.is_some_and(|d| d.pods.contains_key(p));
    let any_holder = desired.is_some_and(|d| !d.pods.is_empty()) || v.has_publications();
    if !any_holder || v.consumers.is_empty() {
        return false;
    }
    let (keep, dropped): (BTreeSet<PodUid>, BTreeSet<PodUid>) =
        v.consumers.iter().cloned().partition(|c| {
            wanted(c)
                || v.holds_pod(c)
                || !(populated || released.contains(c) || v.departed.contains(c))
        });
    // The last pin stays until the stage's own unstage and cleanup: a
    // desired pod that is not pinned yet (its publish held before it
    // began) is no holder, and nothing is released while nobody else is
    // pinned (rc17 audit2 RC16FC-05-D).
    if dropped.is_empty() || keep.is_empty() {
        return false;
    }
    v.consumers = keep;
    v.departed.retain(|p| !dropped.contains(p));
    // The global journal still lists them: the actor removes them durably
    // together with every remaining owner ([`Op::Record`]), so a released
    // pod never pins the stage again after a restart.
    if v.csi.as_ref().is_some_and(|c| !c.ephemeral) {
        v.retiring.extend(dropped);
    }
    true
}

/// Marks the transitional ASW state for `op`.
fn begin(st: &mut State, key: &UniqueVolumeName, op: &Op) {
    match op {
        Op::Capabilities { .. } => {}
        // The pins in flight hold the volume until the write's outcome is
        // reconciled (rc17 audit2 RC16FC-05-D-record).
        Op::Record { pin, .. } => {
            if let Some(v) = st.asw.volume_mut(key) {
                v.recording.extend(pin.iter().cloned());
            }
        }
        Op::Stage {
            spec,
            consumers,
            verify,
            ..
        } => {
            let v = st
                .asw
                .entry(key, VolumePlugin::Csi, Some(csi_identity(spec)));
            // A stage verify keeps the stage `Staged`: siblings keep
            // publishing through it.
            if !*verify {
                v.global = GlobalMountState::Staging;
            }
            v.consumers.extend(consumers.iter().cloned());
            v.retiring.retain(|p| !consumers.contains(p));
            v.departed.retain(|p| !consumers.contains(p));
        }
        Op::Unstage { .. } => {
            if let Some(v) = st.asw.volume_mut(key) {
                v.global = GlobalMountState::Unstaging;
            }
        }
        Op::Publish {
            pod,
            mount,
            staged,
            live,
            ..
        } => {
            let spec = &mount.spec;
            let v = st
                .asw
                .entry(key, spec.plugin(), spec.as_csi().map(csi_identity));
            if *staged {
                v.consumers.insert(pod.clone());
                v.retiring.remove(pod);
                v.departed.remove(pod);
            }
            let m = v.pods.entry(pod.clone()).or_insert_with(|| ActualPodMount {
                dir_name: mount.dir_name.clone(),
                spec_name: mount.spec_name.clone(),
                state: PodMountState::Publishing,
                applied: None,
                reconstructed: false,
                recovered: false,
                remount: false,
                legacy: false,
                root: None,
                lost: false,
                refreshing: false,
            });
            // The planner never retargets an existing publication (its
            // directory is the only record of where it is mounted).
            debug_assert_eq!(m.dir_name, mount.dir_name);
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
                m.legacy = false;
            }
        }
    }
}

/// Records the outcome of `op`.
fn complete(st: &mut State, key: &UniqueVolumeName, op: &Op, result: &Result<Outcome>) {
    if let Op::Capabilities { driver } = op {
        // Always materialize the entry so a failed probe (e.g. driver not yet
        // registered) is visible through `last_error` / `failures`.
        let identity = st
            .dsw
            .volume(key)
            .and_then(|d| d.spec.as_csi().map(csi_identity))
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
    let desired_pods: BTreeSet<PodUid> = st
        .dsw
        .volume(key)
        .map(|d| d.pods.keys().cloned().collect())
        .unwrap_or_default();
    let Some(v) = st.asw.volume_mut(key) else {
        return;
    };
    let mut released = false;
    match (op, result) {
        // Confirmed loss: re-staged as a first stage.
        (Op::Stage { verify: true, .. }, Ok(Outcome::StageLost)) => demote_stage(v),
        (Op::Stage { verify, .. }, Ok(outcome)) => {
            v.global = GlobalMountState::Staged;
            v.stage_verify = false;
            if let Outcome::Staged(mounted, root) = outcome {
                v.stage_mounted = Some(*mounted);
                if !*verify || v.stage_root.is_none() {
                    v.stage_root.clone_from(root);
                }
            }
        }
        (Op::Unstage { .. }, Ok(_)) => {
            // Unstage *and* the global dir cleanup succeeded: release every
            // consumer still pinned to the stage.
            v.global = GlobalMountState::NotStaged;
            v.consumers.clear();
            v.departed.clear();
            // The global journal is gone with the stage.
            v.retiring.clear();
            v.recording.clear();
            v.stage_mounted = None;
            v.stage_root = None;
        }
        (Op::Record { pin, retire, .. }, Ok(_)) => {
            v.retiring.retain(|p| !retire.contains(p));
            v.recording.retain(|p| !pin.contains(p));
            // Durable now: pinned owners of the stage, also a pod removed
            // while the write was in flight (the kubelet's removal marked
            // it released): its release obligation is kept until a durable
            // retirement or the final unstage (rc17 audit2
            // RC16FC-05-D-record).
            if v.global != GlobalMountState::NotStaged {
                v.consumers.extend(pin.iter().cloned());
                v.retiring.retain(|p| !pin.contains(p));
                v.departed.retain(|p| !pin.contains(p));
            }
            released = true;
        }
        (Op::Record { pin, .. }, Err(_)) => {
            v.recording.retain(|p| !pin.contains(p));
            // The write may have reached the disk: a pin its pod no longer
            // wants is retired durably rather than forgotten.
            if v.global != GlobalMountState::NotStaged {
                for p in pin {
                    if !desired_pods.contains(p) {
                        v.retiring.insert(p.clone());
                    }
                }
            }
        }
        (Op::Publish { pod, mount, .. }, Ok(outcome)) => {
            if let Some(m) = v.pods.get_mut(pod) {
                m.state = PodMountState::Published;
                m.applied = Some(Arc::clone(&mount.spec));
                m.reconstructed = false;
                m.recovered = false;
                m.remount = false;
                m.legacy = false;
                m.lost = false;
                m.refreshing = false;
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
            released = true;
        }
        _ => {}
    }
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
    if released {
        prune_consumers(st, key);
    }
}

/// A confirmed stage loss: re-staged as a first stage (journal first),
/// every staged publish waiting for it.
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
            },
        );
    }

    fn snapshot_mounts(&self) -> Result<MountTable> {
        self.mounts.snapshot().map_err(Error::from)
    }

    fn global_journal(&self, spec: &CsiVolumeSpec, consumers: &[PodUid]) -> VolData {
        let mut j = VolData {
            driver_name: spec.driver.clone(),
            volume_handle: spec.volume_handle.clone(),
            node_name: self.config.node_name.clone(),
            pv_name: spec.pv_name.clone().unwrap_or_default(),
            volume_lifecycle_mode: "Persistent".to_owned(),
            state: JournalState::Pending,
            ..VolData::default()
        };
        let pods: Vec<String> = consumers.iter().map(|p| p.as_str().to_owned()).collect();
        j.merge_consumers(&pods);
        j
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
        Op::Stage { .. } | Op::Unstage { .. } | Op::Publish { .. } | Op::Unpublish { .. }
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

async fn run_actor<B: VolumeBackend>(
    shared: Arc<Shared<B>>,
    key: UniqueVolumeName,
    notify: Arc<Notify>,
) {
    loop {
        let now = Instant::now();
        let (step, pruned, wake) = {
            let mut st = shared.lock();
            let pruned = prune_consumers(&mut st, &key);
            drop_stale_backoff(&mut st, &key);
            match plan_paced(&shared, &mut st, &key, now) {
                Plan::Exit => {
                    st.asw.prune(&key);
                    st.actors.remove(&key);
                    st.expanded.remove(&key);
                    st.backoff.retain(|(k, _), _| *k != key);
                    st.cursor.remove(&key);
                    drop(st);
                    shared.bump();
                    return;
                }
                // Idle until nudged, or until a slot's back-off ends.
                Plan::Idle => (None, pruned, next_retry(&st, &key, now)),
                // Never (re)stage, publish or tear down under an in-flight
                // `NodeExpandVolume`; its lease wakes this actor when done.
                Plan::Run(op, _) if st.expanding.contains(&key) && excludes_expansion(&op) => {
                    (None, pruned, None)
                }
                Plan::Run(op, turn) if refresh_request(&op).is_some() => {
                    (Some(Step::Refresh(op, turn)), pruned, None)
                }
                Plan::Run(op, turn) => {
                    begin(&mut st, &key, &op);
                    if excludes_expansion(&op) {
                        st.exclusive.insert(key.clone());
                    }
                    (Some(Step::Begun(op, turn, None)), pruned, None)
                }
            }
        };
        let (op, turn, fresh) = match step {
            None => {
                if pruned {
                    shared.bump();
                }
                match wake {
                    Some(at) => drop(tokio::time::timeout_at(at, notify.notified()).await),
                    None => notify.notified().await,
                }
                continue;
            }
            Some(Step::Begun(op, turn, fresh)) => (*op, turn, fresh.map(|f| *f)),
            Some(Step::Refresh(op, turn)) => match observe_first(&shared, &key, &op, &turn).await {
                // Local evidence first (rc17 audit2 r7 R1): a loss or an
                // unreadable root is acted on before any API preflight.
                Before::Replan => {
                    shared.bump();
                    continue;
                }
                Before::Proceed => match preflight(&shared, &key, *op, turn).await {
                    Preflight::Begun(op, turn, fresh) => (*op, turn, fresh.map(|f| *f)),
                    // Held (its own slot backs off) or moved: plan again.
                    Preflight::Replan => {
                        shared.bump();
                        continue;
                    }
                },
            },
        };
        shared.bump();
        let result = execute(&shared, &key, &op, fresh.as_ref()).await;
        {
            let mut st = shared.lock();
            complete(&mut st, &key, &op, &result);
            st.exclusive.remove(&key);
            if result.is_ok() && matches!(op, Op::Unstage { .. }) {
                st.expanded.remove(&key);
            }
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
                        until: Instant::now() + shared.config.max_target_backoff.saturating_mul(6),
                        granted: false,
                    },
                );
            }
            if ends_turn(&op) {
                st.cursor.insert(key.clone(), turn);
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
    let (stage, target) = match op {
        Op::Stage { verify: true, .. } => (true, None),
        Op::Publish {
            pod,
            mount,
            staged,
            live,
            ..
        } => {
            let existing = matches!(live, Live::Yes | Live::Legacy(_));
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
    let (staging, root) = {
        let st = shared.lock();
        let Some(v) = st.asw.volume(key) else {
            return Seen::NotApplicable;
        };
        let Some(csi) = v.csi.as_ref() else {
            return Seen::NotApplicable;
        };
        if v.stage_required == Some(false) || v.global != GlobalMountState::Staged {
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
        )
    };
    let s = Arc::clone(shared);
    let seen = blocking(move || {
        let mounted = s.mounts.snapshot().map(|t| t.is_mount_point(&staging));
        Ok(observe::observe(&staging, root.as_ref(), mounted))
    })
    .await;
    Seen::Observed(seen.unwrap_or_else(|e| Observed::Unknown(e.to_string())))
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

/// The desired pods of `keys` changed (added, updated or removed):
/// level-triggered ownership reconciliation (rc17 audit2
/// RC16FC-05-D-reconcile, r7 R3). A volume desired again loses an earlier
/// "confirmed unowned" verdict; a reconstructed stage that nobody pins,
/// wants or publishes any more asks the caller for its complete pod list
/// again ([`VolumeManager::reconcile_signal`]). A desired volume of an
/// unrecorded stage's driver and handle hash adopts it.
fn desires_changed<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    st: &mut State,
    keys: &[UniqueVolumeName],
) {
    let mut ask = false;
    for key in keys {
        let desired = st.dsw.volume(key).is_some_and(|d| !d.pods.is_empty());
        if desired {
            adopt_unrecorded(shared, st, key);
        }
        let Some(v) = st.asw.volume_mut(key) else {
            continue;
        };
        if desired {
            v.unowned_confirmed = false;
        } else if v.reconstructed
            && v.consumers.is_empty()
            && v.recording.is_empty()
            && v.global != GlobalMountState::NotStaged
            && !v.has_publications()
            && !v.unowned_confirmed
        {
            ask = true;
        }
    }
    if ask {
        shared.reconcile.send_modify(|n| *n = n.wrapping_add(1));
    }
}

/// rc17 r7 I3: an unrecorded mounted stage of the desired volume `key`
/// (same driver, `sha256(volume handle)` naming its directory) is adopted:
/// the registration proves its identity, so it becomes a reconstructed
/// `Staged` volume whose root is recorded now; its global record is
/// recreated durably from that proof by its first owner credit
/// ([`credit_owners`]). An unreadable root leaves it unrecorded (held).
fn adopt_unrecorded<B>(shared: &Shared<B>, st: &mut State, key: &UniqueVolumeName) {
    let Some(csi) = st
        .dsw
        .volume(key)
        .and_then(|d| d.spec.as_csi())
        .filter(|c| !c.ephemeral && c.pv_name.is_some())
    else {
        return;
    };
    let id = (
        csi.driver.clone(),
        crate::paths::sha256_hex(csi.volume_handle.as_bytes()),
    );
    if !st.unrecorded.contains_key(&id) || st.asw.volume(key).is_some() {
        return;
    }
    let staging = shared
        .paths
        .csi_staging_path(&csi.driver, &csi.volume_handle);
    let Ok(root) = observe::capture(&staging) else {
        return;
    };
    let identity = csi_identity(csi);
    st.unrecorded.remove(&id);
    let v = st.asw.entry(key, VolumePlugin::Csi, Some(identity));
    v.global = GlobalMountState::Staged;
    v.stage_required = Some(true);
    v.reconstructed = true;
    v.stage_mounted = Some(true);
    v.stage_root = Some(root);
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
    m.legacy = false;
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
    /// CSI spec, if any), in the turn of the slot.
    Begun(Box<Op>, Slot, Option<Box<CsiVolumeSpec>>),
    /// A CSI stage / publish whose spec is re-derived first ([`preflight`]).
    Refresh(Box<Op>, Slot),
}

enum Preflight {
    /// The op passed re-planning and [`begin`] ran; the refreshed spec the
    /// RPCs use instead of the planned one (kept out of the actual state:
    /// `applied` records the desired spec, and a refreshed spec may carry
    /// secrets).
    Begun(Box<Op>, Slot, Option<Box<CsiVolumeSpec>>),
    /// The backend held the operation (its slot backs off, its turn ends)
    /// or the state moved while the backend was asked: plan again.
    Replan,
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
        Op::Publish { pod, mount, .. } => match &*mount.spec {
            VolumeSpec::Csi(c) => Some((
                "NodePublishVolume",
                CsiOperation::Publish { pod: pod.clone() },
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
            },
            Op::Publish {
                pod: p2,
                mount: d2,
                staged: s2,
                mount_group: m2,
                live: l2,
            },
        ) => pod == p2 && mount == d2 && staged == s2 && mount_group == m2 && live == l2,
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
    let refreshed = shared.backend.refresh_spec(request, spec).await;
    let mut st = shared.lock();
    let refreshed = match refreshed {
        Ok(r) => r,
        Err(status) => {
            let identity = csi_identity(spec);
            let v = st.asw.entry(key, VolumePlugin::Csi, Some(identity));
            v.failures = v.failures.saturating_add(1);
            v.last_error = Some(Error::csi(name, status).to_string());
            let still = match &turn {
                Slot::Target(pod, dir) => st
                    .dsw
                    .volume(key)
                    .and_then(|d| d.pods.get(pod))
                    .is_some_and(|m| m.dir_name == *dir),
                _ => true,
            };
            if still {
                let (slot, unpublish) = charge(&op, &turn);
                shared.record_slot(&mut st, key, &slot, unpublish, false);
            }
            if ends_turn(&op) {
                st.cursor.insert(key.clone(), turn);
            }
            return Preflight::Replan;
        }
    };
    prune_consumers(&mut st, key);
    let op = match plan(&st, key, Instant::now(), Some(&turn)) {
        Plan::Run(again, _) if same_op(&op, &again) && !st.expanding.contains(key) => *again,
        _ => return Preflight::Replan,
    };
    begin(&mut st, key, &op);
    st.exclusive.insert(key.clone());
    Preflight::Begun(Box::new(op), turn, refreshed.map(Box::new))
}

async fn execute<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    op: &Op,
    fresh: Option<&CsiVolumeSpec>,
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
            consumers,
            mount_group,
            verify,
        } => {
            if *verify
                && matches!(
                    observe_stage(shared, key).await,
                    Seen::Observed(Observed::Lost(_))
                )
            {
                return Ok(Outcome::StageLost);
            }
            stage(shared, fresh.unwrap_or(spec), consumers, *mount_group)
                .await
                .map(|(mounted, root)| Outcome::Staged(mounted, root))
        }
        Op::Unstage { csi } => unstage(shared, csi).await.map(|()| Outcome::Done),
        Op::Publish {
            pod,
            mount,
            staged,
            mount_group,
            live,
        } => match &*mount.spec {
            VolumeSpec::Csi(c) => {
                let how = PublishHow {
                    staged: *staged,
                    mount_group: *mount_group,
                    live: *live,
                };
                publish_csi(shared, key, pod, fresh.unwrap_or(c), mount, how)
                    .await
                    .map(Outcome::Published)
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
            dir_name,
            staged,
        } => match csi {
            Some(csi) => unpublish_csi(shared, pod, csi, dir_name, *staged)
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
        Op::Record {
            csi,
            pin,
            keep,
            retire,
        } => {
            let s = Arc::clone(shared);
            let global = shared.paths.csi_global_dir(&csi.driver, &csi.volume_handle);
            let keep: Vec<PodUid> = keep.iter().chain(pin).cloned().collect();
            let retire = retire.clone();
            let proof = stage_proof(shared, &shared.lock(), key);
            blocking(move || credit_owners(&s, &global, &keep, &retire, proof.as_ref()))
                .await
                .map(|()| Outcome::Done)
        }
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

async fn stage<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    spec: &CsiVolumeSpec,
    consumers: &[PodUid],
    mount_group: Option<u32>,
) -> Result<(bool, Option<Root>)> {
    let staging = shared
        .paths
        .csi_staging_path(&spec.driver, &spec.volume_handle);
    {
        let s = Arc::clone(shared);
        let journal = shared.global_journal(spec, consumers);
        blocking(move || fsops::prepare_stage(&s.root, &s.paths, &s.durable, &journal)).await?;
    }
    let req = NodeStageVolumeRequest {
        volume_id: spec.volume_handle.clone(),
        publish_context: spec.publish_context.clone(),
        staging_target_path: staging.to_string_lossy().into_owned(),
        volume_capability: Some(spec.capability(mount_group)),
        secrets: spec.stage_secrets.clone(),
        volume_context: spec.volume_attributes.clone(),
    };
    let secret_bearing = !req.secrets.is_empty();
    shared
        .backend
        .node_stage_volume(&spec.driver, req)
        .await
        .map_err(|s| {
            let s = scrub_csi_status(s, &spec.stage_secrets, None);
            csi_op_error("NodeStageVolume", s, secret_bearing)
        })?;
    let dir = shared
        .paths
        .csi_global_dir(&spec.driver, &spec.volume_handle);
    let s = Arc::clone(shared);
    blocking(move || {
        let mounted = s.snapshot_mounts()?.is_mount_point(&staging);
        // The root of a mounted stage, for every later observation (an
        // unreadable one stays unknown: staged publishes then hold).
        let root = mounted.then(|| observe::capture(&staging).ok()).flatten();
        fsops::set_stage_complete(&dir, mounted)?;
        Ok((mounted, root))
    })
    .await
}

/// Adopts the publications a successful re-scan of a previously unreadable
/// `pods/` directory discovered, without ever replacing an in-memory
/// publication of the same pod at the same directory. Stage consumers are
/// kept only while the in-memory stage still exists. Returns the touched
/// volume keys.
fn adopt_rescanned(st: &mut State, found: &ActualStateOfWorld) -> Vec<UniqueVolumeName> {
    let mut touched = Vec::new();
    for (key, fv) in found.iter() {
        let v = st.asw.entry(key, fv.plugin, fv.csi.clone());
        if v.stage_required.is_none() {
            v.stage_required = fv.stage_required;
        }
        let mut changed = false;
        for (pod, m) in fv.publications() {
            changed |= v.adopt(pod.clone(), m.clone());
        }
        if v.global != GlobalMountState::NotStaged {
            for c in &fv.consumers {
                changed |= v.consumers.insert(c.clone());
            }
        }
        if changed {
            touched.push(key.clone());
        }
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

/// A driver-confirmed publication: `Published`, or a recovered one (its
/// `complete` journal was driver-confirmed before the restart) awaiting
/// its republish. Only these attribute a live mount.
fn confirmed(m: &ActualPodMount) -> bool {
    m.state == PodMountState::Published || (m.recovered && m.state == PodMountState::Publishing)
}

/// `requiresRepublish` (upstream `MarkRemountRequired` when the kubelet
/// re-processes a pod): every `Published` CSI publication of `pod` whose
/// desired spec asks for it is published again.
fn mark_remount_required(st: &mut State, pod: &PodUid, keys: &[UniqueVolumeName]) {
    let State { dsw, asw, .. } = st;
    for key in keys {
        let Some(want) = dsw.volume(key).and_then(|d| d.pods.get(pod)) else {
            continue;
        };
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
async fn check_unresolved_holds<B: VolumeBackend>(shared: &Arc<Shared<B>>) -> Result<()> {
    let _scan = shared.scan.lock().await;
    let (holds, pending, epoch) = {
        let st = shared.lock();
        if st.holds.is_empty() && st.pending_orphans.is_empty() {
            return Ok(());
        }
        let holds: Vec<(PathBuf, HoldKind)> =
            st.holds.iter().map(|(p, k)| (p.clone(), *k)).collect();
        let pending: Vec<(PodUid, String, PathBuf)> = st
            .pending_orphans
            .iter()
            .map(|(pod, name)| {
                let dir = shared.paths.pod_volume_dir(pod, VolumePlugin::Csi, name);
                (pod.clone(), name.clone(), dir)
            })
            .collect();
        (holds, pending, st.hold_epoch)
    };
    let unreadable: Vec<PathBuf> = holds
        .iter()
        .filter(|(_, k)| *k == HoldKind::Unreadable)
        .map(|(p, _)| p.clone())
        .collect();
    let s = Arc::clone(shared);
    let (mounts, rescans, pending) = blocking(move || {
        let mounts = s.snapshot_mounts()?;
        let rescans: Vec<_> = unreadable
            .into_iter()
            .map(|dir| {
                let r = rescan_pod_tree(&s.root, &s.paths, &mounts, &dir);
                (dir, r)
            })
            .collect();
        let pending: Vec<_> = pending
            .into_iter()
            .map(|(pod, name, dir)| {
                let r = rescan_pod_tree(&s.root, &s.paths, &mounts, &dir);
                (pod, name, dir, r)
            })
            .collect();
        Ok((mounts, rescans, pending))
    })
    .await?;
    let mut st = shared.lock();
    let holds_before = st.holds.clone();
    let pending_before = st.pending_orphans.clone();
    let mut reason: Option<String> = None;
    let mut readable: BTreeSet<PathBuf> = BTreeSet::new();
    // Still-unreadable children of a re-scanned hold: the hold narrows down
    // to them (its readable siblings' journals are adopted right away).
    let mut narrowed: Vec<PathBuf> = Vec::new();
    let mut touched: Vec<UniqueVolumeName> = Vec::new();
    let mut removed_orphan = false;
    for (dir, r) in rescans {
        touched.extend(adopt_rescanned(&mut st, &r.asw));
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
        touched.extend(adopt_rescanned(&mut st, &r.asw));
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
    for bad in narrowed {
        st.holds.insert(bad, HoldKind::Unreadable);
    }
    removed_orphan |=
        recheck_pending_orphans(shared, &mut st, &mounts, &attributed, pending, &mut reason);
    if reason.is_none() {
        reason = hold_left_reason(&st);
    }
    ensure_hold_rescanner(shared, &mut st);
    touched.sort();
    touched.dedup();
    for key in &touched {
        ensure_actor(shared, &mut st, key);
    }
    let holds_changed = st.holds != holds_before || st.pending_orphans != pending_before;
    drop(st);
    if !touched.is_empty() || holds_changed || removed_orphan {
        shared.bump();
    }
    match reason {
        Some(reason) => Err(Error::new(
            ErrorKind::StillMounted,
            format!("NodeUnstageVolume held: {reason} may still use a staged volume"),
        )),
        None => Ok(()),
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
            st.holds.entry(dir.clone()).or_insert(HoldKind::Mount);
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
    if !st.populated && !st.released.contains(pod) {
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
    !st.pending_orphans.is_empty() || !st.holds.is_empty()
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
/// Exits once no hold and no pending orphan is left.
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

async fn unstage<B: VolumeBackend>(shared: &Arc<Shared<B>>, csi: &CsiIdentity) -> Result<()> {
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
    let dir = shared.paths.csi_global_dir(&csi.driver, &csi.volume_handle);
    let staging = shared
        .paths
        .csi_staging_path(&csi.driver, &csi.volume_handle);
    blocking(move || fsops::set_journal_state(&dir, JournalState::TearingDown)).await?;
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
        fsops::cleanup_stage(&s.root, &s.paths, &mounts, &csi.driver, &csi.volume_handle)
    })
    .await
}

/// How [`publish_csi`] publishes (see [`Op::Publish`]).
#[derive(Clone, Copy)]
struct PublishHow {
    staged: bool,
    mount_group: bool,
    live: Live,
}

/// rc17 audit2 RC16FC-05-J: a live republish (recovered, `requiresRepublish`
/// or legacy) whose target is no longer mounted is a first setup again, in
/// memory as durably (its `pending` journal with ownership owed is written
/// next): the live shortcut is dropped, so a retry after a bound but failed
/// `NodePublishVolume` runs the whole setup, walk included, before the
/// publication counts as mounted.
fn forget_live(st: &mut State, key: &UniqueVolumeName, pod: &PodUid, dir: &str) {
    if let Some(m) = st
        .asw
        .volume_mut(key)
        .and_then(|v| v.publication_mut(pod, dir))
    {
        m.recovered = false;
        m.remount = false;
        m.legacy = false;
        m.state = PodMountState::Publishing;
    }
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

/// A legacy ambiguous publication ([`ActualPodMount::legacy`]) whose pod's
/// runtime use is unknown: held, mount and ownership untouched.
#[cold]
#[inline(never)]
fn legacy_held(target: &Path) -> Error {
    Error::new(
        ErrorKind::NotPublished,
        format!(
            "{} holds a pending publication recorded before rkOwnershipOwed and the pod's \
             runtime use is unknown: held (no publish, no ownership change)",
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
) -> VolData {
    VolData {
        driver_name: spec.driver.clone(),
        volume_handle: spec.volume_handle.clone(),
        spec_vol_id: mount.dir_name.clone(),
        pod_uid: pod.as_str().to_owned(),
        node_name: node_name.to_owned(),
        volume_lifecycle_mode: lifecycle_mode(spec.ephemeral).to_owned(),
        pv_name: spec.pv_name.clone().unwrap_or_default(),
        state: JournalState::Pending,
        staging_path,
        alias: mount.spec_name.clone(),
        consumers: Vec::new(),
        // Durable before the first bind: a crash before or during the walk
        // never loses it (cleared only by the `complete` record).
        ownership_owed,
        stage_mounted: false,
    }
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

async fn publish_csi<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    pod: &PodUid,
    spec: &CsiVolumeSpec,
    mount: &DesiredMount,
    how: PublishHow,
) -> Result<Root> {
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
    let settled = settle_live(shared, key, pod, mount, how.live).await?;
    let (live, owed) = publish_decision(settled, fs_group.is_some(), &target)?;
    if !live && matches!(settled, Live::Yes | Live::Legacy(_)) {
        forget_live(&mut shared.lock(), key, pod, &mount.dir_name);
    }
    let fresh = pending_journal(
        &shared.config.node_name,
        pod,
        spec,
        mount,
        staging.clone(),
        owed,
    );
    let finalized = matches!(settled, Live::Legacy(_)).then(|| VolData {
        state: JournalState::Complete,
        ownership_owed: false,
        ..fresh.clone()
    });
    prepare_target(
        shared,
        key,
        pod,
        spec,
        mount,
        how.staged,
        (!live).then_some(fresh),
    )
    .await?;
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
    shared
        .backend
        .node_publish_volume(&spec.driver, req)
        .await
        .map_err(|s| {
            let s = scrub_csi_status(s, &spec.publish_secrets, token_val);
            csi_op_error("NodePublishVolume", s, secret_bearing)
        })?;
    let root = capture_publication(shared, &target).await?;
    if live {
        // Content refresh only: never an ownership change of a volume in use.
        if let Some(finalized) = finalized {
            // The verified legacy publication is finalized with nothing
            // owed: its journal gains the identity a fresh one records
            // (alias, staging path, PV name), never an ownership change.
            blocking(move || finalized.store(&dir)).await?;
        }
        return Ok(root);
    }
    finish_first_setup(
        shared,
        spec,
        pod,
        mount,
        &target,
        dir,
        fs_group.filter(|_| owed),
    )
    .await?;
    Ok(root)
}

/// The root a target opens to right after its `NodePublishVolume`: the
/// only one a handoff may pin (rc17 audit2 r7 R2). It must be the driver's
/// publication (a mount point, or the driver's symlink); anything else, or
/// an unreadable target, fails the publish (retried; nothing is handed
/// over meanwhile).
async fn capture_publication<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    target: &Path,
) -> Result<Root> {
    let s = Arc::clone(shared);
    let t = target.to_path_buf();
    blocking(move || {
        let fail = |why: String| {
            Error::new(
                ErrorKind::NotPublished,
                format!("{} after NodePublishVolume: {why}", t.display()),
            )
        };
        let mounted = s.snapshot_mounts()?.is_mount_point(&t);
        let root = observe::capture(&t).map_err(|e| fail(e.to_string()))?;
        if mounted || root.is_link() {
            Ok(root)
        } else {
            Err(fail(
                "neither a mount point nor the driver's symlink".to_owned(),
            ))
        }
    })
    .await
}

/// rc17 audit2 r7 R1: a live publication (recovered, `requiresRepublish`
/// or legacy) republishes only while its target still opens to the
/// recorded root. A confirmed loss makes it a first setup now
/// ([`Live::Lost`]); an unreadable target holds the publish.
async fn settle_live<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    pod: &PodUid,
    mount: &DesiredMount,
    live: Live,
) -> Result<Live> {
    if !matches!(live, Live::Yes | Live::Legacy(_)) {
        return Ok(live);
    }
    match observe_target(shared, key, pod, &mount.dir_name).await {
        Seen::NotApplicable | Seen::Observed(Observed::Intact) => Ok(live),
        Seen::Observed(Observed::Lost(why)) => {
            mark_target_lost(&mut shared.lock(), key, pod, &mount.dir_name, None, &why);
            Ok(Live::Lost(mount.runtime_use))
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

/// The durable steps before a publish's `NodePublishVolume`: the pod is
/// credited as an owner of the stage it depends on, then the `pending`
/// journal of a first setup is written.
async fn prepare_target<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    key: &UniqueVolumeName,
    pod: &PodUid,
    spec: &CsiVolumeSpec,
    mount: &DesiredMount,
    staged: bool,
    journal: Option<VolData>,
) -> Result<()> {
    let proof = staged
        .then(|| stage_proof(shared, &shared.lock(), key))
        .flatten();
    let s = Arc::clone(shared);
    let (pod, name) = (pod.clone(), mount.dir_name.clone());
    let global = staged.then(|| {
        shared
            .paths
            .csi_global_dir(&spec.driver, &spec.volume_handle)
    });
    blocking(move || {
        if let Some(global) = global {
            // Associate the pod with the stage before it can depend on it.
            credit_owners(&s, &global, std::slice::from_ref(&pod), &[], proof.as_ref())?;
        }
        match journal {
            Some(journal) => {
                fsops::prepare_publish(&s.root, &s.paths, &s.durable, &pod, &name, &journal)
            }
            None => Ok(()),
        }
    })
    .await
}

/// The local steps after a first setup's `NodePublishVolume`: the owed
/// ownership walk (`fs_group`), then the completion record. A crash in
/// between leaves a `pending` journal (ownership still owed) that
/// reconstruction re-runs.
async fn finish_first_setup<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    spec: &CsiVolumeSpec,
    pod: &PodUid,
    mount: &DesiredMount,
    target: &Path,
    dir: PathBuf,
    fs_group: Option<u32>,
) -> Result<()> {
    let s = Arc::clone(shared);
    // Upstream `local`: ownership only while no other pod mounts the
    // volume. The actor serializes this volume's operations, so the set of
    // other publications cannot change before the walk below.
    let others = if spec.fs_group_policy == FsGroupPolicy::LocalVolume && fs_group.is_some() {
        Some(other_references(shared, spec, pod, &mount.dir_name))
    } else {
        None
    };
    let read_only = spec.read_only;
    let policy = mount.fs_group_change_policy;
    let target = target.to_path_buf();
    blocking(move || {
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
            if walk {
                fsops::apply_fs_group_to_target(
                    &s.root, &s.paths, &target, gid, read_only, policy,
                )?;
            }
        }
        fsops::set_journal_complete(&dir)
    })
    .await
}

/// What proves a staged volume's identity when its global record is absent
/// (rc17 audit2 r7 R3): this actor staged it (or reconstructed it from a
/// record), its record says it is a mount point, and the root it recorded.
#[derive(Clone, Debug)]
struct StageProof {
    journal: VolData,
    staging: PathBuf,
    root: Root,
}

/// [`StageProof`] of `key`, from the actual state (`None`: nothing proves
/// it; an absent record then holds).
fn stage_proof<B>(shared: &Shared<B>, st: &State, key: &UniqueVolumeName) -> Option<StageProof> {
    let v = st.asw.volume(key)?;
    if v.global != GlobalMountState::Staged || v.stage_mounted != Some(true) {
        return None;
    }
    let csi = v.csi.as_ref().filter(|c| !c.ephemeral)?;
    let root = v.stage_root.clone()?;
    let pv_name = st
        .dsw
        .volume(key)
        .and_then(|d| d.spec.as_csi().and_then(|c| c.pv_name.clone()))
        .unwrap_or_default();
    Some(StageProof {
        journal: VolData {
            driver_name: csi.driver.clone(),
            volume_handle: csi.volume_handle.clone(),
            node_name: shared.config.node_name.clone(),
            pv_name,
            volume_lifecycle_mode: "Persistent".to_owned(),
            state: JournalState::Complete,
            stage_mounted: true,
            ..VolData::default()
        },
        staging: shared
            .paths
            .csi_staging_path(&csi.driver, &csi.volume_handle),
        root,
    })
}

/// Durably credits stage owners in the global journal of `global` (`keep`
/// added, `retire` removed in one step). The global journal is the only
/// truth for stage ownership (rc17 audit2 RC16FC-05-D-journal): when it is
/// absent it is recreated only from `proof` whose stage observes intact
/// now; otherwise nothing is credited and the caller holds.
fn credit_owners<B>(
    s: &Shared<B>,
    global: &Path,
    keep: &[PodUid],
    retire: &[PodUid],
    proof: Option<&StageProof>,
) -> Result<()> {
    if VolData::load(global)?.is_some() {
        return fsops::record_stage_owners(&s.paths, &s.durable, global, keep, retire);
    }
    let absent = |why: &str| {
        Error::new(
            ErrorKind::NotPublished,
            format!(
                "the global stage record in {} is absent and {why}: held",
                global.display()
            ),
        )
    };
    let Some(proof) = proof else {
        return Err(absent("nothing proves the stage's identity"));
    };
    let mounted = s
        .mounts
        .snapshot()
        .map(|t| t.is_mount_point(&proof.staging));
    match observe::observe(&proof.staging, Some(&proof.root), mounted) {
        Observed::Intact => {}
        Observed::Lost(why) | Observed::Unknown(why) => {
            return Err(absent(&format!("the stage is not proven intact ({why})")));
        }
    }
    let mut journal = proof.journal.clone();
    let owners: Vec<String> = keep
        .iter()
        .filter(|p| !retire.contains(p))
        .map(|p| p.as_str().to_owned())
        .collect();
    if owners.is_empty() {
        return Err(absent("no owner remains to record"));
    }
    journal.merge_consumers(&owners);
    journal.store_durable(global, s.paths.root(), &s.durable)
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

async fn unpublish_csi<B: VolumeBackend>(
    shared: &Arc<Shared<B>>,
    pod: &PodUid,
    csi: &CsiIdentity,
    dir_name: &str,
    staged: bool,
) -> Result<()> {
    let dir = shared
        .paths
        .pod_volume_dir(pod, VolumePlugin::Csi, dir_name);
    let target = shared.paths.csi_publish_target(pod, dir_name);
    // A pinned stage consumer (possibly only known from its pod journal,
    // e.g. an older global journal without `rkConsumers`) is persisted in
    // the global journal *before* the pod journal can be deleted, so the
    // pod stays pinned across restarts until the global unstage succeeds.
    let global = staged.then(|| shared.paths.csi_global_dir(&csi.driver, &csi.volume_handle));
    let consumer = pod.clone();
    let proof = staged
        .then(|| {
            let key = UniqueVolumeName::csi(&csi.driver, &csi.volume_handle);
            stage_proof(shared, &shared.lock(), &key)
        })
        .flatten();
    let s = Arc::clone(shared);
    blocking(move || {
        if let Some(global) = global {
            // The global record keeps the pin before the pod journal goes;
            // an absent record holds the teardown (rc17 audit2 r7 R3).
            credit_owners(&s, &global, &[consumer], &[], proof.as_ref())?;
        }
        fsops::set_journal_state(&dir, JournalState::TearingDown)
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
    let s = Arc::clone(shared);
    let (pod, name) = (pod.clone(), dir_name.to_owned());
    blocking(move || {
        let mounts = s.snapshot_mounts()?;
        fsops::cleanup_pod_volume(&s.root, &s.paths, &mounts, &pod, VolumePlugin::Csi, &name)
    })
    .await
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
                    populated: true,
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

    /// Rebuilds the ASW from journals + mount table after a (crash) restart
    /// and starts actors for every discovered volume. Until
    /// [`Self::mark_desired_state_populated`] is called, reconstructed
    /// volumes are only ever set up further, never torn down.
    ///
    /// # Errors
    /// Mount table read failures.
    pub async fn reconstruct(&self) -> Result<ReconstructionReport> {
        let s = Arc::clone(&self.shared);
        let (asw, report) = blocking(move || {
            let mounts = s.snapshot_mounts()?;
            Ok(reconstruct(&s.root, &s.paths, &mounts))
        })
        .await?;
        let mut st = self.shared.lock();
        st.populated = false;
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
            if st.asw.volume(key).is_none() {
                *st.asw.entry(key, vol.plugin, vol.csi.clone()) = vol.clone();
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
        st.populated = true;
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

    /// Changes whenever a reconstructed stage nobody pins, wants or
    /// publishes needs [`Self::retire_departed_consumers`] with a complete
    /// pod list again: its last desire went away (rc17 audit2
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
        let mut st = self.shared.lock();
        if st.closed {
            return Err(Error::new(
                ErrorKind::Runtime,
                "volume manager is shut down",
            ));
        }
        let touched = st.dsw.add_pod(pod)?;
        st.released.remove(&pod.uid);
        desires_changed(&self.shared, &mut st, &touched);
        mark_remount_required(&mut st, &pod.uid, &touched);
        // A kubelet sync makes the pod's held publish targets eligible at
        // once (still a retry: the shared retry budget paces it).
        let now = Instant::now();
        for ((k, slot), b) in &mut st.backoff {
            if matches!(slot, Slot::Target(p, _) if *p == pod.uid)
                && !b.unpublish
                && touched.contains(k)
            {
                b.until = b.until.min(now);
            }
        }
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
        let mut st = self.shared.lock();
        if st.closed {
            return Err(Error::new(
                ErrorKind::Runtime,
                "volume manager is shut down",
            ));
        }
        let mut merged = pod.clone();
        for key in st.dsw.pod_volumes(&pod.uid) {
            let Some(dm) = st.dsw.volume(key).and_then(|d| d.pods.get(&pod.uid)) else {
                continue;
            };
            if !merged.volumes.iter().any(|v| v.name == dm.spec_name) {
                merged.volumes.push(crate::types::PodVolume {
                    name: dm.spec_name.clone(),
                    spec: Arc::clone(&dm.spec),
                });
            }
        }
        let given: Vec<UniqueVolumeName> = pod
            .volumes
            .iter()
            .map(|v| v.spec.unique_name(&pod.uid, &v.name))
            .collect();
        let touched = st.dsw.add_pod(&merged)?;
        st.released.remove(&pod.uid);
        desires_changed(&self.shared, &mut st, &touched);
        mark_remount_required(&mut st, &pod.uid, &given);
        for key in &touched {
            ensure_actor(&self.shared, &mut st, key);
        }
        drop(st);
        self.shared.bump();
        Ok(())
    }

    /// Whether `pod` has an existing publication of CSI volume `driver` /
    /// `volume_handle` at directory `dir_name`: driver-confirmed
    /// (`Published`), or found live at startup (recovered or legacy,
    /// awaiting its republish).
    #[must_use]
    pub fn has_csi_publication(
        &self,
        pod: &PodUid,
        driver: &str,
        volume_handle: &str,
        dir_name: &str,
    ) -> bool {
        let st = self.shared.lock();
        let key = UniqueVolumeName::csi(driver, volume_handle);
        st.asw.volume(&key).is_some_and(|v| {
            v.publications().any(|(p, m)| {
                p == pod
                    && m.dir_name == dir_name
                    && (m.state == PodMountState::Published || m.recovered || m.legacy)
            })
        })
    }

    /// Marks stage consumers that departed: every consumer UID (including
    /// one only the global journal still lists) that holds no publication
    /// of that volume on this node, is not desired, and for which `live`
    /// answers `false` (the caller's synced view of the pods assigned to
    /// this node). Beside another holder of the stage it is released and
    /// removed from the global journal by the volume's actor; as the
    /// stage's last holder(s) it stays pinned (the stage stays in
    /// [`Self::csi_volumes_in_use`] and in [`Self::csi_holders`]) until the
    /// stage's own unstage and cleanup succeed, which it no longer blocks
    /// (rc17 audit2 RC16FC-05-D; upstream unmounts an unused device once
    /// the desired state is synced). A failed unstage keeps the pin, across
    /// restarts too. A reconstructed stage no pod pins, wants or publishes
    /// is confirmed unowned the same way (its reservation stays until its
    /// own unstage and cleanup succeed). The caller must hold a complete
    /// list of this node's pods. Returns each newly departed `(driver,
    /// volume handle, pod)`.
    pub fn retire_departed_consumers(
        &self,
        live: &dyn Fn(&PodUid) -> bool,
    ) -> Vec<(String, String, PodUid)> {
        let mut st = self.shared.lock();
        let mut departed = Vec::new();
        let mut keys = Vec::new();
        {
            let State { asw, dsw, .. } = &mut *st;
            for (key, v) in asw.iter_mut() {
                let Some((driver, handle)) = v
                    .csi
                    .as_ref()
                    .filter(|c| !c.ephemeral)
                    .map(|c| (c.driver.clone(), c.volume_handle.clone()))
                else {
                    continue;
                };
                let wanted = |p: &PodUid| dsw.volume(key).is_some_and(|d| d.pods.contains_key(p));
                // A reconstructed stage nobody pins, wants or publishes:
                // the complete pod list behind this call confirms it
                // unowned (its unstage may release it).
                if v.reconstructed
                    && v.consumers.is_empty()
                    && v.global != GlobalMountState::NotStaged
                    && !v.has_publications()
                    && dsw.volume(key).is_none()
                    && !v.unowned_confirmed
                {
                    v.unowned_confirmed = true;
                    keys.push(key.clone());
                    continue;
                }
                let gone: Vec<PodUid> = v
                    .consumers
                    .iter()
                    .filter(|c| {
                        !v.departed.contains(*c) && !v.holds_pod(c) && !wanted(c) && !live(c)
                    })
                    .cloned()
                    .collect();
                if gone.is_empty() {
                    continue;
                }
                for p in gone {
                    departed.push((driver.clone(), handle.clone(), p.clone()));
                    v.departed.insert(p);
                }
                keys.push(key.clone());
            }
        }
        for key in &keys {
            prune_consumers(&mut st, key);
            ensure_actor(&self.shared, &mut st, key);
        }
        drop(st);
        if !keys.is_empty() {
            self.shared.bump();
        }
        departed
    }

    /// Every non-ephemeral CSI volume with anything left on this node, by
    /// `(driver, volume handle)`, with the pods holding it: a publication
    /// in any state (duplicates included), a stage pin (departed ones
    /// included) or a pin whose removal is not durable yet. A pod leaves
    /// this set only once its own teardown succeeded, and a volume only
    /// once its unstage and cleanup did: reservations of recovered
    /// identities follow it (rc17 audit2 RC16FC-05-D, -02-C).
    #[must_use]
    pub fn csi_holders(&self) -> BTreeMap<(String, String), BTreeSet<PodUid>> {
        let st = self.shared.lock();
        let mut out: BTreeMap<(String, String), BTreeSet<PodUid>> = BTreeMap::new();
        for (_, v) in st.asw.iter() {
            let Some(csi) = v.csi.as_ref().filter(|c| !c.ephemeral) else {
                continue;
            };
            if v.is_empty()
                && v.consumers.is_empty()
                && v.retiring.is_empty()
                && v.recording.is_empty()
            {
                continue;
            }
            let holders = out
                .entry((csi.driver.clone(), csi.volume_handle.clone()))
                .or_default();
            holders.extend(v.publications().map(|(p, _)| p.clone()));
            holders.extend(v.consumers.iter().cloned());
            holders.extend(v.retiring.iter().cloned());
            holders.extend(v.recording.iter().cloned());
        }
        out
    }

    /// Removes a pod from the desired state; its volumes are torn down
    /// asynchronously (see [`Self::is_pod_unmounted`]).
    pub fn remove_pod(&self, pod: &PodUid) {
        let mut st = self.shared.lock();
        let keys = st.dsw.remove_pod(pod);
        // Also wake actors of reconstructed volumes the pod never re-added.
        let extra: Vec<UniqueVolumeName> = st
            .asw
            .iter()
            .filter(|(_, v)| {
                v.holds_pod(pod) || v.consumers.contains(pod) || v.recording.contains(pod)
            })
            .map(|(k, _)| k.clone())
            .collect();
        desires_changed(&self.shared, &mut st, &keys);
        let State { released, asw, .. } = &mut *st;
        released.retain(|p| asw.pod_has_volumes(p));
        if !extra.is_empty() {
            released.insert(pod.clone());
        }
        // Stage pins this pod no longer needs can go now that it is known
        // gone (another holder keeps the stage itself).
        for key in &extra {
            prune_consumers(&mut st, key);
        }
        for key in keys.iter().chain(&extra) {
            ensure_actor(&self.shared, &mut st, key);
        }
        drop(st);
        self.shared.bump();
    }

    /// `true` once every volume of `pod` is fully torn down: no publication
    /// in any state (including uncertain), no association with a global
    /// stage that is still in flight or awaiting / retrying its last-consumer
    /// unstage (persisted, so this survives restarts), and no volume
    /// directory left under `pods/<uid>/volumes` (an unreadable tree counts
    /// as "left"). The kubelet must not delete the pod (or its directory)
    /// before this is `true`.
    #[must_use]
    pub fn is_pod_unmounted(&self, pod: &PodUid) -> bool {
        if self.shared.lock().asw.pod_has_volumes(pod) {
            return false;
        }
        !fsops::pod_volume_dirs_remaining(&self.shared.paths, pod)
    }

    /// Whether the actual state still holds anything of `pod` (a
    /// publication in any state or a stage pin), e.g. one reconstructed
    /// after a restart that the kubelet never added again.
    #[must_use]
    pub fn pod_has_actual_volumes(&self, pod: &PodUid) -> bool {
        self.shared.lock().asw.pod_has_volumes(pod)
    }

    /// Waits until [`Self::is_pod_unmounted`] (`false` on timeout).
    pub async fn wait_for_pod_volumes_torn_down(&self, pod: &PodUid, timeout: Duration) -> bool {
        let mut rx = self.shared.changed.subscribe();
        let wait = async {
            loop {
                if self.is_pod_unmounted(pod) {
                    return true;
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
                                && (!w.spec.as_csi().is_some_and(|c| c.requires_republish)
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
            let holds = v.pods.get(pod).is_some_and(|m| m.spec_name == spec_name)
                || (!v.pods.contains_key(pod) && v.consumers.contains(pod));
            holds.then_some(k)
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
        let (path, key, dir, root) = {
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
            (target, key.clone(), dm.dir_name.clone(), m.root.clone())
        };
        let mounted = self
            .shared
            .mounts
            .snapshot()
            .map(|t| t.is_mount_point(&path));
        match observe::pin(&path, root.as_ref(), mounted) {
            Ok(fd) => Ok((path, fd)),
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
        st.asw.volume(key).map(|v| self.status_of(key, v))
    }

    /// Status of every actual volume.
    #[must_use]
    pub fn volumes(&self) -> Vec<VolumeStatus> {
        let st = self.shared.lock();
        st.asw.iter().map(|(k, v)| self.status_of(k, v)).collect()
    }

    /// CSI unique volume names (`kubernetes.io/csi/<driver>^<handle>`)
    /// currently active on this node (staged, published, or mid-teardown /
    /// unpublishing / unstaging), sorted and deduplicated.
    #[must_use]
    pub fn csi_volumes_in_use(&self) -> Vec<String> {
        let st = self.shared.lock();
        st.asw
            .iter()
            .filter(|(_, vol)| {
                vol.plugin == VolumePlugin::Csi
                    && !vol.is_empty()
                    && vol.csi.as_ref().is_some_and(|c| !c.ephemeral)
            })
            .map(|(key, _)| key.as_str().to_owned())
            .collect()
    }

    fn status_of(&self, key: &UniqueVolumeName, v: &crate::state::ActualVolume) -> VolumeStatus {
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
            consumers: v.consumers.clone(),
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
    /// exactly like a crash; the journals make that safe).
    pub fn shutdown(&self) {
        let mut st = self.shared.lock();
        st.closed = true;
        for (_, a) in std::mem::take(&mut st.actors) {
            a.abort.abort();
        }
        if let Some(r) = st.rescanner.take() {
            r.abort();
        }
    }
}

impl<B: VolumeBackend> Drop for VolumeManager<B> {
    fn drop(&mut self) {
        self.shutdown();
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
                dir_name: "pv".to_owned(),
                spec_name: "data".to_owned(),
                state: PodMountState::Published,
                applied: None,
                reconstructed: true,
                recovered: false,
                remount: false,
                legacy: false,
                root: None,
                lost: false,
                refreshing: false,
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
        }));
        assert!(!excludes_expansion(&Op::Capabilities {
            driver: "d".to_owned()
        }));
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
