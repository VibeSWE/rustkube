//! Drain while staying connected, and rejoin (intermittent / roaming nodes).
//!
//! A laptop or IoT node that is about to leave for a while — a lid close
//! (see [`crate::node_shutdown`]'s sleep handling), a trip, maintenance — can
//! empty itself without going away:
//!
//! 1. it cordons its own Node (`spec.unschedulable` plus
//!    [`DRAINED_ANNOTATION`], so a later rejoin lifts only *its* cordon and an
//!    operator's `kubectl cordon` is never claimed or undone);
//! 2. it rejects new pods at admission (reason `NodeShutdown`, message
//!    [`ADMIT_MESSAGE`]);
//! 3. it terminates the running pods with the graceful-node-shutdown group
//!    logic ([`crate::node_shutdown`]: lowest priority first, each pod with
//!    `min(its grace, the group's)`), `Failed` / `Terminated` with
//!    [`POD_MESSAGE`] and a `DisruptionTarget` condition;
//! 4. it stays `Ready`: its controllers recreate the pods elsewhere at once
//!    instead of waiting out the node-lifecycle timeouts.
//!
//! A rejoin reopens admission, drops kills no worker has picked up yet and
//! lifts the node's own cordon. A host shutdown overrides a drain (the node
//! then goes `NotReady`); a rejoin is refused while it is in progress.
//!
//! The cordon write is bounded ([`CORDON_WRITE_TIMEOUT`]): a node that is
//! already offline keeps its intent and the node-status loop retries it until
//! the API answers (e.g. right after a resume, before Wi-Fi is back). Each
//! intent carries a generation, so a slow write for an older intent never
//! overwrites a newer one's outcome.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions};

use crate::api::NodeObj;
use crate::context::{KubeletEnv, Shared};
use crate::error::{Error, ErrorKind, Result, err};
use crate::events::{EventTarget, EventType};
use crate::node_shutdown::{LeaveMode, PriorityGrace, ShutdownGate};

/// `status.message` (and `DisruptionTarget` message) of a pod terminated by
/// a drain.
pub const POD_MESSAGE: &str = "Pod was terminated because the node is draining.";
/// Admission rejection message while the node is draining (the reason is
/// [`crate::node_shutdown::ADMIT_REASON`], as upstream's node shutdown).
pub const ADMIT_MESSAGE: &str = "Pod was rejected as the node is draining.";
/// Node event reason: a drain started.
pub const EVENT_DRAIN: &str = "NodeDrain";
/// Node event reason: the node rejoined after a drain.
pub const EVENT_REJOIN: &str = "NodeRejoin";
/// Marks a cordon (`spec.unschedulable`) as set by this node's own drain.
pub const DRAINED_ANNOTATION: &str = "rustkube.io/agent-drained";
/// Upper bound on one inline cordon write; a pending cordon is retried by
/// the node-status loop.
pub const CORDON_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound on the drain / rejoin Node event write (the API may already
/// be unreachable; the pods' budget must not be spent on it).
const EVENT_TIMEOUT: Duration = Duration::from_secs(2);

/// What [`apply_cordon`] did to a Node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CordonChange {
    /// The Node was changed (needs writing).
    Changed,
    /// Already in the wanted state.
    Unchanged,
    /// Cordoned by someone else (no [`DRAINED_ANNOTATION`]): left alone — a
    /// drain does not claim it, a rejoin does not lift it.
    Foreign,
}

/// Where the cordon of a drain / rejoin stands.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CordonState {
    /// Written (or already so) on the Node.
    Done,
    /// The Node was cordoned by someone else; left as it is.
    Foreign,
    /// Not written yet (API unreachable or slow): the node-status loop keeps
    /// retrying it.
    #[default]
    Pending,
}

/// Sets (`drained`) or lifts the node's own drain cordon on `node`.
///
/// * drain: an uncordoned node gets `spec.unschedulable` and
///   [`DRAINED_ANNOTATION`]; a node cordoned without the annotation is
///   [`CordonChange::Foreign`] (not claimed);
/// * rejoin: only a cordon carrying [`DRAINED_ANNOTATION`] is lifted (and
///   the annotation removed); a foreign cordon is left alone.
pub fn apply_cordon(node: &mut v1::Node, drained: bool) -> CordonChange {
    let ours = node
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(DRAINED_ANNOTATION));
    if drained {
        if ours && node.spec.unschedulable {
            return CordonChange::Unchanged;
        }
        if node.spec.unschedulable {
            return CordonChange::Foreign;
        }
        node.spec.unschedulable = true;
        node.metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert(DRAINED_ANNOTATION.to_owned(), "true".to_owned());
        return CordonChange::Changed;
    }
    if !ours {
        return if node.spec.unschedulable {
            CordonChange::Foreign
        } else {
            CordonChange::Unchanged
        };
    }
    node.spec.unschedulable = false;
    if let Some(a) = node.metadata.annotations.as_mut() {
        a.remove(DRAINED_ANNOTATION);
        if a.is_empty() {
            node.metadata.annotations = None;
        }
    }
    CordonChange::Changed
}

/// Outcome of a drain ([`crate::Kubelet::drain`]).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DrainReport {
    /// Pods asked to terminate.
    pub requested: usize,
    /// Of those, pods that were gone within their group's budget.
    pub terminated: usize,
    /// The cordon.
    pub cordon: CordonState,
    /// A rejoin ended this drain before it finished (F-212 / F-222): its
    /// remaining groups were never asked to terminate.
    pub superseded: bool,
}

/// Outcome of a rejoin ([`crate::Kubelet::rejoin`]).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RejoinReport {
    /// Whether the node was draining (or drained) before.
    pub was_draining: bool,
    /// Queued kills dropped before any worker picked them up.
    pub cancelled: usize,
    /// The uncordon.
    pub cordon: CordonState,
}

/// Desired drain cordon of this node.
#[derive(Clone, Copy, Debug)]
struct CordonIntent {
    /// Bumped on every new intent.
    generation: u64,
    /// `true`: cordoned by a drain; `false`: lifted by a rejoin.
    drained: bool,
    /// Where the write stands.
    state: CordonState,
}

/// The cordon this node wants on its Node object, and the write serializer
/// (part of the kubelet's shared state).
#[derive(Debug, Default)]
pub(crate) struct CordonSlot {
    intent: Mutex<Option<CordonIntent>>,
    /// Serializes writes; each re-reads the intent under it, so the latest
    /// intent is the one that ends up on the Node.
    write: tokio::sync::Mutex<()>,
}

impl CordonSlot {
    fn intent(&self) -> std::sync::MutexGuard<'_, Option<CordonIntent>> {
        self.intent.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records a new intent (pending until written); called only by
    /// [`ShutdownGate::begin_drain`] / [`ShutdownGate::end_drain`] (F-222).
    pub(crate) fn set(&self, drained: bool) {
        let mut c = self.intent();
        let generation = c.map_or(0, |c| c.generation.wrapping_add(1));
        *c = Some(CordonIntent {
            generation,
            drained,
            state: CordonState::Pending,
        });
    }

    /// `(drained, state)` of the latest intent (`None`: never drained or
    /// rejoined since this kubelet started).
    pub(crate) fn state(&self) -> Option<(bool, CordonState)> {
        self.intent().map(|c| (c.drained, c.state))
    }
}

/// Writes this node's drain cordon ([`apply_cordon`]): `GET` + optimistic
/// `PUT`, retried on conflict.
///
/// # Errors
///
/// API errors (including the Node being gone) or repeated conflicts.
pub async fn write_cordon<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node_name: &str,
    drained: bool,
) -> Result<CordonChange> {
    for _ in 0..5 {
        let mut node = client
            .get_typed::<NodeObj>(
                ctx,
                NamespaceScope::Cluster,
                node_name,
                &GetOptions::default(),
            )
            .await
            .map_err(|e| Error::api("get node", e))?;
        let change = apply_cordon(&mut node.0, drained);
        if change != CordonChange::Changed {
            return Ok(change);
        }
        match client
            .update_typed(ctx, &node, &UpdateOptions::default())
            .await
        {
            Ok(_) => return Ok(CordonChange::Changed),
            Err(e) if e.is_conflict() => {}
            Err(e) => return Err(Error::api("update node cordon", e)),
        }
    }
    Err(err(ErrorKind::Api, "node cordon: too many conflicts"))
}

/// Writes the pending cordon intent (if any) once; `None` without an intent.
async fn reconcile_cordon<E: KubeletEnv>(sh: &Shared<E>) -> Option<CordonState> {
    let slot = &sh.drain_cordon;
    let _serial = slot.write.lock().await;
    let intent = (*slot.intent())?;
    if intent.state != CordonState::Pending {
        return Some(intent.state);
    }
    let written = write_cordon(
        &*sh.deps.client,
        &sh.ctx,
        &sh.config.node_name,
        intent.drained,
    )
    .await;
    let state = match written {
        Ok(CordonChange::Changed | CordonChange::Unchanged) => CordonState::Done,
        Ok(CordonChange::Foreign) => CordonState::Foreign,
        Err(_) => CordonState::Pending,
    };
    if let Some(cur) = slot.intent().as_mut() {
        if cur.generation == intent.generation {
            cur.state = state;
        }
    }
    Some(state)
}

/// [`reconcile_cordon`] bounded by [`CORDON_WRITE_TIMEOUT`] (`Pending` on
/// timeout); called inline by drain / rejoin and on every node-status tick.
pub(crate) async fn bounded_cordon<E: KubeletEnv>(sh: &Shared<E>) -> CordonState {
    tokio::time::timeout(CORDON_WRITE_TIMEOUT, reconcile_cordon(sh))
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

async fn node_event<E: KubeletEnv>(sh: &Shared<E>, reason: &str, message: &str) {
    let node = &sh.config.node_name;
    let target = EventTarget::node(node, node);
    let event = sh
        .recorder
        .record(&target, EventType::Normal, reason, message);
    let _timed_out = tokio::time::timeout(EVENT_TIMEOUT, Box::pin(event))
        .await
        .is_err();
}

/// Closes admission and records the cordon intent of a new drain: the drain
/// generation; `None` (nothing changes) during a host shutdown.
/// Both happen in one critical section ([`ShutdownGate::begin_drain`]).
fn start_drain(gate: &ShutdownGate, cordon: &CordonSlot) -> Option<u64> {
    let generation = gate.begin_drain(cordon)?;
    #[cfg(test)]
    tests::after_begin_drain();
    Some(generation)
}

/// Ends a drain and records the uncordon intent in one critical section
/// ([`ShutdownGate::end_drain`]); `None` (nothing changes) during a host
/// shutdown.
fn end_drain(gate: &ShutdownGate, cordon: &CordonSlot) -> Option<(bool, usize)> {
    gate.end_drain(cordon)
}

/// Drains the node over `groups` (see the module docs).
///
/// # Errors
///
/// A host shutdown is in progress (it already empties the node).
pub(crate) async fn drain<E: KubeletEnv>(
    sh: &Arc<Shared<E>>,
    groups: &[PriorityGrace],
) -> Result<DrainReport> {
    // Admission first, so no pod becomes active after the kill snapshot
    // without being rejected.
    let Some(generation) = start_drain(&sh.node_shutdown, &sh.drain_cordon) else {
        return Err(err(ErrorKind::Invalid, "the node is shutting down"));
    };
    let cordon = bounded_cordon(sh).await;
    let budget: Duration = groups.iter().map(|g| g.grace).sum();
    node_event(
        sh,
        EVENT_DRAIN,
        &format!(
            "Node is draining: cordoned, terminating pods within {}s",
            budget.as_secs()
        ),
    )
    .await;
    let (requested, terminated) =
        crate::node_shutdown::drain(sh, groups, LeaveMode::Drain, Some(generation)).await;
    Ok(DrainReport {
        requested,
        terminated,
        cordon,
        superseded: sh.node_shutdown.superseded(generation),
    })
}

/// Ends a drain: admission reopens, queued kills are dropped, the node's own
/// cordon is lifted (also one left by an earlier kubelet process).
///
/// # Errors
///
/// A host shutdown is in progress: there is no way back from it.
pub(crate) async fn rejoin<E: KubeletEnv>(sh: &Arc<Shared<E>>) -> Result<RejoinReport> {
    let Some((was_draining, cancelled)) = end_drain(&sh.node_shutdown, &sh.drain_cordon) else {
        return Err(err(
            ErrorKind::Invalid,
            "the node is shutting down; it rejoins after the host is back",
        ));
    };
    let cordon = bounded_cordon(sh).await;
    sh.node_shutdown.request_status_refresh();
    node_event(sh, EVENT_REJOIN, "Node rejoined: admitting pods again").await;
    Ok(RejoinReport {
        was_draining,
        cancelled,
        cordon,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    thread_local! {
        /// Runs once inside [`start_drain`], right after admission closed.
        static AFTER_BEGIN_DRAIN: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
    }

    pub(super) fn after_begin_drain() {
        if let Some(f) = AFTER_BEGIN_DRAIN.with(|h| h.borrow_mut().take()) {
            f();
        }
    }

    /// F-222: a rejoin landing right after a drain closed admission (before
    /// its cordon intent was recorded) wins: admission open AND the node's
    /// cordon intent lifted; a drain must never leave its cordon behind a
    /// rejoin that already ended it.
    #[test]
    fn a_rejoin_right_after_a_drain_began_leaves_the_node_uncordoned() {
        let gate = Arc::new(ShutdownGate::default());
        let cordon = Arc::new(CordonSlot::default());
        let (g, c) = (Arc::clone(&gate), Arc::clone(&cordon));
        AFTER_BEGIN_DRAIN.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                assert!(end_drain(&g, &c).is_some(), "rejoin");
            }));
        });
        let generation = start_drain(&gate, &cordon).expect("drain");
        assert_eq!(gate.mode(), None, "admission reopened by the rejoin");
        assert!(gate.superseded(generation));
        assert_eq!(
            cordon.state().map(|(drained, _)| drained),
            Some(false),
            "the rejoin's uncordon must be the last cordon intent"
        );
    }

    fn annotated(node: &v1::Node) -> bool {
        node.metadata
            .annotations
            .as_ref()
            .is_some_and(|a| a.get(DRAINED_ANNOTATION).map(String::as_str) == Some("true"))
    }

    /// The drain cordon is owned through the annotation: set and lifted by
    /// the node itself, idempotent, and an operator's cordon is neither
    /// claimed by a drain nor lifted by a rejoin.
    #[test]
    fn cordon_is_only_lifted_when_the_drain_set_it() {
        let mut n = v1::Node::default();
        assert_eq!(apply_cordon(&mut n, false), CordonChange::Unchanged);
        assert_eq!(apply_cordon(&mut n, true), CordonChange::Changed);
        assert!(n.spec.unschedulable && annotated(&n));
        assert_eq!(apply_cordon(&mut n, true), CordonChange::Unchanged);
        assert_eq!(apply_cordon(&mut n, false), CordonChange::Changed);
        assert!(!n.spec.unschedulable && n.metadata.annotations.is_none());

        // `kubectl cordon` by an operator.
        let mut op = v1::Node::default();
        op.spec.unschedulable = true;
        op.metadata.annotations = Some([("team".to_owned(), "x".to_owned())].into());
        assert_eq!(apply_cordon(&mut op, true), CordonChange::Foreign);
        assert!(!annotated(&op));
        assert_eq!(apply_cordon(&mut op, false), CordonChange::Foreign);
        assert!(op.spec.unschedulable, "operator cordon kept");

        // The operator uncordoned a drained node meanwhile: rejoin only
        // drops the stale annotation.
        let mut n = v1::Node::default();
        assert_eq!(apply_cordon(&mut n, true), CordonChange::Changed);
        n.spec.unschedulable = false;
        assert_eq!(apply_cordon(&mut n, false), CordonChange::Changed);
        assert!(!n.spec.unschedulable && n.metadata.annotations.is_none());
    }

    /// A host shutdown overrides a drain, refuses a new drain and a rejoin,
    /// and once cancelled the drain is still in effect.
    #[test]
    fn a_shutdown_overrides_a_drain() {
        let g = ShutdownGate::default();
        let c = CordonSlot::default();
        assert_eq!(g.mode(), None);
        assert!(g.begin_drain(&c).is_some());
        assert_eq!(g.mode(), Some(LeaveMode::Drain));
        assert_eq!(g.admit_message(), ADMIT_MESSAGE);
        g.set_active(true);
        assert_eq!(g.mode(), Some(LeaveMode::Shutdown));
        assert_eq!(g.admit_message(), crate::node_shutdown::ADMIT_MESSAGE);
        assert!(g.end_drain(&c).is_none(), "no rejoin during a shutdown");
        g.set_active(false);
        assert_eq!(
            g.mode(),
            Some(LeaveMode::Drain),
            "the drain outlives a cancelled shutdown"
        );
        assert_eq!(g.end_drain(&c), Some((true, 0)));
        assert_eq!(g.mode(), None);
        assert_eq!(g.end_drain(&c), Some((false, 0)), "rejoin is idempotent");
        g.set_active(true);
        assert!(g.begin_drain(&c).is_none(), "no drain during a shutdown");
    }

    /// F-212: a rejoin ends the drain generation before admission reopens;
    /// a drain of the ended generation (a logind sleep drain still in
    /// flight) can queue no kill afterwards, a new drain can.
    #[test]
    fn a_rejoin_ends_the_drain_generation() {
        let g = ShutdownGate::default();
        let c = CordonSlot::default();
        let grace = Duration::from_secs(20);
        let first = g.begin_drain(&c).expect("drain");
        assert!(g.request_kill("a", grace, LeaveMode::Drain, Some(first)));
        assert_eq!(g.end_drain(&c), Some((true, 1)));
        assert!(g.superseded(first));
        assert!(
            !g.request_kill("b", grace, LeaveMode::Drain, Some(first)),
            "stale drain queues nothing after the rejoin"
        );
        assert_eq!(g.take_kill("b"), None);
        assert_eq!(g.mode(), None, "admission stays open");

        // A host shutdown's kills are not generation-bound.
        assert!(g.request_kill("c", grace, LeaveMode::Shutdown, None));
        assert_eq!(g.take_kill("c"), Some((grace, LeaveMode::Shutdown)));

        let second = g.begin_drain(&c).expect("drain again");
        assert_ne!(first, second);
        assert!(!g.request_kill("d", grace, LeaveMode::Drain, Some(first)));
        assert!(g.request_kill("d", grace, LeaveMode::Drain, Some(second)));
        assert_eq!(g.take_kill("d"), Some((grace, LeaveMode::Drain)));
    }

    #[test]
    fn modes_carry_their_messages() {
        assert_eq!(LeaveMode::Drain.pod_message(), POD_MESSAGE);
        assert_eq!(
            LeaveMode::Shutdown.pod_message(),
            crate::node_shutdown::POD_MESSAGE
        );
        assert_eq!(LeaveMode::Drain.admit_message(), ADMIT_MESSAGE);
    }
}
