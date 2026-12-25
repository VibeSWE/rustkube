//! Which node may use an in-tree `iscsi` volume.
//!
//! An `iscsi` volume has no `VolumeAttachment` and nothing to do at attach
//! time (upstream `iscsiAttacher.Attach` is empty): its attachment **is** its
//! entry in `Node.status.volumesAttached`. The kubelet only logs in to the
//! target of a single-node volume once one read of its `Node` shows the volume
//! both in `volumesInUse` and in `volumesAttached`, so
//!
//! * an entry is added only while no other node has one, and
//! * an entry is withdrawn only from the exact node version that does not
//!   list the volume in `volumesInUse` (or from an unhealthy node, with the
//!   rules of CSI detaches). A kubelet that starts to use it meanwhile changes
//!   that version, and the write is refused.
//!
//! Another node's `volumesInUse` alone blocks nothing: two kubelets that both
//! wait for the volume both list it.

use rk_volume_binding::{ISCSI_VOLUME_PREFIX, iscsi_unique_volume_name, single_node_volume};

use super::{
    ATTACH_ELSEWHERE_RETRY, Arc, AttachDetachController, BTreeMap, BTreeSet, ControllerError,
    DesiredNode, Detach, DetachPass, Duration, Mutex, Node, PersistentVolume, Pod, PoisonError,
    RkClient, RuntimeInstant, VaObj, WriteSink, merge_requeue, out_of_service, server_finished,
};

/// What this process knows beyond the (lagging) node cache.
#[derive(Debug, Default)]
struct Known {
    /// `(volume, node)`: listed on the node, or about to be.
    holders: BTreeSet<(String, String)>,
    /// Until when a write to a node's list that got no answer may still land.
    unanswered: BTreeMap<String, RuntimeInstant>,
}

/// See [`Known`].
#[derive(Debug, Default)]
pub(super) struct Holders(Mutex<Known>);

impl Holders {
    fn with<R>(&self, f: impl FnOnce(&mut Known) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn holds_any(&self, node: &str) -> bool {
        self.with(|k| k.holders.iter().any(|(_, n)| n == node))
    }

    /// Makes `node` a holder of `volume`; `false` when it is `single_node`
    /// and another node holds it.
    fn take(&self, volume: &str, node: &str, single_node: bool) -> bool {
        let holder = (volume.to_owned(), node.to_owned());
        self.with(|k| {
            let free = !single_node || !k.holders.iter().any(|(v, n)| v == volume && n != node);
            if free {
                k.holders.insert(holder);
            }
            free
        })
    }

    /// Settles a guarded report: `Ok(true)` if the list was written (no older
    /// write can land any more), `Ok(false)` if it already was as `reported`.
    /// Volumes `node` no longer lists become free, unless an unanswered write
    /// (`before`) may still list them again until the returned delay is over.
    fn settle(
        &self,
        node: &str,
        before: Option<RuntimeInstant>,
        reported: &[String],
        res: &Result<bool, ControllerError>,
        now: RuntimeInstant,
    ) -> Option<Duration> {
        let pending = match res {
            Ok(true) => None,
            Ok(false) => before,
            Err(e) if server_finished(e) => before,
            Err(_) => return None,
        }
        .filter(|until| now < *until);
        self.with(|k| {
            if let Some(until) = pending {
                if let Some(u) = k.unanswered.get_mut(node) {
                    *u = until;
                }
                return Some(until.saturating_duration_since(now));
            }
            k.unanswered.remove(node);
            if res.is_ok() {
                k.holders
                    .retain(|(volume, n)| n != node || reported.contains(volume));
            }
            None
        })
    }
}

/// The `iscsi` entries one node sync reports.
#[derive(Debug, Default)]
pub(super) struct Entries {
    pub(super) names: Vec<String>,
    /// The list must be written to the node version it was derived from.
    pub(super) guarded: bool,
}

impl DesiredNode {
    /// The volumes in the pod spec. Upstream has no access mode to go by, and
    /// allows many nodes.
    pub(super) fn add_inline_iscsi(&mut self, pod: &Pod) {
        for v in &pod.spec.volumes {
            if let Some(src) = v.volume_source.iscsi.as_deref() {
                let name = iscsi_unique_volume_name(&src.target_portal, &src.iqn, src.lun);
                self.iscsi.entry(name).or_insert(false);
            }
        }
    }

    pub(super) fn add_iscsi(&mut self, pv: &PersistentVolume) {
        if let Some(src) = pv.spec.persistent_volume_source.iscsi.as_deref() {
            let name = iscsi_unique_volume_name(&src.target_portal, &src.iqn, src.lun);
            *self.iscsi.entry(name).or_insert(false) |= single_node_volume(pv);
        }
    }
}

fn listed(node: &Node) -> impl Iterator<Item = &str> {
    node.status
        .volumes_attached
        .iter()
        .map(|v| v.name.as_str())
        .filter(|n| n.starts_with(ISCSI_VOLUME_PREFIX))
}

/// Key of a wanted detach, beside the `VolumeAttachment` names.
fn wanted_key(volume: &str, node: &str) -> String {
    format!("{volume} on {node}")
}

impl<C, S> AttachDetachController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// The `iscsi` volumes `node_name` may use now. `desired` maps the volumes
    /// its pods need to whether only one node may have them.
    pub(super) async fn iscsi_entries(
        &self,
        node_name: &str,
        cached: Option<&Node>,
        desired: &BTreeMap<String, bool>,
        pass: &mut DetachPass,
    ) -> Result<Entries, ControllerError> {
        let mut out = Entries::default();
        if desired.is_empty()
            && !self.iscsi.holds_any(node_name)
            && cached.is_none_or(|n| listed(n).next().is_none())
        {
            return Ok(out);
        }
        out.guarded = true;
        if pass.live.is_none() {
            pass.live = Some(Box::pin(self.live_node(node_name)).await?);
        }
        let Some(node) = pass.live.as_ref().and_then(Option::as_ref) else {
            self.iscsi.with(|k| {
                k.holders.retain(|(_, n)| n != node_name);
                k.unanswered.remove(node_name);
            });
            let suffix = wanted_key("", node_name);
            self.detach_wanted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|key, _| !key.ends_with(&suffix));
            return Ok(out);
        };
        let now = self.ctx.clock.now_monotonic();
        for volume in listed(node) {
            let key = wanted_key(volume, node_name);
            let keep = if desired.contains_key(volume) {
                self.forget_wanted(&key);
                true
            } else if out_of_service(node) {
                false
            } else {
                match self.unused_verdict(node, key.clone(), volume, now) {
                    Detach::Now { .. } => false,
                    Detach::Wait(d) => {
                        pass.requeue = merge_requeue(pass.requeue, d);
                        true
                    }
                }
            };
            if keep {
                self.iscsi.take(volume, node_name, false);
                out.names.push(volume.to_owned());
            } else {
                self.forget_wanted(&key);
            }
        }
        for (volume, single_node) in desired {
            if out.names.contains(volume) {
                continue;
            }
            let free = !(*single_node && self.listed_elsewhere(volume, node_name))
                && self.iscsi.take(volume, node_name, *single_node);
            if free {
                out.names.push(volume.clone());
            } else {
                pass.requeue = merge_requeue(pass.requeue, Some(ATTACH_ELSEWHERE_RETRY));
            }
        }
        Ok(out)
    }

    fn listed_elsewhere(&self, volume: &str, node: &str) -> bool {
        self.nodes
            .list_all()
            .iter()
            .any(|n| n.metadata.name != node && listed(n).any(|v| v == volume))
    }

    /// [`Self::report_attached`], after which the `iscsi` volumes `node` no
    /// longer lists are free for other nodes. Returns when to look again.
    pub(super) async fn report(
        &self,
        node: &Node,
        fresh: &[Arc<VaObj>],
        detached: &BTreeSet<String>,
        iscsi: &Entries,
    ) -> Result<Option<Duration>, ControllerError> {
        if !iscsi.guarded {
            Box::pin(self.report_attached(node, fresh, detached, iscsi)).await?;
            return Ok(None);
        }
        // Until the write is answered it may land for as long as the server
        // works on a request, also when this future is dropped.
        let name = &node.metadata.name;
        let clock = &self.ctx.clock;
        let until = clock.now_monotonic().saturating_add(self.create_fence);
        let key = name.clone();
        let before = self.iscsi.with(|k| k.unanswered.insert(key, until));
        let res = Box::pin(self.report_attached(node, fresh, detached, iscsi)).await;
        let now = clock.now_monotonic();
        let again = self.iscsi.settle(name, before, &iscsi.names, &res, now);
        res.map(|_| again)
    }
}
