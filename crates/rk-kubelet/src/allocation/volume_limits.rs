//! Allocated `sizeLimit`s of memory-backed `emptyDir` volumes (upstream
//! `InPlacePodVerticalScalingMemoryBackedVolumes`, on by default since v1.38).
//!
//! A new `sizeLimit` takes effect only once the allocation manager accepted
//! it, together with the cpu / memory resources of the same resize. The
//! accepted limits live in their own checkpoint ([`VOLUME_LIMITS_FILE`]), so
//! `allocated_pods_state` keeps the format earlier binaries read. A missing,
//! unreadable or corrupt file never fails startup: the limits of a pod it
//! does not list are taken from the pod's spec when it is admitted again.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard};

use rk_api_core::core_v1 as v1;
use rk_api_meta::Quantity;

use super::{AllocationManager, State, decode_q, encode_q, same_q};
use crate::api::PodObj;
use crate::checkpoint::CheckpointDir;
use crate::error::Result;

/// Checkpoint of the accepted [`VolumeLimits`].
pub const VOLUME_LIMITS_FILE: &str = "allocated_volume_limits_state";

/// `sizeLimit` of every memory-backed `emptyDir` of one pod, by volume name;
/// `None` when unset (or `0`, which means the same).
pub type VolumeLimits = BTreeMap<String, Option<Quantity>>;

/// The memory-backed `emptyDir` source of `v`.
#[must_use]
pub fn memory_empty_dir(v: &v1::Volume) -> Option<&v1::EmptyDirVolumeSource> {
    v.volume_source
        .empty_dir
        .as_deref()
        .filter(|e| e.medium == "Memory")
}

/// The desired limits of `pod` (its spec).
#[must_use]
pub fn volume_limits_of(pod: &v1::Pod) -> VolumeLimits {
    pod.spec
        .volumes
        .iter()
        .filter_map(|v| {
            let limit = memory_empty_dir(v)?.size_limit.clone();
            Some((v.name.clone(), limit.filter(|q| !q.is_zero())))
        })
        .collect()
}

pub(crate) fn same_volume_limits(a: &VolumeLimits, b: &VolumeLimits) -> bool {
    a.len() == b.len()
        && a.iter()
            .all(|(k, v)| b.get(k).is_some_and(|o| same_q(v.as_ref(), o.as_ref())))
}

/// `pod` with its memory-backed `emptyDir` limits replaced by the accepted
/// `limits` (the same `Arc` when nothing differs).
#[must_use]
pub fn with_volume_limits(pod: Arc<PodObj>, limits: Option<&VolumeLimits>) -> Arc<PodObj> {
    let Some(limits) = limits else {
        return pod;
    };
    if same_volume_limits(&volume_limits_of(&pod), limits) {
        return pod;
    }
    let mut p = (*pod).clone();
    for v in &mut p.spec.volumes {
        let Some(limit) = limits.get(&v.name) else {
            continue;
        };
        if let Some(e) = v.volume_source.empty_dir.as_deref_mut() {
            if e.medium == "Memory" {
                e.size_limit.clone_from(limit);
            }
        }
    }
    Arc::new(p)
}

fn encode(all: &BTreeMap<String, VolumeLimits>) -> String {
    let mut out = String::from("v1\n");
    for (uid, limits) in all {
        for (name, limit) in limits {
            let line = format!("V\t{uid}\t{name}\t{}\n", encode_q(limit.as_ref()));
            out.push_str(&line);
        }
    }
    out
}

fn decode(raw: &[u8]) -> Option<BTreeMap<String, VolumeLimits>> {
    let text = core::str::from_utf8(raw).ok()?;
    let mut lines = text.lines();
    if lines.next()? != "v1" {
        return None;
    }
    let mut all: BTreeMap<String, VolumeLimits> = BTreeMap::new();
    for line in lines {
        let mut f = line.split('\t');
        let (Some("V"), Some(uid), Some(name), Some(limit), None) =
            (f.next(), f.next(), f.next(), f.next(), f.next())
        else {
            return None;
        };
        all.entry(uid.to_owned())
            .or_default()
            .insert(name.to_owned(), decode_q(limit)?);
    }
    Some(all)
}

/// The accepted limits recorded in `store`, empty when there are none or
/// they cannot be read.
pub(super) fn load(store: &CheckpointDir) -> BTreeMap<String, VolumeLimits> {
    store
        .load(VOLUME_LIMITS_FILE)
        .ok()
        .flatten()
        .and_then(|raw| decode(&raw))
        .unwrap_or_default()
}

impl AllocationManager {
    /// The accepted memory-backed `emptyDir` limits of `uid`; `None` when it
    /// has no such volume.
    #[must_use]
    pub fn volume_limits(&self, uid: &str) -> Option<VolumeLimits> {
        self.lock().volume_limits.get(uid).cloned()
    }

    /// `metadata.generation` of the spec `uid`'s allocation was accepted
    /// from; 0 when unknown (accepted by an earlier kubelet process).
    #[must_use]
    pub fn allocated_generation(&self, uid: &str) -> i64 {
        self.lock().generations.get(uid).copied().unwrap_or(0)
    }

    /// Writes [`VOLUME_LIMITS_FILE`] without holding the state lock across
    /// the `fsync`. Callers hold [`Self::io_lock`].
    pub(crate) fn persist_volume_limits<'a>(
        &'a self,
        st: MutexGuard<'a, State>,
    ) -> (MutexGuard<'a, State>, Result<()>) {
        let out = encode(&st.volume_limits);
        drop(st);
        let res = self.store.store_synced(VOLUME_LIMITS_FILE, out.as_bytes());
        if res.is_err() {
            self.persist_failures.fetch_add(1, Ordering::Relaxed);
        }
        let mut st = self.lock();
        st.volume_limits_dirty = res.is_err();
        (st, res)
    }

    /// Records the limits of a pod being admitted unless they are known. A
    /// failed write is not an admission failure: it is repeated with the
    /// next one, and a restart before that reads the limits from the spec.
    pub(super) fn seed_volume_limits<'a>(
        &'a self,
        mut st: MutexGuard<'a, State>,
        pod: &v1::Pod,
    ) -> MutexGuard<'a, State> {
        let uid = pod.metadata.uid.as_str();
        let limits = volume_limits_of(pod);
        if limits.is_empty() || st.volume_limits.contains_key(uid) {
            return st;
        }
        st.volume_limits.insert(uid.to_owned(), limits);
        self.persist_volume_limits(st).0
    }

    /// Drops the limits of every pod without an allocation. A failed write
    /// leaves entries nothing reads.
    pub(super) fn prune_volume_limits<'a>(
        &'a self,
        mut st: MutexGuard<'a, State>,
    ) -> MutexGuard<'a, State> {
        let State {
            allocated,
            volume_limits,
            generations,
            ..
        } = &mut *st;
        generations.retain(|uid, _| allocated.contains_key(uid));
        let before = volume_limits.len();
        volume_limits.retain(|uid, _| allocated.contains_key(uid));
        if volume_limits.len() == before && !st.volume_limits_dirty {
            return st;
        }
        self.persist_volume_limits(st).0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allocation::ResizeDecision;
    use crate::api::Typed;
    use crate::config::NodeResources;

    fn q(s: &str) -> Quantity {
        Quantity::parse(s).expect("quantity")
    }

    fn volume(name: &str, medium: &str, limit: Option<&str>) -> v1::Volume {
        v1::Volume {
            name: name.to_owned(),
            volume_source: v1::VolumeSource {
                empty_dir: Some(Box::new(v1::EmptyDirVolumeSource {
                    medium: medium.to_owned(),
                    size_limit: limit.map(q),
                    ..v1::EmptyDirVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        }
    }

    fn pod(generation: i64, limit: Option<&str>) -> Arc<PodObj> {
        let mut p = v1::Pod::default();
        p.metadata.uid = "u1".to_owned();
        p.metadata.name = "p".to_owned();
        p.metadata.generation = generation;
        p.spec.containers = Some(vec![v1::Container {
            name: "c".to_owned(),
            ..v1::Container::default()
        }]);
        p.spec.volumes = vec![volume("mem", "Memory", limit), volume("disk", "", limit)];
        Arc::new(Typed(p))
    }

    fn manager(store: &Arc<CheckpointDir>) -> AllocationManager {
        AllocationManager::new(&NodeResources::default(), Arc::clone(store)).expect("manager")
    }

    fn store(tag: &str) -> (std::path::PathBuf, Arc<CheckpointDir>) {
        let dir = std::env::temp_dir().join(format!("rk-vol-limits-{tag}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let ckpt = CheckpointDir::open(&dir).expect("checkpoint dir");
        (dir, Arc::new(ckpt))
    }

    fn mem_limit(p: &v1::Pod) -> Option<String> {
        p.spec
            .volumes
            .iter()
            .find_map(memory_empty_dir)
            .and_then(|e| e.size_limit.as_ref())
            .map(|l| l.as_str().to_owned())
    }

    #[test]
    fn limits_round_trip_and_reject_a_foreign_format() {
        let all = BTreeMap::from([(
            "u1".to_owned(),
            VolumeLimits::from([("a".to_owned(), Some(q("10Mi"))), ("b".to_owned(), None)]),
        )]);
        assert_eq!(decode(encode(&all).as_bytes()), Some(all));
        for bad in ["", "v2\n", "v1\nV\tu1\ta\n", "v1\nX\tu1\ta\t1Mi\n"] {
            assert_eq!(decode(bad.as_bytes()), None, "{bad:?}");
        }
    }

    /// Upstream `TestHandlePodResourcesResize` "Memory-backed emptyDir":
    /// only an accepted `sizeLimit` reaches the allocated pod, adding and
    /// removing one is a resize, and the decision survives a restart.
    #[test]
    fn a_size_limit_change_goes_through_the_allocation() {
        let (dir, ckpt) = store("resize");
        let m = manager(&ckpt);
        m.add_pod(&pod(1, Some("10Mi"))).expect("admit");
        assert_eq!(m.allocated_generation("u1"), 1);
        assert_eq!(
            m.resize(&pod(2, Some("10240Ki")), true),
            ResizeDecision::Unchanged,
            "the same quantity"
        );

        for (generation, limit) in [(3, Some("20Mi")), (4, None), (5, Some("5Mi"))] {
            let desired = pod(generation, limit);
            let before = with_volume_limits(Arc::clone(&desired), m.volume_limits("u1").as_ref());
            assert_ne!(mem_limit(&before), limit.map(str::to_owned));
            assert_eq!(m.resize(&desired, true), ResizeDecision::Accepted);
            assert_eq!(m.allocated_generation("u1"), generation);
            let after = with_volume_limits(Arc::clone(&desired), m.volume_limits("u1").as_ref());
            assert!(Arc::ptr_eq(&after, &desired), "accepted");
        }
        drop(m);

        // The restarted kubelet knows the accepted limit, not the newer one.
        let m = manager(&ckpt);
        let newer = pod(6, Some("50Mi"));
        m.add_pod(&newer).expect("admit again");
        let allocated = with_volume_limits(newer, m.volume_limits("u1").as_ref());
        assert_eq!(mem_limit(&allocated).as_deref(), Some("5Mi"));
        assert_eq!(
            allocated.spec.volumes.get(1).map(|v| &v.volume_source),
            Some(&volume("disk", "", Some("50Mi")).volume_source),
            "a disk-backed emptyDir is not resizable and never rewritten"
        );
        m.remove_pod("u1").expect("remove");
        assert_eq!(m.volume_limits("u1"), None);
        assert_eq!(manager(&ckpt).volume_limits("u1"), None, "durably dropped");
        drop(std::fs::remove_dir_all(dir));
    }

    /// An allocation of an earlier binary has no recorded limits: the
    /// running pod is admitted again with the ones in its spec.
    #[test]
    fn a_corrupt_or_missing_file_falls_back_to_the_spec() {
        let (dir, ckpt) = store("legacy");
        manager(&ckpt)
            .add_pod(&pod(1, Some("10Mi")))
            .expect("admit");
        ckpt.store(VOLUME_LIMITS_FILE, b"garbage").expect("store");
        let m = manager(&ckpt);
        assert_eq!(m.volume_limits("u1"), None);
        m.add_pod(&pod(1, Some("10Mi"))).expect("admit again");
        assert_eq!(
            m.volume_limits("u1"),
            Some(VolumeLimits::from([("mem".to_owned(), Some(q("10Mi")))]))
        );
        drop(std::fs::remove_dir_all(dir));
    }
}
