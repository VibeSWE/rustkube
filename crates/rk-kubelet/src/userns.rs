//! Per-pod user-namespace ID ranges (KEP-127, `hostUsers: false`): a port of
//! the allocation logic of upstream `pkg/kubelet/userns/userns_manager.go`.
//!
//! Every pod with `hostUsers: false` gets its own range of
//! [`IDS_PER_POD`] host IDs; container IDs `0..65536` map onto it for uids
//! and gids alike.
//!
//! State invariants:
//!
//! * ranges are `[FIRST_ID + n * IDS_PER_POD, …)` for a slot `n <
//!   max_pods`: they never include host ID 0..65535 and two pods never share
//!   or overlap a range;
//! * a pod keeps its range for its whole life: the mapping is checkpointed
//!   (`userns_state`) **before** it is handed out, and a restarted kubelet
//!   re-reads it, so a pod's files are never re-interpreted under another
//!   range;
//! * a range is only reused after its pod was fully torn down
//!   ([`UserNsManager::release`]) or no longer exists
//!   ([`UserNsManager::retain`]).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use crate::checkpoint::CheckpointDir;
use crate::error::{ErrorKind, Result, err};
use crate::runtime::UserNsMapping;

/// Checkpoint file.
pub const USERNS_FILE: &str = "userns_state";
/// Upstream `userNsLength`: IDs per pod.
pub const IDS_PER_POD: u32 = 65_536;
/// First host ID handed out (upstream default `firstID`): the initial
/// 0..65535 range is never mapped into a pod.
pub const FIRST_ID: u32 = 65_536;

/// See the module documentation.
#[derive(Debug)]
pub struct UserNsManager {
    max_pods: u32,
    store: Arc<CheckpointDir>,
    /// Pod UID → slot.
    used: Mutex<BTreeMap<String, u32>>,
}

fn decode(raw: &[u8], max_pods: u32) -> Option<BTreeMap<String, u32>> {
    let text = core::str::from_utf8(raw).ok()?;
    let mut lines = text.lines();
    if lines.next()? != "v1" {
        return None;
    }
    let mut out = BTreeMap::new();
    let mut slots = BTreeSet::new();
    for line in lines {
        let (uid, slot) = line.split_once('\t')?;
        let slot: u32 = slot.parse().ok()?;
        if uid.is_empty() || slot >= max_pods || !slots.insert(slot) {
            return None;
        }
        out.insert(uid.to_owned(), slot);
    }
    Some(out)
}

impl UserNsManager {
    /// Builds the manager, resuming from the checkpoint in `store`.
    ///
    /// # Errors
    /// An unreadable or corrupt checkpoint: handing out ranges without
    /// knowing which are in use could map two pods onto the same IDs, so
    /// the kubelet refuses to start instead.
    pub fn new(max_pods: u32, store: Arc<CheckpointDir>) -> Result<Self> {
        let used = match store.load(USERNS_FILE)? {
            Some(raw) => decode(&raw, max_pods).ok_or_else(|| {
                err(
                    ErrorKind::Invalid,
                    "user namespace checkpoint is corrupt or exceeds max pods",
                )
            })?,
            None => BTreeMap::new(),
        };
        Ok(Self {
            max_pods,
            store,
            used: Mutex::new(used),
        })
    }

    fn mapping(slot: u32) -> UserNsMapping {
        UserNsMapping {
            host_start: FIRST_ID + slot * IDS_PER_POD,
            length: IDS_PER_POD,
        }
    }

    fn persist(&self, used: &BTreeMap<String, u32>) -> Result<()> {
        let mut out = String::from("v1\n");
        for (uid, slot) in used {
            {
                let piece = format!("{uid}\t{slot}\n");
                out.push_str(&piece);
            }
        }
        self.store.store(USERNS_FILE, out.as_bytes())
    }

    /// Upstream `GetOrCreateUserNamespaceMappings`: the pod's range,
    /// allocating (and checkpointing) one on first use.
    ///
    /// # Errors
    /// No free range (`max_pods` user-namespaced pods already exist) or the
    /// checkpoint could not be written (the allocation is then not made).
    pub fn get_or_create(&self, uid: &str) -> Result<UserNsMapping> {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = used.get(uid) {
            return Ok(Self::mapping(*slot));
        }
        let taken: BTreeSet<u32> = used.values().copied().collect();
        let slot = (0..self.max_pods)
            .find(|s| !taken.contains(s))
            .ok_or_else(|| {
                err(
                    ErrorKind::Runtime,
                    "could not find an empty slot to allocate a user namespace",
                )
            })?;
        used.insert(uid.to_owned(), slot);
        if let Err(e) = self.persist(&used) {
            used.remove(uid);
            return Err(e);
        }
        Ok(Self::mapping(slot))
    }

    /// The pod's range, if it has one.
    #[must_use]
    pub fn get(&self, uid: &str) -> Option<UserNsMapping> {
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .map(|s| Self::mapping(*s))
    }

    /// Upstream `Release`: the pod is fully torn down; its range may be reused.
    ///
    /// # Errors
    /// The checkpoint could not be written (the range then stays allocated).
    pub fn release(&self, uid: &str) -> Result<()> {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(slot) = used.remove(uid) else {
            return Ok(());
        };
        if let Err(e) = self.persist(&used) {
            used.insert(uid.to_owned(), slot);
            return Err(e);
        }
        Ok(())
    }

    /// Upstream `CleanupOrphanedPodUsernsAllocations`: releases the ranges
    /// of pods that are neither in `known` nor still present on the node.
    pub fn retain(&self, known: &HashSet<String>) {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let before = used.len();
        let mut kept = used.clone();
        kept.retain(|uid, _| known.contains(uid));
        if kept.len() != before && self.persist(&kept).is_ok() {
            *used = kept;
        }
    }

    /// Number of allocated ranges.
    #[must_use]
    pub fn allocated(&self) -> usize {
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Heap bytes held for the allocated ranges (pod UIDs plus map
    /// entries); see [`crate::allocation::AllocationManager::heap_bytes`].
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .map(|uid| core::mem::size_of::<(String, u32)>() + uid.capacity())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    //! Ports of upstream `userns_manager_test.go` cases.
    use super::*;

    fn mgr(max: u32) -> (UserNsManager, Arc<CheckpointDir>) {
        let store = Arc::new(CheckpointDir::in_memory());
        (UserNsManager::new(max, Arc::clone(&store)).unwrap(), store)
    }

    /// Upstream `TestUserNsManagerAllocate`.
    #[test]
    fn user_ns_manager_allocate() {
        let (m, _) = mgr(110);
        let a = m.get_or_create("one").unwrap();
        assert_eq!((a.host_start, a.length), (65_536, 65_536));
        // Idempotent for the same pod.
        assert_eq!(m.get_or_create("one").unwrap(), a);
        let b = m.get_or_create("two").unwrap();
        assert_eq!(b.host_start, 2 * 65_536);
        // Released ranges are reused, live ones never.
        m.release("one").unwrap();
        assert_eq!(m.get("one"), None);
        assert_eq!(m.get_or_create("three").unwrap(), a);
        assert_eq!(m.get("two"), Some(b));
        assert_eq!(m.allocated(), 2);
    }

    /// Upstream `TestMakeUserNsManagerSwitch` / "max pods" exhaustion.
    #[test]
    fn allocation_fails_closed_when_every_range_is_taken() {
        let (m, _) = mgr(2);
        m.get_or_create("a").unwrap();
        m.get_or_create("b").unwrap();
        let e = m.get_or_create("c").unwrap_err();
        assert!(e.to_string().contains("could not find an empty slot"));
        // Ranges never overlap the host's initial 0..65535 IDs.
        for uid in ["a", "b"] {
            assert!(m.get(uid).unwrap().host_start >= FIRST_ID);
        }
    }

    /// Upstream `TestRecordMaxPods` / restart: the mapping is re-read, not
    /// re-allocated, and orphans are released.
    #[test]
    fn mappings_survive_a_kubelet_restart() {
        let (m, store) = mgr(110);
        let a = m.get_or_create("a").unwrap();
        let b = m.get_or_create("b").unwrap();
        drop(m);
        let m = UserNsManager::new(110, Arc::clone(&store)).unwrap();
        assert_eq!(m.get("a"), Some(a));
        assert_eq!(m.get("b"), Some(b));
        assert_eq!(m.get_or_create("c").unwrap().host_start, 3 * 65_536);
        m.retain(&HashSet::from(["b".to_owned(), "c".to_owned()]));
        assert_eq!(m.get("a"), None);
        assert_eq!(m.get_or_create("d").unwrap(), a);
    }

    #[test]
    fn a_corrupt_checkpoint_refuses_to_start() {
        let store = Arc::new(CheckpointDir::in_memory());
        // Two pods on the same range must never be accepted.
        store.store(USERNS_FILE, b"v1\na\t0\nb\t0\n").unwrap();
        assert!(UserNsManager::new(110, Arc::clone(&store)).is_err());
        // Upstream: a recorded mapping beyond max pods is an error.
        store.store(USERNS_FILE, b"v1\na\t500\n").unwrap();
        assert!(UserNsManager::new(110, store).is_err());
    }
}
