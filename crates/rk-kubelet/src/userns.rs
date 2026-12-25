//! Per-pod user-namespace ID ranges (KEP-127, `hostUsers: false`): a port of
//! the allocation logic of upstream `pkg/kubelet/userns/userns_manager.go`.
//!
//! Every pod with `hostUsers: false` gets its own range of
//! [`IDS_PER_POD`] host IDs; container IDs `0..65536` map onto it for uids
//! and gids alike.
//!
//! State invariants:
//!
//! * ranges are `[FIRST_ID + n * IDS_PER_POD, …)` for a slot `n` of the node's
//!   [`IdRange`] (by default `n < max_pods`, otherwise the host's subordinate
//!   IDs of user `kubelet`): they never include host ID 0..65535 and two pods
//!   never share or overlap a range;
//! * a pod keeps its range for its whole life: the mapping is checkpointed
//!   (`userns_state`) **before** it is handed out, and a restarted kubelet
//!   re-reads it, so a pod's files are never re-interpreted under another
//!   range;
//! * the search for a free slot starts at a slot derived from the pod's UID
//!   (upstream starts at a random one): every node hands out the same slots,
//!   so counting from 0 would give the first pod of each node the same host
//!   IDs, and files on storage they share would have the same owner;
//! * a range is only reused after its pod was fully torn down
//!   ([`UserNsManager::release`]) or no longer exists
//!   ([`UserNsManager::retain`]).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::hash::{DefaultHasher, Hasher as _};
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_core::core_v1 as v1;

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

/// Upstream `kubeletUser`: the user whose subordinate IDs the pods get.
#[cfg(any(target_os = "linux", test))]
const KUBELET_USER: &str = "kubelet";

/// The slots this node may hand out: `first..first + len`. A slot is counted
/// from [`FIRST_ID`] whatever the range, so a checkpointed one always means the
/// same host IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdRange {
    first: u32,
    len: u32,
}

impl IdRange {
    /// The range of a node without configured subordinate IDs.
    #[must_use]
    pub const fn for_max_pods(max_pods: u32) -> Self {
        Self {
            first: 0,
            len: max_pods,
        }
    }

    /// `length` host IDs from `first_id` on, checked as upstream `MakeUserNsManager` does.
    ///
    /// # Errors
    /// The range is not aligned to [`IDS_PER_POD`], includes the host's own
    /// 0..65535, ends past the last ID the kernel maps or is too small for `max_pods`.
    pub fn new(first_id: u32, length: u32, max_pods: u32) -> Result<Self> {
        let bad = |why: String| Err(err(ErrorKind::Invalid, format!("kubelet mappings: {why}")));
        if !first_id.is_multiple_of(IDS_PER_POD) || first_id < FIRST_ID {
            return bad(format!(
                "assigned ID {first_id} must be a multiple of {IDS_PER_POD} and at least {FIRST_ID}"
            ));
        }
        if first_id.checked_add(length).is_none() {
            return bad(format!(
                "assigned ID {first_id} with assigned IDs length {length} ends past the last mappable ID"
            ));
        }
        if !length.is_multiple_of(IDS_PER_POD) {
            return bad(format!(
                "assigned IDs length {length} is not a multiple of {IDS_PER_POD}"
            ));
        }
        let len = length / IDS_PER_POD;
        if len < max_pods {
            return bad(format!(
                "assigned IDs are not enough to support {max_pods} pods"
            ));
        }
        Ok(Self {
            first: first_id / IDS_PER_POD - 1,
            len,
        })
    }

    /// Upstream `getKubeletMappings`: the subordinate IDs the host assigns to
    /// user `kubelet` (`/etc/subuid` and `/etc/subgid`, read through
    /// `getsubids`), or the default without that user or tool.
    ///
    /// # Errors
    /// The user exists and its IDs cannot be read, differ between uids and
    /// gids, or are not usable: other software may own the default range then.
    pub fn from_host(max_pods: u32) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            // Both may ask a directory server (nsswitch `passwd` / `subid`).
            const TIMEOUT: core::time::Duration = core::time::Duration::from_secs(30);
            Self::from_tools(max_pods, |program, args| {
                let mut cmd = std::process::Command::new(program);
                cmd.args(args);
                let out = crate::volumes_local::command_output_with_timeout(&mut cmd, TIMEOUT)?;
                Ok((
                    out.status.code(),
                    String::from_utf8_lossy(&out.stdout).into_owned(),
                ))
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Self::for_max_pods(max_pods))
        }
    }

    #[cfg(any(target_os = "linux", test))]
    fn from_tools(
        max_pods: u32,
        run: impl Fn(&str, &[&str]) -> std::io::Result<(Option<i32>, String)>,
    ) -> Result<Self> {
        let bad = |why: String| err(ErrorKind::Invalid, format!("kubelet mappings: {why}"));
        // `None`: the tool is not installed.
        let tool = |program: &str, args: &[&str]| match run(program, args) {
            Ok(out) => Ok(Some(out)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(bad(format!("cannot run {program}: {e}"))),
        };
        match tool("getent", &["passwd", KUBELET_USER])? {
            Some((Some(0), _)) => {}
            // getent(1): 2 = no such entry.
            None | Some((Some(2), _)) => return Ok(Self::for_max_pods(max_pods)),
            Some((code, _)) => {
                return Err(bad(format!(
                    "looking up user {KUBELET_USER:?} via getent: exit code {code:?}"
                )));
            }
        }
        let ids = |kind: &str, args: &[&str]| match tool("getsubids", args)? {
            None => Ok(None),
            Some((Some(0), out)) => Ok(Some(out)),
            Some((code, _)) => Err(bad(format!(
                "error retrieving additional {kind} for user {KUBELET_USER:?}: exit code {code:?}"
            ))),
        };
        let Some(uids) = ids("uids", &[KUBELET_USER])? else {
            return Ok(Self::for_max_pods(max_pods));
        };
        if ids("gids", &["-g", KUBELET_USER])?.as_ref() != Some(&uids) {
            return Err(bad(format!(
                "mismatched subuids and subgids for user {KUBELET_USER:?}"
            )));
        }
        let (first_id, length) = parse_getsubids(&uids).ok_or_else(|| {
            bad(format!(
                "want one getsubids line `0: {KUBELET_USER} <first> <count>`, got {uids:?}"
            ))
        })?;
        Self::new(first_id, length, max_pods)
    }

    fn contains(self, slot: u32) -> bool {
        slot.checked_sub(self.first).is_some_and(|n| n < self.len)
    }
}

/// Upstream `parseGetSubIdsOutput`: exactly one line, `0: kubelet 65536 7208960`.
#[cfg(any(target_os = "linux", test))]
fn parse_getsubids(out: &str) -> Option<(u32, u32)> {
    let line = out.trim_matches('\n');
    if line.contains('\n') {
        return None;
    }
    let mut parts = line.split_whitespace().skip(2);
    let ids = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
    parts.next().is_none().then_some(ids)
}

/// See the module documentation.
#[derive(Debug)]
pub struct UserNsManager {
    range: IdRange,
    store: Arc<CheckpointDir>,
    /// Serialises checkpoint writers so `used` is never held across blocking `fsync`.
    io_lock: Mutex<()>,
    /// Pod UID → slot.
    used: Mutex<BTreeMap<String, u32>>,
}

fn decode(raw: &[u8], range: IdRange) -> Option<BTreeMap<String, u32>> {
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
        if uid.is_empty() || !range.contains(slot) || !slots.insert(slot) {
            return None;
        }
        out.insert(uid.to_owned(), slot);
    }
    Some(out)
}

impl UserNsManager {
    /// [`Self::with_range`] on a node without configured subordinate IDs.
    ///
    /// # Errors
    /// See [`Self::with_range`].
    pub fn new(max_pods: u32, store: Arc<CheckpointDir>) -> Result<Self> {
        Self::with_range(IdRange::for_max_pods(max_pods), store)
    }

    /// Builds the manager, resuming from the checkpoint in `store`.
    ///
    /// # Errors
    /// An unreadable or corrupt checkpoint, or a pod recorded outside
    /// `range`: handing out ranges without knowing which are in use could map
    /// two pods onto the same IDs, so the kubelet refuses to start instead.
    pub fn with_range(range: IdRange, store: Arc<CheckpointDir>) -> Result<Self> {
        let used = match store.load(USERNS_FILE)? {
            Some(raw) => decode(&raw, range).ok_or_else(|| {
                err(
                    ErrorKind::Invalid,
                    "user namespace checkpoint is corrupt, exceeds max pods or lies outside the configured kubelet mappings",
                )
            })?,
            None => BTreeMap::new(),
        };
        Ok(Self {
            range,
            store,
            io_lock: Mutex::new(()),
            used: Mutex::new(used),
        })
    }

    /// The slot the search for `uid`'s range starts at.
    fn first_slot(uid: &str, range: IdRange) -> u32 {
        let mut hash = DefaultHasher::new();
        hash.write(uid.as_bytes());
        let slot = hash.finish() % u64::from(range.len.max(1));
        range.first + u32::try_from(slot).unwrap_or(0)
    }

    fn mapping(slot: u32) -> Result<UserNsMapping> {
        let host_start = slot
            .checked_mul(IDS_PER_POD)
            .and_then(|off| FIRST_ID.checked_add(off))
            .filter(|start| start.checked_add(IDS_PER_POD).is_some())
            .ok_or_else(|| {
                err(
                    ErrorKind::Invalid,
                    format!("user namespace slot {slot} overflows u32 ID range"),
                )
            })?;
        Ok(UserNsMapping {
            host_start,
            length: IDS_PER_POD,
        })
    }

    fn encode(used: &BTreeMap<String, u32>) -> String {
        let mut out = String::from("v1\n");
        for (uid, slot) in used {
            let piece = format!("{uid}\t{slot}\n");
            out.push_str(&piece);
        }
        out
    }

    /// Upstream `GetOrCreateUserNamespaceMappings`: the pod's range,
    /// allocating (and checkpointing) one on first use.
    ///
    /// # Errors
    /// No free range (`max_pods` user-namespaced pods already exist) or the
    /// checkpoint could not be written (the allocation is then not made).
    pub fn get_or_create(&self, uid: &str) -> Result<UserNsMapping> {
        let _io = self.io_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (slot, mapping, encoded) = {
            let used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(slot) = used.get(uid) {
                return Self::mapping(*slot);
            }
            let taken: BTreeSet<u32> = used.values().copied().collect();
            let first = Self::first_slot(uid, self.range);
            let slot = (first..self.range.first + self.range.len)
                .chain(self.range.first..first)
                .find(|s| !taken.contains(s))
                .ok_or_else(|| {
                    err(
                        ErrorKind::Runtime,
                        "could not find an empty slot to allocate a user namespace",
                    )
                })?;
            let mapping = Self::mapping(slot)?;
            let mut next = used.clone();
            next.insert(uid.to_owned(), slot);
            (slot, mapping, Self::encode(&next))
        };
        // Persist without holding `used` so concurrent readers never block on `fsync`.
        self.store.store_synced(USERNS_FILE, encoded.as_bytes())?;
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(uid.to_owned(), slot);
        Ok(mapping)
    }

    /// The pod's range, if it has one.
    #[must_use]
    pub fn get(&self, uid: &str) -> Option<UserNsMapping> {
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .and_then(|s| Self::mapping(*s).ok())
    }

    /// Upstream `Release`: the pod is fully torn down; its range may be reused.
    ///
    /// # Errors
    /// The checkpoint could not be written (the range then stays allocated).
    pub fn release(&self, uid: &str) -> Result<()> {
        let _io = self.io_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let encoded = {
            let used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
            if !used.contains_key(uid) {
                return Ok(());
            }
            let mut next = used.clone();
            next.remove(uid);
            Self::encode(&next)
        };
        self.store.store_synced(USERNS_FILE, encoded.as_bytes())?;
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(uid);
        Ok(())
    }

    /// Upstream `CleanupOrphanedPodUsernsAllocations`: releases the ranges
    /// of pods that are neither in `known` nor still present on the node.
    pub fn retain(&self, known: &HashSet<String>) {
        let _io = self.io_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (kept, encoded) = {
            let used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
            let before = used.len();
            let mut kept = used.clone();
            kept.retain(|uid, _| known.contains(uid));
            if kept.len() == before {
                return;
            }
            let encoded = Self::encode(&kept);
            (kept, encoded)
        };
        if self
            .store
            .store_synced(USERNS_FILE, encoded.as_bytes())
            .is_ok()
        {
            *self.used.lock().unwrap_or_else(PoisonError::into_inner) = kept;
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

    /// Snapshot of pod UIDs that currently hold an allocated range.
    #[must_use]
    pub fn uids(&self) -> Vec<String> {
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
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

fn check_mapped_id(field: &str, id: i64) -> Result<()> {
    if id < 0 || id >= i64::from(IDS_PER_POD) {
        return Err(err(
            ErrorKind::Invalid,
            format!(
                "hostUsers: false requires {field} ({id}) to be within [0, {})",
                IDS_PER_POD
            ),
        ));
    }
    Ok(())
}

/// Validates KEP-127 (`hostUsers: false`) compatibility constraints at the
/// kubelet boundary (defense-in-depth alongside API validation):
///
/// * rejects `hostNetwork`, `hostPID`, and `hostIPC`;
/// * rejects raw block `volumeDevices` (cannot be idmapped);
/// * requires every pod/container `runAsUser`, `runAsGroup`, `fsGroup`, and
///   `supplementalGroups` ID to lie inside `[0, IDS_PER_POD)`.
///
/// # Errors
/// [`ErrorKind::Invalid`] with a clear reason naming the incompatible field.
pub fn validate_pod_userns(pod: &v1::Pod) -> Result<()> {
    if pod.spec.host_users != Some(false) {
        return Ok(());
    }
    if pod.spec.host_network {
        return Err(err(
            ErrorKind::Invalid,
            "hostUsers: false is incompatible with hostNetwork: true",
        ));
    }
    if pod.spec.host_pid {
        return Err(err(
            ErrorKind::Invalid,
            "hostUsers: false is incompatible with hostPID: true",
        ));
    }
    if pod.spec.host_ipc {
        return Err(err(
            ErrorKind::Invalid,
            "hostUsers: false is incompatible with hostIPC: true",
        ));
    }
    if let Some(psc) = pod.spec.security_context.as_deref() {
        if let Some(u) = psc.run_as_user {
            check_mapped_id("pod.securityContext.runAsUser", u)?;
        }
        if let Some(g) = psc.run_as_group {
            check_mapped_id("pod.securityContext.runAsGroup", g)?;
        }
        if let Some(fg) = psc.fs_group {
            check_mapped_id("pod.securityContext.fsGroup", fg)?;
        }
        for &sg in psc.supplemental_groups.iter().flatten() {
            check_mapped_id("pod.securityContext.supplementalGroups", sg)?;
        }
    }
    let check_ctr =
        |kind: &str, name: &str, sc: Option<&v1::SecurityContext>, has_devs: bool| -> Result<()> {
            if has_devs {
                return Err(err(
                    ErrorKind::Invalid,
                    format!("hostUsers: false is incompatible with {kind} {name:?} volumeDevices"),
                ));
            }
            if let Some(sc) = sc {
                if let Some(u) = sc.run_as_user {
                    check_mapped_id(&format!("{kind} {name:?} runAsUser"), u)?;
                }
                if let Some(g) = sc.run_as_group {
                    check_mapped_id(&format!("{kind} {name:?} runAsGroup"), g)?;
                }
            }
            Ok(())
        };
    for c in &pod.spec.init_containers {
        check_ctr(
            "initContainer",
            &c.name,
            c.security_context.as_deref(),
            !c.volume_devices.is_empty(),
        )?;
    }
    for c in pod.spec.containers.iter().flatten() {
        check_ctr(
            "container",
            &c.name,
            c.security_context.as_deref(),
            !c.volume_devices.is_empty(),
        )?;
    }
    for ec in &pod.spec.ephemeral_containers {
        let common = &ec.ephemeral_container_common;
        check_ctr(
            "ephemeralContainer",
            &common.name,
            common.security_context.as_deref(),
            !common.volume_devices.is_empty(),
        )?;
    }
    Ok(())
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
        assert_eq!((a.host_start % IDS_PER_POD, a.length), (0, IDS_PER_POD));
        assert!((FIRST_ID..=110 * IDS_PER_POD).contains(&a.host_start));
        // Idempotent for the same pod.
        assert_eq!(m.get_or_create("one").unwrap(), a);
        let b = m.get_or_create("two").unwrap();
        assert_ne!(b.host_start, a.host_start);
        m.release("one").unwrap();
        assert_eq!(m.get("one"), None);
        assert_eq!(m.get("two"), Some(b));
        assert_eq!(m.allocated(), 1);
    }

    /// Wherever the search starts it finds every slot: all ranges are handed
    /// out, none twice, and the only released one is the next one given.
    #[test]
    fn every_range_is_handed_out_once() {
        let (m, _) = mgr(16);
        let uids: Vec<String> = (0..16).map(|i| format!("pod-{i}")).collect();
        let starts: BTreeSet<u32> = uids
            .iter()
            .map(|uid| m.get_or_create(uid).unwrap().host_start)
            .collect();
        let all: BTreeSet<u32> = (1..=16).map(|n| n * IDS_PER_POD).collect();
        assert_eq!(starts, all);
        for uid in &uids {
            let freed = m.get(uid).unwrap();
            m.release(uid).unwrap();
            assert_eq!(m.get_or_create("next").unwrap(), freed);
            m.release("next").unwrap();
            assert_eq!(m.get_or_create(uid).unwrap(), freed);
        }
    }

    /// Nodes do not know each other's ranges: the first pod of each must not
    /// always get the same one.
    #[test]
    fn the_first_pods_of_different_nodes_get_different_ranges() {
        let starts: BTreeSet<u32> = (0..32)
            .map(|node| {
                let (m, _) = mgr(110);
                let uid = format!("{node:08x}-0000-4000-8000-000000000000");
                m.get_or_create(&uid).unwrap().host_start
            })
            .collect();
        assert!(starts.len() > 16, "{starts:?}");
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
        let c = m.get_or_create("c").unwrap();
        assert!(c != a && c != b);
        m.retain(&HashSet::from(["b".to_owned(), "c".to_owned()]));
        assert_eq!(m.get("a"), None);
        assert_eq!((m.get("b"), m.get("c")), (Some(b), Some(c)));
    }

    /// Answers for `getent`, `getsubids kubelet` and `getsubids -g kubelet`.
    type Tool<'a> = Option<(i32, &'a str)>;

    fn from_tools(getent: Tool<'_>, uids: Tool<'_>, gids: Tool<'_>) -> Result<IdRange> {
        IdRange::from_tools(110, |program, args| {
            let answer = match (program, args) {
                ("getent", ["passwd", "kubelet"]) => getent,
                ("getsubids", ["kubelet"]) => uids,
                ("getsubids", ["-g", "kubelet"]) => gids,
                other => panic!("unexpected command {other:?}"),
            };
            answer
                .map(|(code, out)| (Some(code), out.to_owned()))
                .ok_or_else(|| std::io::ErrorKind::NotFound.into())
        })
    }

    const USER: Tool<'static> = Some((0, "kubelet:x:999:999::/:/usr/sbin/nologin\n"));

    /// Upstream `getKubeletMappings`.
    #[test]
    fn the_hosts_subordinate_ids_are_the_range() {
        let default = IdRange::for_max_pods(110);
        // No getent, no such user or no getsubids: not configured.
        assert_eq!(from_tools(None, None, None).unwrap(), default);
        assert_eq!(from_tools(Some((2, "")), None, None).unwrap(), default);
        assert_eq!(from_tools(USER, None, None).unwrap(), default);

        let ids = Some((0, "0: kubelet 2147483648 7208960\n"));
        let range = from_tools(USER, ids, ids).unwrap();
        let store = Arc::new(CheckpointDir::in_memory());
        let m = UserNsManager::with_range(range, Arc::clone(&store)).unwrap();
        let starts: BTreeSet<u32> = (0..110)
            .map(|i| m.get_or_create(&format!("pod-{i}")).unwrap().host_start)
            .collect();
        let all: BTreeSet<u32> = (0..110).map(|n| 2_147_483_648 + n * IDS_PER_POD).collect();
        assert_eq!(starts, all);
        assert!(m.get_or_create("one more").is_err());
        let first = m.get("pod-0");
        drop(m);
        let m = UserNsManager::with_range(range, Arc::clone(&store)).unwrap();
        assert_eq!(m.get("pod-0"), first);
        // The pods still own those IDs: another range cannot take over.
        assert!(UserNsManager::with_range(default, store).is_err());
    }

    /// A configured host whose IDs cannot be used refuses to start: its
    /// default range may belong to other software.
    #[test]
    fn unusable_subordinate_ids_refuse_to_start() {
        let ids = Some((0, "0: kubelet 65536 7208960\n"));
        assert!(from_tools(USER, ids, ids).is_ok());
        for (getent, uids, gids) in [
            (Some((1, "")), ids, ids),
            (USER, Some((1, "")), ids),
            (USER, ids, Some((1, ""))),
            (USER, ids, None),
            (USER, ids, Some((0, "0: kubelet 131072 7208960\n"))),
        ] {
            assert!(from_tools(getent, uids, gids).is_err(), "{uids:?} {gids:?}");
        }
        for out in [
            "",
            "0: kubelet 65536\n",
            "0: kubelet 65536 7208960 1\n",
            "0: kubelet x 7208960\n",
            "0: kubelet 65536 7208960\n1: kubelet 7274496 7208960\n",
            // Unaligned, the host's own IDs, too few, past the last ID.
            "0: kubelet 65537 7208960\n",
            "0: kubelet 0 7208960\n",
            "0: kubelet 65536 7208961\n",
            "0: kubelet 65536 7143424\n",
            "0: kubelet 4287758336 7208960\n",
        ] {
            let ids = Some((0, out));
            assert!(from_tools(USER, ids, ids).is_err(), "{out:?}");
        }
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

    #[test]
    fn validate_pod_userns_rejects_incompatible_features_and_unmapped_ids() {
        let base = || {
            let mut p = v1::Pod::default();
            p.spec.host_users = Some(false);
            p.spec.containers = Some(vec![v1::Container {
                name: "app".to_owned(),
                ..v1::Container::default()
            }]);
            p
        };
        assert!(validate_pod_userns(&base()).is_ok());

        let mut p = base();
        p.spec.host_network = true;
        assert!(
            validate_pod_userns(&p)
                .unwrap_err()
                .detail()
                .contains("hostNetwork")
        );

        let mut p = base();
        p.spec.host_pid = true;
        assert!(
            validate_pod_userns(&p)
                .unwrap_err()
                .detail()
                .contains("hostPID")
        );

        let mut p = base();
        p.spec.host_ipc = true;
        assert!(
            validate_pod_userns(&p)
                .unwrap_err()
                .detail()
                .contains("hostIPC")
        );

        let mut p = base();
        p.spec.security_context = Some(Box::new(v1::PodSecurityContext {
            run_as_user: Some(65_536),
            ..v1::PodSecurityContext::default()
        }));
        assert!(
            validate_pod_userns(&p)
                .unwrap_err()
                .detail()
                .contains("runAsUser")
        );

        let mut p = base();
        p.spec
            .containers
            .as_mut()
            .unwrap()
            .first_mut()
            .unwrap()
            .volume_devices
            .push(v1::VolumeDevice {
                name: "raw".to_owned(),
                device_path: "/dev/xvda".to_owned(),
            });
        assert!(
            validate_pod_userns(&p)
                .unwrap_err()
                .detail()
                .contains("volumeDevices")
        );

        // Host-users pod is unconstrained by KEP-127 validation.
        let mut host = v1::Pod::default();
        host.spec.host_network = true;
        host.spec.host_pid = true;
        assert!(validate_pod_userns(&host).is_ok());
    }
}
