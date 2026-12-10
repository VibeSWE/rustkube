//! [`BpfMapBackend`]: the narrow byte-level map interface the sync engine
//! drives, plus [`InMemoryBpfMaps`], a kernel-faithful in-memory backend with
//! an operation log, `errno` fault injection, per-socket `SK_STORAGE` backing,
//! and a per-operation invariant auditor (proves backend-before-frontend
//! ordering).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::abi::{
    BPF_MAP_TYPE_LRU_HASH, BPF_MAP_TYPE_SK_STORAGE, BackendKey, BpfPod, MapKind, SkRevNatVal,
    SvcKeyV4, SvcKeyV6, SvcVal,
};
use crate::error::{E2BIG, EbpfError, EbpfErrorKind};

/// Byte-level access to the six socket-LB maps.
///
/// Implemented by [`InMemoryBpfMaps`] (tests, dry runs) and, on Linux, by
/// [`crate::linux::LinuxSocketLb`] (`bpf(2)` `BPF_MAP_*_ELEM`).
pub trait BpfMapBackend: Send {
    /// `BPF_MAP_UPDATE_ELEM` with `BPF_ANY`.
    ///
    /// # Errors
    /// [`EbpfError`] carrying the kernel `errno`.
    fn update(&mut self, map: MapKind, key: &[u8], value: &[u8]) -> Result<(), EbpfError>;

    /// `BPF_MAP_DELETE_ELEM`; `Ok(false)` when the key was absent (`ENOENT`).
    ///
    /// # Errors
    /// [`EbpfError`] carrying the kernel `errno`.
    fn delete(&mut self, map: MapKind, key: &[u8]) -> Result<bool, EbpfError>;

    /// `BPF_MAP_LOOKUP_ELEM` into `value`; `Ok(false)` when absent.
    ///
    /// # Errors
    /// [`EbpfError`] carrying the kernel `errno`.
    fn lookup(&self, map: MapKind, key: &[u8], value: &mut [u8]) -> Result<bool, EbpfError>;

    /// Every key currently in `map` (`BPF_MAP_GET_NEXT_KEY` walk).
    ///
    /// # Errors
    /// [`EbpfError`] carrying the kernel `errno`.
    fn keys(&self, map: MapKind) -> Result<Vec<Vec<u8>>, EbpfError>;

    /// Detaches the **forward** `connect{4,6}` programs (if any) so every new
    /// socket falls back to nftables. Idempotent. Maps stay readable.
    ///
    /// Reverse `getpeername{4,6}` translation and its `rk_sk_revnat` socket
    /// storage stay attached (R2 P1-4): an already rewritten TCP socket keeps
    /// reporting its Service `(VIP, vport)` as `peer_addr()` for the whole
    /// lifetime of the backend (and, when pinned, across restarts).
    fn detach(&mut self) {}
}

/// Kind of a logged map mutation.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum OpKind {
    /// `BPF_MAP_UPDATE_ELEM`.
    Update,
    /// `BPF_MAP_DELETE_ELEM`.
    Delete,
}

/// One logged map mutation.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct MapOp {
    /// Update or delete.
    pub kind: OpKind,
    /// Target map.
    pub map: MapKind,
    /// Raw key bytes.
    pub key: Vec<u8>,
}

/// A scheduled `errno` failure.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct Fault {
    /// Fail the mutation with this 0-based index (counted over all mutations).
    at_op: usize,
    errno: i32,
}

/// Kernel-faithful in-memory map set.
///
/// * `BPF_MAP_TYPE_HASH` maps refuse inserts beyond `max_entries` with
///   `E2BIG`, exactly like the kernel; LRU maps evict their oldest key;
///   `BPF_MAP_TYPE_SK_STORAGE` stores per-socket records keyed by socket
///   cookie with no global cap.
/// * Every mutation is appended to [`Self::ops`].
/// * With [`Self::with_audit`], the frontend invariant is re-checked after
///   **every** mutation; violations are collected in [`Self::violations`].
#[derive(Debug, Default)]
pub struct InMemoryBpfMaps {
    maps: [BTreeMap<Vec<u8>, Vec<u8>>; 6],
    lru_order: [VecDeque<Vec<u8>>; 6],
    sk_storage: BTreeMap<u64, Vec<u8>>,
    ops: Vec<MapOp>,
    mutations: usize,
    fault: Option<Fault>,
    audit: bool,
    violations: Vec<String>,
    detached: bool,
}

const fn idx(map: MapKind) -> usize {
    map as usize
}

impl InMemoryBpfMaps {
    /// Creates six empty maps.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enables the per-mutation invariant auditor.
    #[must_use]
    pub fn with_audit(mut self) -> Self {
        self.audit = true;
        self
    }

    /// Fails the `n`-th (0-based, counted from now on over all mutations)
    /// update/delete with `errno`.
    pub fn fail_after(&mut self, n: usize, errno: i32) {
        self.fault = Some(Fault {
            at_op: self.mutations.saturating_add(n),
            errno,
        });
    }

    /// Mutation log.
    #[must_use]
    pub fn ops(&self) -> &[MapOp] {
        &self.ops
    }

    /// Clears the mutation log.
    pub fn clear_ops(&mut self) {
        self.ops.clear();
    }

    /// Invariant violations observed by the auditor.
    #[must_use]
    pub fn violations(&self) -> &[String] {
        &self.violations
    }

    /// `true` after [`BpfMapBackend::detach`] (forward `connect{4,6}` hooks
    /// detached).
    #[must_use]
    pub fn is_detached(&self) -> bool {
        self.detached
    }

    /// Simulates a proxy restart that reopens the pinned `rk_sk_revnat`
    /// socket storage and pinned `getpeername{4,6}` links (R2 P1-4): every
    /// other map starts empty and the forward hooks are freshly attached,
    /// while per-socket reverse-NAT records survive unchanged.
    #[must_use]
    pub fn restart_reusing_pinned_reverse(&self) -> Self {
        Self {
            sk_storage: self.sk_storage.clone(),
            audit: self.audit,
            ..Self::default()
        }
    }

    /// Number of entries in `map`.
    #[must_use]
    pub fn len(&self, map: MapKind) -> usize {
        if map == MapKind::SkRevNat {
            return self.sk_storage.len();
        }
        self.maps.get(idx(map)).map_or(0, BTreeMap::len)
    }

    /// `true` when every hash/LRU map is empty (excluding `rk_netns` only if
    /// cleared too).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.maps.iter().all(BTreeMap::is_empty) && self.sk_storage.is_empty()
    }

    /// Raw entries of `map`.
    #[must_use]
    pub fn entries(&self, map: MapKind) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.maps
            .get(idx(map))
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default()
    }

    /// Typed lookup helper.
    #[must_use]
    pub fn get<K: BpfPod, V: BpfPod>(&self, map: MapKind, key: &K) -> Option<V> {
        let enc = key.encode();
        self.maps
            .get(idx(map))
            .and_then(|m| m.get(enc.as_ref()))
            .and_then(|v| V::decode(v))
    }

    /// Looks up the decoded `rk_sk_revnat` (`BPF_MAP_TYPE_SK_STORAGE`) record
    /// stored on socket `cookie`.
    #[must_use]
    pub fn sk_storage(&self, cookie: u64) -> Option<SkRevNatVal> {
        self.sk_storage
            .get(&cookie)
            .and_then(|v| SkRevNatVal::decode(v))
    }

    /// `bpf_sk_storage_get` backing for the test VM: returns a mutable 40-byte
    /// buffer for `cookie`, allocating a zeroed buffer when `create == true`.
    pub fn sk_storage_get_mut(&mut self, cookie: u64, create: bool) -> Option<&mut Vec<u8>> {
        let size = MapKind::SkRevNat.spec().value_size as usize;
        if create {
            Some(
                self.sk_storage
                    .entry(cookie)
                    .or_insert_with(|| vec![0u8; size]),
            )
        } else {
            self.sk_storage.get_mut(&cookie)
        }
    }

    /// Removes per-socket storage (simulates closing the socket).
    pub fn sk_storage_close(&mut self, cookie: u64) -> bool {
        self.sk_storage.remove(&cookie).is_some()
    }

    /// Typed insert that bypasses the log and fault injection (simulates a
    /// program-written entry, e.g. `rk_affinity`, or a stale entry left by an
    /// earlier process).
    pub fn inject<K: BpfPod, V: BpfPod>(&mut self, map: MapKind, key: &K, value: &V) {
        let k = key.encode().as_ref().to_vec();
        let v = value.encode().as_ref().to_vec();
        self.raw_insert(map, k, v);
    }

    fn raw_insert(&mut self, map: MapKind, key: Vec<u8>, value: Vec<u8>) -> bool {
        let spec = map.spec();
        if spec.map_type == BPF_MAP_TYPE_SK_STORAGE {
            return false;
        }
        let cap = usize::try_from(spec.max_entries).unwrap_or(usize::MAX);
        let i = idx(map);
        let (Some(m), Some(order)) = (self.maps.get_mut(i), self.lru_order.get_mut(i)) else {
            return false;
        };
        if !m.contains_key(&key) && m.len() >= cap {
            if spec.map_type != BPF_MAP_TYPE_LRU_HASH {
                return false;
            }
            if let Some(oldest) = order.pop_front() {
                m.remove(&oldest);
            }
        }
        if spec.map_type == BPF_MAP_TYPE_LRU_HASH {
            order.retain(|k| k != &key);
            order.push_back(key.clone());
        }
        m.insert(key, value);
        true
    }

    fn take_fault(&mut self) -> Option<i32> {
        let n = self.mutations;
        self.mutations = self.mutations.saturating_add(1);
        match self.fault {
            Some(f) if f.at_op == n => {
                self.fault = None;
                Some(f.errno)
            }
            _ => None,
        }
    }

    fn after_mutation(&mut self, op: MapOp) {
        self.ops.push(op);
        if self.audit {
            if let Err(e) = self.check_invariants() {
                let at = self.ops.len();
                self.violations.push(format!("after op #{at}: {e}"));
            }
        }
    }

    /// Checks the datapath invariant the sync engine must keep after every
    /// single map operation:
    ///
    /// for every master entry with `count = n`, `service_id >= 1`, slots
    /// `1..=n` exist with matching `service_id`, and every slot names a
    /// `BackendKey { service_id, backend_id }` present in `rk_backend`.
    ///
    /// # Errors
    /// A description of the first violation.
    pub fn check_invariants(&self) -> Result<(), String> {
        let backends: BTreeSet<(u32, u32)> = self
            .maps
            .get(idx(MapKind::Backend))
            .into_iter()
            .flat_map(BTreeMap::keys)
            .filter_map(|k| BackendKey::decode(k))
            .map(|k| (k.service_id, k.backend_id))
            .collect();
        self.check_family::<SvcKeyV4>(MapKind::SvcV4, &backends, |k| {
            (
                k.backend_slot,
                SvcKeyV4 {
                    backend_slot: 0,
                    ..*k
                },
            )
        })?;
        self.check_family::<SvcKeyV6>(MapKind::SvcV6, &backends, |k| {
            (
                k.backend_slot,
                SvcKeyV6 {
                    backend_slot: 0,
                    ..*k
                },
            )
        })
    }

    fn check_family<K: BpfPod + Ord>(
        &self,
        map: MapKind,
        backends: &BTreeSet<(u32, u32)>,
        split: impl Fn(&K) -> (u16, K),
    ) -> Result<(), String> {
        let Some(m) = self.maps.get(idx(map)) else {
            return Ok(());
        };
        let mut slots: BTreeMap<K, BTreeMap<u16, SvcVal>> = BTreeMap::new();
        let mut masters: BTreeMap<K, SvcVal> = BTreeMap::new();
        for (k, v) in m {
            let (Some(key), Some(val)) = (K::decode(k), SvcVal::decode(v)) else {
                return Err(format!("{map:?}: undecodable entry"));
            };
            let (slot, base) = split(&key);
            if slot == 0 {
                masters.insert(base, val);
            } else {
                slots.entry(base).or_default().insert(slot, val);
            }
        }
        for (base, master) in &masters {
            if master.count > 0 && master.service_id == 0 {
                return Err(format!("{map:?}: master {base:?} has zero service_id"));
            }
            let fe_slots = slots.get(base);
            for slot in 1..=master.count {
                let Some(sv) = fe_slots.and_then(|s| s.get(&slot)) else {
                    return Err(format!(
                        "{map:?}: master {base:?} count {} but slot {slot} missing",
                        master.count
                    ));
                };
                if sv.service_id != master.service_id {
                    return Err(format!(
                        "{map:?}: {base:?} slot {slot} service_id {} != master {}",
                        sv.service_id, master.service_id
                    ));
                }
                if !backends.contains(&(master.service_id, sv.backend_id)) {
                    return Err(format!(
                        "{map:?}: {base:?} slot {slot} references missing backend ({}, {})",
                        master.service_id, sv.backend_id
                    ));
                }
            }
        }
        Ok(())
    }
}

impl BpfMapBackend for InMemoryBpfMaps {
    fn update(&mut self, map: MapKind, key: &[u8], value: &[u8]) -> Result<(), EbpfError> {
        let spec = map.spec();
        if key.len() != spec.key_size as usize || value.len() != spec.value_size as usize {
            return Err(EbpfError::new(
                EbpfErrorKind::Encoding,
                crate::error::EINVAL,
                format!("{}: bad key/value size", spec.name),
            ));
        }
        if let Some(errno) = self.take_fault() {
            return Err(EbpfError::new(
                EbpfErrorKind::MapOp,
                errno,
                format!("injected update failure on {}", spec.name),
            ));
        }
        if !self.raw_insert(map, key.to_vec(), value.to_vec()) {
            return Err(EbpfError::new(
                EbpfErrorKind::MapOp,
                E2BIG,
                format!("{} is full", spec.name),
            ));
        }
        self.after_mutation(MapOp {
            kind: OpKind::Update,
            map,
            key: key.to_vec(),
        });
        Ok(())
    }

    fn delete(&mut self, map: MapKind, key: &[u8]) -> Result<bool, EbpfError> {
        if let Some(errno) = self.take_fault() {
            return Err(EbpfError::new(
                EbpfErrorKind::MapOp,
                errno,
                format!("injected delete failure on {}", map.spec().name),
            ));
        }
        let i = idx(map);
        let existed = self.maps.get_mut(i).and_then(|m| m.remove(key)).is_some();
        if let Some(order) = self.lru_order.get_mut(i) {
            order.retain(|k| k.as_slice() != key);
        }
        self.after_mutation(MapOp {
            kind: OpKind::Delete,
            map,
            key: key.to_vec(),
        });
        Ok(existed)
    }

    fn lookup(&self, map: MapKind, key: &[u8], value: &mut [u8]) -> Result<bool, EbpfError> {
        match self.maps.get(idx(map)).and_then(|m| m.get(key)) {
            Some(v) if v.len() == value.len() => {
                value.copy_from_slice(v);
                Ok(true)
            }
            Some(_) => Err(EbpfError::new(
                EbpfErrorKind::Encoding,
                crate::error::EINVAL,
                "lookup buffer size mismatch",
            )),
            None => Ok(false),
        }
    }

    fn keys(&self, map: MapKind) -> Result<Vec<Vec<u8>>, EbpfError> {
        if map == MapKind::SkRevNat {
            return Ok(Vec::new());
        }
        Ok(self
            .maps
            .get(idx(map))
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default())
    }

    fn detach(&mut self) {
        self.detached = true;
    }
}

impl<B: BpfMapBackend + ?Sized> BpfMapBackend for Box<B> {
    fn update(&mut self, map: MapKind, key: &[u8], value: &[u8]) -> Result<(), EbpfError> {
        (**self).update(map, key, value)
    }

    fn delete(&mut self, map: MapKind, key: &[u8]) -> Result<bool, EbpfError> {
        (**self).delete(map, key)
    }

    fn lookup(&self, map: MapKind, key: &[u8], value: &mut [u8]) -> Result<bool, EbpfError> {
        (**self).lookup(map, key, value)
    }

    fn keys(&self, map: MapKind) -> Result<Vec<Vec<u8>>, EbpfError> {
        (**self).keys(map)
    }

    fn detach(&mut self) {
        (**self).detach();
    }
}
