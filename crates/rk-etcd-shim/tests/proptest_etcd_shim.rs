//! Deterministic property tests for `rk-etcd-shim`:
//!
//! 1. `KeyRange::classify` & `prefix_end` invariants and panic-freedom on arbitrary byte keys.
//! 2. Protobuf decode panic-freedom on arbitrary byte slices across all `etcdserverpb` request types.
//! 3. Random operation sequences (`Put`, `Range`, `DeleteRange`, `Txn`, `Compact`,
//!    `LeaseGrant`, `LeaseRevoke`) differential-checked against a pure reference MVCC + lease model.
//!
//! Deterministic (fixed seed unless `PROPTEST_RNG_SEED` is set, no regression files);
//! `PROPTEST_CASES` scales the suite.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use prost::Message;
use rk_etcd_shim::proto::etcdserverpb::{
    AlarmRequest, CompactionRequest, Compare, DefragmentRequest, DeleteRangeRequest, HashKvRequest,
    HashRequest, LeaseGrantRequest, LeaseKeepAliveRequest, LeaseLeasesRequest, LeaseRevokeRequest,
    LeaseTimeToLiveRequest, MemberListRequest, PutRequest, RangeRequest, RequestOp, StatusRequest,
    TxnRequest, WatchRequest,
    compare::{CompareResult, CompareTarget, TargetUnion},
    range_request::{SortOrder, SortTarget},
    request_op::Request as OpReq,
};
use rk_etcd_shim::range::{KeyRange, longest_common_prefix, prefix_end};
use rk_etcd_shim::revision::ETCD_INITIAL_REVISION;
use rk_etcd_shim::{EtcdBackend, ShimConfig};
use rk_mvcc_cacher::MvccCacher;

const SEED: u64 = 0x5eed_e7cd_2026_1203;

fn cfg(div: u32) -> ProptestConfig {
    let base = ProptestConfig::default();
    ProptestConfig {
        cases: (base.cases / div).max(1),
        failure_persistence: None,
        rng_seed: match base.rng_seed {
            RngSeed::Random => RngSeed::Fixed(SEED),
            fixed => fixed,
        },
        ..base
    }
}

// ---------------------------------------------------------------------------
// 1. KeyRange & prefix_end properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(1))]

    #[test]
    fn key_range_classify_never_panics_and_matches_specification(
        key in prop::collection::vec(any::<u8>(), 0..16),
        range_end in prop::collection::vec(any::<u8>(), 0..16),
        probe in prop::collection::vec(any::<u8>(), 0..16),
    ) {
        let res = KeyRange::classify(&key, &range_end);
        if key.is_empty() {
            prop_assert!(res.is_err());
            return Ok(());
        }
        let kr = res.expect("non-empty key must classify cleanly");

        // Exact specification of etcd range containment:
        let expected_match = if range_end.is_empty() {
            probe == key
        } else if range_end == [0u8] {
            if key == [0u8] {
                true
            } else {
                probe >= key
            }
        } else if key >= range_end {
            false
        } else {
            probe >= key && probe < range_end
        };

        prop_assert_eq!(kr.matches(&probe), expected_match);

        // Soundness of scan_prefix: every matching key MUST start with scan_prefix.
        if expected_match {
            prop_assert!(
                probe.starts_with(kr.scan_prefix()),
                "matching probe {:?} must start with scan_prefix {:?}",
                probe,
                kr.scan_prefix()
            );
        }
    }

    #[test]
    fn prefix_end_exact_prefix_characterization(
        prefix in prop::collection::vec(any::<u8>(), 0..16),
        candidate in prop::collection::vec(any::<u8>(), 0..20),
    ) {
        match prefix_end(&prefix) {
            None => {
                // Only empty or all-0xff prefixes have no finite exclusive upper bound.
                prop_assert!(prefix.is_empty() || prefix.iter().all(|&b| b == 0xff));
            }
            Some(end) => {
                prop_assert!(prefix < end);
                let in_interval = candidate >= prefix && candidate < end;
                prop_assert_eq!(candidate.starts_with(&prefix), in_interval);
                // Classifying `(prefix, end)` must produce `KeyRange::Prefix(prefix)`.
                let kr = KeyRange::classify(&prefix, &end).unwrap();
                prop_assert_eq!(kr, KeyRange::Prefix(prefix.clone()));
            }
        }
    }

    #[test]
    fn lcp_is_common_prefix_and_maximal(
        a in prop::collection::vec(any::<u8>(), 0..16),
        b in prop::collection::vec(any::<u8>(), 0..16),
    ) {
        let lcp = longest_common_prefix(&a, &b);
        prop_assert!(a.starts_with(&lcp));
        prop_assert!(b.starts_with(&lcp));
        if lcp.len() < a.len() && lcp.len() < b.len() {
            prop_assert_ne!(a[lcp.len()], b[lcp.len()]);
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Protobuf decode panic-freedom on arbitrary bytes
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(1))]

    #[test]
    fn protobuf_decode_all_request_types_never_panics(raw in prop::collection::vec(any::<u8>(), 0..256)) {
        let slice = raw.as_slice();
        drop(RangeRequest::decode(slice));
        drop(PutRequest::decode(slice));
        drop(DeleteRangeRequest::decode(slice));
        drop(TxnRequest::decode(slice));
        drop(CompactionRequest::decode(slice));
        drop(WatchRequest::decode(slice));
        drop(LeaseGrantRequest::decode(slice));
        drop(LeaseRevokeRequest::decode(slice));
        drop(LeaseKeepAliveRequest::decode(slice));
        drop(LeaseTimeToLiveRequest::decode(slice));
        drop(LeaseLeasesRequest::decode(slice));
        drop(AlarmRequest::decode(slice));
        drop(StatusRequest::decode(slice));
        drop(DefragmentRequest::decode(slice));
        drop(HashRequest::decode(slice));
        drop(HashKvRequest::decode(slice));
        drop(MemberListRequest::decode(slice));
    }
}

// ---------------------------------------------------------------------------
// 3. Differential state-machine test against a pure reference MVCC+Lease model
// ---------------------------------------------------------------------------

const TEST_KEYS: &[&[u8]] = &[b"/a/1", b"/a/2", b"/a/3", b"/b/1", b"/b/2", b"/c/1"];

#[derive(Clone, Debug, PartialEq, Eq)]
struct ModelKv {
    key: Vec<u8>,
    value: Vec<u8>,
    create_rev: i64,
    mod_rev: i64,
    version: i64,
    lease: i64,
}

#[derive(Clone, Debug)]
struct RefModel {
    rev: i64,
    compacted: i64,
    /// Snapshot at every revision `>= compacted`.
    snapshots: BTreeMap<i64, BTreeMap<Vec<u8>, ModelKv>>,
    /// Active lease ID -> attached keys.
    leases: BTreeMap<i64, BTreeSet<Vec<u8>>>,
    next_lease_id: i64,
}

impl RefModel {
    fn new() -> Self {
        let mut snapshots = BTreeMap::new();
        snapshots.insert(ETCD_INITIAL_REVISION.cast_signed(), BTreeMap::new());
        Self {
            rev: ETCD_INITIAL_REVISION.cast_signed(),
            compacted: ETCD_INITIAL_REVISION.cast_signed(),
            snapshots,
            leases: BTreeMap::new(),
            next_lease_id: 1,
        }
    }

    fn head_map(&self) -> &BTreeMap<Vec<u8>, ModelKv> {
        &self.snapshots[&self.rev]
    }

    fn put(&mut self, key: &[u8], val: &[u8], lease: i64) -> Result<i64, &'static str> {
        if lease != 0 && !self.leases.contains_key(&lease) {
            return Err("lease_not_found");
        }
        let next_rev = self.rev + 1;
        let mut map = self.head_map().clone();
        if let Some(old) = map.get(key) {
            if old.lease != 0 {
                if let Some(ks) = self.leases.get_mut(&old.lease) {
                    ks.remove(key);
                }
            }
        }
        let (create_rev, version) = match map.get(key) {
            Some(old) => (old.create_rev, old.version + 1),
            None => (next_rev, 1),
        };
        map.insert(
            key.to_vec(),
            ModelKv {
                key: key.to_vec(),
                value: val.to_vec(),
                create_rev,
                mod_rev: next_rev,
                version,
                lease,
            },
        );
        if lease != 0 {
            if let Some(ks) = self.leases.get_mut(&lease) {
                ks.insert(key.to_vec());
            }
        }
        self.rev = next_rev;
        self.snapshots.insert(next_rev, map);
        Ok(next_rev)
    }

    fn delete_range(&mut self, key: &[u8], range_end: &[u8]) -> (i64, i64) {
        let kr = KeyRange::classify(key, range_end).expect("valid key range");
        let to_del: Vec<Vec<u8>> = self
            .head_map()
            .keys()
            .filter(|k| kr.matches(k))
            .cloned()
            .collect();
        if to_del.is_empty() {
            return (0, self.rev);
        }
        let next_rev = self.rev + 1;
        let mut map = self.head_map().clone();
        for k in &to_del {
            if let Some(old) = map.remove(k) {
                if old.lease != 0 {
                    if let Some(ks) = self.leases.get_mut(&old.lease) {
                        ks.remove(k);
                    }
                }
            }
        }
        self.rev = next_rev;
        self.snapshots.insert(next_rev, map);
        (i64::try_from(to_del.len()).unwrap_or(i64::MAX), next_rev)
    }

    fn grant_lease(&mut self) -> i64 {
        let id = self.next_lease_id;
        self.next_lease_id += 1;
        self.leases.insert(id, BTreeSet::new());
        id
    }

    fn revoke_lease(&mut self, id: i64) -> Result<i64, &'static str> {
        let Some(keys) = self.leases.remove(&id) else {
            return Err("lease_not_found");
        };
        let mut map = self.head_map().clone();
        let mut mutated = false;
        for k in keys {
            if map.remove(&k).is_some() {
                mutated = true;
            }
        }
        if mutated {
            let next_rev = self.rev + 1;
            self.rev = next_rev;
            self.snapshots.insert(next_rev, map);
        }
        Ok(self.rev)
    }

    fn compact(&mut self, target: i64) -> Result<(), &'static str> {
        if target > self.rev {
            return Err("future");
        }
        if target <= self.compacted {
            return Err("compacted");
        }
        self.compacted = target;
        self.snapshots.retain(|&r, _| r >= target);
        Ok(())
    }

    fn txn_two_puts(
        &mut self,
        cmp_key: &[u8],
        expect_absent: bool,
        first: (&[u8], &[u8], i64),
        second: (&[u8], &[u8], i64),
    ) -> Result<(bool, i64), &'static str> {
        let (k1, v1, l1) = first;
        let (k2, v2, l2) = second;
        // Static structural validation runs across BOTH branches before compare
        // evaluation (matching stock etcd `checkRequestTxn`).
        if k1 == k2 {
            return Err("duplicate_key");
        }
        let exists = self.head_map().contains_key(cmp_key);
        let succeeded = if expect_absent { !exists } else { exists };
        if !succeeded {
            return Ok((false, self.rev));
        }
        // Dynamic state validation runs on the taken branch: missing lease fails with 0 writes.
        if (l1 != 0 && !self.leases.contains_key(&l1))
            || (l2 != 0 && !self.leases.contains_key(&l2))
        {
            return Err("lease_not_found");
        }
        let next_rev = self.rev + 1;
        let mut map = self.head_map().clone();
        for (k, v, l) in [(k1, v1, l1), (k2, v2, l2)] {
            if let Some(old) = map.get(k) {
                if old.lease != 0 {
                    if let Some(ks) = self.leases.get_mut(&old.lease) {
                        ks.remove(k);
                    }
                }
            }
            let (create_rev, version) = match map.get(k) {
                Some(old) => (old.create_rev, old.version + 1),
                None => (next_rev, 1),
            };
            map.insert(
                k.to_vec(),
                ModelKv {
                    key: k.to_vec(),
                    value: v.to_vec(),
                    create_rev,
                    mod_rev: next_rev,
                    version,
                    lease: l,
                },
            );
            if l != 0 {
                if let Some(ks) = self.leases.get_mut(&l) {
                    ks.insert(k.to_vec());
                }
            }
        }
        self.rev = next_rev;
        self.snapshots.insert(next_rev, map);
        Ok((true, next_rev))
    }
}

#[derive(Clone, Debug)]
enum Op {
    Put {
        key_idx: usize,
        val: u8,
        lease_slot: u8,
    },
    DeletePrefix {
        prefix_idx: usize,
    },
    TxnTwoPuts {
        cmp_key_idx: usize,
        expect_absent: bool,
        k1_idx: usize,
        v1: u8,
        l1_slot: u8,
        k2_idx: usize,
        v2: u8,
        l2_slot: u8,
    },
    LeaseGrant,
    LeaseRevoke {
        lease_slot: u8,
    },
    Compact {
        offset_from_compacted: i64,
    },
    RangeCheck {
        prefix_idx: usize,
        count_only: bool,
        sort_by_value_none: bool,
        historical: bool,
    },
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0..TEST_KEYS.len(), any::<u8>(), 0u8..5).prop_map(|(key_idx, val, lease_slot)| {
            Op::Put { key_idx, val, lease_slot }
        }),
        2 => (0usize..4).prop_map(|prefix_idx| Op::DeletePrefix { prefix_idx }),
        3 => (
            0..TEST_KEYS.len(),
            any::<bool>(),
            0..TEST_KEYS.len(),
            any::<u8>(),
            0u8..5,
            0..TEST_KEYS.len(),
            any::<u8>(),
            0u8..5,
        ).prop_map(|(cmp_key_idx, expect_absent, k1_idx, v1, l1_slot, k2_idx, v2, l2_slot)| {
            Op::TxnTwoPuts { cmp_key_idx, expect_absent, k1_idx, v1, l1_slot, k2_idx, v2, l2_slot }
        }),
        2 => Just(Op::LeaseGrant),
        2 => (1u8..5).prop_map(|lease_slot| Op::LeaseRevoke { lease_slot }),
        2 => (0i64..4).prop_map(|offset_from_compacted| Op::Compact { offset_from_compacted }),
        3 => (0usize..4, any::<bool>(), any::<bool>(), any::<bool>()).prop_map(
            |(prefix_idx, count_only, sort_by_value_none, historical)| Op::RangeCheck {
                prefix_idx,
                count_only,
                sort_by_value_none,
                historical,
            }
        ),
    ]
}

fn prefix_pair(idx: usize) -> (Vec<u8>, Vec<u8>) {
    match idx {
        0 => (b"/a/".to_vec(), b"/a0".to_vec()),
        1 => (b"/b/".to_vec(), b"/b0".to_vec()),
        2 => (b"/".to_vec(), b"0".to_vec()),
        _ => (vec![0], vec![0]),
    }
}

fn resolve_lease(slot: u8, active_ids: &[i64]) -> i64 {
    if slot == 0 {
        0
    } else if slot == 4 {
        // Deliberately missing lease ID to exercise rollback/error paths.
        999_999
    } else {
        active_ids
            .get((slot - 1) as usize)
            .copied()
            .unwrap_or(888_888)
    }
}

proptest! {
    #![proptest_config(cfg(4))]

    #[test]
    fn random_etcd_ops_match_reference_model(ops in prop::collection::vec(op_strategy(), 1..50)) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async move {
            let store = Arc::new(MvccCacher::new());
            let backend = EtcdBackend::new(store, ShimConfig::default());
            let mut model = RefModel::new();
            let mut granted_ids: Vec<i64> = Vec::new();

            for op in ops {
                match op {
                    Op::Put { key_idx, val, lease_slot } => {
                        let key = TEST_KEYS[key_idx];
                        let val_bytes = [val];
                        let lease = resolve_lease(lease_slot, &granted_ids);
                        let got = backend
                            .put(PutRequest {
                                key: key.to_vec(),
                                value: val_bytes.to_vec(),
                                lease,
                                ..Default::default()
                            })
                            .await;
                        let expected = model.put(key, &val_bytes, lease);
                        match (got, expected) {
                            (Ok(resp), Ok(rev)) => {
                                assert_eq!(resp.header.unwrap().revision, rev);
                            }
                            (Err(_), Err(_)) => {}
                            (g, e) => panic!("Put mismatch: got={g:?} expected={e:?}"),
                        }
                    }
                    Op::DeletePrefix { prefix_idx } => {
                        let (key, range_end) = prefix_pair(prefix_idx);
                        let resp = backend
                            .delete_range(DeleteRangeRequest {
                                key: key.clone(),
                                range_end: range_end.clone(),
                                prev_kv: false,
                            })
                            .await
                            .unwrap();
                        let (exp_deleted, exp_rev) = model.delete_range(&key, &range_end);
                        assert_eq!(resp.deleted, exp_deleted);
                        assert_eq!(resp.header.unwrap().revision, exp_rev);
                    }
                    Op::TxnTwoPuts {
                        cmp_key_idx,
                        expect_absent,
                        k1_idx,
                        v1,
                        l1_slot,
                        k2_idx,
                        v2,
                        l2_slot,
                    } => {
                        let cmp_key = TEST_KEYS[cmp_key_idx];
                        let k1 = TEST_KEYS[k1_idx];
                        let k2 = TEST_KEYS[k2_idx];
                        let l1 = resolve_lease(l1_slot, &granted_ids);
                        let l2 = resolve_lease(l2_slot, &granted_ids);
                        let cmp = Compare {
                            result: if expect_absent {
                                CompareResult::Equal as i32
                            } else {
                                CompareResult::Greater as i32
                            },
                            target: CompareTarget::Mod as i32,
                            key: cmp_key.to_vec(),
                            target_union: Some(TargetUnion::ModRevision(0)),
                            range_end: Vec::new(),
                        };
                        let got = backend
                            .txn(TxnRequest {
                                compare: vec![cmp],
                                success: vec![
                                    RequestOp {
                                        request: Some(OpReq::RequestPut(PutRequest {
                                            key: k1.to_vec(),
                                            value: vec![v1],
                                            lease: l1,
                                            ..Default::default()
                                        })),
                                    },
                                    RequestOp {
                                        request: Some(OpReq::RequestPut(PutRequest {
                                            key: k2.to_vec(),
                                            value: vec![v2],
                                            lease: l2,
                                            ..Default::default()
                                        })),
                                    },
                                ],
                                failure: vec![],
                            })
                            .await;
                        let expected = model.txn_two_puts(
                            cmp_key,
                            expect_absent,
                            (k1, &[v1], l1),
                            (k2, &[v2], l2),
                        );
                        match (got, expected) {
                            (Ok(resp), Ok((exp_ok, exp_rev))) => {
                                assert_eq!(resp.succeeded, exp_ok);
                                assert_eq!(resp.header.unwrap().revision, exp_rev);
                            }
                            (Err(_), Err(_)) => {}
                            (g, e) => panic!("Txn mismatch: got={g:?} expected={e:?}"),
                        }
                    }
                    Op::LeaseGrant => {
                        let id = model.grant_lease();
                        let resp = backend
                            .lease_grant(LeaseGrantRequest { id, ttl: 600 })
                            .await
                            .unwrap();
                        assert_eq!(resp.id, id);
                        granted_ids.push(id);
                    }
                    Op::LeaseRevoke { lease_slot } => {
                        let id = resolve_lease(lease_slot, &granted_ids);
                        let got = backend.lease_revoke(LeaseRevokeRequest { id }).await;
                        let expected = model.revoke_lease(id);
                        match (got, expected) {
                            (Ok(resp), Ok(exp_rev)) => {
                                assert_eq!(resp.header.unwrap().revision, exp_rev);
                            }
                            (Err(_), Err(_)) => {}
                            (g, e) => panic!("LeaseRevoke mismatch: got={g:?} expected={e:?}"),
                        }
                    }
                    Op::Compact { offset_from_compacted } => {
                        let target = model.compacted + offset_from_compacted;
                        let got = backend
                            .compact(CompactionRequest {
                                revision: target,
                                physical: false,
                            })
                            .await;
                        let expected = model.compact(target);
                        assert_eq!(got.is_ok(), expected.is_ok());
                    }
                    Op::RangeCheck {
                        prefix_idx,
                        count_only,
                        sort_by_value_none,
                        historical,
                    } => {
                        let (key, range_end) = prefix_pair(prefix_idx);
                        let rev = if historical { model.compacted } else { 0 };
                        let resp = backend
                            .range(RangeRequest {
                                key: key.clone(),
                                range_end: range_end.clone(),
                                revision: rev,
                                count_only,
                                sort_order: SortOrder::None as i32,
                                sort_target: if sort_by_value_none {
                                    SortTarget::Value as i32
                                } else {
                                    SortTarget::Key as i32
                                },
                                ..Default::default()
                            })
                            .await
                            .unwrap();

                        let snap_rev = if rev == 0 { model.rev } else { rev };
                        let snap = &model.snapshots[&snap_rev];
                        let kr = KeyRange::classify(&key, &range_end).unwrap();
                        let mut expected: Vec<ModelKv> = snap
                            .values()
                            .filter(|kv| kr.matches(&kv.key))
                            .cloned()
                            .collect();
                        assert_eq!(resp.count, i64::try_from(expected.len()).unwrap_or(i64::MAX));
                        if count_only {
                            assert!(resp.kvs.is_empty());
                        } else {
                            if sort_by_value_none {
                                expected.sort_by(|a, b| a.value.cmp(&b.value).then(a.key.cmp(&b.key)));
                            }
                            assert_eq!(resp.kvs.len(), expected.len());
                            for (got_kv, exp_kv) in resp.kvs.iter().zip(expected.iter()) {
                                assert_eq!(got_kv.key, exp_kv.key);
                                assert_eq!(got_kv.value, exp_kv.value);
                                assert_eq!(got_kv.create_revision, exp_kv.create_rev);
                                assert_eq!(got_kv.mod_revision, exp_kv.mod_rev);
                                assert_eq!(got_kv.version, exp_kv.version);
                                assert_eq!(got_kv.lease, exp_kv.lease);
                            }
                        }
                    }
                }
            }

            // Final full-keyspace parity check at BOTH head and compaction floor!
            for check_rev in [model.compacted, model.rev] {
                let resp = backend
                    .range(RangeRequest {
                        key: vec![0],
                        range_end: vec![0],
                        revision: check_rev,
                        ..Default::default()
                    })
                    .await
                    .unwrap();
                let snap = &model.snapshots[&check_rev];
                assert_eq!(resp.count, i64::try_from(snap.len()).unwrap_or(i64::MAX));
                for (got_kv, exp_kv) in resp.kvs.iter().zip(snap.values()) {
                    assert_eq!(got_kv.key, exp_kv.key);
                    assert_eq!(got_kv.value, exp_kv.value);
                    assert_eq!(got_kv.create_revision, exp_kv.create_rev);
                    assert_eq!(got_kv.mod_revision, exp_kv.mod_rev);
                    assert_eq!(got_kv.version, exp_kv.version);
                    assert_eq!(got_kv.lease, exp_kv.lease);
                }
            }
        });
    }
}
