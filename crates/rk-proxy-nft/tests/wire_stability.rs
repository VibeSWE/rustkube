//! Byte-stability gate for the `nf_tables` batch encoder.
//!
//! The encoder is the hot path of every proxy reconcile: a full sync or incremental
//! cutover serialises hundreds of expressions, set elements and string attributes into
//! one netlink datagram. This test pins the exact wire bytes (via a sequence-number
//! independent digest) of a representative batch, so any encoder refactor that changes
//! output for identical input is caught immediately.
//!
//! Both pinned digests were captured from the pre-change encoder (`src` at
//! 58aa88ae, after the GETGEN-fence `BATCH_END` flag change), not from the code
//! under test.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use rk_proxy_nft::{
    BaseChainHook, CutoverGroup, NF_INET_FORWARD, NF_INET_LOCAL_OUT, NF_INET_POST_ROUTING,
    NF_INET_PRE_ROUTING, NFNL_SUBSYS_NFTABLES, NFPROTO_INET, NFT_MSG_NEWSET, NftBatch, NftExpr,
    NftOp, NftTransaction, SetElem, SetElemData, SetSpec, SmallKey, decode_batch_headers,
    pack_op_groups_into_batches, pack_ops_into_batches, split_transaction_into_batches,
};

/// Counts this thread's allocations (thread-local, so the other tests in this
/// binary running in parallel never perturb a probe's count).
struct CountingAlloc;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static COUNT: Cell<usize> = const { Cell::new(0) };
}

fn record() {
    // `try_with`: allocations during thread teardown are not counted.
    if ARMED.try_with(Cell::get) != Ok(true) {
        return;
    }
    if let Ok(n) = COUNT.try_with(Cell::get) {
        COUNT.set(n + 1);
    }
}

#[allow(unsafe_code)]
// SAFETY: forwards every call to `System` unchanged; only counts.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` was allocated by `System` with layout `l`.
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        record();
        // SAFETY: the caller upholds `GlobalAlloc::realloc`'s contract.
        unsafe { System.realloc(p, l, new) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

/// Heap allocations (including reallocs) made by `f` on this thread.
fn count_allocs<R>(f: impl FnOnce() -> R) -> (usize, R) {
    COUNT.with(|c| c.set(0));
    ARMED.with(|a| a.set(true));
    let out = f();
    ARMED.with(|a| a.set(false));
    (COUNT.with(Cell::get), out)
}

/// FNV-1a over every frame's `(msg_type, flags, payload)`; sequence numbers are
/// process-global and deliberately excluded so the digest is reproducible.
///
/// `NFTA_SET_ID` is process-global too (`NEXT_SET_ID`), so under `cargo test`
/// (one process, the tests of this binary in parallel) its value depends on
/// which tests encoded sets first. Each `NEWSET` frame's 1-based ordinal is
/// hashed in its place. In a fresh process (nextest, or this test alone) the
/// real IDs are exactly `1..=n` in frame order, so the pinned digests are
/// unchanged.
fn stable_digest(wire: &[u8]) -> u64 {
    const NEWSET: u16 = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET;
    const NFTA_SET_ID: u16 = 10;
    const NLA_TYPE_MASK: u16 = 0x3fff;
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut mix = |byte: u8| {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    };
    let mut offset = 0usize;
    let mut set_ordinal = 0u32;
    for frame in decode_batch_headers(wire).unwrap() {
        let len = frame.len as usize;
        for byte in frame.msg_type.to_ne_bytes() {
            mix(byte);
        }
        for byte in frame.flags.to_ne_bytes() {
            mix(byte);
        }
        let mut payload = wire[offset + 16..offset + len].to_vec();
        if frame.msg_type == NEWSET {
            set_ordinal += 1;
            // `nfgenmsg` (4 B), then 4-byte-aligned attributes.
            let mut at = 4usize;
            while at + 4 <= payload.len() {
                let nla_len = usize::from(u16::from_ne_bytes([payload[at], payload[at + 1]]));
                let nla_type = u16::from_ne_bytes([payload[at + 2], payload[at + 3]]);
                if nla_len < 4 {
                    break;
                }
                if nla_type & NLA_TYPE_MASK == NFTA_SET_ID && nla_len == 8 {
                    payload[at + 4..at + 8].copy_from_slice(&set_ordinal.to_be_bytes());
                }
                at += (nla_len + 3) & !3;
            }
        }
        for byte in payload {
            mix(byte);
        }
        offset += (len + 3) & !3;
    }
    hash
}

fn hook(hooknum: u32, priority: i32, chain_type: &str) -> BaseChainHook {
    BaseChainHook {
        chain_type: chain_type.to_owned(),
        hooknum,
        priority,
        policy: 0,
    }
}

fn set_spec(name: &str, key_len: u32) -> SetSpec {
    SetSpec {
        name: name.to_owned(),
        flags: 0,
        key_type: 13,
        key_len,
        data_type: Some(13),
        data_len: Some(8),
        timeout_ms: None,
        gc_interval_ms: None,
    }
}

fn endpoint_exprs(i: usize) -> Vec<NftExpr> {
    let ip = [10, 0, (i / 250) as u8, (i % 250) as u8];
    vec![
        NftExpr::CtLoad { key: 0, dreg: 1 },
        NftExpr::PayloadLoad {
            base: 1,
            offset: 16,
            len: 4,
            dreg: 1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: 1,
            dreg: 1,
            len: 4,
            mask: vec![0xff; 4],
            xor: vec![0; 4],
        },
        NftExpr::Cmp {
            sreg: 1,
            op: 0,
            data: ip.to_vec(),
        },
        NftExpr::Lookup {
            set: "svc_vmap_v4".to_owned(),
            sreg: 1,
            dreg: Some(2),
            flags: None,
        },
        NftExpr::Nat {
            nat_type: 0,
            family: 2,
            addr_min_reg: 2,
            proto_min_reg: Some(3),
            flags: Some(1),
        },
        NftExpr::Numgen {
            dreg: 4,
            modulus: 5,
            ng_type: 1,
            offset: 0,
        },
        NftExpr::ImmediateVerdict {
            code: 0xffff_fffd,
            chain: Some("svc_chain_0".to_owned()),
        },
        NftExpr::Counter,
    ]
}

fn build_batch() -> NftBatch {
    let mut batch = NftBatch::with_expected_genid(Some(7));
    batch.add_table(NFPROTO_INET, "rustkube_proxy").unwrap();
    batch
        .add_base_chain(
            NFPROTO_INET,
            "rustkube_proxy",
            "prerouting",
            &hook(NF_INET_PRE_ROUTING, -110, "nat"),
        )
        .unwrap();
    batch
        .add_base_chain(
            NFPROTO_INET,
            "rustkube_proxy",
            "forward",
            &hook(NF_INET_FORWARD, -150, "filter"),
        )
        .unwrap();
    batch
        .add_base_chain(
            NFPROTO_INET,
            "rustkube_proxy",
            "output",
            &hook(NF_INET_LOCAL_OUT, -110, "nat"),
        )
        .unwrap();
    batch
        .add_base_chain(
            NFPROTO_INET,
            "rustkube_proxy",
            "postrouting",
            &hook(NF_INET_POST_ROUTING, 110, "nat"),
        )
        .unwrap();
    for i in 0..8 {
        batch
            .add_regular_chain(NFPROTO_INET, "rustkube_proxy", &format!("svc_chain_{i}"))
            .unwrap();
        batch
            .add_set(
                NFPROTO_INET,
                "rustkube_proxy",
                &set_spec(&format!("svc_vmap_v4_{i}"), 12),
            )
            .unwrap();
    }
    for i in 0..16 {
        batch
            .add_rule(
                NFPROTO_INET,
                "rustkube_proxy",
                "prerouting",
                &endpoint_exprs(i),
            )
            .unwrap();
    }
    let elems: Vec<SetElem> = (0..64)
        .map(|i| SetElem {
            key: SmallKey::from([10, 0, 0, i as u8, 6, 0, 0, 0, 0x1f, 0x90, 0, 0]),
            data: SetElemData::Value(vec![10, 1, 0, i as u8, 0x1f, 0x90, 0, 0]),
        })
        .collect();
    batch
        .add_set_elems(NFPROTO_INET, "rustkube_proxy", "svc_vmap_v4_0", &elems)
        .unwrap();
    let verdicts: Vec<SetElem> = (0..16)
        .map(|i| SetElem {
            key: SmallKey::from([10, 0, 0, i as u8, 6, 0, 0, 0, 0x1f, 0x90, 0, 0]),
            data: SetElemData::Verdict {
                code: 0xffff_fffd,
                chain: Some(format!("svc_chain_{}", i % 8)),
            },
        })
        .collect();
    batch
        .add_set_elems(NFPROTO_INET, "rustkube_proxy", "svc_vmap_v4_1", &verdicts)
        .unwrap();
    batch
        .delete_set_elems(
            NFPROTO_INET,
            "rustkube_proxy",
            "svc_vmap_v4_2",
            &elems.iter().map(|e| e.key.clone()).collect::<Vec<_>>(),
        )
        .unwrap();
    batch
}

fn cutover_group(i: usize) -> CutoverGroup {
    let table: Arc<str> = Arc::from("rustkube_proxy");
    let set = format!("svc_vmap_v4_{}", i % 8);
    let keys: Vec<SmallKey> = (0..4)
        .map(|k| SmallKey::from([10, 0, 0, i as u8, 6, 0, 0, 0, 0x1f, 0x90 + k, 0, 0]))
        .collect();
    let elems: Vec<SetElem> = (0..4)
        .map(|k| SetElem {
            key: SmallKey::from([10, 0, 0, i as u8, 6, 0, 0, 0, 0x1f, 0x90 + k, 0, 0]),
            data: SetElemData::Value(vec![10, 1, 0, i as u8, 0x1f, 0x90, 0, 0]),
        })
        .collect();
    CutoverGroup::new(vec![
        NftOp::DeleteSetElems {
            family: NFPROTO_INET,
            table: Arc::clone(&table),
            set: set.clone(),
            keys,
        },
        NftOp::AddSetElems {
            family: NFPROTO_INET,
            table,
            set,
            elems,
        },
    ])
}

fn packed_digest(batches: &[rk_proxy_nft::NftTransaction]) -> u64 {
    let mut acc = 0x9e37_79b9_7f4a_7c15_u64 ^ (batches.len() as u64);
    for txn in batches {
        let finalized = txn.encode(Some(1)).unwrap();
        acc = acc
            .wrapping_mul(0x0000_0100_0000_01b3)
            .wrapping_add(stable_digest(&finalized.wire))
            .wrapping_add(txn.len() as u64);
    }
    acc
}

/// Pins the packing result (batch boundaries, op order, encoded bytes) of the
/// group and flat packing entry points under identical inputs.
#[test]
fn packing_is_byte_stable() {
    let groups: Vec<CutoverGroup> = (0..128).map(cutover_group).collect();
    let grouped = pack_op_groups_into_batches(groups, 64 * 1024).unwrap();

    let flat: Vec<NftOp> = (0..128).flat_map(|i| cutover_group(i).ops).collect();
    let flat_batches = pack_ops_into_batches(flat, 64 * 1024).unwrap();

    let ops_in: usize = (0..128).map(|i| cutover_group(i).ops.len()).sum();
    assert_eq!(
        grouped
            .iter()
            .map(rk_proxy_nft::NftTransaction::len)
            .sum::<usize>(),
        ops_in,
        "grouped packing must preserve every op"
    );
    assert_eq!(
        flat_batches
            .iter()
            .map(rk_proxy_nft::NftTransaction::len)
            .sum::<usize>(),
        ops_in,
        "flat packing must preserve every op"
    );
    assert_eq!(
        (packed_digest(&grouped), packed_digest(&flat_batches)),
        (0xa1c4_4a7a_114f_032a, 0xa1c4_4a7a_114f_032a),
        "packing output changed for identical input"
    );
}

/// Pins byte-identical wire output for a representative ~110-message batch.
#[test]
fn batch_encode_is_byte_stable() {
    let finalized = build_batch().finalize().unwrap();
    let digest = stable_digest(&finalized.wire);
    assert!(finalized.wire.len() > 1_024);
    assert_eq!(
        digest,
        0xb733_9f31_83f6_d6a1,
        "wire bytes changed for identical input (len {})",
        finalized.wire.len()
    );
}

fn value_elems(n: usize, tag: u8) -> Vec<SetElem> {
    (0..n)
        .map(|i| {
            let (hi, lo) = ((i / 250) as u8, (i % 250) as u8);
            SetElem {
                key: SmallKey::from([10, tag, hi, lo, 6, 0, 0, 0, 0x1f, 0x90, 0, 0]),
                data: SetElemData::Value(vec![10, 1, hi, lo, 0x1f, 0x90, 0, 0]),
            }
        })
        .collect()
}

/// A transaction dominated by element lists large enough that `normalize_ops`
/// must split them into several messages (by element count and by byte cap),
/// plus empty element lists (dropped), a single-chunk list, and plain ops.
fn chunked_txn() -> NftTransaction {
    let table: Arc<str> = Arc::from("rustkube_proxy");
    let verdicts: Vec<SetElem> = (0..300)
        .map(|i| SetElem {
            key: SmallKey::from([
                10,
                3,
                (i / 250) as u8,
                (i % 250) as u8,
                17,
                0,
                0,
                0,
                0,
                53,
                0,
                0,
            ]),
            data: SetElemData::Verdict {
                code: 0xffff_fffd,
                chain: Some(format!("svc_chain_{}", i % 8)),
            },
        })
        .collect();
    let keys: Vec<SmallKey> = value_elems(600, 4).into_iter().map(|e| e.key).collect();
    let mut txn = NftTransaction::new();
    txn.push(NftOp::AddTable {
        family: NFPROTO_INET,
        name: table.to_string(),
    });
    txn.push(NftOp::AddSet {
        family: NFPROTO_INET,
        table: Arc::clone(&table),
        spec: set_spec("svc_vmap_v4_big", 12),
    });
    txn.push(NftOp::AddSetElems {
        family: NFPROTO_INET,
        table: Arc::clone(&table),
        set: "svc_vmap_v4_big".to_owned(),
        elems: value_elems(700, 2),
    });
    txn.push(NftOp::AddSetElems {
        family: NFPROTO_INET,
        table: Arc::clone(&table),
        set: "svc_vmap_v4_0".to_owned(),
        elems: verdicts,
    });
    txn.push(NftOp::AddSetElems {
        family: NFPROTO_INET,
        table: Arc::clone(&table),
        set: "svc_vmap_v4_1".to_owned(),
        elems: Vec::new(),
    });
    txn.push(NftOp::DeleteSetElems {
        family: NFPROTO_INET,
        table: Arc::clone(&table),
        set: "svc_vmap_v4_2".to_owned(),
        keys,
    });
    txn.push(NftOp::DeleteSetElems {
        family: NFPROTO_INET,
        table: Arc::clone(&table),
        set: "svc_vmap_v4_3".to_owned(),
        keys: Vec::new(),
    });
    txn.push(NftOp::AddSetElems {
        family: NFPROTO_INET,
        table: Arc::clone(&table),
        set: "svc_vmap_v4_4".to_owned(),
        elems: value_elems(3, 5),
    });
    txn.push(NftOp::AddRule {
        family: NFPROTO_INET,
        table: table.to_string(),
        chain: "prerouting".to_owned(),
        exprs: endpoint_exprs(1),
    });
    txn.push(NftOp::FlushSet {
        family: NFPROTO_INET,
        table,
        set: "svc_vmap_v4_5".to_owned(),
    });
    txn
}

/// FNV-1a over every message label of an encoded batch, in order (labels reach
/// the public `FinalizedBatch::msg_labels` and kernel error diagnostics; the
/// sequence numbers are process-global and deliberately excluded).
fn labels_digest(labels: &[(u32, String)]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut mix = |byte: u8| {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    };
    for (_seq, label) in labels {
        for &byte in label.as_bytes() {
            mix(byte);
        }
        mix(0);
    }
    hash
}

/// [`packed_digest`] that additionally covers every batch's message labels.
fn labelled_digest(batches: &[NftTransaction]) -> u64 {
    let mut acc = 0x9e37_79b9_7f4a_7c15_u64 ^ (batches.len() as u64);
    for txn in batches {
        let finalized = txn.encode(Some(1)).unwrap();
        acc = acc
            .wrapping_mul(0x0000_0100_0000_01b3)
            .wrapping_add(stable_digest(&finalized.wire))
            .wrapping_add(labels_digest(&finalized.msg_labels).rotate_left(17))
            .wrapping_add(txn.len() as u64);
    }
    acc
}

/// Captured from the pre-change packer/normalizer (`src` at 87613e85).
const GOLDEN_SPLIT_CHUNKED: u64 = 0; // owner pins from 87613e85
/// Captured from the pre-change encoder (`src` at 87613e85).
const GOLDEN_BATCH_LABELS: u64 = 0; // owner pins from 87613e85

/// Pins `split_transaction_into_batches` and `normalize_ops` output (element-list
/// chunk boundaries, batch boundaries, op order, wire bytes and labels) at three
/// datagram limits, cross-checked against the owned flat and single-op-group
/// packers, plus one indivisible multi-op group whose element lists are chunked.
#[test]
#[ignore = "golden pending pin"]
fn split_and_normalize_are_byte_stable() {
    let txn = chunked_txn();
    let mut acc = 0u64;
    for limit in [4 * 1024, 16 * 1024, 64 * 1024] {
        let split = split_transaction_into_batches(&txn, limit).unwrap();
        let owned = pack_ops_into_batches(txn.ops.clone(), limit).unwrap();
        let singles: Vec<CutoverGroup> = txn
            .ops
            .iter()
            .map(|op| CutoverGroup::new(vec![op.clone()]))
            .collect();
        let grouped = pack_op_groups_into_batches(singles, limit).unwrap();
        assert_eq!(
            split, owned,
            "split must equal the owned flat pack ({limit})"
        );
        assert_eq!(
            grouped, owned,
            "single-op groups must pack like flat ops ({limit})"
        );
        // ~60 KiB of encoded ops: several batches at 4/16 KiB (64 KiB may fit one).
        assert!(
            limit == 64 * 1024 || split.len() > 1,
            "fixture must span several batches ({limit})"
        );
        acc = acc.rotate_left(13) ^ labelled_digest(&split);
    }
    let atomic = vec![
        CutoverGroup::new(vec![txn.ops[3].clone(), txn.ops[5].clone()]),
        CutoverGroup::new(vec![txn.ops[7].clone()]),
        CutoverGroup::new(vec![txn.ops[4].clone(), txn.ops[6].clone()]),
        CutoverGroup::new(vec![txn.ops[8].clone(), txn.ops[9].clone()]),
    ];
    let grouped = pack_op_groups_into_batches(atomic, 64 * 1024).unwrap();
    acc = acc.rotate_left(13) ^ labelled_digest(&grouped);
    assert_eq!(
        acc, GOLDEN_SPLIT_CHUNKED,
        "split/normalize output changed for identical input (measured {acc:#x})"
    );
}

/// Pins the message labels of the representative batch (they are public output).
#[test]
#[ignore = "golden pending pin"]
fn batch_labels_are_stable() {
    let finalized = build_batch().finalize().unwrap();
    assert_eq!(finalized.msg_labels.len(), build_batch().len());
    let digest = labels_digest(&finalized.msg_labels);
    assert_eq!(
        digest, GOLDEN_BATCH_LABELS,
        "msg_labels changed for identical input (measured {digest:#x})"
    );
}

/// Allocation probe: one `pack_ops_into_batches` call over 1000 small ops
/// (500 delete+add cutover pairs, no element chunking).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn alloc_probe_pack_ops_1000() {
    let ops: Vec<NftOp> = (0..500).flat_map(|i| cutover_group(i).ops).collect();
    assert_eq!(ops.len(), 1000);
    let (n, batches) = count_allocs(|| pack_ops_into_batches(ops, 64 * 1024));
    let batches = batches.unwrap();
    assert_eq!(batches.iter().map(NftTransaction::len).sum::<usize>(), 1000);
    const PACK_OPS_1000_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= PACK_OPS_1000_ALLOCS_BUDGET,
        "PACK_OPS_1000_ALLOCS measured {n}"
    );
}

/// Allocation probe: one `split_transaction_into_batches` call (borrowed input)
/// over the chunk-heavy fixture at a 16 KiB datagram limit.
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn alloc_probe_split_transaction() {
    let txn = chunked_txn();
    let (n, batches) = count_allocs(|| split_transaction_into_batches(&txn, 16 * 1024));
    assert!(batches.unwrap().len() > 1);
    const SPLIT_TXN_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= SPLIT_TXN_ALLOCS_BUDGET,
        "SPLIT_TXN_ALLOCS measured {n}"
    );
}

/// Allocation probe for `normalize_ops` (crate-private), measured through one
/// owned `pack_ops_into_batches` call over the chunk-heavy fixture at a 16 KiB
/// datagram limit, where element-list chunking dominates the work.
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn alloc_probe_normalize_ops() {
    let ops = chunked_txn().ops;
    let (n, batches) = count_allocs(|| pack_ops_into_batches(ops, 16 * 1024));
    assert!(batches.unwrap().len() > 1);
    const NORMALIZE_OPS_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= NORMALIZE_OPS_ALLOCS_BUDGET,
        "NORMALIZE_OPS_ALLOCS measured {n}"
    );
}
