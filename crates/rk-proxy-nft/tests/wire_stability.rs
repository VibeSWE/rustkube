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

use rk_proxy_nft::{
    BaseChainHook, CutoverGroup, NF_INET_FORWARD, NF_INET_LOCAL_OUT, NF_INET_POST_ROUTING,
    NF_INET_PRE_ROUTING, NFPROTO_INET, NftBatch, NftExpr, NftOp, SetElem, SetElemData, SetSpec,
    decode_batch_headers, pack_op_groups_into_batches, pack_ops_into_batches,
};

/// FNV-1a over every frame's `(msg_type, flags, payload)`; sequence numbers are
/// process-global and deliberately excluded so the digest is reproducible.
fn stable_digest(wire: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut mix = |byte: u8| {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    };
    let mut offset = 0usize;
    for frame in decode_batch_headers(wire).unwrap() {
        let len = frame.len as usize;
        for byte in frame.msg_type.to_ne_bytes() {
            mix(byte);
        }
        for byte in frame.flags.to_ne_bytes() {
            mix(byte);
        }
        for &byte in &wire[offset + 16..offset + len] {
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
            key: vec![10, 0, 0, i as u8, 6, 0, 0, 0, 0x1f, 0x90, 0, 0],
            data: SetElemData::Value(vec![10, 1, 0, i as u8, 0x1f, 0x90, 0, 0]),
        })
        .collect();
    batch
        .add_set_elems(NFPROTO_INET, "rustkube_proxy", "svc_vmap_v4_0", &elems)
        .unwrap();
    let verdicts: Vec<SetElem> = (0..16)
        .map(|i| SetElem {
            key: vec![10, 0, 0, i as u8, 6, 0, 0, 0, 0x1f, 0x90, 0, 0],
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
    let table = "rustkube_proxy".to_owned();
    let set = format!("svc_vmap_v4_{}", i % 8);
    let keys: Vec<Vec<u8>> = (0..4)
        .map(|k| vec![10, 0, 0, i as u8, 6, 0, 0, 0, 0x1f, 0x90 + k, 0, 0])
        .collect();
    let elems: Vec<SetElem> = (0..4)
        .map(|k| SetElem {
            key: vec![10, 0, 0, i as u8, 6, 0, 0, 0, 0x1f, 0x90 + k, 0, 0],
            data: SetElemData::Value(vec![10, 1, 0, i as u8, 0x1f, 0x90, 0, 0]),
        })
        .collect();
    CutoverGroup::new(vec![
        NftOp::DeleteSetElems {
            family: NFPROTO_INET,
            table: table.clone(),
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
