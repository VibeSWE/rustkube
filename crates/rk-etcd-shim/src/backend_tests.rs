use super::*;
use crate::proto::etcdserverpb::{
    RequestOp, request_op::Request as OpReq, response_op::Response as OpResp,
};
use rk_mvcc_cacher::MvccCacher;

fn put_op(key: &str, value: &str) -> RequestOp {
    RequestOp {
        request: Some(OpReq::RequestPut(PutRequest {
            key: key.as_bytes().to_vec(),
            value: value.as_bytes().to_vec(),
            ..Default::default()
        })),
    }
}

fn test_kv(key: &[u8], value: &[u8], rev: i64) -> KeyValue {
    KeyValue {
        key: Bytes::copy_from_slice(key),
        create_revision: rev,
        mod_revision: rev,
        version: 1,
        value: Bytes::copy_from_slice(value),
        lease: 0,
    }
}

/// Reference: the pre-merge implementation, which collected `base` into a
/// `BTreeMap` keyed by key and applied the overlay to it.
fn reference_btreemap_merge(
    base: Vec<KeyValue>,
    ov: &BTreeMap<Bytes, Option<KeyValue>>,
    range: &KeyRange,
    opts: RangeScanOpts,
) -> (Vec<KeyValue>, i64) {
    let mut merged: BTreeMap<Bytes, KeyValue> =
        base.into_iter().map(|kv| (kv.key.clone(), kv)).collect();
    for (k, staged) in ov {
        if !range.matches(k) {
            continue;
        }
        match staged {
            Some(kv) => {
                let mut kv = kv.clone();
                if opts.materialize_keys_only {
                    kv.value.clear();
                }
                merged.insert(k.clone(), kv);
            }
            None => {
                merged.remove(k);
            }
        }
    }
    let total = i64::try_from(merged.len()).unwrap_or(i64::MAX);
    if opts.count_only {
        return (Vec::new(), total);
    }
    let mut v: Vec<KeyValue> = merged.into_values().collect();
    if opts.truncate_early && v.len() > opts.limit {
        v.truncate(opts.limit);
    }
    (v, total)
}

/// `merge_staged_overlay` equals the `BTreeMap` reference for every range
/// form, random base subsets (sorted, in range) and random overlays of puts
/// and deletes (in and out of range), across every `RangeScanOpts` shape.
#[test]
fn overlay_merge_matches_btreemap_reference() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let universe: Vec<Vec<u8>> = ["a", "b", "c"]
        .iter()
        .flat_map(|p| (0..10).map(move |i| format!("/{p}/{i:02}").into_bytes()))
        .collect();
    let ranges: [(&[u8], &[u8]); 6] = [
        (&b"/a/03"[..], &b""[..]),
        (&b"/a/"[..], &b"/a0"[..]),
        (&b"\0"[..], &b"\0"[..]),
        (&b"/b/05"[..], &b"\0"[..]),
        (&b"/a/05"[..], &b"/b/03"[..]),
        (&b"/c/"[..], &b"/b/"[..]),
    ];
    let limits = [usize::MAX, 0, 1, 3];
    let opts_grid: Vec<RangeScanOpts> = (0..32usize)
        .map(|bits| RangeScanOpts {
            count_only: bits & 1 != 0,
            materialize_keys_only: bits & 2 != 0,
            truncate_early: bits & 4 != 0,
            limit: limits[bits >> 3],
        })
        .collect();
    let mut cases = 0usize;
    for (key, end) in ranges {
        let range = KeyRange::classify(key, end).unwrap();
        for round in 0..64u32 {
            let base: Vec<KeyValue> = universe
                .iter()
                .filter(|k| next() % 2 == 0 && range.matches(k))
                .map(|k| test_kv(k, b"base", 2))
                .collect();
            let mut ov: BTreeMap<Bytes, Option<KeyValue>> = BTreeMap::new();
            let staged_value = format!("ov{round}");
            for k in &universe {
                match next() % 4 {
                    0 => {
                        ov.insert(
                            Bytes::copy_from_slice(k),
                            Some(test_kv(k, staged_value.as_bytes(), 9)),
                        );
                    }
                    1 => {
                        ov.insert(Bytes::copy_from_slice(k), None);
                    }
                    _ => {}
                }
            }
            for (i, opts) in opts_grid.iter().enumerate() {
                let got = merge_staged_overlay(base.clone(), &ov, &range, *opts);
                let want = reference_btreemap_merge(base.clone(), &ov, &range, *opts);
                assert_eq!(got, want, "range {range:?} round {round} opts #{i}");
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 6 * 64 * 32);
}

/// Probe: temporary ordered-map operations made by one `Txn` `Range` over a
/// 64-key prefix after staging an overwrite, a new key and a delete.
#[tokio::test]
async fn probe_overlay_range_map_ops() {
    let backend = EtcdBackend::new(Arc::new(MvccCacher::new()), ShimConfig::default());
    for i in 0..64u32 {
        backend
            .put(PutRequest {
                key: format!("/ov/k{i:03}").into_bytes(),
                value: b"base".to_vec(),
                ..Default::default()
            })
            .await
            .unwrap();
    }
    let before = OVERLAY_MAP_OPS.with(std::cell::Cell::get);
    let resp = backend
        .txn(EtcdTxnRequest {
            compare: Vec::new(),
            success: vec![
                put_op("/ov/k010", "staged"),
                put_op("/ov/k999", "new"),
                RequestOp {
                    request: Some(OpReq::RequestDeleteRange(DeleteRangeRequest {
                        key: b"/ov/k020".to_vec(),
                        ..Default::default()
                    })),
                },
                RequestOp {
                    request: Some(OpReq::RequestRange(RangeRequest {
                        key: b"/ov/".to_vec(),
                        range_end: b"/ov0".to_vec(),
                        ..Default::default()
                    })),
                },
            ],
            failure: Vec::new(),
        })
        .await
        .unwrap();
    let n = OVERLAY_MAP_OPS.with(std::cell::Cell::get) - before;

    let Some(OpResp::ResponseRange(range)) =
        resp.responses.get(3).and_then(|r| r.response.as_ref())
    else {
        panic!("expected a range response: {resp:?}");
    };
    assert_eq!(range.count, 64);
    assert_eq!(range.kvs.len(), 64);
    assert!(range.kvs.windows(2).all(|w| w[0].key < w[1].key));
    assert!(range.kvs.iter().all(|kv| kv.key != b"/ov/k020"[..]));
    assert!(range.kvs.iter().any(|kv| kv.key == b"/ov/k999"[..]));
    assert!(
        range
            .kvs
            .iter()
            .any(|kv| kv.key == b"/ov/k010"[..] && kv.value == b"staged"[..])
    );

    const OVERLAY_MAP_OPS_BUDGET: usize = 0;
    assert_eq!(n, OVERLAY_MAP_OPS_BUDGET, "OVERLAY_MAP_OPS measured {n}");
}
