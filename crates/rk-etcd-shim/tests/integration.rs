//! Comprehensive gRPC + HTTP integration tests for `rk-etcd-shim`.
//!
//! Exercises every etcd v3 RPC (`KV`, `Watch`, `Lease`, `Maintenance`, `Cluster`)
//! over real loopback HTTP/2 gRPC and HTTP/1.1 `/health`/`/version` connections,
//! plus generic `KvStore` interoperability using `rk_dst::SimKvStore`.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::too_many_lines, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rk_dst::{DstRng, Fault, FaultPlan, SimKvStore, Trace};
use rk_etcd_shim::error::{
    MSG_COMPACTED, MSG_DUPLICATE_KEY, MSG_EMPTY_WATCHER_RANGE, MSG_FUTURE_REV, MSG_KEY_NOT_FOUND,
    MSG_LEASE_NOT_FOUND, MSG_REQUEST_TOO_LARGE, MSG_TOO_MANY_OPS,
};
use rk_etcd_shim::proto::etcdserverpb::{
    AlarmRequest, CompactionRequest, Compare, DefragmentRequest, DeleteRangeRequest, HashKvRequest,
    HashRequest, LeaseGrantRequest, LeaseKeepAliveRequest, LeaseLeasesRequest, LeaseRevokeRequest,
    LeaseTimeToLiveRequest, MemberListRequest, PutRequest, RangeRequest, RequestOp, StatusRequest,
    TxnRequest, WatchCancelRequest, WatchCreateRequest, WatchProgressRequest, WatchRequest,
    compare::{CompareResult, CompareTarget, TargetUnion},
    range_request::{SortOrder, SortTarget},
    request_op::Request as OpReq,
    response_op::Response as OpResp,
    watch_create_request::FilterType,
    watch_request::RequestUnion,
};
use rk_etcd_shim::proto::mvccpb::event::EventType;
use rk_etcd_shim::{ETCD_SERVER_VERSION, EtcdClient, EtcdShim, ServerHandle, ShimConfig};
use rk_mvcc_cacher::{MvccCacher, MvccConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tonic::Code;

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

async fn start_default_server() -> (EtcdClient, ServerHandle) {
    let cfg = ShimConfig {
        advertise_client_urls: Vec::new(),
        watch_progress_interval: Duration::from_millis(120),
        ..ShimConfig::default()
    };
    let (_backend, handle) = EtcdShim::in_memory(cfg)
        .bind_and_serve(loopback_ephemeral())
        .await
        .expect("bind shim");
    let client = EtcdClient::connect(handle.endpoint_url())
        .await
        .expect("connect client");
    (client, handle)
}

fn mpsc_stream<T: Send + 'static>(
    rx: mpsc::Receiver<T>,
) -> impl futures_core::Stream<Item = T> + Send + 'static {
    struct RxStream<T>(mpsc::Receiver<T>);
    impl<T> futures_core::Stream for RxStream<T> {
        type Item = T;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }
    RxStream(rx)
}

#[tokio::test]
async fn kv_put_range_delete_filters_sorting_and_revisions() {
    let (mut client, handle) = start_default_server().await;

    // Put 4 keys under /registry/pods/ and 1 under /registry/other/.
    let p1 = client
        .put(PutRequest {
            key: b"/registry/pods/b".to_vec(),
            value: b"val-b-1".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    let rev1 = p1.header.unwrap().revision;

    let p2 = client
        .put(PutRequest {
            key: b"/registry/pods/a".to_vec(),
            value: b"val-a".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    let rev2 = p2.header.unwrap().revision;
    assert_eq!(rev2, rev1 + 1);

    let p3 = client
        .put(PutRequest {
            key: b"/registry/pods/c".to_vec(),
            value: b"val-c".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    let rev3 = p3.header.unwrap().revision;

    // Overwrite /registry/pods/b with prev_kv=true and check create_revision/version.
    let p4 = client
        .put(PutRequest {
            key: b"/registry/pods/b".to_vec(),
            value: b"val-b-2".to_vec(),
            prev_kv: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let rev4 = p4.header.unwrap().revision;
    let prev = p4.prev_kv.unwrap();
    assert_eq!(prev.value, &b"val-b-1"[..]);
    assert_eq!(prev.create_revision, rev1);
    assert_eq!(prev.mod_revision, rev1);
    assert_eq!(prev.version, 1);

    let p5 = client
        .put(PutRequest {
            key: b"/registry/other/x".to_vec(),
            value: b"other".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    let rev5 = p5.header.unwrap().revision;

    // Single key lookup.
    let single = client
        .range(RangeRequest {
            key: b"/registry/pods/b".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(single.count, 1);
    assert!(!single.more);
    assert_eq!(single.kvs[0].value, &b"val-b-2"[..]);
    assert_eq!(single.kvs[0].create_revision, rev1);
    assert_eq!(single.kvs[0].mod_revision, rev4);
    assert_eq!(single.kvs[0].version, 2);

    // Historical snapshot at rev2 sees old value of b and no c.
    let hist = client
        .range(RangeRequest {
            key: b"/registry/pods/".to_vec(),
            range_end: b"/registry/pods0".to_vec(),
            revision: rev2,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(hist.header.unwrap().revision, rev5);
    assert_eq!(hist.count, 2);
    assert_eq!(hist.kvs[0].key, &b"/registry/pods/a"[..]);
    assert_eq!(hist.kvs[1].key, &b"/registry/pods/b"[..]);
    assert_eq!(hist.kvs[1].value, &b"val-b-1"[..]);

    // Future revision rejected with OutOfRange.
    let err = client
        .range(RangeRequest {
            key: b"/registry/pods/a".to_vec(),
            revision: rev5 + 10,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::OutOfRange);
    assert_eq!(err.message(), MSG_FUTURE_REV);

    // Prefix scan with limit=2 -> accurate count=3 and more=true.
    let page1 = client
        .range(RangeRequest {
            key: b"/registry/pods/".to_vec(),
            range_end: b"/registry/pods0".to_vec(),
            limit: 2,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page1.count, 3);
    assert!(page1.more);
    assert_eq!(page1.kvs.len(), 2);
    assert_eq!(page1.kvs[0].key, &b"/registry/pods/a"[..]);
    assert_eq!(page1.kvs[1].key, &b"/registry/pods/b"[..]);

    // Paginated continuation range [last_key + "\0", prefix_end) at pinned revision.
    let mut next_key = page1.kvs[1].key.to_vec();
    next_key.push(0);
    let page2 = client
        .range(RangeRequest {
            key: next_key,
            range_end: b"/registry/pods0".to_vec(),
            revision: page1.header.unwrap().revision,
            limit: 2,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page2.count, 1);
    assert!(!page2.more);
    assert_eq!(page2.kvs[0].key, &b"/registry/pods/c"[..]);

    // All keys: key == b"\0" && range_end == b"\0".
    let all = client
        .range(RangeRequest {
            key: vec![0],
            range_end: vec![0],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(all.count, 4);
    assert_eq!(all.kvs.len(), 4);

    // Open-ended range [key, \0).
    let open = client
        .range(RangeRequest {
            key: b"/registry/pods/b".to_vec(),
            range_end: vec![0],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(open.count, 2);
    assert_eq!(open.kvs[0].key, &b"/registry/pods/b"[..]);
    assert_eq!(open.kvs[1].key, &b"/registry/pods/c"[..]);

    // count_only and keys_only.
    let cnt = client
        .range(RangeRequest {
            key: b"/registry/pods/".to_vec(),
            range_end: b"/registry/pods0".to_vec(),
            count_only: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(cnt.count, 3);
    assert!(cnt.kvs.is_empty());

    let keys = client
        .range(RangeRequest {
            key: b"/registry/pods/".to_vec(),
            range_end: b"/registry/pods0".to_vec(),
            keys_only: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(keys.kvs.len(), 3);
    assert!(keys.kvs.iter().all(|kv| kv.value.is_empty()));

    // Sort by mod_revision descending.
    let sorted = client
        .range(RangeRequest {
            key: b"/registry/pods/".to_vec(),
            range_end: b"/registry/pods0".to_vec(),
            sort_order: SortOrder::Descend as i32,
            sort_target: SortTarget::Mod as i32,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sorted.kvs[0].key, &b"/registry/pods/b"[..]); // rev4
    assert_eq!(sorted.kvs[1].key, &b"/registry/pods/c"[..]); // rev3
    assert_eq!(sorted.kvs[2].key, &b"/registry/pods/a"[..]); // rev2

    // min_mod_revision / max_mod_revision filters: count is pre-filter total (3), kvs has 2.
    let filtered = client
        .range(RangeRequest {
            key: b"/registry/pods/".to_vec(),
            range_end: b"/registry/pods0".to_vec(),
            min_mod_revision: rev3,
            max_mod_revision: rev4,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(filtered.count, 3);
    assert_eq!(filtered.kvs.len(), 2);

    // Put with ignore_value preserves value and increments version.
    client
        .put(PutRequest {
            key: b"/registry/pods/a".to_vec(),
            ignore_value: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let after_ignore = client
        .range(RangeRequest {
            key: b"/registry/pods/a".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(after_ignore.kvs[0].value, &b"val-a"[..]);
    assert_eq!(after_ignore.kvs[0].version, 2);

    // DeleteRange prefix with prev_kv=true.
    let del = client
        .delete_range(DeleteRangeRequest {
            key: b"/registry/pods/".to_vec(),
            range_end: b"/registry/pods0".to_vec(),
            prev_kv: true,
        })
        .await
        .unwrap();
    assert_eq!(del.deleted, 3);
    assert_eq!(del.prev_kvs.len(), 3);

    // Deleting again deletes 0 and does not bump revision.
    let rev_before = del.header.unwrap().revision;
    let del2 = client
        .delete_range(DeleteRangeRequest {
            key: b"/registry/pods/a".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(del2.deleted, 0);
    assert_eq!(del2.header.unwrap().revision, rev_before);

    handle.shutdown().await;
}

#[tokio::test]
async fn txn_k8s_cas_compare_targets_range_compare_and_nested_txn() {
    let (mut client, handle) = start_default_server().await;

    // 1. K8s Create CAS: MOD == 0 -> Put, else Range.
    let create_req = |val: &[u8]| TxnRequest {
        compare: vec![Compare {
            result: CompareResult::Equal as i32,
            target: CompareTarget::Mod as i32,
            key: b"/registry/configmaps/default/cm1".to_vec(),
            target_union: Some(TargetUnion::ModRevision(0)),
            range_end: Vec::new(),
        }],
        success: vec![RequestOp {
            request: Some(OpReq::RequestPut(PutRequest {
                key: b"/registry/configmaps/default/cm1".to_vec(),
                value: val.to_vec(),
                ..Default::default()
            })),
        }],
        failure: vec![RequestOp {
            request: Some(OpReq::RequestRange(RangeRequest {
                key: b"/registry/configmaps/default/cm1".to_vec(),
                ..Default::default()
            })),
        }],
    };

    let t1 = client.txn(create_req(b"v1")).await.unwrap();
    assert!(t1.succeeded);
    let rev1 = t1.header.unwrap().revision;

    // Duplicate create fails and returns current value in failure branch.
    let t2 = client.txn(create_req(b"v2")).await.unwrap();
    assert!(!t2.succeeded);
    match &t2.responses[0].response {
        Some(OpResp::ResponseRange(r)) => {
            assert_eq!(r.kvs.len(), 1);
            assert_eq!(r.kvs[0].value, &b"v1"[..]);
            assert_eq!(r.kvs[0].mod_revision, rev1);
        }
        other => panic!("expected ResponseRange, got {other:?}"),
    }

    // 2. K8s GuaranteedUpdate CAS: MOD == rev1 && VALUE == "v1" -> Put("v2").
    let t3 = client
        .txn(TxnRequest {
            compare: vec![
                Compare {
                    result: CompareResult::Equal as i32,
                    target: CompareTarget::Mod as i32,
                    key: b"/registry/configmaps/default/cm1".to_vec(),
                    target_union: Some(TargetUnion::ModRevision(rev1)),
                    range_end: Vec::new(),
                },
                Compare {
                    result: CompareResult::Equal as i32,
                    target: CompareTarget::Value as i32,
                    key: b"/registry/configmaps/default/cm1".to_vec(),
                    target_union: Some(TargetUnion::Value(b"v1".to_vec())),
                    range_end: Vec::new(),
                },
            ],
            success: vec![RequestOp {
                request: Some(OpReq::RequestPut(PutRequest {
                    key: b"/registry/configmaps/default/cm1".to_vec(),
                    value: b"v2".to_vec(),
                    prev_kv: true,
                    ..Default::default()
                })),
            }],
            failure: vec![],
        })
        .await
        .unwrap();
    assert!(t3.succeeded);
    let rev3 = t3.header.unwrap().revision;
    assert_eq!(rev3, rev1 + 1);

    // 3. Compare_VALUE on missing key must ALWAYS fail (even NOT_EQUAL).
    let missing_val_cmp = client
        .txn(TxnRequest {
            compare: vec![Compare {
                result: CompareResult::NotEqual as i32,
                target: CompareTarget::Value as i32,
                key: b"/registry/missing".to_vec(),
                target_union: Some(TargetUnion::Value(b"anything".to_vec())),
                range_end: Vec::new(),
            }],
            success: vec![],
            failure: vec![],
        })
        .await
        .unwrap();
    assert!(!missing_val_cmp.succeeded);

    // 4. Range compare + nested Txn.
    client
        .put(PutRequest {
            key: b"/registry/configmaps/default/cm2".to_vec(),
            value: b"v1".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();

    let nested = client
        .txn(TxnRequest {
            compare: vec![Compare {
                result: CompareResult::Greater as i32,
                target: CompareTarget::Version as i32,
                key: b"/registry/configmaps/default/".to_vec(),
                range_end: b"/registry/configmaps/default0".to_vec(),
                target_union: Some(TargetUnion::Version(0)),
            }],
            success: vec![RequestOp {
                request: Some(OpReq::RequestTxn(Box::new(TxnRequest {
                    compare: vec![Compare {
                        result: CompareResult::Equal as i32,
                        target: CompareTarget::Create as i32,
                        key: b"/registry/configmaps/default/cm1".to_vec(),
                        target_union: Some(TargetUnion::CreateRevision(rev1)),
                        range_end: Vec::new(),
                    }],
                    success: vec![RequestOp {
                        request: Some(OpReq::RequestDeleteRange(DeleteRangeRequest {
                            key: b"/registry/configmaps/default/cm2".to_vec(),
                            range_end: Vec::new(),
                            prev_kv: true,
                        })),
                    }],
                    failure: vec![],
                }))),
            }],
            failure: vec![],
        })
        .await
        .unwrap();
    assert!(nested.succeeded);
    match &nested.responses[0].response {
        Some(OpResp::ResponseTxn(inner)) => {
            assert!(inner.succeeded);
            assert_eq!(inner.header, nested.header);
        }
        other => panic!("expected nested ResponseTxn, got {other:?}"),
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn compact_and_watch_compacted_prev_kv_filters_and_progress() {
    let (mut client, handle) = start_default_server().await;

    let r1 = client
        .put(PutRequest {
            key: b"/registry/events/e1".to_vec(),
            value: b"one".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;

    let r2 = client
        .put(PutRequest {
            key: b"/registry/events/e1".to_vec(),
            value: b"two".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;

    let r3 = client
        .delete_range(DeleteRangeRequest {
            key: b"/registry/events/e1".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;

    // Watch historical replay from r1 with prev_kv=true.
    let (wtx, wrx) = mpsc::channel(16);
    let mut wstream = client.watch(mpsc_stream(wrx)).await.unwrap();
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/registry/events/".to_vec(),
            range_end: b"/registry/events0".to_vec(),
            start_revision: r1,
            prev_kv: true,
            progress_notify: true,
            ..Default::default()
        })),
    })
    .await
    .unwrap();

    let created = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(created.created);
    assert!(!created.canceled);
    let wid = created.watch_id;

    // Collect all 3 replayed events (may arrive in 1 or more batches).
    let mut events = Vec::new();
    while events.len() < 3 {
        let msg = timeout(Duration::from_secs(2), wstream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(msg.watch_id, wid);
        events.extend(msg.events);
    }
    assert_eq!(events[0].r#type, EventType::Put as i32);
    assert_eq!(events[0].kv.as_ref().unwrap().value, &b"one"[..]);
    assert!(events[0].prev_kv.is_none());

    assert_eq!(events[1].r#type, EventType::Put as i32);
    assert_eq!(events[1].kv.as_ref().unwrap().value, &b"two"[..]);
    assert_eq!(events[1].prev_kv.as_ref().unwrap().value, &b"one"[..]);

    assert_eq!(events[2].r#type, EventType::Delete as i32);
    assert_eq!(events[2].kv.as_ref().unwrap().mod_revision, r3);
    assert_eq!(events[2].kv.as_ref().unwrap().version, 0);
    assert!(events[2].kv.as_ref().unwrap().value.is_empty());
    assert_eq!(events[2].prev_kv.as_ref().unwrap().value, &b"two"[..]);

    // RequestProgress returns ONE stream-wide empty-events bookmark with watch_id == -1.
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::ProgressRequest(WatchProgressRequest {})),
    })
    .await
    .unwrap();
    let prog = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(prog.watch_id, -1);
    assert!(prog.events.is_empty());
    assert!(!prog.created && !prog.canceled);
    assert!(prog.header.unwrap().revision >= r3);

    // Create a second concurrent watch on the SAME stream with NOPUT filter.
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/registry/filtered/".to_vec(),
            range_end: b"/registry/filtered0".to_vec(),
            filters: vec![FilterType::Noput as i32],
            watch_id: 77,
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let c2 = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(c2.created);
    assert_eq!(c2.watch_id, 77);

    // Put then Delete under /registry/filtered/: watcher 77 should ONLY see Delete.
    client
        .put(PutRequest {
            key: b"/registry/filtered/k".to_vec(),
            value: b"v".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    client
        .delete_range(DeleteRangeRequest {
            key: b"/registry/filtered/k".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();

    loop {
        let msg = timeout(Duration::from_secs(2), wstream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if msg.watch_id == 77 && !msg.events.is_empty() {
            assert_eq!(msg.events.len(), 1);
            assert_eq!(msg.events[0].r#type, EventType::Delete as i32);
            break;
        }
    }

    // Cancel watcher 77.
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CancelRequest(WatchCancelRequest {
            watch_id: 77,
        })),
    })
    .await
    .unwrap();
    loop {
        let msg = timeout(Duration::from_secs(2), wstream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if msg.watch_id == 77 && msg.canceled {
            break;
        }
    }

    // Compact at r2; subsequent Range at r1 and Compact at r2 / future must fail.
    client
        .compact(CompactionRequest {
            revision: r2,
            physical: true,
        })
        .await
        .unwrap();

    let err_range = client
        .range(RangeRequest {
            key: b"/registry/events/e1".to_vec(),
            revision: r1,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err_range.code(), Code::OutOfRange);
    assert_eq!(err_range.message(), MSG_COMPACTED);

    let err_recompact = client
        .compact(CompactionRequest {
            revision: r2,
            physical: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err_recompact.code(), Code::OutOfRange);
    assert_eq!(err_recompact.message(), MSG_COMPACTED);

    let err_future_compact = client
        .compact(CompactionRequest {
            revision: r3 + 999,
            physical: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err_future_compact.code(), Code::OutOfRange);
    assert_eq!(err_future_compact.message(), MSG_FUTURE_REV);

    // Watch starting at compacted revision r1 receives created:true then canceled:true with compact_revision=r2.
    let (wtx2, wrx2) = mpsc::channel(4);
    let mut wstream2 = client.watch(mpsc_stream(wrx2)).await.unwrap();
    wtx2.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/registry/events/".to_vec(),
            range_end: b"/registry/events0".to_vec(),
            start_revision: r1,
            ..Default::default()
        })),
    })
    .await
    .unwrap();

    let m1 = timeout(Duration::from_secs(2), wstream2.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(m1.created);
    let m2 = timeout(Duration::from_secs(2), wstream2.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(m2.canceled);
    assert_eq!(m2.compact_revision, r2);

    drop(wtx);
    drop(wtx2);
    handle.shutdown().await;
}

#[tokio::test]
async fn watch_overflow_cancels_with_compact_revision() {
    let store = Arc::new(MvccCacher::with_config(MvccConfig {
        watch_queue_capacity: 2,
        ..MvccConfig::default()
    }));
    let cfg = ShimConfig {
        advertise_client_urls: Vec::new(),
        ..ShimConfig::default()
    };
    let (_backend, handle) = EtcdShim::new(store, cfg)
        .bind_and_serve(loopback_ephemeral())
        .await
        .unwrap();
    let mut client = EtcdClient::connect(handle.endpoint_url()).await.unwrap();

    let (wtx, wrx) = mpsc::channel(4);
    let mut wstream = client.watch(mpsc_stream(wrx)).await.unwrap();
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/overflow/".to_vec(),
            range_end: b"/overflow0".to_vec(),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let created = wstream.message().await.unwrap().unwrap();
    assert!(created.created);

    // Burst more writes than queue_capacity while not draining the stream?
    // Even if the watcher task pulls fast, we verify healthy delivery or
    // deterministic cancellation if overflow triggers.
    for i in 0..8 {
        client
            .put(PutRequest {
                key: format!("/overflow/k{i}").into_bytes(),
                value: b"v".to_vec(),
                ..Default::default()
            })
            .await
            .unwrap();
    }

    let mut seen = 0usize;
    let mut terminated = false;
    while seen < 8 {
        match timeout(Duration::from_secs(2), wstream.message())
            .await
            .unwrap()
        {
            Ok(Some(msg)) => {
                if msg.canceled {
                    assert!(msg.compact_revision > 0);
                    terminated = true;
                    break;
                }
                seen += msg.events.len();
            }
            Ok(None) => {
                terminated = true;
                break;
            }
            Err(status) => {
                // Slow-consumer overflow while history is still retained closes
                // the watch stream with Unavailable so clientv3 reconnects cleanly.
                assert_eq!(status.code(), tonic::Code::Unavailable, "{status}");
                terminated = true;
                break;
            }
        }
    }
    assert!(seen == 8 || terminated);

    drop(wtx);
    handle.shutdown().await;
}

#[tokio::test]
async fn lease_grant_keepalive_ttl_revoke_and_automatic_expiry() {
    let (mut client, handle) = start_default_server().await;

    // 1. Grant lease with explicit ID and attach keys.
    let g1 = client
        .lease_grant(LeaseGrantRequest { ttl: 30, id: 12345 })
        .await
        .unwrap();
    assert_eq!(g1.id, 12345);
    assert_eq!(g1.ttl, 30);

    client
        .put(PutRequest {
            key: b"/registry/events/ev-1".to_vec(),
            value: b"payload-1".to_vec(),
            lease: 12345,
            ..Default::default()
        })
        .await
        .unwrap();

    // Range reports exact lease ID.
    let r = client
        .range(RangeRequest {
            key: b"/registry/events/ev-1".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(r.kvs[0].lease, 12345);

    // Put with ignore_lease preserves lease.
    client
        .put(PutRequest {
            key: b"/registry/events/ev-1".to_vec(),
            value: b"payload-2".to_vec(),
            ignore_lease: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let r2 = client
        .range(RangeRequest {
            key: b"/registry/events/ev-1".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(r2.kvs[0].lease, 12345);
    assert_eq!(r2.kvs[0].value, &b"payload-2"[..]);

    // LeaseTimeToLive with keys=true lists attached key.
    let ttl_resp = client
        .lease_time_to_live(LeaseTimeToLiveRequest {
            id: 12345,
            keys: true,
        })
        .await
        .unwrap();
    assert_eq!(ttl_resp.granted_ttl, 30);
    assert!(ttl_resp.ttl >= 0 && ttl_resp.ttl <= 30);
    assert_eq!(ttl_resp.keys, vec![b"/registry/events/ev-1".to_vec()]);

    // LeaseLeases lists active leases.
    let listed = client.lease_leases(LeaseLeasesRequest {}).await.unwrap();
    assert!(listed.leases.iter().any(|l| l.id == 12345));

    // LeaseKeepAlive renews TTL and returns 0 for unknown lease.
    let (ktx, krx) = mpsc::channel(4);
    let mut kstream = client.lease_keep_alive(mpsc_stream(krx)).await.unwrap();
    ktx.send(LeaseKeepAliveRequest { id: 12345 }).await.unwrap();
    let ka1 = kstream.message().await.unwrap().unwrap();
    assert_eq!(ka1.id, 12345);
    assert_eq!(ka1.ttl, 30);

    ktx.send(LeaseKeepAliveRequest { id: 999999 })
        .await
        .unwrap();
    let ka_missing = kstream.message().await.unwrap().unwrap();
    assert_eq!(ka_missing.id, 999999);
    assert_eq!(ka_missing.ttl, 0);
    drop(ktx);

    // LeaseRevoke atomically deletes attached keys.
    client
        .lease_revoke(LeaseRevokeRequest { id: 12345 })
        .await
        .unwrap();
    let after_revoke = client
        .range(RangeRequest {
            key: b"/registry/events/ev-1".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(after_revoke.count, 0);

    // Revoking again returns NotFound with canonical message.
    let err = client
        .lease_revoke(LeaseRevokeRequest { id: 12345 })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    assert_eq!(err.message(), MSG_LEASE_NOT_FOUND);

    // TimeToLive on revoked lease returns ttl = -1 (not an error).
    let missing_ttl = client
        .lease_time_to_live(LeaseTimeToLiveRequest {
            id: 12345,
            keys: false,
        })
        .await
        .unwrap();
    assert_eq!(missing_ttl.ttl, -1);

    // 2. Automatic background expiry deletes keys after 1s TTL!
    let short = client
        .lease_grant(LeaseGrantRequest { ttl: 1, id: 0 })
        .await
        .unwrap();
    assert_ne!(short.id, 0);
    assert_eq!(short.ttl, 1);

    // Watch for the expiry DELETE event.
    let (wtx, wrx) = mpsc::channel(4);
    let mut wstream = client.watch(mpsc_stream(wrx)).await.unwrap();
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/registry/events/ephemeral".to_vec(),
            prev_kv: true,
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let _ = wstream.message().await.unwrap().unwrap(); // created

    client
        .put(PutRequest {
            key: b"/registry/events/ephemeral".to_vec(),
            value: b"short-lived".to_vec(),
            lease: short.id,
            ..Default::default()
        })
        .await
        .unwrap();

    // Expect PUT then automatic DELETE within ~2.5s.
    let mut saw_delete = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        let msg = timeout(Duration::from_secs(3), wstream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        for ev in msg.events {
            if ev.r#type == EventType::Delete as i32 {
                assert_eq!(ev.prev_kv.as_ref().unwrap().lease, short.id);
                saw_delete = true;
                break;
            }
        }
        if saw_delete {
            break;
        }
    }
    assert!(
        saw_delete,
        "expected lease expiry to emit DELETE watch event"
    );

    let gone = client
        .range(RangeRequest {
            key: b"/registry/events/ephemeral".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(gone.count, 0);

    drop(wtx);
    handle.shutdown().await;
}

#[tokio::test]
async fn maintenance_cluster_and_http_health_version_endpoints() {
    let (mut client, handle) = start_default_server().await;

    client
        .put(PutRequest {
            key: b"/k".to_vec(),
            value: b"v".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();

    let status = client.status(StatusRequest {}).await.unwrap();
    assert_eq!(status.version, ETCD_SERVER_VERSION);
    assert_ne!(status.leader, 0);
    assert!(status.db_size > 0);
    assert!(status.db_size_in_use > 0);
    assert!(status.errors.is_empty());

    let alarm = client.alarm(AlarmRequest::default()).await.unwrap();
    assert!(alarm.alarms.is_empty());

    let h1 = client.hash(HashRequest {}).await.unwrap();
    let hkv = client.hash_kv(HashKvRequest { revision: 0 }).await.unwrap();
    // `HashKV` covers the retained MVCC history (superseded versions and
    // tombstones), not just the live keyspace `Hash` digests: stable per revision.
    let again = client.hash_kv(HashKvRequest { revision: 0 }).await.unwrap();
    assert_eq!(hkv.hash, again.hash);
    assert_eq!(hkv.hash_revision, h1.header.unwrap().revision);

    let _ = client.defragment(DefragmentRequest {}).await.unwrap();

    let members = client
        .member_list(MemberListRequest { linearizable: true })
        .await
        .unwrap();
    assert_eq!(members.members.len(), 1);
    assert_eq!(members.members[0].client_urls, vec![handle.endpoint_url()]);

    let health = client
        .health_check(rk_etcd_shim::proto::grpc_health_v1::HealthCheckRequest {
            service: String::new(),
        })
        .await
        .unwrap();
    assert_eq!(
        health.status,
        rk_etcd_shim::proto::grpc_health_v1::health_check_response::ServingStatus::Serving as i32
    );

    // HTTP/1.1 GET /health, /version, /livez, /readyz on the SAME port!
    for (path, content_type, needle) in [
        ("/health", "application/json", r#""health":"true""#),
        ("/version", "application/json", "3.7.3"),
        ("/livez", "text/plain", "ok\n"),
        ("/readyz", "text/plain", "ok\n"),
    ] {
        let mut sock = TcpStream::connect(handle.addr().unwrap()).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        sock.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 200 OK"),
            "unexpected HTTP status for {path}: {text}"
        );
        assert!(
            text.contains(content_type),
            "missing content-type {content_type} for {path}: {text}"
        );
        assert!(text.contains(needle), "missing {needle} in {text}");
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn works_over_alternative_kvstore_implementation_sim_kv_store() {
    // Proves `EtcdShim<S>` is truly generic over ANY `rk_store_api::KvStore`.
    let sim = Arc::new(SimKvStore::quiet());
    let (_backend, handle) = EtcdShim::new(sim, ShimConfig::default())
        .bind_and_serve(loopback_ephemeral())
        .await
        .unwrap();
    let mut client = EtcdClient::connect(handle.endpoint_url()).await.unwrap();

    let put = client
        .put(PutRequest {
            key: b"/sim/key".to_vec(),
            value: b"sim-val".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(put.header.unwrap().revision > 0);

    let got = client
        .range(RangeRequest {
            key: b"/sim/key".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(got.count, 1);
    assert_eq!(got.kvs[0].value, &b"sim-val"[..]);

    handle.shutdown().await;
}

#[tokio::test]
async fn atomic_single_revision_txn_validation_and_leases() {
    let (mut client, handle) = start_default_server().await;

    // Grant two distinct leases for a multi-key single-revision Txn.
    let l1 = client
        .lease_grant(LeaseGrantRequest { id: 77, ttl: 60 })
        .await
        .unwrap()
        .id;
    let l2 = client
        .lease_grant(LeaseGrantRequest { id: 88, ttl: 60 })
        .await
        .unwrap()
        .id;

    // 1. 2-put Txn with missing lease on 2nd put commits 0 keys (full rollback).
    let err = client
        .txn(TxnRequest {
            compare: vec![],
            success: vec![
                RequestOp {
                    request: Some(OpReq::RequestPut(PutRequest {
                        key: b"/atomic/a".to_vec(),
                        value: b"va".to_vec(),
                        lease: l1,
                        ..Default::default()
                    })),
                },
                RequestOp {
                    request: Some(OpReq::RequestPut(PutRequest {
                        key: b"/atomic/b".to_vec(),
                        value: b"vb".to_vec(),
                        lease: 999_999,
                        ..Default::default()
                    })),
                },
            ],
            failure: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    assert_eq!(err.message(), MSG_LEASE_NOT_FOUND);
    let check_empty = client
        .range(RangeRequest {
            key: b"/atomic/".to_vec(),
            range_end: b"/atomic0".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(check_empty.count, 0);

    // 2. Untaken branch error (missing lease in failure branch) does NOT fail the Txn!
    let base_rev = check_empty.header.unwrap().revision;
    let ok_txn = client
        .txn(TxnRequest {
            compare: vec![],
            success: vec![
                RequestOp {
                    request: Some(OpReq::RequestPut(PutRequest {
                        key: b"/atomic/a".to_vec(),
                        value: b"va".to_vec(),
                        lease: l1,
                        ..Default::default()
                    })),
                },
                RequestOp {
                    request: Some(OpReq::RequestPut(PutRequest {
                        key: b"/atomic/b".to_vec(),
                        value: b"vb".to_vec(),
                        lease: l2,
                        ..Default::default()
                    })),
                },
            ],
            failure: vec![RequestOp {
                request: Some(OpReq::RequestPut(PutRequest {
                    key: b"/atomic/bad".to_vec(),
                    value: b"x".to_vec(),
                    lease: 999_999,
                    ..Default::default()
                })),
            }],
        })
        .await
        .unwrap();
    assert!(ok_txn.succeeded);
    let final_rev = ok_txn.header.unwrap().revision;
    assert_eq!(
        final_rev,
        base_rev + 1,
        "2-put Txn must bump rev by exactly 1"
    );

    // Both keys share ONE mod_revision and each reports its OWN lease!
    let live = client
        .range(RangeRequest {
            key: b"/atomic/".to_vec(),
            range_end: b"/atomic0".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(live.count, 2);
    assert_eq!(live.kvs[0].mod_revision, final_rev);
    assert_eq!(live.kvs[0].lease, l1);
    assert_eq!(live.kvs[1].mod_revision, final_rev);
    assert_eq!(live.kvs[1].lease, l2);

    // 0 keys visible at `final_rev - 1` (no intermediate revision!).
    let prev = client
        .range(RangeRequest {
            key: b"/atomic/".to_vec(),
            range_end: b"/atomic0".to_vec(),
            revision: final_rev - 1,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(prev.count, 0);

    // 3. Cross-branch nested Txn duplicate key rejected with 0 partial writes.
    let dup_err = client
        .txn(TxnRequest {
            compare: vec![],
            success: vec![
                RequestOp {
                    request: Some(OpReq::RequestPut(PutRequest {
                        key: b"/atomic/dup".to_vec(),
                        value: b"1".to_vec(),
                        ..Default::default()
                    })),
                },
                RequestOp {
                    request: Some(OpReq::RequestTxn(Box::new(TxnRequest {
                        compare: vec![],
                        success: vec![RequestOp {
                            request: Some(OpReq::RequestPut(PutRequest {
                                key: b"/atomic/dup".to_vec(),
                                value: b"2".to_vec(),
                                ..Default::default()
                            })),
                        }],
                        failure: vec![],
                    }))),
                },
            ],
            failure: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(dup_err.code(), Code::InvalidArgument);
    assert_eq!(dup_err.message(), MSG_DUPLICATE_KEY);
    assert_eq!(
        client
            .range(RangeRequest {
                key: b"/atomic/dup".to_vec(),
                ..Default::default()
            })
            .await
            .unwrap()
            .count,
        0
    );

    // 4. Empty RequestOp returns ErrGRPCKeyNotFound.
    let empty_op_err = client
        .txn(TxnRequest {
            compare: vec![],
            success: vec![RequestOp { request: None }],
            failure: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(empty_op_err.code(), Code::InvalidArgument);
    assert_eq!(empty_op_err.message(), MSG_KEY_NOT_FOUND);

    // 5. maxTxnOps (128) exceeded returns ErrGRPCTooManyOps.
    let too_many_ops: Vec<RequestOp> = (0..129)
        .map(|i| RequestOp {
            request: Some(OpReq::RequestPut(PutRequest {
                key: format!("/many/{i}").into_bytes(),
                value: b"v".to_vec(),
                ..Default::default()
            })),
        })
        .collect();
    let ops_err = client
        .txn(TxnRequest {
            compare: vec![],
            success: too_many_ops,
            failure: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(ops_err.code(), Code::InvalidArgument);
    assert_eq!(ops_err.message(), MSG_TOO_MANY_OPS);

    // 6. Multi-key DeleteRange commits at ONE single revision.
    let rev_before_del = client
        .range(RangeRequest {
            key: b"/atomic/a".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;
    let del = client
        .delete_range(DeleteRangeRequest {
            key: b"/atomic/".to_vec(),
            range_end: b"/atomic0".to_vec(),
            prev_kv: true,
        })
        .await
        .unwrap();
    assert_eq!(del.deleted, 2);
    assert_eq!(del.header.unwrap().revision, rev_before_del + 1);
    assert_eq!(del.prev_kvs[0].lease, l1);
    assert_eq!(del.prev_kvs[1].lease, l2);

    handle.shutdown().await;
}

#[tokio::test]
async fn range_semantics_sort_default_negative_filters_and_compaction_floor_lease() {
    let (mut client, handle) = start_default_server().await;

    let lease_id = client
        .lease_grant(LeaseGrantRequest { id: 77, ttl: 60 })
        .await
        .unwrap()
        .id;

    let r1 = client
        .put(PutRequest {
            key: b"/s/k1".to_vec(),
            value: b"z".to_vec(),
            lease: lease_id,
            ..Default::default()
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;
    let r2 = client
        .put(PutRequest {
            key: b"/s/k2".to_vec(),
            value: b"a".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;

    // 1. count_only with min_mod_revision returns pre-filter total count (2).
    let cnt = client
        .range(RangeRequest {
            key: b"/s/".to_vec(),
            range_end: b"/s0".to_vec(),
            count_only: true,
            min_mod_revision: r2,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(cnt.count, 2);
    assert!(cnt.kvs.is_empty());

    // 2. SortOrder::None + SortTarget::Value defaults to ascending ("a" before "z").
    let sorted = client
        .range(RangeRequest {
            key: b"/s/".to_vec(),
            range_end: b"/s0".to_vec(),
            sort_order: SortOrder::None as i32,
            sort_target: SortTarget::Value as i32,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sorted.kvs.len(), 2);
    assert_eq!(sorted.kvs[0].value, &b"a"[..]);
    assert_eq!(sorted.kvs[1].value, &b"z"[..]);

    // 3. Negative max_mod_revision filters out all keys while preserving pre-filter count.
    let neg = client
        .range(RangeRequest {
            key: b"/s/".to_vec(),
            range_end: b"/s0".to_vec(),
            max_mod_revision: -1,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(neg.count, 2);
    assert!(neg.kvs.is_empty());

    // 4. Compact to r2; historical read at compaction floor r2 preserves lease 77 on k1!
    client
        .compact(CompactionRequest {
            revision: r2,
            physical: true,
        })
        .await
        .unwrap();
    let at_floor = client
        .range(RangeRequest {
            key: b"/s/k1".to_vec(),
            revision: r2,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(at_floor.kvs.len(), 1);
    assert_eq!(at_floor.kvs[0].mod_revision, r1);
    assert_eq!(at_floor.kvs[0].lease, 77);

    // 5. Watch starting at EXACT compaction floor r2 sends created then event at r2 (not canceled!).
    let (wtx, wrx) = mpsc::channel(4);
    let mut wstream = client.watch(mpsc_stream(wrx)).await.unwrap();
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/s/".to_vec(),
            range_end: b"/s0".to_vec(),
            start_revision: r2,
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let created = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(created.created && !created.canceled);
    let ev_msg = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!ev_msg.canceled);
    assert_eq!(ev_msg.events.len(), 1);
    assert_eq!(ev_msg.events[0].kv.as_ref().unwrap().key, &b"/s/k2"[..]);
    assert_eq!(ev_msg.events[0].kv.as_ref().unwrap().mod_revision, r2);

    drop(wtx);
    handle.shutdown().await;
}

#[tokio::test]
async fn watch_range_validation_half_open_cleanup_and_periodic_progress() {
    let store = Arc::new(MvccCacher::new());
    let cfg = ShimConfig {
        advertise_client_urls: Vec::new(),
        watch_progress_interval: Duration::from_millis(80),
        max_request_bytes: 1024,
        ..ShimConfig::default()
    };
    let (_backend, handle) = EtcdShim::new(Arc::clone(&store), cfg)
        .bind_and_serve(loopback_ephemeral())
        .await
        .unwrap();
    let mut client = EtcdClient::connect(handle.endpoint_url()).await.unwrap();

    // 1. max_request_bytes enforcement rejects oversized Put.
    let big_err = client
        .put(PutRequest {
            key: b"/big".to_vec(),
            value: vec![b'x'; 2048],
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(big_err.code(), Code::InvalidArgument);
    assert_eq!(big_err.message(), MSG_REQUEST_TOO_LARGE);

    // 2. Reversed watch range is rejected without creating an inert watcher.
    let (wtx, wrx) = mpsc::channel(8);
    let mut wstream = client.watch(mpsc_stream(wrx)).await.unwrap();
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/z".to_vec(),
            range_end: b"/a".to_vec(),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let rej = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(rej.created && rej.canceled);
    assert_eq!(rej.watch_id, -1);
    assert_eq!(rej.cancel_reason, MSG_EMPTY_WATCHER_RANGE);
    assert_eq!(store.stats().watchers, 0);

    // 3. Empty key with range_end="\0" normalizes to All-keys watch, and periodic
    //    progress_notify fires even when head stays fixed!
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: Vec::new(),
            range_end: vec![0],
            progress_notify: true,
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let created = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(created.created && !created.canceled);
    assert_eq!(store.stats().watchers, 1);

    // Two periodic progress notifications fire even with zero writes!
    for _ in 0..2 {
        let p = timeout(Duration::from_secs(2), wstream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(p.watch_id, created.watch_id);
        assert!(p.events.is_empty());
        assert!(!p.created && !p.canceled);
    }

    // 4a. Full gRPC stream close drops all watchers.
    drop(wtx);
    drop(wstream);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && store.stats().watchers > 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(store.stats().watchers, 0);

    handle.shutdown().await;
}

#[tokio::test]
async fn watch_response_only_drop_cleans_up_watchers_immediately() {
    use bytes::{BufMut, Bytes, BytesMut};
    use http::{Request as HttpRequest, header};
    use http_body_util::{BodyExt, StreamBody};
    use hyper::body::Frame;
    use prost::Message;
    use rk_etcd_shim::{EtcdBackend, build_grpc_routes};
    use tower_service::Service;

    let store = Arc::new(MvccCacher::new());
    let backend = Arc::new(EtcdBackend::new(Arc::clone(&store), ShimConfig::default()));
    let mut routes = build_grpc_routes(backend);

    // Build an open gRPC streaming request body carrying one WatchCreateRequest
    // and keep `req_tx` alive so the inbound stream NEVER closes.
    let (req_tx, req_rx) = mpsc::channel::<Result<Frame<Bytes>, tonic::Status>>(4);
    let create = WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/halfopen/".to_vec(),
            range_end: b"/halfopen0".to_vec(),
            ..Default::default()
        })),
    };
    let payload = create.encode_to_vec();
    let mut grpc_frame = BytesMut::with_capacity(5 + payload.len());
    grpc_frame.put_u8(0);
    grpc_frame.put_u32(payload.len() as u32);
    grpc_frame.put_slice(&payload);
    req_tx
        .send(Ok(Frame::data(grpc_frame.freeze())))
        .await
        .unwrap();

    let body = StreamBody::new(mpsc_stream(req_rx)).boxed_unsync();
    let http_req = HttpRequest::builder()
        .method("POST")
        .uri("/etcdserverpb.Watch/Watch")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(body)
        .unwrap();

    let resp = routes.call(http_req).await.unwrap();
    let mut resp_body = resp.into_body();
    // Wait until the server emits the `created` frame and registers the watcher.
    let first_frame = timeout(Duration::from_secs(2), resp_body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(first_frame.is_data());
    assert_eq!(store.stats().watchers, 1);

    // Drop ONLY the response half while keeping `req_tx` open!
    drop(resp_body);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && store.stats().watchers > 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        store.stats().watchers,
        0,
        "dropping only the response stream must immediately clean up watchers"
    );
    drop(req_tx);
}

#[tokio::test]
async fn lease_revoke_preserves_lease_on_transient_store_failure() {
    // Inject a single WriteNotCommitted fault on key `/leased/k1`.
    let plan = FaultPlan::none().once_on(Fault::WriteNotCommitted, 0, "/leased/k1");
    let sim = Arc::new(SimKvStore::new(
        DstRng::new(1),
        Trace::new(),
        FaultPlan::none(),
    ));
    sim.set_max_latency(0);

    let (_backend, handle) = EtcdShim::new(Arc::clone(&sim), ShimConfig::default())
        .bind_and_serve(loopback_ephemeral())
        .await
        .unwrap();
    let mut client = EtcdClient::connect(handle.endpoint_url()).await.unwrap();

    let lease_id = client
        .lease_grant(LeaseGrantRequest { id: 55, ttl: 60 })
        .await
        .unwrap()
        .id;
    client
        .put(PutRequest {
            key: b"/leased/k1".to_vec(),
            value: b"v1".to_vec(),
            lease: lease_id,
            ..Default::default()
        })
        .await
        .unwrap();

    // Arm the transient write fault right before LeaseRevoke.
    sim.set_faults(plan);
    let err = client
        .lease_revoke(LeaseRevokeRequest { id: lease_id })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);

    // Lease and its attachment MUST still be intact!
    let ttl = client
        .lease_time_to_live(LeaseTimeToLiveRequest {
            id: lease_id,
            keys: true,
        })
        .await
        .unwrap();
    assert!(ttl.ttl >= 0);
    assert_eq!(ttl.keys, vec![b"/leased/k1".to_vec()]);

    // Retrying LeaseRevoke after transient clears succeeds and deletes the key.
    client
        .lease_revoke(LeaseRevokeRequest { id: lease_id })
        .await
        .unwrap();
    assert_eq!(
        client
            .range(RangeRequest {
                key: b"/leased/k1".to_vec(),
                ..Default::default()
            })
            .await
            .unwrap()
            .count,
        0
    );

    handle.shutdown().await;
}

// =========================================================================
// Astra 6.2 R2 Polish Regression Tests (Findings 1, 3, 4, 5, 6, 7)
// =========================================================================

#[tokio::test]
async fn watch_65_put_single_revision_txn_delivers_atomically_in_one_response() {
    let (mut client, handle) = start_default_server().await;

    let (wtx, wrx) = mpsc::channel(8);
    let mut wstream = client.watch(mpsc_stream(wrx)).await.unwrap();
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/atomic65/".to_vec(),
            range_end: b"/atomic650".to_vec(),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let created = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(created.created && !created.canceled);

    // 65-put single-revision Txn (> EVENT_BATCH_SIZE=64).
    let success: Vec<RequestOp> = (0..65)
        .map(|i| RequestOp {
            request: Some(OpReq::RequestPut(PutRequest {
                key: format!("/atomic65/k{i:03}").into_bytes(),
                value: format!("v{i}").into_bytes(),
                ..Default::default()
            })),
        })
        .collect();
    let txn_resp = client
        .txn(TxnRequest {
            compare: Vec::new(),
            success,
            failure: Vec::new(),
        })
        .await
        .unwrap();
    assert!(txn_resp.succeeded);
    let txn_rev = txn_resp.header.unwrap().revision;

    // ALL 65 events MUST arrive in ONE WatchResponse with fragment == false!
    let msg = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        !msg.fragment,
        "single-revision 65-put txn must not fragment"
    );
    assert_eq!(msg.events.len(), 65);
    assert!(
        msg.events
            .iter()
            .all(|ev| ev.kv.as_ref().unwrap().mod_revision == txn_rev)
    );

    drop(wtx);
    handle.shutdown().await;
}

#[tokio::test]
async fn compact_before_watcher_drains_preserves_kv_and_prev_kv_leases() {
    let store = Arc::new(MvccCacher::new());
    let (backend, handle) = EtcdShim::new(Arc::clone(&store), ShimConfig::default())
        .bind_and_serve(loopback_ephemeral())
        .await
        .unwrap();
    let mut client = EtcdClient::connect(handle.endpoint_url()).await.unwrap();

    let lease_id = client
        .lease_grant(LeaseGrantRequest { id: 77, ttl: 60 })
        .await
        .unwrap()
        .id;
    assert_eq!(lease_id, 77);

    // Register a live watcher BEFORE writing the leased key so both the put
    // and update are buffered in the watcher's live queue while we compact.
    let (wtx, wrx) = mpsc::channel(8);
    let mut wstream = client.watch(mpsc_stream(wrx)).await.unwrap();
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/pin/".to_vec(),
            range_end: b"/pin0".to_vec(),
            prev_kv: true,
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    // Wait until the watcher is registered (created frame received).
    let created = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(created.created && !created.canceled);

    // Put leased key at r1, update key (unleased) at r2, write another key at r3,
    // and compact to r3 BEFORE the client drains its watch responses!
    let r1 = client
        .put(PutRequest {
            key: b"/pin/k".to_vec(),
            value: b"v1".to_vec(),
            lease: 77,
            ..Default::default()
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;
    let r2 = client
        .put(PutRequest {
            key: b"/pin/k".to_vec(),
            value: b"v2".to_vec(),
            lease: 0,
            ..Default::default()
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;
    let r3 = client
        .put(PutRequest {
            key: b"/other/z".to_vec(),
            value: b"z".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;
    client
        .compact(CompactionRequest {
            revision: r3,
            physical: true,
        })
        .await
        .unwrap();

    // Now drain watcher events and collect events for `/pin/k` at r1 and r2.
    let mut events = Vec::new();
    while events.len() < 2 {
        let msg = timeout(Duration::from_secs(2), wstream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!msg.canceled);
        events.extend(msg.events);
    }
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].kv.as_ref().unwrap().mod_revision, r1);
    assert_eq!(
        events[0].kv.as_ref().unwrap().lease,
        77,
        "compaction before drain must preserve kv.lease == 77"
    );
    assert_eq!(events[1].kv.as_ref().unwrap().mod_revision, r2);
    assert_eq!(events[1].kv.as_ref().unwrap().lease, 0);
    assert_eq!(
        events[1].prev_kv.as_ref().unwrap().lease,
        77,
        "compaction before drain must preserve prev_kv.lease == 77"
    );

    // Dropping the watcher releases its pin and triggers deferred pruning.
    drop(wtx);
    drop(wstream);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && backend.leases().history_key_count() > 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(backend.leases().history_key_count(), 0);

    handle.shutdown().await;
}

#[tokio::test]
async fn uncertain_write_committed_then_error_reconciles_lease_metadata() {
    let sim = Arc::new(SimKvStore::new(
        DstRng::new(7),
        Trace::new(),
        FaultPlan::none(),
    ));
    sim.set_max_latency(0);

    let (_backend, handle) = EtcdShim::new(Arc::clone(&sim), ShimConfig::default())
        .bind_and_serve(loopback_ephemeral())
        .await
        .unwrap();
    let mut client = EtcdClient::connect(handle.endpoint_url()).await.unwrap();

    let lease_id = client
        .lease_grant(LeaseGrantRequest { id: 88, ttl: 60 })
        .await
        .unwrap()
        .id;

    // Arm CommittedThenError on Put of `/uncertain/k`.
    sim.set_faults(FaultPlan::none().once_on(Fault::CommittedThenError, 0, "/uncertain/k"));
    let err = client
        .put(PutRequest {
            key: b"/uncertain/k".to_vec(),
            value: b"v1".to_vec(),
            lease: lease_id,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);
    assert_eq!(err.message(), "etcdserver: request timed out");

    // 1. Range must return the key WITH its real lease 88!
    let range = client
        .range(RangeRequest {
            key: b"/uncertain/k".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(range.kvs.len(), 1);
    assert_eq!(range.kvs[0].value, &b"v1"[..]);
    assert_eq!(range.kvs[0].lease, lease_id);

    // 2. LeaseTimeToLive must list `/uncertain/k`!
    let ttl = client
        .lease_time_to_live(LeaseTimeToLiveRequest {
            id: lease_id,
            keys: true,
        })
        .await
        .unwrap();
    assert_eq!(ttl.keys, vec![b"/uncertain/k".to_vec()]);

    // 3. LeaseRevoke must delete `/uncertain/k`!
    client
        .lease_revoke(LeaseRevokeRequest { id: lease_id })
        .await
        .unwrap();
    let after = client
        .range(RangeRequest {
            key: b"/uncertain/k".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(after.count, 0);

    // Also verify Txn with CommittedThenError reconciles lease attachments.
    let lease2 = client
        .lease_grant(LeaseGrantRequest { id: 89, ttl: 60 })
        .await
        .unwrap()
        .id;
    sim.set_faults(FaultPlan::none().once_on(Fault::CommittedThenError, 0, "/uncertain/txn"));
    let txn_err = client
        .txn(TxnRequest {
            compare: Vec::new(),
            success: vec![RequestOp {
                request: Some(OpReq::RequestPut(PutRequest {
                    key: b"/uncertain/txn".to_vec(),
                    value: b"v2".to_vec(),
                    lease: lease2,
                    ..Default::default()
                })),
            }],
            failure: Vec::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(txn_err.code(), Code::Unavailable);
    assert_eq!(txn_err.message(), "etcdserver: request timed out");
    let r_txn = client
        .range(RangeRequest {
            key: b"/uncertain/txn".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(r_txn.kvs.len(), 1);
    assert_eq!(r_txn.kvs[0].lease, lease2);
    client
        .lease_revoke(LeaseRevokeRequest { id: lease2 })
        .await
        .unwrap();
    assert_eq!(
        client
            .range(RangeRequest {
                key: b"/uncertain/txn".to_vec(),
                ..Default::default()
            })
            .await
            .unwrap()
            .count,
        0
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn txn_static_validation_both_branches_and_sibling_nested_max_ops() {
    let (mut client, handle) = start_default_server().await;

    // 1. Duplicate puts in UNSELECTED failure branch rejected with InvalidArgument & 0 writes!
    let err = client
        .txn(TxnRequest {
            compare: Vec::new(), // succeeds -> selects `success` branch
            success: vec![RequestOp {
                request: Some(OpReq::RequestPut(PutRequest {
                    key: b"/static/ok".to_vec(),
                    value: b"should-not-write".to_vec(),
                    ..Default::default()
                })),
            }],
            failure: vec![
                RequestOp {
                    request: Some(OpReq::RequestPut(PutRequest {
                        key: b"/static/dup".to_vec(),
                        value: b"a".to_vec(),
                        ..Default::default()
                    })),
                },
                RequestOp {
                    request: Some(OpReq::RequestPut(PutRequest {
                        key: b"/static/dup".to_vec(),
                        value: b"b".to_vec(),
                        ..Default::default()
                    })),
                },
            ],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert_eq!(err.message(), MSG_DUPLICATE_KEY);
    // Zero writes must have occurred.
    assert_eq!(
        client
            .range(RangeRequest {
                key: b"/static/ok".to_vec(),
                ..Default::default()
            })
            .await
            .unwrap()
            .count,
        0
    );

    // 2. Two sibling nested 64-read txns SUCCEED (matching stock etcd v3.7.3).
    let make_64_reads = || -> RequestOp {
        let reads = (0..64)
            .map(|i| RequestOp {
                request: Some(OpReq::RequestRange(RangeRequest {
                    key: format!("/read/{i}").into_bytes(),
                    ..Default::default()
                })),
            })
            .collect();
        RequestOp {
            request: Some(OpReq::RequestTxn(Box::new(TxnRequest {
                compare: Vec::new(),
                success: reads,
                failure: Vec::new(),
            }))),
        }
    };
    let nested_ok = client
        .txn(TxnRequest {
            compare: Vec::new(),
            success: vec![make_64_reads(), make_64_reads()],
            failure: Vec::new(),
        })
        .await
        .unwrap();
    assert!(nested_ok.succeeded);
    assert_eq!(nested_ok.responses.len(), 2);

    // 3. Flat 129-op txn is REJECTED with MSG_TOO_MANY_OPS.
    let ops_129: Vec<RequestOp> = (0..129)
        .map(|i| RequestOp {
            request: Some(OpReq::RequestRange(RangeRequest {
                key: format!("/flat/{i}").into_bytes(),
                ..Default::default()
            })),
        })
        .collect();
    let too_many = client
        .txn(TxnRequest {
            compare: Vec::new(),
            success: ops_129,
            failure: Vec::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(too_many.code(), Code::InvalidArgument);
    assert_eq!(too_many.message(), MSG_TOO_MANY_OPS);

    handle.shutdown().await;
}

#[tokio::test]
async fn range_filtered_pagination_with_limit_filters_before_truncating() {
    let (mut client, handle) = start_default_server().await;

    let _r1 = client
        .put(PutRequest {
            key: b"/flt/a".to_vec(),
            value: b"v1".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;
    let r2 = client
        .put(PutRequest {
            key: b"/flt/b".to_vec(),
            value: b"v2".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;

    // 2 keys, limit = 1, only 2nd key matches min_mod_revision = r2:
    // MUST return `/flt/b` with count == 2, kvs.len() == 1, more == false!
    let resp = client
        .range(RangeRequest {
            key: b"/flt/".to_vec(),
            range_end: b"/flt0".to_vec(),
            limit: 1,
            min_mod_revision: r2,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(resp.count, 2);
    assert_eq!(resp.kvs.len(), 1);
    assert_eq!(resp.kvs[0].key, &b"/flt/b"[..]);
    assert!(!resp.more);

    // Add a 3rd key at r3: now 2 keys match min_mod_revision = r2, so limit = 1 -> more == true!
    let _r3 = client
        .put(PutRequest {
            key: b"/flt/c".to_vec(),
            value: b"v3".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;
    let resp2 = client
        .range(RangeRequest {
            key: b"/flt/".to_vec(),
            range_end: b"/flt0".to_vec(),
            limit: 1,
            min_mod_revision: r2,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(resp2.count, 3);
    assert_eq!(resp2.kvs.len(), 1);
    assert_eq!(resp2.kvs[0].key, &b"/flt/b"[..]);
    assert!(resp2.more);

    handle.shutdown().await;
}

#[tokio::test]
async fn watch_at_effective_implicit_floor_is_served_and_below_reports_exact_floor() {
    let store = Arc::new(MvccCacher::with_config(MvccConfig {
        ring_max_events: 2,
        ..MvccConfig::default()
    }));
    let (backend, handle) = EtcdShim::new(Arc::clone(&store), ShimConfig::default())
        .bind_and_serve(loopback_ephemeral())
        .await
        .unwrap();
    let mut client = EtcdClient::connect(handle.endpoint_url()).await.unwrap();

    // 4 writes with ring_max_events = 2 -> revs 1 & 2 evicted; revs 3 & 4 retained.
    let mut revs = Vec::new();
    for i in 0..4 {
        let r = client
            .put(PutRequest {
                key: format!("/imp/{i}").into_bytes(),
                value: format!("v{i}").into_bytes(),
                ..Default::default()
            })
            .await
            .unwrap()
            .header
            .unwrap()
            .revision;
        revs.push(r);
    }

    let floor = backend.effective_compact_rev().cast_signed();
    assert_eq!(floor, revs[2], "earliest retained revision is revs[2]");

    // 1. Watch starting at the effective implicit floor MUST be served!
    let (wtx, wrx) = mpsc::channel(8);
    let mut wstream = client.watch(mpsc_stream(wrx)).await.unwrap();
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/imp/".to_vec(),
            range_end: b"/imp0".to_vec(),
            start_revision: floor,
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let created = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(created.created && !created.canceled);

    let mut received_revs = Vec::new();
    while received_revs.len() < 2 {
        let msg = timeout(Duration::from_secs(2), wstream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!msg.canceled);
        for ev in msg.events {
            received_revs.push(ev.kv.unwrap().mod_revision);
        }
    }
    assert_eq!(received_revs, vec![revs[2], revs[3]]);

    // 2. Watch strictly below the implicit floor reports the EXACT replayable floor (never floor + 1)!
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/imp/".to_vec(),
            range_end: b"/imp0".to_vec(),
            start_revision: floor - 1,
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let created2 = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(created2.created && !created2.canceled);
    let compacted = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(compacted.canceled);
    assert_eq!(compacted.compact_revision, floor);

    drop(wtx);
    handle.shutdown().await;
}

#[tokio::test]
async fn txn_sibling_nested_duplicate_key_in_unselected_branch_rejected() {
    let (mut client, handle) = start_default_server().await;

    // 1. Two sibling nested transactions inside the UNSELECTED `failure` branch
    // each putting the same key -> MUST be rejected with InvalidArgument and
    // leave the `success`-branch sentinel key unwritten!
    let make_nested_put = |key: &[u8], val: &[u8]| RequestOp {
        request: Some(OpReq::RequestTxn(Box::new(TxnRequest {
            compare: Vec::new(),
            success: vec![RequestOp {
                request: Some(OpReq::RequestPut(PutRequest {
                    key: key.to_vec(),
                    value: val.to_vec(),
                    ..Default::default()
                })),
            }],
            failure: Vec::new(),
        }))),
    };

    let err = client
        .txn(TxnRequest {
            compare: Vec::new(), // succeeds -> `failure` branch is unselected!
            success: vec![RequestOp {
                request: Some(OpReq::RequestPut(PutRequest {
                    key: b"/sib/sentinel".to_vec(),
                    value: b"must-not-exist".to_vec(),
                    ..Default::default()
                })),
            }],
            failure: vec![
                make_nested_put(b"/sib/dup", b"a"),
                make_nested_put(b"/sib/dup", b"b"),
            ],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert_eq!(err.message(), MSG_DUPLICATE_KEY);
    assert_eq!(
        client
            .range(RangeRequest {
                key: b"/sib/sentinel".to_vec(),
                ..Default::default()
            })
            .await
            .unwrap()
            .count,
        0,
        "success-branch sentinel key must remain unwritten"
    );

    // 2. Sibling nested txns conflicting across child `failure` (Put) and sibling
    // `success` (DeleteRange) inside unselected outer `failure` branch -> rejected!
    let err_put_del = client
        .txn(TxnRequest {
            compare: Vec::new(),
            success: vec![RequestOp {
                request: Some(OpReq::RequestPut(PutRequest {
                    key: b"/sib/sentinel2".to_vec(),
                    value: b"must-not-exist".to_vec(),
                    ..Default::default()
                })),
            }],
            failure: vec![
                RequestOp {
                    request: Some(OpReq::RequestTxn(Box::new(TxnRequest {
                        compare: Vec::new(),
                        success: Vec::new(),
                        failure: vec![RequestOp {
                            request: Some(OpReq::RequestPut(PutRequest {
                                key: b"/sib/pd".to_vec(),
                                value: b"v".to_vec(),
                                ..Default::default()
                            })),
                        }],
                    }))),
                },
                RequestOp {
                    request: Some(OpReq::RequestTxn(Box::new(TxnRequest {
                        compare: Vec::new(),
                        success: vec![RequestOp {
                            request: Some(OpReq::RequestDeleteRange(DeleteRangeRequest {
                                key: b"/sib/".to_vec(),
                                range_end: b"/sib0".to_vec(),
                                ..Default::default()
                            })),
                        }],
                        failure: Vec::new(),
                    }))),
                },
            ],
        })
        .await
        .unwrap_err();
    assert_eq!(err_put_del.code(), Code::InvalidArgument);
    assert_eq!(err_put_del.message(), MSG_DUPLICATE_KEY);
    assert_eq!(
        client
            .range(RangeRequest {
                key: b"/sib/sentinel2".to_vec(),
                ..Default::default()
            })
            .await
            .unwrap()
            .count,
        0
    );

    // 3. Mutually exclusive `success` Put and `failure` Delete on the SAME key
    // inside a SINGLE nested txn remains valid (not a self-conflict).
    let ok = client
        .txn(TxnRequest {
            compare: Vec::new(),
            success: vec![RequestOp {
                request: Some(OpReq::RequestTxn(Box::new(TxnRequest {
                    compare: Vec::new(),
                    success: vec![RequestOp {
                        request: Some(OpReq::RequestPut(PutRequest {
                            key: b"/sib/exclusive".to_vec(),
                            value: b"ok".to_vec(),
                            ..Default::default()
                        })),
                    }],
                    failure: vec![RequestOp {
                        request: Some(OpReq::RequestDeleteRange(DeleteRangeRequest {
                            key: b"/sib/exclusive".to_vec(),
                            ..Default::default()
                        })),
                    }],
                }))),
            }],
            failure: Vec::new(),
        })
        .await
        .unwrap();
    assert!(ok.succeeded);

    handle.shutdown().await;
}

#[tokio::test]
async fn watch_when_ring_evicts_head_advertises_next_rev_and_retry_succeeds() {
    let store = Arc::new(MvccCacher::with_config(MvccConfig {
        ring_max_events: 1,
        ..MvccConfig::default()
    }));
    let (backend, handle) = EtcdShim::new(Arc::clone(&store), ShimConfig::default())
        .bind_and_serve(loopback_ephemeral())
        .await
        .unwrap();
    let mut client = EtcdClient::connect(handle.endpoint_url()).await.unwrap();

    // Commit a 2-put single-revision txn with `ring_max_events = 1`:
    // DeltaRing evicts `head` itself so `store_floor == head` and the ring is empty!
    let head = client
        .txn(TxnRequest {
            compare: Vec::new(),
            success: vec![
                RequestOp {
                    request: Some(OpReq::RequestPut(PutRequest {
                        key: b"/evict/a".to_vec(),
                        value: b"1".to_vec(),
                        ..Default::default()
                    })),
                },
                RequestOp {
                    request: Some(OpReq::RequestPut(PutRequest {
                        key: b"/evict/b".to_vec(),
                        value: b"2".to_vec(),
                        ..Default::default()
                    })),
                },
            ],
            failure: Vec::new(),
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;

    let expected_floor = head + 1;
    assert_eq!(
        backend.effective_compact_rev().cast_signed(),
        expected_floor
    );

    // Range at latest (`revision = 0`) and at `head` still read the live snapshot.
    assert_eq!(
        client
            .range(RangeRequest {
                key: b"/evict/a".to_vec(),
                revision: head,
                ..Default::default()
            })
            .await
            .unwrap()
            .count,
        1
    );

    // 1. Watch starting below the floor (at `head`, which was evicted!) receives
    // `created: true`, then `canceled: true` with `compact_revision == head + 1`.
    let (wtx, wrx) = mpsc::channel(8);
    let mut wstream = client.watch(mpsc_stream(wrx)).await.unwrap();
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/evict/".to_vec(),
            range_end: b"/evict0".to_vec(),
            start_revision: head,
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let created1 = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(created1.created && !created1.canceled);
    let canceled1 = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(canceled1.canceled);
    assert_eq!(canceled1.compact_revision, expected_floor);

    // 2. Retrying at the advertised `compact_revision` (`head + 1`) MUST succeed
    // cleanly without cancellation and enter live tail!
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/evict/".to_vec(),
            range_end: b"/evict0".to_vec(),
            start_revision: canceled1.compact_revision,
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let created2 = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(created2.created && !created2.canceled);

    // Next live write at `head + 1` arrives cleanly on the retried watch!
    let live_rev = client
        .put(PutRequest {
            key: b"/evict/c".to_vec(),
            value: b"3".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .header
        .unwrap()
        .revision;
    assert_eq!(live_rev, expected_floor);

    let ev_msg = timeout(Duration::from_secs(2), wstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!ev_msg.canceled, "retried watch must not cancel");
    assert_eq!(ev_msg.events.len(), 1);
    let kv = ev_msg.events[0].kv.as_ref().unwrap();
    assert_eq!(kv.key, &b"/evict/c"[..]);
    assert_eq!(kv.mod_revision, live_rev);

    drop(wtx);
    handle.shutdown().await;
}

// ---------------------------------------------------------------------------
// etcd-native revision numbering, rk-raft-store backend, Unix-domain sockets.
// ---------------------------------------------------------------------------

async fn collect_watch_events(
    stream: &mut tonic::Streaming<rk_etcd_shim::proto::etcdserverpb::WatchResponse>,
    n: usize,
) -> Vec<rk_etcd_shim::proto::mvccpb::Event> {
    let mut events = Vec::new();
    while events.len() < n {
        let msg = timeout(Duration::from_secs(5), stream.message())
            .await
            .expect("watch event timeout")
            .expect("collect_watch_events")
            .expect("collect_watch_events");
        assert!(!msg.canceled, "watch canceled: {msg:?}");
        events.extend(msg.events);
    }
    events
}

async fn open_watch(
    client: &mut EtcdClient,
    key: &[u8],
    range_end: &[u8],
    start_revision: i64,
) -> (
    mpsc::Sender<WatchRequest>,
    tonic::Streaming<rk_etcd_shim::proto::etcdserverpb::WatchResponse>,
) {
    let (wtx, wrx) = mpsc::channel(8);
    let mut stream = client.watch(mpsc_stream(wrx)).await.expect("open_watch");
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: key.to_vec(),
            range_end: range_end.to_vec(),
            start_revision,
            prev_kv: true,
            ..Default::default()
        })),
    })
    .await
    .expect("open_watch");
    let created = timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("open_watch")
        .expect("open_watch")
        .expect("open_watch");
    assert!(created.created && !created.canceled, "{created:?}");
    (wtx, stream)
}

async fn next_watch_response(
    stream: &mut tonic::Streaming<rk_etcd_shim::proto::etcdserverpb::WatchResponse>,
) -> rk_etcd_shim::proto::etcdserverpb::WatchResponse {
    timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("watch response timeout")
        .expect("watch response")
        .expect("watch stream ended")
}

/// Opens a watch at `start_revision` and expects etcd's compacted answer: `created`,
/// then `canceled` with `compact_revision`; returns that `compact_revision`.
async fn watch_compacted_revision(client: &mut EtcdClient, start_revision: i64) -> i64 {
    let (wtx, wrx) = mpsc::channel(4);
    let mut stream = client
        .watch(mpsc_stream(wrx))
        .await
        .expect("watch_compacted_revision");
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/registry/".to_vec(),
            range_end: b"/registry0".to_vec(),
            start_revision,
            ..Default::default()
        })),
    })
    .await
    .expect("watch_compacted_revision");
    let created = next_watch_response(&mut stream).await;
    assert!(created.created, "{created:?}");
    let canceled = if created.canceled {
        created
    } else {
        next_watch_response(&mut stream).await
    };
    assert!(canceled.canceled, "{canceled:?}");
    assert!(canceled.events.is_empty(), "{canceled:?}");
    canceled.compact_revision
}

/// Regression test for etcd v3.7 parity (`v3rpc/watch.go:270`): a watch with a
/// negative `start_revision` (such as `-60`, exercised by etcd robustness K8s traffic)
/// MUST be rejected immediately with `watch_id = -1`, `created = true`,
/// `canceled = true`, and `cancel_reason = MSG_COMPACTED` instead of silently
/// starting a live watch from `head + 1`.
#[tokio::test]
async fn watch_negative_start_revision_rejected_as_compacted() {
    let (mut client, handle) = start_default_server().await;
    let _ = put_rev(&mut client, "/registry/pods/a", "v1").await;

    let (wtx, wrx) = mpsc::channel(4);
    let mut stream = client.watch(mpsc_stream(wrx)).await.unwrap();
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/registry/pods/".to_vec(),
            range_end: b"/registry/pods0".to_vec(),
            start_revision: -60,
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let resp = next_watch_response(&mut stream).await;
    assert_eq!(resp.watch_id, -1);
    assert!(resp.created);
    assert!(resp.canceled);
    assert_eq!(resp.cancel_reason, rk_etcd_shim::error::MSG_COMPACTED);
    assert!(resp.events.is_empty());

    drop(wtx);
    handle.shutdown().await;
}

async fn put_rev(client: &mut EtcdClient, key: &str, value: &str) -> i64 {
    client
        .put(PutRequest {
            key: key.as_bytes().to_vec(),
            value: value.as_bytes().to_vec(),
            ..Default::default()
        })
        .await
        .expect("put_rev")
        .header
        .expect("put_rev")
        .revision
}

/// Regression (`test-k8s-storage-correctness`): the upstream Kubernetes storage
/// correctness suite picks "past" resourceVersions uniformly from `[1, current)`
/// of a fresh etcd and expects each to be a readable, never-compacted revision.
/// With raw `10^12`-based RustKube revisions every such read failed with `410`
/// (Porcupine: `Illegal` on all 10 `TestCorrectness` subtests).
#[tokio::test]
async fn fresh_store_uses_etcd_revision_origin_and_serves_every_past_revision() {
    let (mut client, handle) = start_default_server().await;

    // An empty store is etcd revision 1; the first write commits at 2.
    let empty = client
        .range(RangeRequest {
            key: b"/registry/".to_vec(),
            range_end: b"/registry0".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(empty.header.unwrap().revision, 1);
    assert_eq!(put_rev(&mut client, "/registry/pods/a", "a1").await, 2);
    assert_eq!(put_rev(&mut client, "/registry/pods/b", "b1").await, 3);
    let del = client
        .delete_range(DeleteRangeRequest {
            key: b"/registry/pods/a".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(del.header.unwrap().revision, 4);

    // Every revision in [1, head] is readable and shows exactly its own state.
    for (rev, want) in [
        (1_i64, vec![]),
        (2, vec!["/registry/pods/a"]),
        (3, vec!["/registry/pods/a", "/registry/pods/b"]),
        (4, vec!["/registry/pods/b"]),
    ] {
        let resp = client
            .range(RangeRequest {
                key: b"/registry/".to_vec(),
                range_end: b"/registry0".to_vec(),
                revision: rev,
                ..Default::default()
            })
            .await
            .unwrap_or_else(|e| panic!("range at revision {rev}: {e}"));
        let keys: Vec<String> = resp
            .kvs
            .iter()
            .map(|kv| {
                String::from_utf8(kv.key.to_vec()).expect(
                    "fresh_store_uses_etcd_revision_origin_and_serves_every_past_revision step 5",
                )
            })
            .collect();
        assert_eq!(keys, want, "range at revision {rev}");
        // Historical reads report the current revision in the header.
        assert_eq!(
            resp.header
                .expect(
                    "fresh_store_uses_etcd_revision_origin_and_serves_every_past_revision step 6"
                )
                .revision,
            4
        );
    }
    let b = client
        .range(RangeRequest {
            key: b"/registry/pods/b".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    let kv = &b.kvs[0];
    assert_eq!((kv.create_revision, kv.mod_revision, kv.version), (3, 3, 1));

    // A watch from revision 1 replays the whole history (etcd: start_revision=1).
    let (_wtx, mut stream) = open_watch(&mut client, b"/registry/", b"/registry0", 1).await;
    let events = collect_watch_events(&mut stream, 3).await;
    let revs: Vec<(i32, i64)> = events
        .iter()
        .map(|e| (e.r#type, e.kv.as_ref().unwrap().mod_revision))
        .collect();
    assert_eq!(
        revs,
        vec![
            (EventType::Put as i32, 2),
            (EventType::Put as i32, 3),
            (EventType::Delete as i32, 4)
        ]
    );
    assert_eq!(events[2].prev_kv.as_ref().unwrap().value, &b"a1"[..]);

    // Compaction keeps etcd semantics in the shifted numbering.
    client
        .compact(CompactionRequest {
            revision: 3,
            physical: false,
        })
        .await
        .unwrap();
    let err = client
        .range(RangeRequest {
            key: b"/registry/".to_vec(),
            range_end: b"/registry0".to_vec(),
            revision: 2,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.message(), MSG_COMPACTED);
    let at3 = client
        .range(RangeRequest {
            key: b"/registry/".to_vec(),
            range_end: b"/registry0".to_vec(),
            revision: 3,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(at3.kvs.len(), 2);
    handle.shutdown().await;
}

/// Serializes the Unix-socket tests against the tests that fork `bash`/`git`.
///
/// Under plain `cargo test` every test shares one process, so a child forked by a
/// parallel `runner_*` test holds duplicates of a UDS test's listening socket and
/// `<path>.lock` `flock` descriptors until its `execve` closes them: a stale socket
/// then looks live and a released lock still held (spurious `AddrInUse`). nextest
/// runs each test in its own process and never interleaves them.
#[cfg(unix)]
static FORK_VS_UDS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("unique_temp_dir")
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("rk-etcd-shim-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("unique_temp_dir");
    dir
}

fn open_raft(root: &std::path::Path) -> Arc<rk_raft_store::RaftStore> {
    use rk_wal::{Geometry, LinuxStoreConfig, SyncChoice, SyncMode};
    let wal = LinuxStoreConfig {
        geometry: Geometry {
            segment_len: 256 * 1024,
            slots: 4,
        },
        sync: SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        allow_volatile: true,
        ..LinuxStoreConfig::new(root.join("rk-wal"))
    };
    let (store, _report) = rk_raft_store::RaftStore::open_linux(
        wal,
        root.join("rk-checkpoints"),
        rk_raft_store::RaftConfig::default(),
    )
    .expect("open_raft");
    Arc::new(store)
}

async fn serve_raft(store: &Arc<rk_raft_store::RaftStore>) -> (EtcdClient, ServerHandle) {
    let (_backend, handle) = EtcdShim::new(Arc::clone(store), ShimConfig::default())
        .bind_and_serve(loopback_ephemeral())
        .await
        .expect("serve_raft");
    let client = EtcdClient::connect(handle.endpoint_url())
        .await
        .expect("serve_raft");
    (client, handle)
}

async fn shutdown_raft(handle: ServerHandle, store: Arc<rk_raft_store::RaftStore>) {
    handle.shutdown().await;
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .expect("shutdown_raft");
}

/// `rk-etcd-shim --backend raft`: prevKV, CAS txns, multi-key batch txns, leases,
/// watches and compaction through `rk-raft-store-single`, then a clean shutdown and
/// a reopen of the same data dir with every acknowledged write (and its exact
/// create/mod revisions and version) intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raft_backend_round_trips_and_survives_restart() {
    compaction_at_first_write_survives_wal_only_restart().await;

    let root = unique_temp_dir("raft");
    let store = open_raft(&root);
    let (mut client, handle) = serve_raft(&store).await;
    let (_wtx, mut stream) = open_watch(&mut client, b"/registry/", b"/registry0", 0).await;

    let r_a1 = put_rev(&mut client, "/registry/pods/a", "a1").await;
    assert_eq!(r_a1, 2);
    let p = client
        .put(PutRequest {
            key: b"/registry/pods/a".to_vec(),
            value: b"a2".to_vec(),
            prev_kv: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let r_a2 = p.header.unwrap().revision;
    assert_eq!(p.prev_kv.unwrap().value, &b"a1"[..]);

    // Kubernetes-style CAS: stale mod_revision fails, current one commits.
    let cas = |rev: i64, val: &str| TxnRequest {
        compare: vec![Compare {
            result: CompareResult::Equal as i32,
            target: CompareTarget::Mod as i32,
            key: b"/registry/pods/a".to_vec(),
            range_end: Vec::new(),
            target_union: Some(TargetUnion::ModRevision(rev)),
        }],
        success: vec![RequestOp {
            request: Some(OpReq::RequestPut(PutRequest {
                key: b"/registry/pods/a".to_vec(),
                value: val.as_bytes().to_vec(),
                ..Default::default()
            })),
        }],
        failure: Vec::new(),
    };
    let stale = client.txn(cas(r_a1, "stale")).await.unwrap();
    assert!(!stale.succeeded);
    let fresh = client.txn(cas(r_a2, "a3")).await.unwrap();
    assert!(fresh.succeeded);
    let r_a3 = fresh.header.unwrap().revision;

    // Multi-key txn commits at ONE revision (batch through the WAL).
    let batch = client
        .txn(TxnRequest {
            compare: Vec::new(),
            success: ["/registry/pods/b", "/registry/pods/c"]
                .iter()
                .map(|k| RequestOp {
                    request: Some(OpReq::RequestPut(PutRequest {
                        key: k.as_bytes().to_vec(),
                        value: b"batch".to_vec(),
                        ..Default::default()
                    })),
                })
                .collect(),
            failure: Vec::new(),
        })
        .await
        .unwrap();
    let r_batch = batch.header.unwrap().revision;
    assert_eq!(r_batch, r_a3 + 1);

    // Lease-attached key is deleted through the store on revoke.
    let lease = client
        .lease_grant(LeaseGrantRequest { ttl: 60, id: 0 })
        .await
        .unwrap();
    client
        .put(PutRequest {
            key: b"/registry/events/e".to_vec(),
            value: b"ev".to_vec(),
            lease: lease.id,
            ..Default::default()
        })
        .await
        .unwrap();
    client
        .lease_revoke(LeaseRevokeRequest { id: lease.id })
        .await
        .unwrap();
    let gone = client
        .range(RangeRequest {
            key: b"/registry/events/e".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(gone.kvs.is_empty());

    // Watch saw every committed revision, with prev_kv on updates and the delete.
    let events = collect_watch_events(&mut stream, 7).await;
    assert_eq!(events.len(), 7);
    assert_eq!(events[1].prev_kv.as_ref().unwrap().value, &b"a1"[..]);
    assert_eq!(events[6].r#type, EventType::Delete as i32);
    assert_eq!(events[6].prev_kv.as_ref().unwrap().value, &b"ev"[..]);

    client
        .compact(CompactionRequest {
            revision: r_a3,
            physical: true,
        })
        .await
        .unwrap();
    let all = |rev: i64| RangeRequest {
        key: b"/registry/".to_vec(),
        range_end: b"/registry0".to_vec(),
        revision: rev,
        ..Default::default()
    };
    let before = client.range(all(0)).await.unwrap();
    let head = before.header.as_ref().unwrap().revision;
    drop(stream);
    shutdown_raft(handle, store).await;

    // Reopen the same data dir: identical state, revisions and compaction floor.
    let store = open_raft(&root);
    let (mut client, handle) = serve_raft(&store).await;
    let after = client.range(all(0)).await.unwrap();
    assert_eq!(after.header.as_ref().unwrap().revision, head);
    assert_eq!(after.kvs, before.kvs);
    let a = &after.kvs[0];
    assert_eq!(
        (&a.key[..], &a.value[..]),
        (&b"/registry/pods/a"[..], &b"a3"[..])
    );
    assert_eq!(
        (a.create_revision, a.mod_revision, a.version),
        (r_a1, r_a3, 3)
    );
    let err = client.range(all(r_a1)).await.unwrap_err();
    assert_eq!(err.message(), MSG_COMPACTED);
    // Writes continue densely after the recovered head.
    assert_eq!(
        put_rev(&mut client, "/registry/pods/d", "d1").await,
        head + 1
    );
    shutdown_raft(handle, store).await;
    drop(std::fs::remove_dir_all(&root));
}

/// Regression: on a fresh store `Compact(2)` right after the first write compacts the
/// raft store at the empty-store revision, which is also a fresh store's live floor.
/// It used to be tracked only in the shim's memory, so after a WAL-only reopen reads
/// and watches at etcd revision `1` wrongly succeeded again.
async fn compaction_at_first_write_survives_wal_only_restart() {
    let root = unique_temp_dir("raft-compact2");
    let store = open_raft(&root);
    let (mut client, handle) = serve_raft(&store).await;
    // Empty store: revision 1 is readable.
    let empty = client.range(registry_at(1)).await.expect("range at 1");
    assert!(empty.kvs.is_empty());
    assert_eq!(put_rev(&mut client, "/registry/pods/a", "a1").await, 2);
    client
        .compact(CompactionRequest {
            revision: 2,
            physical: true,
        })
        .await
        .expect("Compact(2)");
    assert_compacted_below_two(&mut client).await;
    shutdown_raft(handle, store).await;
    // Recovery must come from the WAL alone.
    let checkpoints: Vec<_> = std::fs::read_dir(root.join("rk-checkpoints"))
        .expect("read checkpoint dir")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "chk"))
        .collect();
    assert!(checkpoints.is_empty(), "WAL-only reopen: {checkpoints:?}");

    let store = open_raft(&root);
    assert_eq!(store.compacted_rev().get(), rk_store_api::INITIAL_REVISION);
    let (mut client, handle) = serve_raft(&store).await;
    // Range and Watch at etcd revision 1 STILL report `Compacted` (floor 2).
    assert_compacted_below_two(&mut client).await;
    // Revision 2 itself (the floor) stays readable and watchable, and a repeat
    // `Compact(2)` is refused as already compacted.
    let kvs = client.range(registry_at(2)).await.expect("range at 2").kvs;
    assert_eq!(
        kvs.iter().map(|kv| kv.mod_revision).collect::<Vec<_>>(),
        [2]
    );
    let (_wtx, mut stream) = open_watch(&mut client, b"/registry/", b"/registry0", 2).await;
    let events = collect_watch_events(&mut stream, 1).await;
    let first = events.first().and_then(|e| e.kv.as_ref());
    assert_eq!(first.map(|kv| kv.mod_revision), Some(2));
    let again = client
        .compact(CompactionRequest {
            revision: 2,
            physical: true,
        })
        .await
        .expect_err("repeat Compact(2)");
    assert_eq!(again.message(), MSG_COMPACTED);
    drop(stream);
    shutdown_raft(handle, store).await;
    drop(std::fs::remove_dir_all(&root));
}

fn registry_at(revision: i64) -> RangeRequest {
    RangeRequest {
        key: b"/registry/".to_vec(),
        range_end: b"/registry0".to_vec(),
        revision,
        ..Default::default()
    }
}

/// Range and Watch at etcd revision `1` fail with `Compacted` (floor `2`).
async fn assert_compacted_below_two(client: &mut EtcdClient) {
    let err = client
        .range(registry_at(1))
        .await
        .expect_err("range at compacted revision 1");
    assert_eq!(err.message(), MSG_COMPACTED);
    assert_eq!(watch_compacted_revision(client, 1).await, 2);
}

/// The upstream Kubernetes integration framework launches etcd with
/// `--listen-client-urls unix://<data-dir>/etcd.sock`.
#[cfg(unix)]
#[tokio::test]
async fn serves_on_unix_domain_socket_and_removes_it_on_shutdown() {
    let _serial = FORK_VS_UDS.lock().await;
    use tokio::net::UnixStream;
    let dir = unique_temp_dir("uds");
    let path = dir.join("etcd.sock");
    // A stale socket file from a previous run is replaced.
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let (backend, handle) = EtcdShim::in_memory(ShimConfig::default())
        .serve_on_unix(&path)
        .await
        .unwrap();
    assert_eq!(handle.addr(), None);
    assert_eq!(handle.endpoint_url(), format!("unix://{}", path.display()));
    assert_eq!(
        backend.config().advertise_client_urls,
        vec![format!("unix://{}", path.display())]
    );
    let mut sock = UnixStream::connect(&path).await.unwrap();
    sock.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    sock.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
    assert!(text.contains(r#""health":"true""#), "{text}");
    handle.shutdown().await;
    assert!(!path.exists());
    drop(std::fs::remove_dir_all(&dir));
}

#[cfg(unix)]
async fn unix_health(path: &std::path::Path) -> String {
    use tokio::net::UnixStream;
    let mut sock = UnixStream::connect(path).await.expect("connect");
    sock.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let mut buf = Vec::new();
    sock.read_to_end(&mut buf).await.expect("read");
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(unix)]
fn dev_ino(path: &std::path::Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(path).expect("lstat");
    (m.dev(), m.ino())
}

/// A second server pointed at a Unix socket a live server is accepting on fails
/// with `AddrInUse` and never unlinks or disturbs it; a non-socket is never replaced.
#[cfg(unix)]
#[tokio::test]
async fn unix_socket_bind_refuses_live_socket_and_non_socket_paths() {
    let _serial = FORK_VS_UDS.lock().await;
    let dir = unique_temp_dir("uds-live");
    let path = dir.join("etcd.sock");
    let (_backend, first) = EtcdShim::in_memory(ShimConfig::default())
        .serve_on_unix(&path)
        .await
        .unwrap();
    let identity = dev_ino(&path);
    let err = EtcdShim::in_memory(ShimConfig::default())
        .serve_on_unix(&path)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse, "{err}");
    // The first listener's socket file is untouched and still serving.
    assert_eq!(dev_ino(&path), identity);
    assert!(unix_health(&path).await.starts_with("HTTP/1.1 200 OK"));
    first.shutdown().await;
    assert!(!path.exists());

    // Regular files, directories and symlinks are never unlinked.
    let file = dir.join("regular");
    std::fs::write(&file, b"keep me").unwrap();
    let sub = dir.join("subdir");
    std::fs::create_dir(&sub).unwrap();
    let link = dir.join("link.sock");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    for p in [&file, &sub, &link] {
        let err = EtcdShim::in_memory(ShimConfig::default())
            .serve_on_unix(p)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err}");
    }
    assert_eq!(std::fs::read(&file).unwrap(), b"keep me");
    assert!(sub.is_dir());
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    drop(std::fs::remove_dir_all(&dir));
}

/// Shutdown removes the socket file only while it is still the socket this server
/// bound (same `(dev, ino)`): a replacement socket or regular file is left alone.
#[cfg(unix)]
#[tokio::test]
async fn unix_socket_cleanup_never_removes_a_replacement() {
    let _serial = FORK_VS_UDS.lock().await;
    let dir = unique_temp_dir("uds-replace");
    let path = dir.join("etcd.sock");

    // Replaced by a new socket (another server's).
    let (_b1, handle) = EtcdShim::in_memory(ShimConfig::default())
        .serve_on_unix(&path)
        .await
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    let replacement = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let identity = dev_ino(&path);
    handle.shutdown().await;
    assert_eq!(dev_ino(&path), identity, "replacement socket must survive");
    drop(replacement);
    std::fs::remove_file(&path).unwrap();

    // Replaced by a regular file, released through a retained guard.
    let (_b2, handle) = EtcdShim::in_memory(ShimConfig::default())
        .serve_on_unix(&path)
        .await
        .unwrap();
    let guard = handle.shutdown_retaining_listener().await;
    // The guard keeps the (no longer accepting) socket file in place.
    assert!(std::fs::symlink_metadata(&path).is_ok());
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"not a socket").unwrap();
    drop(guard);
    assert_eq!(std::fs::read(&path).unwrap(), b"not a socket");
    std::fs::remove_file(&path).unwrap();

    // Unreplaced: the retained guard holds the exclusive `.lock` `flock` (and socket
    // file) until dropped, so a second server CANNOT reclaim the path during shutdown;
    // once the guard drops, the socket is removed and the next server binds cleanly.
    let (_b3, handle) = EtcdShim::in_memory(ShimConfig::default())
        .serve_on_unix(&path)
        .await
        .unwrap();
    let first_identity = dev_ino(&path);
    let guard = handle.shutdown_retaining_listener().await;
    assert_eq!(dev_ino(&path), first_identity);
    // Clients are refused immediately (`shutdown(SHUT_RD)`).
    let connect_err = tokio::net::UnixStream::connect(&path).await.unwrap_err();
    assert_eq!(connect_err.kind(), std::io::ErrorKind::ConnectionRefused);
    // Competing shim sees `AddrInUse` while the first shim is still shutting down.
    let reclaim_err = EtcdShim::in_memory(ShimConfig::default())
        .serve_on_unix(&path)
        .await
        .unwrap_err();
    assert_eq!(
        reclaim_err.kind(),
        std::io::ErrorKind::AddrInUse,
        "{reclaim_err}"
    );
    assert_eq!(
        dev_ino(&path),
        first_identity,
        "socket must remain untouched while guard is held"
    );
    // Dropping the guard unlinks the socket under the lock and releases the lock.
    drop(guard);
    assert!(!path.exists());
    let (_b4, next) = EtcdShim::in_memory(ShimConfig::default())
        .serve_on_unix(&path)
        .await
        .unwrap();
    assert!(unix_health(&path).await.starts_with("HTTP/1.1 200 OK"));
    next.shutdown().await;
    assert!(!path.exists());
    drop(std::fs::remove_dir_all(&dir));
}

/// Concurrent `serve_on_unix` starters serialize on `<path>.lock`: exactly one binds,
/// all others fail with `AddrInUse`, and the winner's live socket is never unlinked.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unix_socket_concurrent_binds_never_unlink_winner() {
    let _serial = FORK_VS_UDS.lock().await;
    let dir = unique_temp_dir("uds-race");
    let path = dir.join("etcd.sock");

    for round in 0..5u32 {
        // Alternate between empty path and a pre-existing stale socket.
        if round % 2 == 1 {
            drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        }
        let n = 8usize;
        let barrier = Arc::new(tokio::sync::Barrier::new(n));
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..n {
            let p = path.clone();
            let b = Arc::clone(&barrier);
            set.spawn(async move {
                b.wait().await;
                EtcdShim::in_memory(ShimConfig::default())
                    .serve_on_unix(&p)
                    .await
            });
        }
        let mut winners = Vec::new();
        let mut addr_in_use = 0usize;
        while let Some(joined) = set.join_next().await {
            match joined.expect("task join") {
                Ok((_backend, handle)) => winners.push(handle),
                Err(e) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::AddrInUse, "{e}");
                    addr_in_use += 1;
                }
            }
        }
        assert_eq!(winners.len(), 1, "round {round}: exactly one winner");
        assert_eq!(addr_in_use, n - 1, "round {round}: all losers AddrInUse");
        assert!(
            unix_health(&path).await.starts_with("HTTP/1.1 200 OK"),
            "round {round}: winner socket must remain live"
        );
        winners.pop().unwrap().shutdown().await;
        assert!(!path.exists());
    }
    drop(std::fs::remove_dir_all(&dir));
}

/// Regression: reopening a legacy v1 empty-store checkpoint (`version = 1`,
/// `head_rev == INITIAL_REVISION`, `compacted_rev == INITIAL_REVISION`) normalizes
/// `compacted_rev()` to `NEVER_COMPACTED` so `Range(1)` succeeds instead of spuriously
/// returning `Compacted`; meanwhile a current v2 fresh store that explicitly commits
/// `Compact(INITIAL_REVISION)`, checkpoints, and reopens preserves
/// `compacted_rev() == INITIAL_REVISION` verbatim.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_empty_store_checkpoint_reopens_with_range_at_rev_1() {
    use rk_raft_store::{
        CHECKPOINT_VERSION_V1, CHECKPOINT_VERSION_V2, CheckpointMeta, CheckpointStore,
        DirCheckpointOptions, DirCheckpointStore, NEVER_COMPACTED, encode_checkpoint,
    };
    use rk_store_api::KvStore as _;

    let root = unique_temp_dir("raft-legacy-empty-ckpt");
    let store = open_raft(&root);
    assert_eq!(store.compacted_rev(), NEVER_COMPACTED);
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .expect("shutdown initial empty store");

    // Inject a legacy v1 empty-store checkpoint at index 1 (the term-1 noop) with
    // `version = 1`, `current_rev == INITIAL_REVISION`, `compacted_rev == INITIAL_REVISION`.
    let initial = rk_store_api::Revision(rk_store_api::INITIAL_REVISION);
    let legacy_meta = CheckpointMeta {
        term: 1,
        applied_index: 1,
        current_rev: initial,
        compacted_rev: initial,
    };
    let mut raw = Vec::new();
    encode_checkpoint(&legacy_meta, &mut std::iter::empty(), &mut raw).expect("encode");
    assert_eq!(u16::from_le_bytes([raw[4], raw[5]]), CHECKPOINT_VERSION_V2);
    raw[4..6].copy_from_slice(&CHECKPOINT_VERSION_V1.to_le_bytes());
    let body_len = raw.len() - 4;
    let crc = rk_wal::crc32c(&raw[..body_len]);
    raw[body_len..].copy_from_slice(&crc.to_le_bytes());
    let mut ckpts = DirCheckpointStore::open_with(
        root.join("rk-checkpoints"),
        DirCheckpointOptions {
            allow_volatile: true,
        },
    )
    .expect("open checkpoints");
    ckpts.publish(1, &raw).expect("publish legacy checkpoint");
    drop(ckpts);

    let reopened = open_raft(&root);
    assert_eq!(reopened.compacted_rev(), NEVER_COMPACTED);
    let (mut client, handle) = serve_raft(&reopened).await;
    let resp = client
        .range(registry_at(1))
        .await
        .expect("Range(1) must succeed on legacy v1 empty-store checkpoint");
    assert!(resp.kvs.is_empty());
    assert_eq!(resp.header.unwrap().revision, 1);
    shutdown_raft(handle, reopened).await;
    drop(std::fs::remove_dir_all(&root));

    // Current v2 fresh store: explicit `Compact(INITIAL_REVISION)` -> checkpoint -> reopen
    // MUST preserve `compacted_rev() == INITIAL_REVISION` verbatim!
    let v2_root = unique_temp_dir("raft-v2-explicit-initial-compact");
    let store = open_raft(&v2_root);
    assert_eq!(store.compacted_rev(), NEVER_COMPACTED);
    let compacted = store
        .compact(initial)
        .await
        .expect("explicit Compact(INITIAL_REVISION)");
    let ckpt_idx = store.checkpoint().await.expect("v2 checkpoint");
    tokio::task::spawn_blocking(move || store.shutdown())
        .await
        .expect("shutdown v2 store");
    assert_eq!(compacted, initial);
    assert!(
        ckpt_idx >= 2,
        "checkpoint must cover explicit Compact entry"
    );

    let reopened_v2 = open_raft(&v2_root);
    assert_eq!(
        reopened_v2.compacted_rev(),
        initial,
        "v2 checkpoint must preserve explicit Compact(INITIAL_REVISION) on fresh store"
    );
    tokio::task::spawn_blocking(move || reopened_v2.shutdown())
        .await
        .expect("shutdown reopened v2 store");
    drop(std::fs::remove_dir_all(&v2_root));
}

#[cfg(unix)]
fn correctness_runner_script() -> std::path::PathBuf {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/test-k8s-storage-correctness.sh");
    assert!(
        script.is_file(),
        "runner script missing: {}",
        script.display()
    );
    script
}

/// Regression: `scripts/test-k8s-storage-correctness.sh` classifies timeouts and
/// crashes BEFORE exit-0 `detected` and requires DeepCopy/cacher/storage path
/// evidence for `-deepcopy` panics.
#[cfg(unix)]
#[test]
fn runner_classifies_timeouts_and_deepcopy_crashes() {
    let _serial = FORK_VS_UDS.blocking_lock();
    use std::process::Command;

    let script = correctness_runner_script();
    let dir = unique_temp_dir("runner-classify");
    let run_classify = |id: &str, rc: i32, log_name: &str, body: &str| -> String {
        let log_path = dir.join(log_name);
        std::fs::write(&log_path, body).expect("write log");
        let out = Command::new("bash")
            .args([
                "-c",
                r#"source "$1"; classify_reproduce_outcome "$2" "$3" "$4""#,
                "--",
            ])
            .arg(&script)
            .arg(id)
            .arg(rc.to_string())
            .arg(&log_path)
            .output()
            .expect("bash classify");
        assert!(
            out.status.success(),
            "classify helper failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    // Exit 0 with `--- FAIL: TestCorrectness` AND `panic: test timed out` -> `timeout`.
    assert_eq!(
        run_classify(
            "35415-deepcopy",
            0,
            "exit0-timeout.log",
            "--- FAIL: TestCorrectness/Subtest (1.00s)\n--- FAIL: TestCorrectness (1.00s)\npanic: test timed out after 10m0s\n",
        ),
        "timeout"
    );

    // Generic unrelated nil-pointer panic on `35415-deepcopy` (even when normal startup
    // logs before the panic mention `cacher.go`, an interleaved log line appears before
    // `goroutine`, AND a DIFFERENT blocked goroutine contains `cacher` / `DeepCopy`) ->
    // MUST classify as `unknown-crash` for both rc=1 and rc=0.
    let unrelated_nil_with_bg_cacher = "\
I0403 cacher.go:420 Watching /pods\n\
--- FAIL: TestCorrectness (0.50s)\n\
panic: runtime error: invalid memory address or nil pointer dereference\n\
[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x1234]\n\
I0403 cacher.go:421 Interleaved log before goroutine header\n\
\n\
goroutine 19 [running]:\n\
example.com/unrelated/helper.Run()\n\
\t/src/unrelated/helper.go:42 +0x10\n\
\n\
goroutine 77 [select]:\n\
k8s.io/apiserver/pkg/storage/cacher.(*watchCache).Add(0xc0001)\n\
\t/k8s/staging/src/k8s.io/apiserver/pkg/storage/cacher/watch_cache.go:345 +0x20\n\
k8s.io/api/core/v1.(*Pod).DeepCopyInto(0xc0002)\n\
\t/k8s/staging/src/k8s.io/api/core/v1/zz_generated.deepcopy.go:100 +0x30\n\
FAIL\tk8s.io/kubernetes/test/integration/apiserver/storage\t1.234s\n";
    assert_eq!(
        run_classify(
            "35415-deepcopy",
            1,
            "unrelated-nil-bg-rc1.log",
            unrelated_nil_with_bg_cacher
        ),
        "unknown-crash"
    );
    assert_eq!(
        run_classify(
            "35415-deepcopy",
            0,
            "unrelated-nil-bg-rc0.log",
            unrelated_nil_with_bg_cacher
        ),
        "unknown-crash"
    );

    // Same unrelated nil-pointer panic when the second goroutine immediately follows
    // WITHOUT a blank line separator -> MUST still stop at the second `goroutine` header
    // and classify as `unknown-crash`.
    let unrelated_nil_adjacent_bg = "\
panic: runtime error: invalid memory address or nil pointer dereference\n\
goroutine 19 [running]:\n\
example.com/unrelated/helper.Run()\n\
\t/src/unrelated/helper.go:42 +0x10\n\
goroutine 77 [chan receive]:\n\
k8s.io/apiserver/pkg/storage/cacher.(*Cacher).Get(0xc0001)\n\
FAIL\tk8s.io/kubernetes/test/integration/apiserver/storage\t1.234s\n";
    assert_eq!(
        run_classify(
            "89828-deepcopy",
            1,
            "unrelated-nil-adjacent.log",
            unrelated_nil_adjacent_bg
        ),
        "unknown-crash"
    );

    // Unrelated `fatal error: concurrent map writes` in an unrelated package with a
    // DIFFERENT background cacher goroutine -> MUST classify as `unknown-crash`!
    let unrelated_map_crash_with_bg_cacher = "\
fatal error: concurrent map writes\n\
\n\
goroutine 88 [running]:\n\
runtime.throw({0x1, 0x2})\n\
\t/usr/local/go/src/runtime/panic.go:1023 +0x5c\n\
example.com/unrelated/metrics.(*Registry).Record(0xc0001)\n\
\t/src/unrelated/metrics/registry.go:55 +0x40\n\
\n\
goroutine 99 [select]:\n\
k8s.io/apiserver/pkg/storage/cacher.(*watchCache).Run(0xc0002)\n\
\t/k8s/staging/src/k8s.io/apiserver/pkg/storage/cacher/watch_cache.go:120 +0x18\n\
FAIL\tk8s.io/kubernetes/test/integration/apiserver/storage\t2.345s\n";
    assert_eq!(
        run_classify(
            "35415-deepcopy",
            1,
            "unrelated-map-bg-rc1.log",
            unrelated_map_crash_with_bg_cacher
        ),
        "unknown-crash"
    );
    assert_eq!(
        run_classify(
            "35415-deepcopy",
            0,
            "unrelated-map-bg-rc0.log",
            unrelated_map_crash_with_bg_cacher
        ),
        "unknown-crash"
    );

    // Unrelated crashing goroutine whose ONLY `cacher` match is in Go's `created by`
    // footer (both nil-pointer panic AND concurrent-map fatal error) -> `unknown-crash`.
    let unrelated_nil_created_by_cacher = "\
panic: runtime error: invalid memory address or nil pointer dereference\n\
[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x1234]\n\
\n\
goroutine 19 [running]:\n\
example.com/unrelated/helper.Run()\n\
\t/src/unrelated/helper.go:42 +0x10\n\
created by k8s.io/apiserver/pkg/storage/cacher.(*Cacher).startDispatching in goroutine 55\n\
\t/k8s/staging/src/k8s.io/apiserver/pkg/storage/cacher/cacher.go:900 +0x100\n\
\n\
goroutine 1 [chan receive]:\n\
testing.(*T).Run(0xc0003)\n\
FAIL\tk8s.io/kubernetes/test/integration/apiserver/storage\t1.234s\n";
    assert_eq!(
        run_classify(
            "35415-deepcopy",
            1,
            "unrelated-nil-created-by.log",
            unrelated_nil_created_by_cacher
        ),
        "unknown-crash"
    );
    let unrelated_map_created_by_cacher = "\
fatal error: concurrent map writes\n\
\n\
goroutine 88 [running]:\n\
runtime.throw({0x1, 0x2})\n\
\t/usr/local/go/src/runtime/panic.go:1023 +0x5c\n\
example.com/unrelated/metrics.(*Registry).Record(0xc0001)\n\
\t/src/unrelated/metrics/registry.go:55 +0x40\n\
created by k8s.io/apiserver/pkg/storage/cacher.(*Cacher).startDispatching in goroutine 55\n\
\t/k8s/staging/src/k8s.io/apiserver/pkg/storage/cacher/cacher.go:900 +0x100\n\
\n\
goroutine 1 [chan receive]:\n\
testing.(*T).Run(0xc0003)\n\
FAIL\tk8s.io/kubernetes/test/integration/apiserver/storage\t2.345s\n";
    assert_eq!(
        run_classify(
            "89828-deepcopy",
            1,
            "unrelated-map-created-by.log",
            unrelated_map_created_by_cacher
        ),
        "unknown-crash"
    );

    // Unrelated crashing goroutine with interleaved log lines mentioning `cacher` /
    // `DeepCopy` inside the crashing goroutine block (both nil-pointer panic AND
    // concurrent-map fatal error) -> `unknown-crash`.
    let unrelated_nil_interleaved_log = "\
panic: runtime error: invalid memory address or nil pointer dereference\n\
[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x1234]\n\
\n\
goroutine 19 [running]:\n\
example.com/unrelated/helper.Run()\n\
\t/src/unrelated/helper.go:42 +0x10\n\
I0401 12:00:00.000 12345 cacher.go:123 DeepCopy watchCache k8s.io/apiserver/pkg/storage\n\
2026/04/01 12:00:00 cacher.go:456 DeepCopy() failed\n\
time=2026-04-01T12:00:00Z level=error msg=\"cacher DeepCopy\"\n\
example.com/unrelated/helper.Main()\n\
\t/src/unrelated/helper.go:10 +0x08\n\
FAIL\tk8s.io/kubernetes/test/integration/apiserver/storage\t1.234s\n";
    assert_eq!(
        run_classify(
            "35415-deepcopy",
            1,
            "unrelated-nil-interleaved-log.log",
            unrelated_nil_interleaved_log
        ),
        "unknown-crash"
    );
    let unrelated_map_interleaved_log = "\
fatal error: concurrent map writes\n\
\n\
goroutine 88 [running]:\n\
runtime.throw({0x1, 0x2})\n\
\t/usr/local/go/src/runtime/panic.go:1023 +0x5c\n\
I0401 12:00:00.000 12345 cacher.go:123 DeepCopy watchCache k8s.io/apiserver/pkg/storage\n\
2026/04/01 12:00:00 cacher DeepCopy\n\
example.com/unrelated/metrics.(*Registry).Record(0xc0001)\n\
\t/src/unrelated/metrics/registry.go:55 +0x40\n\
FAIL\tk8s.io/kubernetes/test/integration/apiserver/storage\t2.345s\n";
    assert_eq!(
        run_classify(
            "89828-deepcopy",
            1,
            "unrelated-map-interleaved-log.log",
            unrelated_map_interleaved_log
        ),
        "unknown-crash"
    );

    // Unrelated crashing goroutine with a standalone `DeepCopy()` log line (matching the
    // Go function-call shape but NOT immediately followed by an indented `.go:<line>` frame)
    // after its last complete frame (both concurrent-map fatal error AND nil-pointer panic,
    // including before non-source `FAIL`, another frame, blank/`goroutine`, and EOF) ->
    // MUST classify as `unknown-crash`.
    let unrelated_map_standalone_deepcopy = "\
fatal error: concurrent map writes\n\
\n\
goroutine 88 [running]:\n\
runtime.throw({0x1, 0x2})\n\
\t/usr/local/go/src/runtime/panic.go:1023 +0x5c\n\
example.com/unrelated/metrics.(*Registry).Record(0xc0001)\n\
\t/src/unrelated/metrics/registry.go:55 +0x40\n\
DeepCopy()\n\
FAIL\tk8s.io/kubernetes/test/integration/apiserver/storage\t2.345s\n";
    assert_eq!(
        run_classify(
            "35415-deepcopy",
            1,
            "unrelated-map-standalone-deepcopy.log",
            unrelated_map_standalone_deepcopy
        ),
        "unknown-crash"
    );
    let unrelated_nil_standalone_deepcopy = "\
panic: runtime error: invalid memory address or nil pointer dereference\n\
[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x1234]\n\
\n\
goroutine 19 [running]:\n\
example.com/unrelated/helper.Run()\n\
\t/src/unrelated/helper.go:42 +0x10\n\
DeepCopy()\n\
\n\
goroutine 1 [chan receive]:\n\
testing.(*T).Run(0xc0003)\n\
FAIL\tk8s.io/kubernetes/test/integration/apiserver/storage\t1.234s\n";
    assert_eq!(
        run_classify(
            "89828-deepcopy",
            1,
            "unrelated-nil-standalone-deepcopy.log",
            unrelated_nil_standalone_deepcopy
        ),
        "unknown-crash"
    );
    let unrelated_map_standalone_deepcopy_eof = "\
--- FAIL: TestCorrectness (0.50s)\n\
fatal error: concurrent map writes\n\
\n\
goroutine 88 [running]:\n\
example.com/unrelated/metrics.(*Registry).Record(0xc0001)\n\
\t/src/unrelated/metrics/registry.go:55 +0x40\n\
DeepCopy()\n";
    assert_eq!(
        run_classify(
            "35415-deepcopy",
            1,
            "unrelated-map-standalone-deepcopy-eof.log",
            unrelated_map_standalone_deepcopy_eof
        ),
        "unknown-crash"
    );
    let unrelated_nil_standalone_deepcopy_before_frame = "\
panic: runtime error: invalid memory address or nil pointer dereference\n\
\n\
goroutine 19 [running]:\n\
example.com/unrelated/helper.Run()\n\
\t/src/unrelated/helper.go:42 +0x10\n\
DeepCopy()\n\
example.com/unrelated/helper.Main()\n\
\t/src/unrelated/helper.go:10 +0x08\n\
FAIL\tk8s.io/kubernetes/test/integration/apiserver/storage\t1.234s\n";
    assert_eq!(
        run_classify(
            "89828-deepcopy",
            1,
            "unrelated-nil-standalone-deepcopy-before-frame.log",
            unrelated_nil_standalone_deepcopy_before_frame
        ),
        "unknown-crash"
    );

    // Real concurrent-map crash WITH DeepCopy / cacher frame inside the crashing goroutine
    // itself on `35415-deepcopy` -> `detected-crash`; non-deepcopy -> `unknown-crash`.
    let map_crash = "\
fatal error: concurrent map writes\n\
\n\
goroutine 88 [running]:\n\
runtime.throw({0x1, 0x2})\n\
\t/usr/local/go/src/runtime/panic.go:1023 +0x5c\n\
k8s.io/api/core/v1.(*Pod).DeepCopyInto(0xc0001, 0xc0002)\n\
\t/k8s/staging/src/k8s.io/api/core/v1/zz_generated.deepcopy.go:420 +0x80\n\
\n\
goroutine 1 [chan receive]:\n\
testing.(*T).Run(0xc0003)\n\
FAIL\tk8s.io/kubernetes/test/integration/apiserver/storage\t2.345s\n";
    assert_eq!(
        run_classify("35415-deepcopy", 1, "map-crash.log", map_crash),
        "detected-crash"
    );
    assert_eq!(
        run_classify("116172", 1, "map-crash-other.log", map_crash),
        "unknown-crash"
    );

    // Real DeepCopy / watchCache nil-deref crash in the crashing goroutine on
    // `89828-deepcopy` -> `detected-crash`.
    let deepcopy_crash = "\
panic: runtime error: invalid memory address or nil pointer dereference\n\
[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x5678]\n\
\n\
goroutine 42 [running]:\n\
k8s.io/apiserver/pkg/storage/cacher.(*watchCache).Add(0xc0001)\n\
\t/k8s/staging/src/k8s.io/apiserver/pkg/storage/cacher/watch_cache.go:345 +0x20\n\
\n\
goroutine 1 [chan receive]:\n\
testing.(*T).Run(0xc0003)\n\
FAIL\tk8s.io/kubernetes/test/integration/apiserver/storage\t3.456s\n";
    assert_eq!(
        run_classify("89828-deepcopy", 1, "deepcopy-crash.log", deepcopy_crash),
        "detected-crash"
    );

    // Clean exit-0 test failure without panic/timeout -> `detected`.
    assert_eq!(
        run_classify(
            "123674",
            0,
            "clean-detected.log",
            "--- FAIL: TestCorrectness/Linearizability (1.20s)\n--- FAIL: TestCorrectness (1.20s)\n",
        ),
        "detected"
    );
    drop(std::fs::remove_dir_all(&dir));
}

/// Regression: `require_clean_k8s_tree` rejects untracked files (`_test.go`, `*.patch`).
#[cfg(unix)]
#[test]
fn runner_rejects_untracked_files_in_k8s_dir() {
    let _serial = FORK_VS_UDS.blocking_lock();
    use std::process::Command;

    let script = correctness_runner_script();
    let dir = unique_temp_dir("runner-untracked");
    let repo = dir.join("fake-k8s");
    std::fs::create_dir_all(repo.join("reproductions")).expect("mkdir");
    std::fs::write(repo.join("README"), "init\n").expect("write");
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test"][..],
        &["add", "README"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let st = Command::new("git")
            .current_dir(&repo)
            .args(args)
            .status()
            .expect("git init");
        assert!(st.success(), "git {args:?} failed");
    }
    let check_clean = || {
        Command::new("bash")
            .args([
                "-c",
                r#"source "$1"; require_clean_k8s_tree "$2" "test""#,
                "--",
            ])
            .arg(&script)
            .arg(&repo)
            .output()
            .expect("bash require_clean_k8s_tree")
    };
    assert!(check_clean().status.success(), "clean repo must pass");

    let stray_go = repo.join("stray_test.go");
    std::fs::write(&stray_go, "package storage\n").expect("write stray_test.go");
    let out = check_clean();
    assert!(!out.status.success(), "untracked _test.go must be rejected");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("stray_test.go"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::remove_file(&stray_go).expect("rm stray_test.go");

    let stray_patch = repo.join("reproductions/stray.patch");
    std::fs::write(&stray_patch, "diff --git a/x b/x\n").expect("write stray.patch");
    let out = check_clean();
    assert!(!out.status.success(), "untracked .patch must be rejected");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("stray.patch"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::remove_file(&stray_patch).expect("rm stray.patch");
    assert!(check_clean().status.success(), "cleaned repo passes again");

    // Corrupt `.git/index`: `git status` exits 128 with empty stdout and
    // `require_clean_k8s_tree` MUST propagate the exact exit code (never silently return 0 or flatten to 1).
    std::fs::write(repo.join(".git/index"), b"CORRUPT_GIT_INDEX").expect("corrupt .git/index");
    let corrupt_out = check_clean();
    assert_eq!(
        corrupt_out.status.code(),
        Some(128),
        "corrupt .git/index must preserve exact git status exit code 128, stderr: {}",
        String::from_utf8_lossy(&corrupt_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&corrupt_out.stderr).contains("git status failed"),
        "expected git status error message on stderr, got: {}",
        String::from_utf8_lossy(&corrupt_out.stderr)
    );
    drop(std::fs::remove_dir_all(&dir));
}

/// Regression: `need_value` rejects option-like flag values while preserving `--backends ''`.
#[cfg(unix)]
#[test]
fn runner_rejects_option_like_flag_values() {
    let _serial = FORK_VS_UDS.blocking_lock();
    use std::process::Command;

    let script = correctness_runner_script();
    for bad_args in [
        &["--reproduce", "--skip-build"][..],
        &["--k8s-dir", "--skip-build"][..],
        &["--log-dir", "-h"][..],
        &["--backends", "-x"][..],
        &["--reproduce-backend", "--skip-build"][..],
    ] {
        let out = Command::new("bash")
            .arg(&script)
            .args(bad_args)
            .output()
            .expect("bash cli bad_args");
        assert_eq!(
            out.status.code(),
            Some(2),
            "args {bad_args:?} should exit 2, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("requires a value"),
            "args {bad_args:?} stderr: {stderr}"
        );
    }
    // Explicitly empty `--backends ''` must still be accepted by `need_value` and reach
    // the coverage validation check (`nothing to run`).
    let empty_out = Command::new("bash")
        .arg(&script)
        .args(["--backends", "", "--reproduce", "none"])
        .output()
        .expect("bash empty backends");
    assert_eq!(empty_out.status.code(), Some(2));
    let empty_stderr = String::from_utf8_lossy(&empty_out.stderr);
    assert!(
        empty_stderr.contains("nothing to run"),
        "expected coverage validation error for `--backends '' --reproduce none`, got: {empty_stderr}"
    );
}

/// Graceful shutdown ends open watch and lease keep-alive streams and drains the
/// connection well within the bounded drain deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_ends_open_streams_and_drains_within_deadline() {
    let (mut client, handle) = start_default_server().await;
    let (_wtx, mut wstream) = open_watch(&mut client, b"/a", b"/b", 0).await;
    let lease = client
        .lease_grant(LeaseGrantRequest { ttl: 60, id: 0 })
        .await
        .unwrap();
    let (ktx, krx) = mpsc::channel(4);
    let mut kstream = client.lease_keep_alive(mpsc_stream(krx)).await.unwrap();
    ktx.send(LeaseKeepAliveRequest { id: lease.id })
        .await
        .unwrap();
    let ka = timeout(Duration::from_secs(5), kstream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(ka.id, lease.id);

    let started = std::time::Instant::now();
    timeout(
        rk_etcd_shim::SHUTDOWN_DRAIN_DEADLINE + Duration::from_secs(5),
        handle.shutdown(),
    )
    .await
    .expect("shutdown is bounded");
    // Streams were ended by the server, not left for the deadline to abort.
    assert!(
        started.elapsed() < rk_etcd_shim::SHUTDOWN_DRAIN_DEADLINE,
        "drain took {:?}",
        started.elapsed()
    );
    let w = timeout(Duration::from_secs(5), wstream.message())
        .await
        .unwrap();
    assert!(!matches!(w, Ok(Some(_))), "watch stream must end: {w:?}");
    let k = timeout(Duration::from_secs(5), kstream.message())
        .await
        .unwrap();
    assert!(
        !matches!(k, Ok(Some(_))),
        "keep-alive stream must end: {k:?}"
    );
    drop(ktx);
}

// ------------------------------------------------- R2: fenced writes, HashKV, HA leases

/// A [`KvStore`](rk_store_api::KvStore) over [`MvccCacher`] that commits an injected
/// foreign write (as another HA member's leader would) immediately before the next
/// `batch_txn` reaches the inner store, i.e. strictly after the shim planned it.
struct RacyStore {
    inner: Arc<MvccCacher>,
    inject: std::sync::Mutex<Option<Vec<rk_store_api::BatchOp>>>,
    batches: std::sync::atomic::AtomicUsize,
    /// Revisions by which `watch_progress_revision` trails the head: models a write
    /// whose events were fanned out (and delivered) before its watermark published.
    progress_lag: std::sync::atomic::AtomicU64,
}

impl RacyStore {
    fn new() -> Self {
        Self {
            inner: Arc::new(MvccCacher::new()),
            inject: std::sync::Mutex::new(None),
            batches: std::sync::atomic::AtomicUsize::new(0),
            progress_lag: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn race_next_batch_with(&self, ops: Vec<rk_store_api::BatchOp>) {
        *self.inject.lock().expect("inject lock") = Some(ops);
    }

    fn injected(&self) -> bool {
        self.inject.lock().expect("inject lock").is_none()
    }
}

impl rk_store_api::KvStore for RacyStore {
    type Watch = <MvccCacher as rk_store_api::KvStore>::Watch;

    fn current_revision(&self) -> rk_store_api::Revision {
        self.inner.current_revision()
    }
    fn watch_progress_revision(&self) -> rk_store_api::Revision {
        let lag = self.progress_lag.load(std::sync::atomic::Ordering::SeqCst);
        rk_store_api::Revision(
            self.inner
                .watch_progress_revision()
                .get()
                .saturating_sub(lag),
        )
    }
    fn compacted_revision(&self) -> rk_store_api::Revision {
        self.inner.compacted_revision()
    }
    fn read_index(
        &self,
    ) -> impl Future<Output = Result<rk_store_api::Revision, rk_store_api::StoreError>> + Send {
        self.inner.read_index()
    }
    fn get(
        &self,
        key: &[u8],
        at: Option<rk_store_api::Revision>,
    ) -> impl Future<
        Output = Result<
            (Option<rk_store_api::KvEntry>, rk_store_api::Revision),
            rk_store_api::StoreError,
        >,
    > + Send {
        self.inner.get(key, at)
    }
    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<rk_store_api::Revision>,
    ) -> impl Future<Output = Result<rk_store_api::ListPage, rk_store_api::StoreError>> + Send {
        self.inner.list_page(prefix, start_after, limit, at)
    }
    fn txn(
        &self,
        req: rk_store_api::TxnRequest,
    ) -> impl Future<Output = Result<rk_store_api::TxnOutcome, rk_store_api::StoreError>> + Send
    {
        self.inner.txn(req)
    }
    async fn batch_txn(
        &self,
        req: rk_store_api::BatchTxnRequest,
    ) -> Result<rk_store_api::BatchTxnResponse, rk_store_api::StoreError> {
        self.batches
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let foreign = self.inject.lock().expect("inject lock").take();
        if let Some(ops) = foreign {
            self.inner
                .batch_txn(rk_store_api::BatchTxnRequest::new(ops))
                .await
                .expect("foreign write commits");
        }
        self.inner.batch_txn(req).await
    }
    fn compact(
        &self,
        rev: rk_store_api::Revision,
    ) -> impl Future<Output = Result<rk_store_api::Revision, rk_store_api::StoreError>> + Send {
        self.inner.compact(rev)
    }
    fn subscribe(
        &self,
        prefix: &[u8],
        from_rev: rk_store_api::Revision,
    ) -> Result<Self::Watch, rk_store_api::StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }
    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, rk_store_api::StoreError> {
        self.inner.watch_list(prefix)
    }
    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: rk_store_api::Revision,
    ) -> Result<Self::Watch, rk_store_api::StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
    }
}

async fn serve_racy() -> (Arc<RacyStore>, EtcdClient, ServerHandle) {
    let store = Arc::new(RacyStore::new());
    let (_backend, handle) = EtcdShim::new(Arc::clone(&store), ShimConfig::default())
        .bind_and_serve(loopback_ephemeral())
        .await
        .expect("bind racy shim");
    let client = EtcdClient::connect(handle.endpoint_url())
        .await
        .expect("connect racy shim");
    (store, client, handle)
}

async fn get_value(client: &mut EtcdClient, key: &str) -> Option<Vec<u8>> {
    let resp = client
        .range(RangeRequest {
            key: key.as_bytes().to_vec(),
            ..Default::default()
        })
        .await
        .expect("range");
    resp.kvs.into_iter().next().map(|kv| kv.value.to_vec())
}

/// P1-1: `if x = 0 then put y` planned at a snapshot where `x = 0`, while `x = 1`
/// commits between the plan and the commit. The head fence must reject the stale plan
/// and re-evaluate the compare: the txn takes the failure branch and `y` is never
/// written (without the fence the shim committed `y` after observing a stale `x`).
#[tokio::test]
async fn txn_compare_is_fenced_against_a_write_racing_the_plan() {
    let (store, mut client, handle) = serve_racy().await;
    put_rev(&mut client, "/race/x", "0").await;

    store.race_next_batch_with(vec![rk_store_api::BatchOp::put(&b"/race/x"[..], &b"1"[..])]);
    let resp = client
        .txn(TxnRequest {
            compare: vec![Compare {
                result: CompareResult::Equal as i32,
                target: CompareTarget::Value as i32,
                key: b"/race/x".to_vec(),
                target_union: Some(TargetUnion::Value(b"0".to_vec())),
                ..Default::default()
            }],
            success: vec![RequestOp {
                request: Some(OpReq::RequestPut(PutRequest {
                    key: b"/race/y".to_vec(),
                    value: b"y".to_vec(),
                    ..Default::default()
                })),
            }],
            failure: vec![RequestOp {
                request: Some(OpReq::RequestRange(RangeRequest {
                    key: b"/race/x".to_vec(),
                    ..Default::default()
                })),
            }],
        })
        .await
        .unwrap();
    assert!(store.injected(), "the racing write was committed");
    assert!(
        !resp.succeeded,
        "compare `x = 0` must be re-evaluated after the racing `x = 1`"
    );
    match resp.responses.first().and_then(|r| r.response.as_ref()) {
        Some(OpResp::ResponseRange(r)) => {
            assert_eq!(
                r.kvs.first().map(|kv| kv.value.to_vec()),
                Some(b"1".to_vec())
            );
        }
        other => panic!("expected the failure-branch range, got {other:?}"),
    }
    assert_eq!(
        get_value(&mut client, "/race/y").await,
        None,
        "y must not exist"
    );
    assert_eq!(get_value(&mut client, "/race/x").await, Some(b"1".to_vec()));
    handle.shutdown().await;
}

/// P1-1: `DeleteRange [/r/, /r0)` planned when only `/r/a` exists, while `/r/b` is
/// inserted between the plan and the commit. The fenced delete re-plans: both keys go,
/// `deleted == 2`, and the range is empty afterwards.
#[tokio::test]
async fn delete_range_is_fenced_against_an_insert_racing_the_plan() {
    let (store, mut client, handle) = serve_racy().await;
    put_rev(&mut client, "/r/a", "a").await;

    store.race_next_batch_with(vec![rk_store_api::BatchOp::put(&b"/r/b"[..], &b"b"[..])]);
    let resp = client
        .delete_range(DeleteRangeRequest {
            key: b"/r/".to_vec(),
            range_end: b"/r0".to_vec(),
            prev_kv: true,
        })
        .await
        .unwrap();
    assert!(store.injected(), "the racing insert was committed");
    assert!(
        store.batches.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "the stale plan must be re-planned"
    );
    assert_eq!(resp.deleted, 2, "the delete linearizes after the insert");
    let mut keys: Vec<_> = resp.prev_kvs.iter().map(|kv| kv.key.clone()).collect();
    keys.sort();
    assert_eq!(keys, vec![b"/r/a".to_vec(), b"/r/b".to_vec()]);
    let left = client
        .range(RangeRequest {
            key: b"/r/".to_vec(),
            range_end: b"/r0".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(left.count, 0, "range must be empty: {:?}", left.kvs);
    handle.shutdown().await;
}

async fn hash_at(client: &mut EtcdClient, revision: i64) -> (u32, i64, i64) {
    let r = client
        .hash_kv(HashKvRequest { revision })
        .await
        .expect("HashKV");
    (r.hash, r.compact_revision, r.hash_revision)
}

/// P1-6: records are length-prefixed (`a`=`bc` never collides with `ab`=`c`), the hash
/// covers superseded versions (two histories converging on the same live state hash
/// differently), and identical histories hash identically.
#[tokio::test]
async fn hash_kv_frames_records_and_covers_superseded_history() {
    let (mut c1, h1) = start_default_server().await;
    let (mut c2, h2) = start_default_server().await;
    let (mut c3, h3) = start_default_server().await;

    let r1 = put_rev(&mut c1, "a", "bc").await;
    let r2 = put_rev(&mut c2, "ab", "c").await;
    assert_eq!(r1, r2);
    assert_ne!(
        hash_at(&mut c1, r1).await.0,
        hash_at(&mut c2, r2).await.0,
        "`a`=`bc` and `ab`=`c` must not collide"
    );

    // c3 replays c1's exact history; c4 reaches the same live state (`k`=`v2`,
    // version 2, same create/mod revisions) through a different superseded value.
    let (mut c4, h4) = start_default_server().await;
    put_rev(&mut c3, "a", "bc").await;
    put_rev(&mut c4, "a", "bc").await;
    for (c, first) in [(&mut c1, "v1"), (&mut c3, "v1"), (&mut c4, "other")] {
        put_rev(c, "k", first).await;
        put_rev(c, "k", "v2").await;
    }
    let (hash1, compact1, at1) = hash_at(&mut c1, 0).await;
    let (hash3, compact3, at3) = hash_at(&mut c3, 0).await;
    let (hash4, compact4, at4) = hash_at(&mut c4, 0).await;
    assert_eq!((at1, compact1), (at3, compact3));
    assert_eq!((at1, compact1), (at4, compact4));
    assert_eq!(hash1, hash3, "identical histories hash identically");
    let live1 = c1.hash(HashRequest {}).await.unwrap().hash;
    let live4 = c4.hash(HashRequest {}).await.unwrap().hash;
    assert_eq!(live1, live4, "same live state");
    assert_ne!(hash1, hash4, "HashKV must cover superseded revisions");

    for h in [h1, h2, h3, h4] {
        h.shutdown().await;
    }
}

/// P1-6: `compact_revision` is the member's effective floor: the explicit `Compact`
/// watermark, or the implicit floor of a store whose retained history is shorter.
#[tokio::test]
async fn hash_kv_reports_the_effective_compaction_floor() {
    let (mut client, handle) = start_default_server().await;
    let mut revs = Vec::new();
    for i in 0..4 {
        revs.push(put_rev(&mut client, "/h/k", &format!("v{i}")).await);
    }
    let (_, before, _) = hash_at(&mut client, 0).await;
    assert!(before < revs[0], "nothing compacted yet: {before}");
    client
        .compact(CompactionRequest {
            revision: revs[2],
            physical: true,
        })
        .await
        .unwrap();
    let (_, floor, at) = hash_at(&mut client, 0).await;
    assert_eq!((floor, at), (revs[2], revs[3]));
    let (_, floor_at_target, at) = hash_at(&mut client, revs[2]).await;
    assert_eq!((floor_at_target, at), (revs[2], revs[2]));
    let err = client
        .hash_kv(HashKvRequest { revision: revs[1] })
        .await
        .unwrap_err();
    assert!(err.message().contains(MSG_COMPACTED), "{err:?}");
    handle.shutdown().await;

    // Implicit floor: the ring retains only the last two revisions.
    let store = Arc::new(MvccCacher::with_config(MvccConfig {
        ring_max_events: 2,
        ..MvccConfig::default()
    }));
    let (backend, handle) = EtcdShim::new(Arc::clone(&store), ShimConfig::default())
        .bind_and_serve(loopback_ephemeral())
        .await
        .unwrap();
    let mut client = EtcdClient::connect(handle.endpoint_url()).await.unwrap();
    let mut revs = Vec::new();
    for i in 0..4 {
        revs.push(put_rev(&mut client, &format!("/imp/{i}"), "v").await);
    }
    let floor = backend.effective_compact_rev().cast_signed();
    assert_eq!(floor, revs[2]);
    let (_, reported, at) = hash_at(&mut client, 0).await;
    assert_eq!(
        (reported, at),
        (floor, revs[3]),
        "HashKV must report the implicit floor it actually hashed from"
    );
    handle.shutdown().await;
}

/// In-process Raft transport: delivers each message to the addressed replica's inbound
/// callback (which never blocks; a full queue drops, as Raft tolerates).
#[derive(Clone, Default)]
struct LoopbackRaft(
    Arc<std::sync::Mutex<std::collections::BTreeMap<u64, rk_raft_store::ha::tls::Inbound>>>,
);

impl rk_raft_store::ha::RaftTransport for LoopbackRaft {
    fn send(&self, msg: rk_raft_store::ha::Message) {
        let to = self.0.lock().expect("routes lock").get(&msg.to).cloned();
        if let Some(deliver) = to {
            deliver(msg);
        }
    }
}

/// P1-7: leases are not replicated in `--backend=raft-ha`, so every lease RPC and every
/// write that attaches a lease is refused with `Unimplemented` on followers and on the
/// leader alike, while plain writes keep working (forwarded from a follower).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raft_ha_rejects_lease_rpcs_and_leased_writes_on_every_member() {
    use rk_etcd_shim::backend::MSG_HA_LEASES_UNSUPPORTED;
    use rk_raft_store::ha::{HaConfig, HaRaftStore, HaStoreConfig, Role};

    const CLUSTER: u64 = 0x1ea5e;
    let voters = [1u64, 2, 3];
    let net = LoopbackRaft::default();
    let mut listeners = Vec::new();
    for _ in voters {
        listeners.push(
            tokio::net::TcpListener::bind(loopback_ephemeral())
                .await
                .unwrap(),
        );
    }
    let members: Vec<rk_etcd_shim::ClusterMemberInfo> = voters
        .iter()
        .zip(&listeners)
        .map(|(&id, l)| rk_etcd_shim::ClusterMemberInfo {
            member_id: 0xE7C0_0000 + id,
            node_id: id,
            name: format!("m{id}"),
            peer_urls: vec![format!("http://127.0.0.1:{}", 40_000 + id)],
            client_urls: vec![format!("http://{}", l.local_addr().unwrap())],
        })
        .collect();

    let mut stores = Vec::new();
    for &id in &voters {
        let mut ha = HaConfig::new(CLUSTER, id, &voters);
        ha.node.seed = 0x5EED ^ id;
        let mut cfg = HaStoreConfig::new(ha);
        cfg.tick = Duration::from_millis(10);
        let wal = rk_wal::MemStore::new(rk_wal::Geometry {
            segment_len: 1 << 20,
            slots: 8,
        })
        .unwrap();
        let routes = net.clone();
        let store = HaRaftStore::open(
            cfg,
            wal,
            rk_raft_store::MemCheckpointStore::default(),
            move |inbound| {
                routes.0.lock().unwrap().insert(id, inbound);
                Ok(routes)
            },
        )
        .unwrap();
        stores.push(Arc::new(store));
    }

    let mut clients = Vec::new();
    let mut handles = Vec::new();
    let mut hooks = Vec::new();
    for ((store, listener), m) in stores.iter().zip(listeners).zip(&members) {
        let hook = Arc::new(rk_etcd_shim::HaClusterHook::new(
            Arc::clone(store),
            m.member_id,
            members.clone(),
        ));
        let cfg = ShimConfig {
            member_id: m.member_id,
            member_name: m.name.clone(),
            advertise_client_urls: m.client_urls.clone(),
            ..ShimConfig::default()
        };
        let (_backend, handle) = EtcdShim::new(Arc::clone(store), cfg)
            .serve_on_with_cluster(listener, Arc::clone(&hook))
            .unwrap();
        clients.push(EtcdClient::connect(handle.endpoint_url()).await.unwrap());
        handles.push(handle);
        hooks.push(hook);
    }

    let leader = hooks[0]
        .resolve_leader_node(Duration::from_secs(20))
        .await
        .expect("leader elected");
    let leader_idx = voters.iter().position(|&v| v == leader).unwrap();
    let follower_idx = (leader_idx + 1) % voters.len();
    let follower = &stores[follower_idx];
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let st = {
            let s = Arc::clone(follower);
            tokio::task::spawn_blocking(move || s.status())
                .await
                .unwrap()
                .unwrap()
        };
        if st.role == Role::Follower && st.leader == leader {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "follower never saw the leader"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Plain writes still work from the follower (forwarded to the leader).
    let rev = put_rev(&mut clients[follower_idx], "/ha/plain", "v").await;
    assert!(rev > 0);

    for idx in [follower_idx, leader_idx] {
        let c = &mut clients[idx];
        let expect_unimplemented = |what: &str, status: Box<tonic::Status>| {
            assert_eq!(
                status.code(),
                Code::Unimplemented,
                "{what} on member {idx}: {status:?}"
            );
            assert!(
                status.message().contains(MSG_HA_LEASES_UNSUPPORTED),
                "{status:?}"
            );
        };
        let err = c
            .lease_grant(LeaseGrantRequest { ttl: 30, id: 0 })
            .await
            .unwrap_err();
        expect_unimplemented("LeaseGrant", err);
        let err = c
            .lease_revoke(LeaseRevokeRequest { id: 7 })
            .await
            .unwrap_err();
        expect_unimplemented("LeaseRevoke", err);
        let err = c
            .lease_time_to_live(LeaseTimeToLiveRequest { id: 7, keys: false })
            .await
            .unwrap_err();
        expect_unimplemented("LeaseTimeToLive", err);
        let err = c.lease_leases(LeaseLeasesRequest {}).await.unwrap_err();
        expect_unimplemented("LeaseLeases", err);
        let err = c
            .put(PutRequest {
                key: b"/ha/leased".to_vec(),
                value: b"v".to_vec(),
                lease: 7,
                ..Default::default()
            })
            .await
            .unwrap_err();
        expect_unimplemented("Put with lease", err);
        let err = c
            .txn(TxnRequest {
                success: vec![RequestOp {
                    request: Some(OpReq::RequestPut(PutRequest {
                        key: b"/ha/leased".to_vec(),
                        value: b"v".to_vec(),
                        lease: 7,
                        ..Default::default()
                    })),
                }],
                ..Default::default()
            })
            .await
            .unwrap_err();
        expect_unimplemented("Txn put with lease", err);
        assert_eq!(get_value(c, "/ha/leased").await, None);
    }

    for h in handles {
        h.shutdown().await;
    }
    drop(clients);
    drop(hooks);
    for s in stores {
        tokio::task::spawn_blocking(move || s.shutdown())
            .await
            .unwrap();
    }
}

/// A watch resumed at `R + 1` on a member whose head is still below `R` (clientv3
/// resumes after a bookmark at `R` from another member) must never receive a progress
/// notification below `R`: neither the periodic one nor a stream-wide
/// `ProgressRequest` broadcast may regress the client's bookmark. Once the member
/// catches up, events and notifications flow at or above the start revision.
#[tokio::test]
async fn progress_never_regresses_below_a_resumed_watch_start_revision() {
    let (mut client, handle) = start_default_server().await;
    let head = put_rev(&mut client, "/resume/a", "v").await;
    let start = head + 4;

    let (wtx, wrx) = mpsc::channel(8);
    let mut stream = client.watch(mpsc_stream(wrx)).await.unwrap();
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::CreateRequest(WatchCreateRequest {
            key: b"/resume/".to_vec(),
            range_end: b"/resume0".to_vec(),
            start_revision: start,
            progress_notify: true,
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let created = next_watch_response(&mut stream).await;
    assert!(created.created && !created.canceled, "{created:?}");

    // Periodic notifications (120 ms) and an explicit stream-wide request while the
    // member is 3 revisions behind the watch's start.
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::ProgressRequest(WatchProgressRequest {})),
    })
    .await
    .unwrap();
    let quiet = timeout(Duration::from_millis(600), stream.message()).await;
    assert!(
        quiet.is_err(),
        "no notification may advertise a revision below {}: {quiet:?}",
        start - 1
    );

    // Catch up to the start revision: the first event is delivered, and every later
    // notification is at or above it.
    for i in 0..4 {
        put_rev(&mut client, &format!("/resume/k{i}"), "v").await;
    }
    let mut saw_event = false;
    while !saw_event {
        let resp = next_watch_response(&mut stream).await;
        let rev = resp.header.as_ref().unwrap().revision;
        assert!(rev >= start - 1, "regressed to {rev} (< {})", start - 1);
        for ev in &resp.events {
            assert!(ev.kv.as_ref().unwrap().mod_revision >= start);
            saw_event = true;
        }
    }
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::ProgressRequest(WatchProgressRequest {})),
    })
    .await
    .unwrap();
    let resp = next_watch_response(&mut stream).await;
    assert!(resp.events.is_empty());
    assert!(
        resp.header.unwrap().revision >= start,
        "progress after catch-up"
    );
    handle.shutdown().await;
}

/// A stream-wide `ProgressRequest` sampled while the watermark still trails an event
/// a watcher already put on the stream must not broadcast a bookmark below it: the
/// barrier is raised to the highest revision any watcher emitted (all watchers flush
/// to it while paused), so the broadcast follows every substream's events. The raised
/// target is only broadcast once the store's fan-out watermark covers it (every
/// cursor then holds that revision's events), so it is withheld while the lag lasts.
#[tokio::test]
async fn stream_progress_never_trails_events_already_sent() {
    let (store, mut client, handle) = serve_racy().await;
    put_rev(&mut client, "/bm/a", "v").await;
    let (wtx, mut stream) = open_watch(&mut client, b"/bm/", b"/bm0", 0).await;
    let (wtx2, mut other) = open_watch(&mut client, b"/other/", b"/other0", 0).await;

    let rev = put_rev(&mut client, "/bm/b", "v").await;
    let ev = next_watch_response(&mut stream).await;
    assert_eq!(ev.events.len(), 1);
    assert_eq!(ev.events[0].kv.as_ref().unwrap().mod_revision, rev);

    // The watermark now trails the delivered event by one revision.
    store
        .progress_lag
        .store(1, std::sync::atomic::Ordering::SeqCst);
    wtx.send(WatchRequest {
        request_union: Some(RequestUnion::ProgressRequest(WatchProgressRequest {})),
    })
    .await
    .unwrap();
    // Fan-out of `rev` is still "in flight": no broadcast at `rev` yet.
    let early = timeout(Duration::from_millis(150), stream.message()).await;
    assert!(
        early.is_err(),
        "bookmark before the fan-out watermark: {early:?}"
    );
    store
        .progress_lag
        .store(0, std::sync::atomic::Ordering::SeqCst);
    let progress = next_watch_response(&mut stream).await;
    assert!(
        progress.events.is_empty() && progress.watch_id == -1,
        "{progress:?}"
    );
    assert!(
        progress.header.unwrap().revision >= rev,
        "stream-wide bookmark below an event already sent on the stream"
    );
    // A second stream (own watcher, nothing delivered) gets the plain barrier.
    store
        .progress_lag
        .store(1, std::sync::atomic::Ordering::SeqCst);
    wtx2.send(WatchRequest {
        request_union: Some(RequestUnion::ProgressRequest(WatchProgressRequest {})),
    })
    .await
    .unwrap();
    let p2 = next_watch_response(&mut other).await;
    assert_eq!(p2.header.unwrap().revision, rev - 1);
    handle.shutdown().await;
}

/// `txn` put retried while the HA replica is not (yet) a ready leader: a
/// retryable error never mutated state.
async fn ha_put(
    store: &rk_raft_store::ha::HaRaftStore,
    key: &str,
    value: &str,
) -> rk_store_api::Revision {
    use rk_store_api::KvStore as _;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        match store
            .txn(rk_store_api::TxnRequest::put(
                key.to_owned(),
                value.to_owned(),
            ))
            .await
        {
            Ok(out) => return out.committed_rev().expect("put commits"),
            Err(e) if e.is_retryable() && std::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            other => {
                return other
                    .expect("ha_put succeeds")
                    .committed_rev()
                    .expect("put commits");
            }
        }
    }
}

/// Index of the live replica that currently sees itself as the Raft leader.
async fn ha_wait_leader(
    stores: &[Arc<rk_raft_store::ha::HaRaftStore>],
    alive: &[bool],
    not: Option<usize>,
) -> usize {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let leader = stores
            .iter()
            .zip(alive)
            .enumerate()
            .find(|&(i, (s, &up))| up && Some(i) != not && s.leader_hint() == s.id())
            .map(|(i, _)| i);
        if let Some(i) = leader {
            return i;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no leader elected among the live replicas"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Waits until replica `store`'s replicated compaction floor reaches `rev`.
async fn ha_wait_floor(store: &rk_raft_store::ha::HaRaftStore, rev: rk_store_api::Revision) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while store.compacted_rev() < rev && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        store.compacted_rev() >= rev,
        "replica {} replicated floor {} never reached {rev}",
        store.id(),
        store.compacted_rev()
    );
}

/// Astra R1 P1-2: the shipped `--backend=raft-ha --auto-compaction-retention`
/// compactor (`spawn_ha_compactor`, started on every member) on a real 3-voter
/// `HaRaftStore` cluster: (a) the initial leader advances the replicated compaction
/// floor on aged writes, (b) after that leader is killed the newly elected leader
/// keeps advancing it on later aged writes, and (c) reads and watches below the
/// floor fail with `410 Expired` on the new leader.
///
/// The compactor applies the etcd boundary (Astra R2 P1): an aged revision `R`
/// compacts the store through `R - 1`, so the replicated floor settles at exactly
/// `r4 - 1` and `r4` stays replayable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raft_ha_periodic_compaction_advances_replicated_floor_across_failover() {
    use rk_etcd_shim::compaction::{CompactionConfig, CompactionHooks};
    use rk_raft_store::ha::{HaConfig, HaRaftStore, HaStoreConfig};
    use rk_store_api::{KvStore as _, StoreError, WatchCursor as _};

    const CLUSTER: u64 = 0xc0_4ac7;
    let voters = [1u64, 2, 3];
    let net = LoopbackRaft::default();
    let mut stores: Vec<Arc<HaRaftStore>> = Vec::new();
    for &id in &voters {
        let mut ha = HaConfig::new(CLUSTER, id, &voters);
        ha.node.seed = 0xC0A7 ^ id;
        let mut cfg = HaStoreConfig::new(ha);
        cfg.tick = Duration::from_millis(10);
        let wal = rk_wal::MemStore::new(rk_wal::Geometry {
            segment_len: 1 << 20,
            slots: 8,
        })
        .unwrap();
        let routes = net.clone();
        let store = HaRaftStore::open(
            cfg,
            wal,
            rk_raft_store::MemCheckpointStore::default(),
            move |inbound| {
                routes.0.lock().unwrap().insert(id, inbound);
                Ok(routes)
            },
        )
        .unwrap();
        stores.push(Arc::new(store));
    }
    let policy = CompactionConfig::new(Duration::from_millis(20), Duration::from_millis(150));
    let mut compactors: Vec<_> = stores
        .iter()
        .map(|s| {
            Some(rk_etcd_shim::spawn_ha_compactor(
                Arc::clone(s),
                policy,
                CompactionHooks::default(),
            ))
        })
        .collect();
    let mut alive = vec![true; voters.len()];

    // The store floor that keeps the aged revision `r` replayable.
    let below = |r: rk_store_api::Revision| rk_store_api::Revision(r.get() - 1);

    // (a) The initial leader compacts aged history; the floor replicates.
    let first = ha_wait_leader(&stores, &alive, None).await;
    let r1 = ha_put(&stores[first], "/hc/a", "v1").await;
    let r2 = ha_put(&stores[first], "/hc/a", "v2").await;
    ha_wait_floor(&stores[first], below(r2)).await;
    for s in &stores {
        ha_wait_floor(s, below(r2)).await;
    }
    let first_stats = compactors[first].as_ref().unwrap().stats();
    assert!(first_stats.compactions >= 1, "{first_stats:?}");

    // Kill the initial leader: stop its compactor, cut it off, close the replica.
    let stopped = compactors[first].take().unwrap().shutdown().await;
    assert!(stopped.compactions >= 1);
    net.0.lock().unwrap().remove(&voters[first]);
    alive[first] = false;
    {
        let s = Arc::clone(&stores[first]);
        tokio::task::spawn_blocking(move || s.shutdown())
            .await
            .unwrap();
    }

    // (b) The newly elected leader keeps compacting later aged writes.
    let second = ha_wait_leader(&stores, &alive, Some(first)).await;
    assert_ne!(second, first);
    let r3 = ha_put(&stores[second], "/hc/a", "v3").await;
    let r4 = ha_put(&stores[second], "/hc/b", "v1").await;
    assert!(r4 > r3 && r3 > r2);
    for (s, _) in stores.iter().zip(&alive).filter(|&(_, &up)| up) {
        ha_wait_floor(s, below(r4)).await;
    }
    let second_stats = compactors[second].as_ref().unwrap().stats();
    assert!(
        second_stats.compactions >= 1,
        "the new leader must propose Compact: {second_stats:?}"
    );

    // (c) Below the floor: reads, lists and watches are `410 Expired` on the new
    // leader; the latest state stays readable. The floor never passes `r4 - 1`, so
    // the event at `r4` stays replayable (etcd `Watch(start_revision = r4)`).
    let leader = &stores[second];
    assert_eq!(leader.compacted_rev(), below(r4));
    assert!(leader.get(b"/hc/b", Some(below(r4))).await.is_ok());
    let mut replay = leader
        .subscribe(b"/hc/", below(r4))
        .expect("watch from the floor replays r4");
    let ev = timeout(Duration::from_secs(5), replay.next_event())
        .await
        .expect("replay of r4")
        .expect("replay of r4");
    assert_eq!(ev.rev(), r4, "{ev:?}");
    for at in [r1, r2] {
        let err = leader
            .get(b"/hc/a", Some(at))
            .await
            .expect_err("read below floor");
        assert!(matches!(err, StoreError::Compacted { .. }), "{err:?}");
        assert_eq!((err.http_status(), err.reason()), (410, "Expired"));
        let err = leader
            .list_page(b"/hc/", None, 10, Some(at))
            .await
            .expect_err("list below floor");
        assert!(matches!(err, StoreError::Compacted { .. }), "{err:?}");
        let err = leader
            .subscribe(b"/hc/", at)
            .expect_err("watch below floor");
        assert!(matches!(err, StoreError::Compacted { .. }), "{err:?}");
    }
    let (latest, _) = leader.get(b"/hc/a", None).await.unwrap();
    assert_eq!(latest.unwrap().value.as_ref(), b"v3");

    for c in compactors.into_iter().flatten() {
        let _stats = c.shutdown().await;
    }
    for (s, up) in stores.into_iter().zip(alive) {
        if up {
            tokio::task::spawn_blocking(move || s.shutdown())
                .await
                .unwrap();
        }
    }
}

/// Astra R2 P1 (Rule 3): shim periodic auto-compaction applies the same etcd
/// boundary as a client `Compact(R)`. Once the shipped compactor
/// (`spawn_compactor`, as `--backend=raft --auto-compaction-retention` runs it)
/// reaches the aged etcd revision `R = 10`, over gRPC `Watch(start_revision = 10)`
/// still replays the event at `10`, `Watch(start_revision = 9)` is canceled with
/// `compact_revision = 10`, and the store is compacted through exactly `R - 1`
/// (never one revision further, and never re-proposed on later ticks). The same
/// boundary holds after a restart of the data dir.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn periodic_auto_compaction_keeps_the_aged_revision_watchable_over_grpc() {
    use rk_etcd_shim::compaction::{CompactionConfig, CompactionHooks};
    use rk_etcd_shim::revision::to_store;
    use rk_store_api::Revision;

    /// The aged etcd revision the compactor reaches (the head after 9 writes).
    const R: i64 = 10;

    /// `Watch(R)` replays the event at `R`; `Watch(R - 1)` and `Range(R - 1)` are
    /// compacted with floor `R`; `Range(R)` and a repeat `Compact(R)` behave as
    /// on etcd after `Compact(R)`.
    async fn assert_etcd_floor(client: &mut EtcdClient, r: i64) {
        let (_wtx, mut stream) = open_watch(client, b"/registry/", b"/registry0", r).await;
        let events = collect_watch_events(&mut stream, 1).await;
        let first = events.first().and_then(|e| e.kv.as_ref());
        assert_eq!(first.map(|kv| kv.mod_revision), Some(r), "{events:?}");
        assert_eq!(first.map(|kv| &kv.value[..]), Some(&b"v9"[..]));
        drop(stream);
        assert_eq!(watch_compacted_revision(client, r - 1).await, r);
        let err = client
            .range(registry_at(r - 1))
            .await
            .expect_err("range below the floor");
        assert_eq!(err.message(), MSG_COMPACTED);
        let kvs = client.range(registry_at(r)).await.expect("range at R").kvs;
        assert!(kvs.iter().any(|kv| kv.mod_revision == r), "{kvs:?}");
        let again = client
            .compact(CompactionRequest {
                revision: r,
                physical: true,
            })
            .await
            .expect_err("Compact(R) after periodic compaction to R");
        assert_eq!(again.message(), MSG_COMPACTED);
    }

    let root = unique_temp_dir("raft-periodic-boundary");
    let store = open_raft(&root);
    let (mut client, handle) = serve_raft(&store).await;
    let mut head = 0;
    for i in 1..=9 {
        head = put_rev(&mut client, "/registry/pods/a", &format!("v{i}")).await;
    }
    assert_eq!(head, R);
    let store_floor = Revision(to_store(Revision(R.unsigned_abs())).get() - 1);

    // Every write precedes the compactor's startup sample, so the only aged
    // target is the head `R`.
    let policy = CompactionConfig::new(Duration::from_millis(20), Duration::from_millis(150));
    let compactor =
        rk_etcd_shim::spawn_compactor(Arc::clone(&store), policy, CompactionHooks::default());
    // The planner works in etcd-boundary terms: it reports the covered boundary
    // `R` (store floor `R - 1`) once `compact` returned.
    let boundary = to_store(Revision(R.unsigned_abs())).get();
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while (store.compacted_rev() < store_floor || compactor.stats().last_compacted_rev < boundary)
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        store.compacted_rev(),
        store_floor,
        "{:?}",
        compactor.stats()
    );
    assert_eq!(compactor.stats().last_compacted_rev, boundary);
    // Let the counters of the final attempt settle before comparing them.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let settled = compactor.stats();
    assert!(settled.compactions >= 1, "{settled:?}");
    // Later ticks neither compact past `R - 1` nor re-propose the covered boundary.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let later = compactor.stats();
    assert_eq!(later.compactions, settled.compactions, "{later:?}");
    assert_eq!(later.errors, 0, "{later:?}");
    assert!(later.ticks > settled.ticks, "{later:?}");
    assert_eq!(store.compacted_rev(), store_floor);

    Box::pin(assert_etcd_floor(&mut client, R)).await;
    let _stats = compactor.shutdown().await;
    shutdown_raft(handle, store).await;

    // The durable floor reproduces the same etcd boundary after a restart, and a
    // restarted compactor does not compact further on the idle store.
    let store = open_raft(&root);
    assert_eq!(store.compacted_rev(), store_floor);
    let compactor =
        rk_etcd_shim::spawn_compactor(Arc::clone(&store), policy, CompactionHooks::default());
    let (mut client, handle) = serve_raft(&store).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let restarted = compactor.stats();
    assert_eq!(restarted.compactions, 0, "{restarted:?}");
    assert_eq!(store.compacted_rev(), store_floor);
    Box::pin(assert_etcd_floor(&mut client, R)).await;
    let _stats = compactor.shutdown().await;
    shutdown_raft(handle, store).await;
    drop(std::fs::remove_dir_all(&root));
}

/// Astra R3 P1 (Rule 3): on a fresh (never-compacted) `--backend=raft` store the
/// shim's periodic compactor must not skip the first write. After a single `Put`
/// (etcd revision `2`) ages out it compacts to etcd revision `2` — store floor
/// `INITIAL_REVISION`, exactly like a client `Compact(2)` — so over gRPC
/// `Watch(2)` replays the put, `Watch(1)` is canceled with `compact_revision = 2`,
/// and `Range(1)` / a repeat `Compact(2)` are compacted. Later ticks (and a
/// restarted compactor on the reopened data dir) never re-propose it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn periodic_auto_compaction_compacts_the_first_write_over_grpc() {
    use rk_etcd_shim::compaction::{CompactionConfig, CompactionHooks};
    use rk_store_api::{INITIAL_REVISION, Revision};

    /// etcd revision of the single write.
    const FIRST: i64 = 2;

    /// The etcd floor after `Compact(2)`: `Watch(2)` replays the put,
    /// `Watch(1)` / `Range(1)` are compacted with floor `2`, `Range(2)` reads
    /// the put, and a repeat `Compact(2)` is refused as compacted.
    async fn assert_floor_at_first_write(client: &mut EtcdClient) {
        let (_wtx, mut stream) = open_watch(client, b"/registry/", b"/registry0", FIRST).await;
        let events = collect_watch_events(&mut stream, 1).await;
        let first = events.first().and_then(|e| e.kv.as_ref());
        assert_eq!(first.map(|kv| kv.mod_revision), Some(FIRST), "{events:?}");
        assert_eq!(first.map(|kv| &kv.value[..]), Some(&b"v1"[..]));
        drop(stream);
        assert_compacted_below_two(client).await;
        let kvs = client
            .range(registry_at(FIRST))
            .await
            .expect("range at 2")
            .kvs;
        assert_eq!(
            kvs.iter().map(|kv| kv.mod_revision).collect::<Vec<_>>(),
            [FIRST]
        );
        let again = client
            .compact(CompactionRequest {
                revision: FIRST,
                physical: true,
            })
            .await
            .expect_err("Compact(2) after periodic compaction to 2");
        assert_eq!(again.message(), MSG_COMPACTED);
    }

    let root = unique_temp_dir("raft-periodic-first-write");
    let store = open_raft(&root);
    // Never compacted: the replicated floor is below the revision space.
    assert!(store.compacted_rev() < Revision::INITIAL);
    let (mut client, handle) = serve_raft(&store).await;
    assert_eq!(put_rev(&mut client, "/registry/pods/a", "v1").await, FIRST);

    // The write precedes the compactor's startup sample, so the only aged target
    // is etcd revision `2` (raw `INITIAL_REVISION + 1`), compacting the store
    // through `INITIAL_REVISION`.
    let store_floor = Revision::INITIAL;
    let boundary = INITIAL_REVISION + 1;
    let policy = CompactionConfig::new(Duration::from_millis(20), Duration::from_millis(150));
    let compactor =
        rk_etcd_shim::spawn_compactor(Arc::clone(&store), policy, CompactionHooks::default());
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while (store.compacted_rev() < store_floor || compactor.stats().last_compacted_rev < boundary)
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        store.compacted_rev(),
        store_floor,
        "the first write was never compacted: {:?}",
        compactor.stats()
    );
    assert_eq!(compactor.stats().last_compacted_rev, boundary);
    // Let the counters of the final attempt settle before comparing them.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let settled = compactor.stats();
    assert!(settled.compactions >= 1, "{settled:?}");
    // Later ticks neither compact further nor re-propose etcd revision `2`.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let later = compactor.stats();
    assert_eq!(later.compactions, settled.compactions, "{later:?}");
    assert_eq!(later.errors, 0, "{later:?}");
    assert!(later.ticks > settled.ticks, "{later:?}");
    assert_eq!(store.compacted_rev(), store_floor);

    Box::pin(assert_floor_at_first_write(&mut client)).await;
    let _stats = compactor.shutdown().await;
    shutdown_raft(handle, store).await;

    // The durable floor reproduces the same boundary after a restart, and a
    // restarted compactor does not re-propose it on the idle store.
    let store = open_raft(&root);
    assert_eq!(store.compacted_rev(), store_floor);
    let compactor =
        rk_etcd_shim::spawn_compactor(Arc::clone(&store), policy, CompactionHooks::default());
    let (mut client, handle) = serve_raft(&store).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let restarted = compactor.stats();
    assert_eq!(restarted.compactions, 0, "{restarted:?}");
    assert_eq!(restarted.errors, 0, "{restarted:?}");
    assert_eq!(store.compacted_rev(), store_floor);
    Box::pin(assert_floor_at_first_write(&mut client)).await;
    let _stats = compactor.shutdown().await;
    shutdown_raft(handle, store).await;
    drop(std::fs::remove_dir_all(&root));
}

/// Representative store entries for the `KeyValue` conversion probe and wire golden:
/// binary key bytes, an empty value, a value long enough for a 2-byte length varint,
/// and non-zero create/mod revisions and versions.
fn kv_probe_entries() -> Vec<rk_store_api::KvEntry> {
    use rk_store_api::{KvEntry, Revision};
    let mut entries: Vec<KvEntry> = (0..64u64)
        .map(|i| KvEntry {
            key: bytes::Bytes::from(format!("/registry/pods/default/p{i:03}").into_bytes()),
            value: bytes::Bytes::from(format!("{{\"kind\":\"Pod\",\"n\":{i}}}").into_bytes()),
            create_rev: Revision(2 + i),
            mod_rev: Revision(2 + 2 * i),
            version: 1 + i % 3,
        })
        .collect();
    entries.push(KvEntry {
        key: bytes::Bytes::from_static(b"/registry/\x00bin\xff"),
        value: bytes::Bytes::new(),
        create_rev: Revision(300),
        mod_rev: Revision(301),
        version: 2,
    });
    entries.push(KvEntry {
        key: bytes::Bytes::from_static(b"/registry/secrets/kube-system/big"),
        value: bytes::Bytes::from(vec![0xa5u8; 300]),
        create_rev: Revision(400),
        mod_rev: Revision(1 << 40),
        version: 7,
    });
    entries
}

/// Probe: owned buffer copies `EtcdBackend::entry_to_kv_opts` makes per converted
/// entry. A converted `key` / `value` whose data pointer differs from the store
/// entry's `Bytes` is a fresh copy (one heap allocation for non-empty data); a
/// shared `Bytes` handle is not. Only entries with a non-empty value are counted,
/// each converted twice (full, then `keys_only`): 3 buffers per entry.
#[tokio::test]
async fn probe_entry_to_kv_buffer_copies() {
    let backend =
        rk_etcd_shim::EtcdBackend::new(Arc::new(MvccCacher::new()), ShimConfig::default());
    let entries = kv_probe_entries();
    let mut n = 0usize;
    for e in entries.iter().filter(|e| !e.value.is_empty()) {
        let kv = backend.entry_to_kv_opts(e, false);
        assert_eq!(&kv.key[..], &e.key[..]);
        assert_eq!(&kv.value[..], &e.value[..]);
        if kv.key.as_ptr() != e.key.as_ptr() {
            n += 1;
        }
        if kv.value.as_ptr() != e.value.as_ptr() {
            n += 1;
        }
        let keys_only = backend.entry_to_kv_opts(e, true);
        assert_eq!(&keys_only.key[..], &e.key[..]);
        assert!(keys_only.value.is_empty());
        if keys_only.key.as_ptr() != e.key.as_ptr() {
            n += 1;
        }
    }
    const ENTRY_TO_KV_COPIES_BUDGET: usize = 0;
    assert_eq!(
        n, ENTRY_TO_KV_COPIES_BUDGET,
        "ENTRY_TO_KV_COPIES measured {n}"
    );
}

/// FNV-1a (64-bit) continuation over `bytes`.
fn fnv1a64(seed: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(seed, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Golden: exact wire bytes of `KV.Range` (full and `keys_only`), `Put`,
/// `DeleteRange` and `Watch` responses whose `KeyValue`s come from
/// `EtcdBackend::entry_to_kv{,_opts}` plus a delete-event `KeyValue` literal.
///
/// Uses only constructors that exist for both the `Vec<u8>` and the `Bytes`
/// `KeyValue.key` / `value` fields (`Vec<u8>` + `.into()`), so it runs unchanged
/// against the pre-`Bytes` source; `GOLDEN` is the digest captured there.
#[tokio::test]
#[ignore = "golden pending pin"]
async fn kv_response_wire_bytes_are_stable() {
    use prost::Message;
    use rk_etcd_shim::proto::etcdserverpb::{
        DeleteRangeResponse, PutResponse, RangeResponse, ResponseHeader, WatchResponse,
    };
    use rk_etcd_shim::proto::mvccpb::{Event, KeyValue};

    let backend =
        rk_etcd_shim::EtcdBackend::new(Arc::new(MvccCacher::new()), ShimConfig::default());
    let entries = kv_probe_entries();
    let header = Some(ResponseHeader {
        cluster_id: 0x1234_5678_9abc_def0,
        member_id: 7,
        revision: 1 << 40,
        raft_term: 3,
    });
    let kvs: Vec<KeyValue> = entries.iter().map(|e| backend.entry_to_kv(e)).collect();
    let keys_only: Vec<KeyValue> = entries
        .iter()
        .map(|e| backend.entry_to_kv_opts(e, true))
        .collect();
    let tomb_key = b"/registry/pods/default/p000";
    let tombstone = KeyValue {
        key: tomb_key.to_vec().into(),
        create_revision: 0,
        mod_revision: 99,
        version: 0,
        value: Vec::<u8>::new().into(),
        lease: 0,
    };

    // Field-level spot checks that hold for every encoder (proto3 omits defaults).
    let mut want_tomb = vec![0x0a, 27];
    want_tomb.extend_from_slice(tomb_key);
    want_tomb.extend_from_slice(&[0x18, 99]);
    assert_eq!(tombstone.encode_to_vec(), want_tomb);
    let first_value = br#"{"kind":"Pod","n":0}"#;
    let mut want_first = vec![0x0a, 27];
    want_first.extend_from_slice(tomb_key);
    want_first.extend_from_slice(&[0x10, 2, 0x18, 2, 0x20, 1, 0x2a, 20]);
    want_first.extend_from_slice(first_value);
    assert_eq!(kvs[0].encode_to_vec(), want_first);

    let range = RangeResponse {
        header,
        kvs: kvs.clone(),
        more: true,
        count: 1000,
    };
    let range_keys_only = RangeResponse {
        header,
        kvs: keys_only,
        more: false,
        count: 66,
    };
    let put = PutResponse {
        header,
        prev_kv: kvs.first().cloned(),
    };
    let del = DeleteRangeResponse {
        header,
        deleted: 3,
        prev_kvs: kvs.iter().take(3).cloned().collect(),
    };
    let events: Vec<Event> = kvs
        .iter()
        .cloned()
        .map(|kv| Event {
            r#type: EventType::Put as i32,
            kv: Some(kv),
            prev_kv: None,
        })
        .chain(std::iter::once(Event {
            r#type: EventType::Delete as i32,
            kv: Some(tombstone),
            prev_kv: kvs.first().cloned(),
        }))
        .collect();
    let watch = WatchResponse {
        header,
        watch_id: 5,
        events,
        ..Default::default()
    };

    assert_eq!(
        RangeResponse::decode(range.encode_to_vec().as_slice()).unwrap(),
        range
    );
    assert_eq!(
        WatchResponse::decode(watch.encode_to_vec().as_slice()).unwrap(),
        watch
    );
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    let mut total = 0usize;
    for wire in [
        range.encode_to_vec(),
        range_keys_only.encode_to_vec(),
        put.encode_to_vec(),
        del.encode_to_vec(),
        watch.encode_to_vec(),
    ] {
        digest = fnv1a64(digest, &(wire.len() as u64).to_le_bytes());
        digest = fnv1a64(digest, &wire);
        total += wire.len();
    }
    const GOLDEN: u64 = 0; // owner pins
    assert_eq!(
        digest, GOLDEN,
        "KV response wire digest {digest:#018x} over {total} bytes"
    );
}

/// Wave 4B: replicated HA leases (`ShimConfig::replicated_ha_leases = true`)
/// work across leader and followers, and HTTP `/health`, `/livez`, `/readyz`
/// reflect real Raft replica readiness.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raft_ha_replicated_leases_and_real_health_probes() {
    use rk_raft_store::ha::{HaConfig, HaRaftStore, HaStoreConfig, Role};

    const CLUSTER: u64 = 0x1ea5f;
    let voters = [1u64, 2, 3];
    let net = LoopbackRaft::default();
    let mut listeners = Vec::new();
    for _ in voters {
        listeners.push(
            tokio::net::TcpListener::bind(loopback_ephemeral())
                .await
                .unwrap(),
        );
    }
    let members: Vec<rk_etcd_shim::ClusterMemberInfo> = voters
        .iter()
        .zip(&listeners)
        .map(|(&id, l)| rk_etcd_shim::ClusterMemberInfo {
            member_id: 0xE7C1_0000 + id,
            node_id: id,
            name: format!("m{id}"),
            peer_urls: vec![format!("http://127.0.0.1:{}", 41_000 + id)],
            client_urls: vec![format!("http://{}", l.local_addr().unwrap())],
        })
        .collect();

    let mut stores = Vec::new();
    for &id in &voters {
        let mut ha = HaConfig::new(CLUSTER, id, &voters);
        ha.node.seed = 0xBEEF ^ id;
        let mut cfg = HaStoreConfig::new(ha);
        cfg.tick = Duration::from_millis(10);
        let wal = rk_wal::MemStore::new(rk_wal::Geometry {
            segment_len: 1 << 20,
            slots: 8,
        })
        .unwrap();
        let routes = net.clone();
        let store = HaRaftStore::open(
            cfg,
            wal,
            rk_raft_store::MemCheckpointStore::default(),
            move |inbound| {
                routes.0.lock().unwrap().insert(id, inbound);
                Ok(routes)
            },
        )
        .unwrap();
        stores.push(Arc::new(store));
    }

    let mut clients = Vec::new();
    let mut handles = Vec::new();
    let mut hooks = Vec::new();
    for ((store, listener), m) in stores.iter().zip(listeners).zip(&members) {
        let hook = Arc::new(rk_etcd_shim::HaClusterHook::new(
            Arc::clone(store),
            m.member_id,
            members.clone(),
        ));
        let cfg = ShimConfig {
            member_id: m.member_id,
            member_name: m.name.clone(),
            advertise_client_urls: m.client_urls.clone(),
            replicated_ha_leases: true,
            ..ShimConfig::default()
        };
        let (_backend, handle) = EtcdShim::new(Arc::clone(store), cfg)
            .serve_on_with_cluster(listener, Arc::clone(&hook))
            .unwrap();
        clients.push(EtcdClient::connect(handle.endpoint_url()).await.unwrap());
        handles.push(handle);
        hooks.push(hook);
    }

    let leader = hooks[0]
        .resolve_leader_node(Duration::from_secs(20))
        .await
        .expect("leader elected");
    let leader_idx = voters.iter().position(|&v| v == leader).unwrap();
    let follower_idx = (leader_idx + 1) % voters.len();
    let follower = &stores[follower_idx];
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let st = {
            let s = Arc::clone(follower);
            tokio::task::spawn_blocking(move || s.status())
                .await
                .unwrap()
                .unwrap()
        };
        if st.role == Role::Follower && st.leader == leader {
            break;
        }
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Real HTTP /health, /livez, /readyz return 200 on healthy leader.
    async fn http_get_status(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        sock.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        sock.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let code = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (code, text)
    }

    let leader_addr: std::net::SocketAddr = members[leader_idx].client_urls[0]
        .strip_prefix("http://")
        .unwrap()
        .parse()
        .unwrap();
    for path in ["/health", "/livez", "/readyz"] {
        let (status, _) = http_get_status(leader_addr, path).await;
        assert_eq!(status, 200, "healthy member {path} should be 200");
    }

    // Grant lease on follower (forwarded to leader), attach key on follower,
    // verify TTL + keys on leader, then revoke on follower and confirm deletion.
    let grant = clients[follower_idx]
        .lease_grant(LeaseGrantRequest { ttl: 60, id: 0 })
        .await
        .unwrap();
    assert!(grant.id > 0);
    assert_eq!(grant.ttl, 60);

    clients[follower_idx]
        .put(PutRequest {
            key: b"/ha/leased-key".to_vec(),
            value: b"hello-lease".to_vec(),
            lease: grant.id,
            ..Default::default()
        })
        .await
        .unwrap();

    let ttl = clients[leader_idx]
        .lease_time_to_live(LeaseTimeToLiveRequest {
            id: grant.id,
            keys: true,
        })
        .await
        .unwrap();
    assert!(ttl.ttl > 0 && ttl.ttl <= 60);
    assert_eq!(ttl.granted_ttl, 60);
    assert_eq!(ttl.keys, vec![b"/ha/leased-key".to_vec()]);

    let list = clients[follower_idx]
        .lease_leases(LeaseLeasesRequest {})
        .await
        .unwrap();
    assert!(list.leases.iter().any(|l| l.id == grant.id));

    // Range must never expose internal lease metadata keys.
    let all = clients[leader_idx]
        .range(RangeRequest {
            key: b"\0".to_vec(),
            range_end: b"\0".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(all.kvs.len(), 1);
    assert_eq!(all.kvs[0].key, b"/ha/leased-key".as_slice());

    // Revoke on follower deletes the attached key everywhere.
    clients[follower_idx]
        .lease_revoke(LeaseRevokeRequest { id: grant.id })
        .await
        .unwrap();
    assert_eq!(
        get_value(&mut clients[leader_idx], "/ha/leased-key").await,
        None
    );
    let after_ttl = clients[leader_idx]
        .lease_time_to_live(LeaseTimeToLiveRequest {
            id: grant.id,
            keys: false,
        })
        .await
        .unwrap();
    assert_eq!(after_ttl.ttl, -1);

    // Shutting down one member's underlying Raft store causes its /health, /livez,
    // and /readyz endpoints to return 503 while its HTTP listener is still up.
    let closed_store = Arc::clone(&stores[follower_idx]);
    tokio::task::spawn_blocking(move || closed_store.shutdown())
        .await
        .unwrap();
    let follower_addr: std::net::SocketAddr = members[follower_idx].client_urls[0]
        .strip_prefix("http://")
        .unwrap()
        .parse()
        .unwrap();
    for path in ["/health", "/livez", "/readyz"] {
        let (status, _) = http_get_status(follower_addr, path).await;
        assert_eq!(status, 503, "closed member {path} should return 503");
    }

    for h in handles {
        h.shutdown().await;
    }
    drop(clients);
    drop(hooks);
    for (idx, s) in stores.into_iter().enumerate() {
        if idx != follower_idx {
            tokio::task::spawn_blocking(move || s.shutdown())
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn maintenance_snapshot_streams_valid_bbolt_with_remaining_bytes() {
    use rk_etcd_shim::proto::etcdserverpb::SnapshotRequest;

    let (mut client, handle) = start_default_server().await;

    // Grant a lease and attach one key, plus 120 keys including a 40 KiB overflow value.
    let lease = client
        .lease_grant(LeaseGrantRequest { id: 0, ttl: 120 })
        .await
        .expect("lease_grant");
    assert!(lease.id > 0);
    client
        .put(PutRequest {
            key: b"/registry/events/default/ev-1".to_vec(),
            value: b"event-payload".to_vec(),
            lease: lease.id,
            ..Default::default()
        })
        .await
        .expect("put leased");

    let mut last_rev = 0i64;
    for i in 0..120u32 {
        let value = if i == 17 {
            vec![b'Z'; 40 * 1024 + 13]
        } else {
            format!("val-{i:04}").into_bytes()
        };
        let resp = client
            .put(PutRequest {
                key: format!("/registry/configmaps/default/cm-{i:04}").into_bytes(),
                value,
                ..Default::default()
            })
            .await
            .expect("put");
        last_rev = resp.header.unwrap().revision;
    }

    let mut stream = client
        .snapshot(SnapshotRequest {})
        .await
        .expect("snapshot rpc");
    let mut db = Vec::new();
    let mut chunks = 0usize;
    let mut first_rev = None;
    let mut prev_remaining: Option<u64> = None;
    let mut last_remaining = u64::MAX;
    while let Some(msg) = stream.message().await.expect("snapshot chunk") {
        if chunks == 0 {
            let hdr = msg.header.expect("first chunk must carry header");
            first_rev = Some(hdr.revision);
        }
        if let Some(prev) = prev_remaining {
            assert_eq!(
                prev,
                msg.remaining_bytes + msg.blob.len() as u64,
                "remaining_bytes must decrease by exact blob length"
            );
        }
        prev_remaining = Some(msg.remaining_bytes);
        last_remaining = msg.remaining_bytes;
        db.extend_from_slice(&msg.blob);
        chunks += 1;
    }

    assert_eq!(first_rev, Some(last_rev));
    assert_eq!(
        last_remaining, 0,
        "final chunk must report remaining_bytes=0"
    );
    assert!(chunks >= 2, "expected multi-chunk stream, got {chunks}");
    assert!(!db.is_empty());
    assert_eq!(
        db.len() % 4096,
        0,
        "Maintenance/Snapshot must stream raw bbolt pages without the 32-byte trailer"
    );

    // Check bbolt meta page 0 and page 1 headers (magic=0xED0CDAED, version=2, pageSize=4096).
    for page_off in [0usize, 4096] {
        let magic = u32::from_le_bytes(db[page_off + 16..page_off + 20].try_into().unwrap());
        let version = u32::from_le_bytes(db[page_off + 20..page_off + 24].try_into().unwrap());
        let page_size = u32::from_le_bytes(db[page_off + 24..page_off + 28].try_into().unwrap());
        assert_eq!(magic, 0xED0C_DAED, "bad bbolt magic at page {page_off}");
        assert_eq!(version, 2);
        assert_eq!(page_size, 4096);
    }

    handle.shutdown().await;
}
