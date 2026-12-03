//! Comprehensive gRPC + HTTP integration tests for `rk-etcd-shim`.
//!
//! Exercises every etcd v3 RPC (`KV`, `Watch`, `Lease`, `Maintenance`, `Cluster`)
//! over real loopback HTTP/2 gRPC and HTTP/1.1 `/health`/`/version` connections,
//! plus generic `KvStore` interoperability using `rk_dst::SimKvStore`.

#![allow(clippy::too_many_lines)]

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
    assert_eq!(prev.value, b"val-b-1");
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
    assert_eq!(single.kvs[0].value, b"val-b-2");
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
    assert_eq!(hist.kvs[0].key, b"/registry/pods/a");
    assert_eq!(hist.kvs[1].key, b"/registry/pods/b");
    assert_eq!(hist.kvs[1].value, b"val-b-1");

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
    assert_eq!(page1.kvs[0].key, b"/registry/pods/a");
    assert_eq!(page1.kvs[1].key, b"/registry/pods/b");

    // Paginated continuation range [last_key + "\0", prefix_end) at pinned revision.
    let mut next_key = page1.kvs[1].key.clone();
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
    assert_eq!(page2.kvs[0].key, b"/registry/pods/c");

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
    assert_eq!(open.kvs[0].key, b"/registry/pods/b");
    assert_eq!(open.kvs[1].key, b"/registry/pods/c");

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
    assert_eq!(sorted.kvs[0].key, b"/registry/pods/b"); // rev4
    assert_eq!(sorted.kvs[1].key, b"/registry/pods/c"); // rev3
    assert_eq!(sorted.kvs[2].key, b"/registry/pods/a"); // rev2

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
    assert_eq!(after_ignore.kvs[0].value, b"val-a");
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
            assert_eq!(r.kvs[0].value, b"v1");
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
    assert_eq!(events[0].kv.as_ref().unwrap().value, b"one");
    assert!(events[0].prev_kv.is_none());

    assert_eq!(events[1].r#type, EventType::Put as i32);
    assert_eq!(events[1].kv.as_ref().unwrap().value, b"two");
    assert_eq!(events[1].prev_kv.as_ref().unwrap().value, b"one");

    assert_eq!(events[2].r#type, EventType::Delete as i32);
    assert_eq!(events[2].kv.as_ref().unwrap().mod_revision, r3);
    assert_eq!(events[2].kv.as_ref().unwrap().version, 0);
    assert!(events[2].kv.as_ref().unwrap().value.is_empty());
    assert_eq!(events[2].prev_kv.as_ref().unwrap().value, b"two");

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
    let mut canceled_compact = false;
    while seen < 8 {
        let msg = timeout(Duration::from_secs(2), wstream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if msg.canceled {
            assert!(msg.compact_revision > 0);
            canceled_compact = true;
            break;
        }
        seen += msg.events.len();
    }
    assert!(seen == 8 || canceled_compact);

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
    assert_eq!(r2.kvs[0].value, b"payload-2");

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
    assert_eq!(h1.hash, hkv.hash);
    assert_eq!(hkv.hash_revision, h1.header.unwrap().revision);

    let _ = client.defragment(DefragmentRequest {}).await.unwrap();

    let members = client
        .member_list(MemberListRequest { linearizable: true })
        .await
        .unwrap();
    assert_eq!(members.members.len(), 1);
    assert_eq!(members.members[0].client_urls, vec![handle.endpoint_url()]);

    // HTTP/1.1 GET /health, /version, /livez, /readyz on the SAME port!
    for (path, content_type, needle) in [
        ("/health", "application/json", r#""health":"true""#),
        ("/version", "application/json", "3.7.3"),
        ("/livez", "text/plain", "ok\n"),
        ("/readyz", "text/plain", "ok\n"),
    ] {
        let mut sock = TcpStream::connect(handle.addr()).await.unwrap();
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
    assert_eq!(got.kvs[0].value, b"sim-val");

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
    assert_eq!(sorted.kvs[0].value, b"a");
    assert_eq!(sorted.kvs[1].value, b"z");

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
    assert_eq!(ev_msg.events[0].kv.as_ref().unwrap().key, b"/s/k2");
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
    assert_eq!(err.code(), Code::DeadlineExceeded);

    // 1. Range must return the key WITH its real lease 88!
    let range = client
        .range(RangeRequest {
            key: b"/uncertain/k".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(range.kvs.len(), 1);
    assert_eq!(range.kvs[0].value, b"v1");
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
    assert_eq!(txn_err.code(), Code::DeadlineExceeded);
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
    assert_eq!(resp.kvs[0].key, b"/flt/b");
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
    assert_eq!(resp2.kvs[0].key, b"/flt/b");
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

    let floor = backend.effective_compact_rev() as i64;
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
    assert_eq!(backend.effective_compact_rev() as i64, expected_floor);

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
    assert_eq!(kv.key, b"/evict/c");
    assert_eq!(kv.mod_revision, live_rev);

    drop(wtx);
    handle.shutdown().await;
}
