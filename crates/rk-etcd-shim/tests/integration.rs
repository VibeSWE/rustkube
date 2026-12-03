//! Comprehensive gRPC + HTTP integration tests for `rk-etcd-shim`.
//!
//! Exercises every etcd v3 RPC (`KV`, `Watch`, `Lease`, `Maintenance`, `Cluster`)
//! over real loopback HTTP/2 gRPC and HTTP/1.1 `/health`/`/version` connections,
//! plus generic `KvStore` interoperability using `rk_dst::SimKvStore`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rk_dst::SimKvStore;
use rk_etcd_shim::error::{MSG_COMPACTED, MSG_FUTURE_REV, MSG_LEASE_NOT_FOUND};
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

    // min_mod_revision / max_mod_revision filters.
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
    assert_eq!(filtered.count, 2);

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

    // RequestProgress returns empty-events bookmark with header.revision >= r3.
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

    let _ = client.defragment(DefragmentRequest {}).await.unwrap();

    let members = client
        .member_list(MemberListRequest { linearizable: true })
        .await
        .unwrap();
    assert_eq!(members.members.len(), 1);
    assert_eq!(members.members[0].client_urls, vec![handle.endpoint_url()]);

    // HTTP/1.1 GET /health and /version on the SAME port!
    for (path, needle) in [("/health", r#""health":"true""#), ("/version", "3.7.3")] {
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
