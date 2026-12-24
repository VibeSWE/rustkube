//! `shardSelector` (`ShardedListAndWatch`, on by default since v1.38), ported
//! from upstream `test/integration/apiserver/sharding_test.go`: LIST, WATCH
//! and DELETECOLLECTION of typed and custom resources return exactly the
//! objects whose uid / namespace hashes into the shard, lists echo the
//! selector in `metadata.shardInfo`, and a malformed selector is a `400`.

use core::task::{Context, Poll, Waker};
use std::collections::BTreeSet;

use rk_api_core::ConfigMapList;
use rk_api_meta::PartialObjectMetadataList;
use rk_apiserver::ApiPipeline;
use rk_apiserver::rest::{RestReply, WatchResponse};
use rk_mvcc_cacher::MvccCacher;
use rk_wire::{DecodeOptions, Method, WireFormat};
use serde_json::{Value, json};

use crate::common::{call, call_raw, esc, json_of};
use crate::crd::{WIDGETS, api, create_crd, widget};

type Api = ApiPipeline<MvccCacher>;

const CMS: &str = "/api/v1/namespaces/default/configmaps";
const JSON: &str = "application/json";
const PROTOBUF: &str = "application/vnd.kubernetes.protobuf";
const PARTIAL: &str = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1";
const PARTIAL_PROTOBUF: &str =
    "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1";
const TABLE: &str = "application/json;as=Table;g=meta.k8s.io;v=v1";

/// The shared range arithmetic of upstream's `calculateShardRange`.
fn bounds(index: u128, total: u128) -> (u128, u128) {
    let span = (1 << 64) / total;
    let end = if index + 1 == total {
        1 << 64
    } else {
        span * (index + 1)
    };
    (span * index, end)
}

fn selector(field: &str, index: u128, total: u128) -> String {
    let (start, end) = bounds(index, total);
    format!("shardRange(object.metadata.{field}, '{start:#018x}', '{end:#018x}')")
}

/// `hash/fnv` `New64a`, independent of the server's own.
fn in_shard(value: &str, index: u128, total: u128) -> bool {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for b in value.bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let (start, end) = bounds(index, total);
    (start..end).contains(&u128::from(hash))
}

fn cm(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name}})
}

fn post(a: &Api, path: &str, body: &Value) -> Value {
    let (code, o) = json_of(call(a, Method::Post, path, body));
    assert_eq!(code, 201, "{o}");
    o
}

fn get(a: &Api, target: &str, accept: &str) -> Value {
    let (code, o) = json_of(call_raw(a, Method::Get, target, &[], "", accept));
    assert_eq!(code, 200, "{target}: {o}");
    o
}

fn get_protobuf<M: rk_api_meta::schema::Message>(a: &Api, target: &str, accept: &str) -> M {
    let r = match call_raw(a, Method::Get, target, &[], "", accept) {
        RestReply::Response(r) => r,
        other => panic!("{target}: {:?}", json_of(other)),
    };
    assert_eq!(r.code, 200, "{target}");
    let opts = DecodeOptions::default();
    rk_wire::decode(&r.body, WireFormat::Protobuf, &opts, &mut Vec::new()).unwrap()
}

fn uid(o: &Value) -> String {
    o["metadata"]["uid"].as_str().unwrap().to_owned()
}

fn uids(list: &Value) -> BTreeSet<String> {
    let items = list["items"].as_array().unwrap();
    let out: BTreeSet<_> = items.iter().map(uid).collect();
    assert_eq!(out.len(), items.len(), "an item is listed twice");
    out
}

/// An API with 20 ConfigMaps and 20 widgets, as `(collection, uids)`.
fn populated() -> (Api, [(&'static str, BTreeSet<String>); 2]) {
    let a = api();
    create_crd(&a);
    let names: Vec<_> = (0..20).map(|i| format!("o{i:02}")).collect();
    let cms = names.iter().map(|n| uid(&post(&a, CMS, &cm(n)))).collect();
    let widgets = names
        .iter()
        .map(|n| uid(&post(&a, WIDGETS, &widget(n, 1))))
        .collect();
    (a, [(CMS, cms), (WIDGETS, widgets)])
}

/// Upstream `TestShardedList` (typed, custom resource and metadata clients).
#[test]
fn every_object_is_listed_by_exactly_one_shard() {
    let (a, collections) = populated();
    for (path, created) in &collections {
        for accept in [JSON, PARTIAL] {
            let mut found = BTreeSet::new();
            for shard in 0..3 {
                let sel = selector("uid", shard, 3);
                let list = get(&a, &format!("{path}?shardSelector={}", esc(&sel)), accept);
                assert_eq!(list["metadata"]["shardInfo"], json!({"selector": sel}));
                let got = uids(&list);
                assert!(got.iter().all(|u| in_shard(u, shard, 3)), "{path} {shard}");
                assert!(found.is_disjoint(&got), "{path}: in two shards");
                found.extend(got);
            }
            assert_eq!(&found, created, "{path} {accept}");
        }
        // `TestShardedListComplete`: an unsharded list has no shardInfo.
        for target in [(*path).to_owned(), format!("{path}?shardSelector=")] {
            let list = get(&a, &target, JSON);
            assert_eq!(&uids(&list), created);
            assert_eq!(list["metadata"].get("shardInfo"), None);
        }
        // The table convertors do not copy shardInfo; the rows are sharded.
        let sel = esc(&selector("uid", 0, 3));
        let table = get(&a, &format!("{path}?shardSelector={sel}"), TABLE);
        let want = created.iter().filter(|u| in_shard(u, 0, 3)).count();
        assert_eq!(table["rows"].as_array().unwrap().len(), want);
        assert_eq!(table["metadata"].get("shardInfo"), None);
    }
}

/// Protobuf lists, whose stored bytes are otherwise spliced unfiltered.
#[test]
fn protobuf_lists_are_sharded() {
    let (a, [(cms, created), (widgets, created_widgets)]) = populated();
    let raw = selector("uid", 1, 2);
    let sel = esc(&raw);
    let want = |all: &BTreeSet<String>| -> BTreeSet<String> {
        all.iter().filter(|u| in_shard(u, 1, 2)).cloned().collect()
    };
    let l: ConfigMapList = get_protobuf(&a, &format!("{cms}?shardSelector={sel}"), PROTOBUF);
    assert_eq!(l.metadata.shard_info.unwrap().selector, raw);
    let got = l.items.into_iter().flatten().map(|i| i.metadata.uid);
    assert_eq!(got.collect::<BTreeSet<_>>(), want(&created));
    for (path, all) in [(cms, &created), (widgets, &created_widgets)] {
        let target = format!("{path}?shardSelector={sel}");
        let l: PartialObjectMetadataList = get_protobuf(&a, &target, PARTIAL_PROTOBUF);
        assert_eq!(l.metadata.shard_info.unwrap().selector, raw);
        let got = l.items.into_iter().flatten().map(|i| i.metadata.uid);
        assert_eq!(got.collect::<BTreeSet<_>>(), want(all));
    }
}

/// A shard is paginated like any selector: whole pages, no
/// `remainingItemCount`, the selector echoed on every page.
#[test]
fn sharded_lists_paginate() {
    let (a, collections) = populated();
    let raw = selector("uid", 0, 2);
    let sel = esc(&raw);
    for (path, created) in &collections {
        let mut found = BTreeSet::new();
        let mut cont = String::new();
        loop {
            let target = format!("{path}?limit=2&shardSelector={sel}&continue={}", esc(&cont));
            let list = get(&a, &target, JSON);
            assert_eq!(list["metadata"]["shardInfo"]["selector"], raw.as_str());
            assert_eq!(list["metadata"].get("remainingItemCount"), None);
            let got = uids(&list);
            found.extend(got.iter().cloned());
            match list["metadata"]["continue"].as_str() {
                Some(c) => cont = c.to_owned(),
                None => break,
            }
            assert_eq!(got.len(), 2, "{path}: short page before the end");
        }
        let want = created.iter().filter(|u| in_shard(u, 0, 2)).cloned();
        assert_eq!(found, want.collect::<BTreeSet<_>>(), "{path}");
    }
}

/// Upstream `TestShardedListByNamespace`.
#[test]
fn shards_by_namespace() {
    let a = api();
    for i in 0..10 {
        post(
            &a,
            &format!("/api/v1/namespaces/ns-{i}/configmaps"),
            &cm("c"),
        );
    }
    let mut found = BTreeSet::new();
    for shard in 0..3 {
        let sel = esc(&selector("namespace", shard, 3));
        let list = get(&a, &format!("/api/v1/configmaps?shardSelector={sel}"), JSON);
        for item in list["items"].as_array().unwrap() {
            let ns = item["metadata"]["namespace"].as_str().unwrap();
            assert!(in_shard(ns, shard, 3), "{ns} in shard {shard}");
            assert!(found.insert(ns.to_owned()), "{ns} in two shards");
        }
    }
    assert_eq!(found.len(), 10);
}

fn open(a: &Api, target: &str) -> WatchResponse {
    match call_raw(a, Method::Get, target, &[], "", JSON) {
        RestReply::Watch(w) => w,
        other => panic!("{target}: {:?}", json_of(other)),
    }
}

/// `TYPE uid` of every event now available.
fn events(w: &mut WatchResponse) -> BTreeSet<String> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut out = BTreeSet::new();
    while let Poll::Ready(Some(ev)) = w.stream.poll_out(&mut cx) {
        let o: Value = serde_json::from_slice(&ev.body).unwrap();
        out.insert(format!("{} {}", ev.event.as_str(), uid(&o)));
    }
    out
}

/// Upstream `TestShardedWatch`: each shard sees exactly its own objects'
/// ADDED, MODIFIED and DELETED events, initial and live.
#[test]
fn every_event_is_watched_by_exactly_one_shard() {
    let (a, collections) = populated();
    for (path, created) in &collections {
        let mut watches: Vec<_> = (0..2)
            .map(|shard| {
                let sel = esc(&selector("uid", shard, 2));
                open(&a, &format!("{path}?watch=1&shardSelector={sel}"))
            })
            .collect();
        let mut expect = |kind: &str, created: &BTreeSet<String>| {
            for (w, shard) in watches.iter_mut().zip(0..) {
                let want = created.iter().filter(|u| in_shard(u, shard, 2));
                let want: BTreeSet<_> = want.map(|u| format!("{kind} {u}")).collect();
                assert_eq!(events(w), want, "{path} shard {shard} {kind}");
            }
        };
        expect("ADDED", created);
        let live: BTreeSet<_> = (0..10)
            .map(|i| {
                let name = format!("live{i}");
                let body = if *path == CMS {
                    cm(&name)
                } else {
                    widget(&name, 1)
                };
                uid(&post(&a, path, &body))
            })
            .collect();
        expect("ADDED", &live);
        for i in 0..10 {
            let patch = json!({"metadata": {"annotations": {"updated": "true"}}});
            let target = format!("{path}/live{i}");
            let (code, o) = json_of(call(&a, Method::Patch, &target, &patch));
            assert_eq!(code, 200, "{o}");
        }
        expect("MODIFIED", &live);
        for i in 0..10 {
            let target = format!("{path}/live{i}");
            let (code, o) = json_of(call(&a, Method::Delete, &target, &Value::Null));
            assert_eq!(code, 200, "{o}");
        }
        expect("DELETED", &live);
    }
}

/// DELETECOLLECTION decodes the same `ListOptions`: a client asking to delete
/// one shard must not lose the others.
#[test]
fn delete_collection_deletes_only_the_shard() {
    let (a, collections) = populated();
    let raw = selector("uid", 0, 2);
    let sel = esc(&raw);
    for (path, created) in &collections {
        let target = format!("{path}?shardSelector={sel}");
        let (code, list) = json_of(call(&a, Method::Delete, &target, &Value::Null));
        assert_eq!(code, 200, "{list}");
        assert_eq!(list["metadata"]["shardInfo"]["selector"], raw.as_str());
        let kept = created.iter().filter(|u| !in_shard(u, 0, 2)).cloned();
        assert_eq!(uids(&get(&a, path, JSON)), kept.collect::<BTreeSet<_>>());
    }
}

/// Upstream `TestShardedInvalidSelector`, and DELETECOLLECTION.
#[test]
fn invalid_selectors_are_bad_requests() {
    let (a, collections) = populated();
    let half = "'0x8000000000000000'";
    for (sel, want) in [
        (
            "invalidSelector()".to_owned(),
            "unsupported function \"invalidSelector\"; only shardRange() and || are allowed",
        ),
        (
            format!("shardRange(object.metadata.invalidField, '0x0000000000000000', {half})"),
            "unsupported field path \"object.metadata.invalidField\"; supported: object.metadata.uid, object.metadata.namespace",
        ),
        (
            format!("shardRange(object.metadata.uid, {half}, '0x0000000000000000')"),
            "shard range start 0x8000000000000000 must be less than end 0x0000000000000000",
        ),
        (
            format!("shardRange(object.metadata.uid, 'not-hex', {half})"),
            "hexStart must have '0x' prefix, got \"not-hex\"",
        ),
        (
            " ".to_owned(),
            "empty shard selector is not allowed; omit the parameter for unfiltered lists",
        ),
    ] {
        let sel = esc(&sel);
        for (path, created) in &collections {
            for (method, query) in [
                (Method::Get, "?"),
                (Method::Get, "?watch=1&"),
                (Method::Delete, "?"),
            ] {
                let target = format!("{path}{query}shardSelector={sel}");
                let (code, o) = json_of(call(&a, method, &target, &Value::Null));
                assert_eq!(code, 400, "{target}: {o}");
                assert_eq!(o["reason"], "BadRequest");
                assert_eq!(o["message"], format!("invalid shard selector: {want}"));
            }
            assert_eq!(&uids(&get(&a, path, JSON)), created, "nothing deleted");
        }
    }
}
