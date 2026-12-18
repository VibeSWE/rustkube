//! `rustkube migrate import-snapshot` against fully synthetic sources built here:
//! an etcd v3 bbolt snapshot (branch + leaf pages, inline `meta` bucket, tombstones,
//! leases, SHA-256 trailer), a kine SQLite `state.db` (interior + leaf b-tree pages,
//! overflow chains) plus a `-wal` holding committed and uncommitted frames, and a
//! JSON bundle. The imported data dir is opened exactly like the server opens it.

#![allow(clippy::cast_possible_truncation)]
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use rk_apiserver::ApiKind;
use rk_apiserver::kind::types::{ConfigMap, Service};
use rk_raft_store::{RaftConfig, RaftStore};
use rk_store_api::{INITIAL_REVISION, KvEntry, Revision};
use rk_wal::LinuxStoreConfig;
use rustkube::migrate::plan::{self, BOOTSTRAP_MARKER_IN_PROGRESS, BOOTSTRAP_MARKER_KEY};
use rustkube::migrate::source::{Format, Source, SourceKv};
use serde_json::{Value, json};

use super::{cli, s, test_dir, wal};

mod integrity;

// ---------------------------------------------------------------- event log

enum Op {
    Put(Vec<u8>),
    Del,
}

pub(super) struct Ev {
    rev: u64,
    key: String,
    op: Op,
    lease: i64,
}

pub(super) fn put(rev: u64, key: &str, value: Vec<u8>) -> Ev {
    Ev {
        rev,
        key: key.to_owned(),
        op: Op::Put(value),
        lease: 0,
    }
}

const COMPACTED: u64 = 4;

fn crd(
    group: &str,
    plural: &str,
    kind: &str,
    namespaced: bool,
    versions: &[(&str, bool)],
    uid: &str,
) -> Vec<u8> {
    let schema = json!({"type": "object", "properties": {
        "spec": {"type": "object", "properties": {
            "size": {"type": "integer", "minimum": 0},
            "replicas": {"type": "integer"},
            "color": {"type": "string"}}},
        "status": {"type": "object", "properties": {
            "phase": {"type": "string"},
            "replicas": {"type": "integer"}}}}});
    let vers: Vec<Value> = versions
        .iter()
        .map(|(v, storage)| {
            json!({"name": v, "served": true, "storage": storage,
                "schema": {"openAPIV3Schema": schema},
                "subresources": {"status": {}, "scale": {
                    "specReplicasPath": ".spec.replicas", "statusReplicasPath": ".status.replicas"}}})
        })
        .collect();
    let name = format!("{plural}.{group}");
    let obj = json!({
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": name, "uid": uid, "generation": 1,
            "creationTimestamp": "2026-01-02T03:04:05Z"},
        "spec": {"group": group, "scope": if namespaced { "Namespaced" } else { "Cluster" },
            "names": {"plural": plural, "singular": kind.to_lowercase(), "kind": kind,
                "listKind": format!("{kind}List")},
            "versions": vers, "conversion": {"strategy": "None"}},
        "status": {"acceptedNames": {"plural": plural, "singular": kind.to_lowercase(), "kind": kind,
                "listKind": format!("{kind}List")},
            "storedVersions": [versions.iter().find(|v| v.1).unwrap().0],
            "conditions": [
                {"type": "NamesAccepted", "status": "True", "reason": "NoConflicts", "message": "",
                 "lastTransitionTime": "2026-01-02T03:04:05Z"},
                {"type": "Established", "status": "True", "reason": "InitialNamesAccepted", "message": "",
                 "lastTransitionTime": "2026-01-02T03:04:05Z"}]}
    });
    serde_json::to_vec(&obj).unwrap()
}

fn cr(
    av: &str,
    kind: &str,
    ns: Option<&str>,
    name: &str,
    uid: &str,
    spec: Value,
    status: Option<Value>,
) -> Vec<u8> {
    let mut meta = json!({"name": name, "uid": uid, "labels": {"app": "import"},
        "creationTimestamp": "2026-01-02T03:04:05Z", "generation": 1});
    if let Some(ns) = ns {
        meta["namespace"] = json!(ns);
    }
    let mut obj = json!({"apiVersion": av, "kind": kind, "metadata": meta});
    obj["spec"] = spec;
    if let Some(st) = status {
        obj["status"] = st;
    }
    serde_json::to_vec(&obj).unwrap()
}

/// The ConfigMap's storage protobuf, produced by the API server's own codec.
fn configmap_pb(ns: &str, name: &str, uid: &str) -> Vec<u8> {
    let j = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": name, "namespace": ns, "uid": uid, "labels": {"tier": "pb"},
            "creationTimestamp": "2026-01-02T03:04:05Z"},
        "data": {"k": "v", "big": "x".repeat(6000)}});
    let mut w = Vec::new();
    let mut cm: ConfigMap = rk_wire::decode_json(
        &serde_json::to_vec(&j).unwrap(),
        &rk_wire::DecodeOptions::default(),
        &mut w,
    )
    .unwrap();
    let mut out = Vec::new();
    cm.encode_for_storage(&mut out).unwrap();
    assert!(out.starts_with(b"k8s\0"));
    out
}

const SVC_UID: &str = "5e7c0000-0000-4000-8000-000000000007";

fn history(with_rejects: bool) -> Vec<Ev> {
    let wv = [("v1beta1", false), ("v1", true)];
    let mut h = vec![
        put(2, "/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.example.com",
            crd("example.com", "widgets", "Widget", true, &wv, "c0000000-0000-4000-8000-000000000002")),
        put(3, "/registry/apiextensions.k8s.io/customresourcedefinitions/gadgets.example.com",
            crd("example.com", "gadgets", "Gadget", false, &[("v1", true)], "c0000000-0000-4000-8000-000000000003")),
        put(4, "/registry/namespaces/demo", serde_json::to_vec(&json!({"apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": "demo", "uid": "a0000000-0000-4000-8000-000000000004",
                "creationTimestamp": "2026-01-02T03:04:05Z"},
            "spec": {"finalizers": ["kubernetes"]}, "status": {"phase": "Active"}})).unwrap()),
        put(5, "/registry/example.com/widgets/demo/w1",
            cr("example.com/v1", "Widget", Some("demo"), "w1", "b0000000-0000-4000-8000-000000000005",
                json!({"size": 1, "replicas": 1}), None)),
        put(6, "/registry/configmaps/demo/cm1", configmap_pb("demo", "cm1", "a0000000-0000-4000-8000-000000000006")),
        put(7, "/registry/services/specs/demo/web", serde_json::to_vec(&json!({"apiVersion": "v1", "kind": "Service",
            "metadata": {"name": "web", "namespace": "demo", "uid": SVC_UID,
                "creationTimestamp": "2026-01-02T03:04:05Z"},
            "spec": {"type": "NodePort", "clusterIP": "10.96.0.50", "clusterIPs": ["10.96.0.50"],
                "selector": {"app": "web"},
                "ports": [{"port": 80, "targetPort": 8080, "nodePort": 30080, "protocol": "TCP"}]}})).unwrap()),
        put(8, "/registry/example.com/gadgets/g1",
            cr("example.com/v1", "Gadget", None, "g1", "b0000000-0000-4000-8000-000000000008", json!({"color": "red"}), None)),
        put(9, "/registry/example.com/widgets/demo/w1",
            cr("example.com/v1", "Widget", Some("demo"), "w1", "b0000000-0000-4000-8000-000000000005",
                json!({"size": 3, "replicas": 2}), Some(json!({"phase": "Ready", "replicas": 2})))),
        put(10, "/registry/configmaps/demo/gone", configmap_pb("demo", "gone", "a0000000-0000-4000-8000-000000000010")),
        Ev { rev: 11, key: "/registry/configmaps/demo/gone".to_owned(), op: Op::Del, lease: 0 },
        Ev { rev: 12, key: "/registry/events/demo/ev1".to_owned(), op: Op::Put(b"{}".to_vec()), lease: 7 },
        put(13, "/bootstrap/0123abcd", b"k3s-bootstrap".to_vec()),
        put(14, "/registry/services/specs/default/kubernetes", b"{}".to_vec()),
        put(15, "/registry/ranges/serviceips", b"{}".to_vec()),
        put(16, "/registry/example.com/widgets/demo/w2",
            cr("example.com/v1beta1", "Widget", Some("demo"), "w2", "b0000000-0000-4000-8000-000000000016",
                json!({"size": 7}), None)),
    ];
    if with_rejects {
        h.push(put(
            17,
            "/registry/example.com/widgets/demo/bad",
            cr(
                "example.com/v1",
                "Widget",
                Some("demo"),
                "bad",
                "b0000000-0000-4000-8000-000000000017",
                json!({"size": "big"}),
                None,
            ),
        ));
        // F-320 audit2 R7-3 ruling: only the envelope rejects a custom
        // resource (undecodable JSON, a wrong kind, a name that does not
        // match its key, no uid); `bad` above only fails a value check.
        h.push(put(
            18,
            "/registry/example.com/widgets/demo/bad-json",
            b"{not json".to_vec(),
        ));
        h.push(put(
            19,
            "/registry/example.com/widgets/demo/bad-kind",
            cr(
                "example.com/v1",
                "Gadget",
                Some("demo"),
                "bad-kind",
                "b0000000-0000-4000-8000-000000000019",
                json!({"size": 1}),
                None,
            ),
        ));
        h.push(put(
            20,
            "/registry/example.com/widgets/demo/bad-name",
            cr(
                "example.com/v1",
                "Widget",
                Some("demo"),
                "other",
                "b0000000-0000-4000-8000-000000000020",
                json!({"size": 1}),
                None,
            ),
        ));
        h.push(put(
            21,
            "/registry/example.com/widgets/demo/bad-uid",
            cr(
                "example.com/v1",
                "Widget",
                Some("demo"),
                "bad-uid",
                "",
                json!({"size": 1}),
                None,
            ),
        ));
        h.push(put(
            22,
            "/registry/unknown.io/things/demo/x",
            b"{}".to_vec(),
        ));
    }
    h
}

/// `(key, create_rev, version)` bookkeeping shared by both writers.
fn replay(h: &[Ev], mut f: impl FnMut(&Ev, Option<(u64, u64, u64, &[u8])>)) {
    let mut live: BTreeMap<String, (u64, u64, u64, Vec<u8>)> = BTreeMap::new();
    for e in h {
        let prev = live
            .get(&e.key)
            .map(|(c, m, v, val)| (*c, *m, *v, val.as_slice()));
        f(e, prev);
        match &e.op {
            Op::Put(v) => {
                let (c, ver) = prev.map_or((e.rev, 1), |(c, _, ver, _)| (c, ver + 1));
                live.insert(e.key.clone(), (c, e.rev, ver, v.clone()));
            }
            Op::Del => {
                live.remove(&e.key);
            }
        }
    }
}

// ---------------------------------------------------------------- bbolt writer

const PS: usize = 4096;

fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn keyvalue(key: &[u8], c: u64, m: u64, ver: u64, value: &[u8], lease: i64) -> Vec<u8> {
    let mut o = Vec::new();
    o.push(0x0a);
    pb_varint(key.len() as u64, &mut o);
    o.extend_from_slice(key);
    for (tag, v) in [(0x10, c), (0x18, m), (0x20, ver)] {
        if v != 0 {
            o.push(tag);
            pb_varint(v, &mut o);
        }
    }
    if !value.is_empty() {
        o.push(0x2a);
        pb_varint(value.len() as u64, &mut o);
        o.extend_from_slice(value);
    }
    if lease != 0 {
        o.push(0x30);
        pb_varint(lease.cast_unsigned(), &mut o);
    }
    o
}

fn rev_key(rev: u64, tomb: bool) -> Vec<u8> {
    let mut k = rev.to_be_bytes().to_vec();
    k.push(b'_');
    k.extend_from_slice(&0u64.to_be_bytes());
    if tomb {
        k.push(b't');
    }
    k
}

type BoltElem = (u32, Vec<u8>, Vec<u8>);

fn bolt_leaf(entries: &[BoltElem]) -> Vec<u8> {
    let mut p = vec![0u8; 16 + 16 * entries.len()];
    p[8..10].copy_from_slice(&2u16.to_le_bytes());
    p[10..12].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    for (i, (flags, k, v)) in entries.iter().enumerate() {
        let at = 16 + 16 * i;
        let pos = (p.len() - at) as u32;
        p[at..at + 4].copy_from_slice(&flags.to_le_bytes());
        p[at + 4..at + 8].copy_from_slice(&pos.to_le_bytes());
        p[at + 8..at + 12].copy_from_slice(&(k.len() as u32).to_le_bytes());
        p[at + 12..at + 16].copy_from_slice(&(v.len() as u32).to_le_bytes());
        p.extend_from_slice(k);
        p.extend_from_slice(v);
    }
    p
}

fn bolt_branch(children: &[(Vec<u8>, u64)]) -> Vec<u8> {
    let mut p = vec![0u8; 16 + 16 * children.len()];
    p[8..10].copy_from_slice(&1u16.to_le_bytes());
    p[10..12].copy_from_slice(&(children.len() as u16).to_le_bytes());
    for (i, (k, pg)) in children.iter().enumerate() {
        let at = 16 + 16 * i;
        let pos = (p.len() - at) as u32;
        p[at..at + 4].copy_from_slice(&pos.to_le_bytes());
        p[at + 4..at + 8].copy_from_slice(&(k.len() as u32).to_le_bytes());
        p[at + 8..at + 16].copy_from_slice(&pg.to_le_bytes());
        p.extend_from_slice(k);
    }
    p
}

struct Bolt {
    pages: Vec<u8>,
    next: u64,
}

impl Bolt {
    fn push(&mut self, mut page: Vec<u8>) -> u64 {
        let id = self.next;
        let n = page.len().div_ceil(PS).max(1);
        page[0..8].copy_from_slice(&id.to_le_bytes());
        page[12..16].copy_from_slice(&((n - 1) as u32).to_le_bytes());
        page.resize(n * PS, 0);
        self.pages.extend_from_slice(&page);
        self.next += n as u64;
        id
    }

    fn tree(&mut self, entries: &[BoltElem], per_leaf: usize) -> u64 {
        let mut level: Vec<(Vec<u8>, u64)> = entries
            .chunks(per_leaf)
            .map(|c| (c[0].1.clone(), self.push(bolt_leaf(c))))
            .collect();
        while level.len() > 1 {
            level = level
                .chunks(per_leaf)
                .map(|c| (c[0].0.clone(), self.push(bolt_branch(c))))
                .collect();
        }
        level[0].1
    }
}

fn meta_page(id: u64, root: u64, total: u64, txid: u64) -> Vec<u8> {
    let mut p = vec![0u8; PS];
    p[0..8].copy_from_slice(&id.to_le_bytes());
    p[8..10].copy_from_slice(&4u16.to_le_bytes());
    let m = &mut p[16..80];
    m[0..4].copy_from_slice(&0xED0C_DAEDu32.to_le_bytes());
    m[4..8].copy_from_slice(&2u32.to_le_bytes());
    m[8..12].copy_from_slice(&(PS as u32).to_le_bytes());
    m[16..24].copy_from_slice(&root.to_le_bytes());
    m[32..40].copy_from_slice(&2u64.to_le_bytes());
    m[40..48].copy_from_slice(&total.to_le_bytes());
    m[48..56].copy_from_slice(&txid.to_le_bytes());
    let sum = rustkube::migrate::bolt::fnv1a64(&m[..56]);
    m[56..64].copy_from_slice(&sum.to_le_bytes());
    p
}

pub(super) fn etcd_snapshot(h: &[Ev]) -> Vec<u8> {
    etcd_snapshot_compacted(h, COMPACTED, COMPACTED)
}

/// An etcd snapshot of `h` whose `meta` bucket records the given
/// `finishedCompactRev` / `scheduledCompactRev`.
fn etcd_snapshot_compacted(h: &[Ev], finished: u64, scheduled: u64) -> Vec<u8> {
    let mut revs: Vec<BoltElem> = Vec::new();
    replay(h, |e, prev| match &e.op {
        Op::Put(v) => {
            let (c, ver) = prev.map_or((e.rev, 1), |(c, _, ver, _)| (c, ver + 1));
            revs.push((
                0,
                rev_key(e.rev, false),
                keyvalue(e.key.as_bytes(), c, e.rev, ver, v, e.lease),
            ));
        }
        Op::Del => revs.push((
            0,
            rev_key(e.rev, true),
            keyvalue(e.key.as_bytes(), 0, e.rev, 0, &[], 0),
        )),
    });
    let mut b = Bolt {
        pages: Vec::new(),
        next: 3,
    };
    let key_root = b.tree(&revs, 3);
    let meta_entries = vec![
        (0, b"consistentIndex".to_vec(), 99u64.to_be_bytes().to_vec()),
        (0, b"finishedCompactRev".to_vec(), rev_key(finished, false)),
        (
            0,
            b"scheduledCompactRev".to_vec(),
            rev_key(scheduled, false),
        ),
    ];
    let mut inline = vec![0u8; 16];
    inline.extend_from_slice(&bolt_leaf(&meta_entries));
    let mut key_hdr = key_root.to_le_bytes().to_vec();
    key_hdr.extend_from_slice(&0u64.to_le_bytes());
    let root = b.push(bolt_leaf(&[
        (1, b"key".to_vec(), key_hdr),
        (1, b"meta".to_vec(), inline),
    ]));
    let mut file = meta_page(0, root, b.next, 6);
    file.extend_from_slice(&meta_page(1, root, b.next, 7));
    let mut free = vec![0u8; PS];
    free[0..8].copy_from_slice(&2u64.to_le_bytes());
    free[8..10].copy_from_slice(&0x10u16.to_le_bytes());
    file.extend_from_slice(&free);
    file.extend_from_slice(&b.pages);
    let sha = ring::digest::digest(&ring::digest::SHA256, &file);
    file.extend_from_slice(sha.as_ref());
    file
}

// ---------------------------------------------------------------- SQLite writer

fn sq_varint(v: u64) -> Vec<u8> {
    if v <= 0x7f {
        return vec![v as u8];
    }
    let mut groups = Vec::new();
    let mut x = v;
    while x > 0 {
        groups.push((x & 0x7f) as u8);
        x >>= 7;
    }
    assert!(groups.len() <= 8, "test values stay below 2^56");
    groups.reverse();
    let n = groups.len();
    groups
        .iter()
        .enumerate()
        .map(|(i, g)| if i + 1 < n { g | 0x80 } else { *g })
        .collect()
}

enum Sc {
    Null,
    Int(i64),
    Text(Vec<u8>),
    Blob(Vec<u8>),
}

fn sq_record(cols: &[Sc]) -> Vec<u8> {
    let (mut types, mut body) = (Vec::new(), Vec::new());
    for c in cols {
        match c {
            Sc::Null => types.push(0),
            Sc::Int(v) => {
                types.push(6);
                body.extend_from_slice(&v.to_be_bytes());
            }
            Sc::Text(t) => {
                types.extend(sq_varint(13 + 2 * t.len() as u64));
                body.extend_from_slice(t);
            }
            Sc::Blob(b) => {
                types.extend(sq_varint(12 + 2 * b.len() as u64));
                body.extend_from_slice(b);
            }
        }
    }
    assert!(types.len() + 1 < 0x80);
    let mut out = vec![(types.len() + 1) as u8];
    out.extend(types);
    out.extend(body);
    out
}

struct Pager {
    pages: Vec<Vec<u8>>,
}

impl Pager {
    fn alloc(&mut self) -> u32 {
        self.pages.push(vec![0u8; PS]);
        self.pages.len() as u32
    }

    /// The on-page bytes of a table-leaf cell (spilling to overflow pages).
    fn cell(&mut self, rowid: i64, payload: &[u8]) -> Vec<u8> {
        let (u, total) = (PS, payload.len());
        let x = u - 35;
        let local = if total <= x {
            total
        } else {
            let m = ((u - 12) * 32 / 255) - 23;
            let k = m + ((total - m) % (u - 4));
            if k <= x { k } else { m }
        };
        let mut c = sq_varint(total as u64);
        c.extend(sq_varint(rowid.cast_unsigned()));
        c.extend_from_slice(&payload[..local]);
        if local < total {
            let chunks: Vec<&[u8]> = payload[local..].chunks(u - 4).collect();
            let ids: Vec<u32> = chunks.iter().map(|_| self.alloc()).collect();
            c.extend_from_slice(&ids[0].to_be_bytes());
            for (i, ch) in chunks.iter().enumerate() {
                let next = ids.get(i + 1).copied().unwrap_or(0);
                let p = &mut self.pages[ids[i] as usize - 1];
                p[0..4].copy_from_slice(&next.to_be_bytes());
                p[4..4 + ch.len()].copy_from_slice(ch);
            }
        }
        c
    }
}

fn sq_page(kind: u8, h: usize, cells: &[Vec<u8>], right: Option<u32>) -> Vec<u8> {
    let mut p = vec![0u8; PS];
    let hdr = if right.is_some() { 12 } else { 8 };
    let mut end = PS;
    for (i, c) in cells.iter().enumerate() {
        end -= c.len();
        p[end..end + c.len()].copy_from_slice(c);
        p[h + hdr + 2 * i..h + hdr + 2 * i + 2].copy_from_slice(&(end as u16).to_be_bytes());
    }
    p[h] = kind;
    p[h + 3..h + 5].copy_from_slice(&(cells.len() as u16).to_be_bytes());
    p[h + 5..h + 7].copy_from_slice(&(end as u16).to_be_bytes());
    if let Some(r) = right {
        p[h + 8..h + 12].copy_from_slice(&r.to_be_bytes());
    }
    p
}

const KINE_SQL: &str = "CREATE TABLE kine ( id INTEGER PRIMARY KEY AUTOINCREMENT, name INTEGER, created INTEGER, \
deleted INTEGER, create_revision INTEGER, prev_revision INTEGER, lease INTEGER, value BLOB, old_value BLOB )";

fn kine_rows(h: &[Ev]) -> Vec<(i64, Vec<u8>)> {
    let row = |name: &str,
               created: i64,
               deleted: i64,
               c: i64,
               p: i64,
               lease: i64,
               v: &[u8],
               ov: &[u8]| {
        sq_record(&[
            Sc::Null,
            Sc::Text(name.as_bytes().to_vec()),
            Sc::Int(created),
            Sc::Int(deleted),
            Sc::Int(c),
            Sc::Int(p),
            Sc::Int(lease),
            Sc::Blob(v.to_vec()),
            Sc::Blob(ov.to_vec()),
        ])
    };
    let mut rows = vec![(
        1,
        row(
            "compact_rev_key",
            0,
            0,
            0,
            COMPACTED.cast_signed(),
            0,
            &[],
            &[],
        ),
    )];
    replay(h, |e, prev| {
        let (c, p, old) = prev.map_or((0, 0, &[][..]), |(c, m, _, v)| {
            (c.cast_signed(), m.cast_signed(), v)
        });
        let r = match &e.op {
            Op::Put(v) => row(&e.key, i64::from(prev.is_none()), 0, c, p, e.lease, v, old),
            Op::Del => row(&e.key, 0, 1, c, p, 0, old, old),
        };
        rows.push((e.rev.cast_signed(), r));
    });
    rows
}

fn sqlite_db(rows: &[(i64, Vec<u8>)]) -> Vec<u8> {
    let mut pg = Pager {
        pages: vec![vec![0u8; PS]],
    };
    let mut leaves = Vec::new();
    for chunk in rows.chunks(4) {
        let cells: Vec<Vec<u8>> = chunk.iter().map(|(id, r)| pg.cell(*id, r)).collect();
        let id = pg.alloc();
        pg.pages[id as usize - 1] = sq_page(0x0d, 0, &cells, None);
        leaves.push((id, chunk.last().unwrap().0));
    }
    let root = pg.alloc();
    let cells: Vec<Vec<u8>> = leaves[..leaves.len() - 1]
        .iter()
        .map(|(id, max)| {
            let mut c = id.to_be_bytes().to_vec();
            c.extend(sq_varint(max.cast_unsigned()));
            c
        })
        .collect();
    pg.pages[root as usize - 1] = sq_page(0x05, 0, &cells, Some(leaves.last().unwrap().0));
    let schema = sq_record(&[
        Sc::Text(b"table".to_vec()),
        Sc::Text(b"kine".to_vec()),
        Sc::Text(b"kine".to_vec()),
        Sc::Int(i64::from(root)),
        Sc::Text(KINE_SQL.as_bytes().to_vec()),
    ]);
    let cell = pg.cell(1, &schema);
    let mut p1 = sq_page(0x0d, 100, &[cell], None);
    p1[..16].copy_from_slice(b"SQLite format 3\0");
    p1[16..18].copy_from_slice(&(PS as u16).to_be_bytes());
    p1[18] = 2;
    p1[19] = 2;
    p1[21..24].copy_from_slice(&[64, 32, 32]);
    p1[24..28].copy_from_slice(&1u32.to_be_bytes());
    p1[28..32].copy_from_slice(&(pg.pages.len() as u32).to_be_bytes());
    p1[44..48].copy_from_slice(&4u32.to_be_bytes());
    p1[56..60].copy_from_slice(&1u32.to_be_bytes());
    p1[92..96].copy_from_slice(&1u32.to_be_bytes());
    pg.pages[0] = p1;
    pg.pages.concat()
}

fn wal_cksum(data: &[u8], mut s: (u32, u32)) -> (u32, u32) {
    for c in data.chunks_exact(8) {
        s.0 =
            s.0.wrapping_add(u32::from_le_bytes(c[0..4].try_into().unwrap()))
                .wrapping_add(s.1);
        s.1 =
            s.1.wrapping_add(u32::from_le_bytes(c[4..8].try_into().unwrap()))
                .wrapping_add(s.0);
    }
    s
}

/// A WAL turning `base` into `new` (one committed transaction), followed by an
/// uncommitted frame that must never be applied.
fn sqlite_wal(base: &[u8], new: &[u8]) -> Vec<u8> {
    let mut w = Vec::new();
    w.extend_from_slice(&0x377f_0682u32.to_be_bytes());
    w.extend_from_slice(&3_007_000u32.to_be_bytes());
    w.extend_from_slice(&(PS as u32).to_be_bytes());
    w.extend_from_slice(&0u32.to_be_bytes());
    w.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    w.extend_from_slice(&0x9abc_def0u32.to_be_bytes());
    let mut s = wal_cksum(&w[..24], (0, 0));
    w.extend_from_slice(&s.0.to_be_bytes());
    w.extend_from_slice(&s.1.to_be_bytes());
    let pages = new.len() / PS;
    let mut frames: Vec<(u32, Vec<u8>, u32)> = (0..pages)
        .filter(|&i| base.get(i * PS..(i + 1) * PS) != Some(&new[i * PS..(i + 1) * PS]))
        .map(|i| ((i + 1) as u32, new[i * PS..(i + 1) * PS].to_vec(), 0))
        .collect();
    assert!(!frames.is_empty());
    frames.last_mut().unwrap().2 = pages as u32;
    // Uncommitted garbage over page 1.
    frames.push((1, vec![0xee; PS], 0));
    for (pgno, data, commit) in frames {
        let mut fh = Vec::new();
        fh.extend_from_slice(&pgno.to_be_bytes());
        fh.extend_from_slice(&commit.to_be_bytes());
        fh.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        fh.extend_from_slice(&0x9abc_def0u32.to_be_bytes());
        s = wal_cksum(&data, wal_cksum(&fh[..8], s));
        fh.extend_from_slice(&s.0.to_be_bytes());
        fh.extend_from_slice(&s.1.to_be_bytes());
        w.extend_from_slice(&fh);
        w.extend_from_slice(&data);
    }
    w
}

// ---------------------------------------------------------------- helpers

fn import(args: &[&str]) -> (u8, Value, String) {
    let mut a = vec!["migrate", "import-snapshot"];
    a.extend_from_slice(args);
    a.extend_from_slice(&["--unsafe-allow-volatile", "-o", "json"]);
    let o = cli(&a);
    let v: Value =
        serde_json::from_str(o.stdout.trim()).unwrap_or_else(|e| panic!("{e}: {}", o.stdout));
    (o.code, v, o.stderr)
}

/// Opens `<data_dir>/store` exactly like `rustkube-server-single` (durable mode).
pub(super) fn open_imported(data_dir: &Path) -> RaftStore {
    let store = data_dir.join("store");
    let cfg = LinuxStoreConfig {
        dir: store.join("wal"),
        ..wal()
    };
    RaftStore::open_linux(cfg, store.join("checkpoints"), RaftConfig::default())
        .unwrap()
        .0
}

fn entries(store: &RaftStore) -> (Revision, BTreeMap<String, KvEntry>) {
    let snap = store.mvcc().snapshot();
    let m = snap
        .iter_prefix(b"")
        .map(|e| (String::from_utf8(e.key.to_vec()).unwrap(), (**e).clone()))
        .collect();
    (snap.revision(), m)
}

fn rv(r: u64) -> Revision {
    Revision(INITIAL_REVISION + r)
}

fn write_fixture(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, bytes).unwrap();
    p
}

// ---------------------------------------------------------------- tests

#[test]
fn etcd_snapshot_imports_crds_first_with_exact_revisions_and_server_layout() {
    let root = test_dir("import-etcd");
    let h = history(false);
    let snap = write_fixture(&root, "etcd.db", &etcd_snapshot(&h));
    let dd = root.join("data");

    let (code, dry, _) = import(&[s(&snap), "--data-dir", s(&dd), "--dry-run"]);
    assert_eq!(code, 0, "{dry}");
    assert!(!dd.exists(), "a dry run writes nothing");
    assert_eq!(dry["rejected"], 0, "{dry}");

    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["format"], "etcd");
    assert_eq!(
        v["checkpoint_sha256"], dry["checkpoint_sha256"],
        "dry run predicts the import"
    );
    assert_eq!(v["crds"], 2);
    assert_eq!(v["custom_resources"], 3);
    assert_eq!(v["builtin_objects"], 5);
    assert_eq!(v["reservations"], 2);
    assert_eq!(v["revision_offset"], INITIAL_REVISION);
    assert_eq!(v["source_head_rev"], 16);
    assert!(
        v["notes"][0]
            .as_str()
            .unwrap()
            .contains("SHA-256 trailer verified")
    );
    let skipped: Vec<&str> = v["skipped_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["key"].as_str().unwrap())
        .collect();
    assert_eq!(
        skipped,
        [
            "/bootstrap/0123abcd",
            "/registry/events/demo/ev1",
            "/registry/ranges/serviceips",
            "/registry/services/specs/default/kubernetes"
        ]
    );

    let store = open_imported(&dd);
    let (head, m) = entries(&store);
    assert_eq!(head, rv(16));
    assert_eq!(store.compacted_rev(), rv(COMPACTED));
    // 11 imported keys plus the RC16FA-05 secrets-encryption marker
    // (plaintext: no --kms-* flags) and the ROLLBACK-RBAC-RESIDUE import
    // baseline marker, written at the head revision.
    assert_eq!(m.len(), 13, "{:?}", m.keys().collect::<Vec<_>>());
    assert!(m.contains_key("/registry/rustkube.internal/secrets-encryption"));
    assert!(m.contains_key("/registry/rustkube.internal/import-baseline-complete"));

    // CR re-keyed under the isolated root; JSON bytes, revisions and version kept.
    let w1 = &m["/registry/crds/example.com/widgets/demo/w1"];
    let Op::Put(want) = &h[7].op else {
        panic!("put")
    };
    assert_eq!(&w1.value[..], &want[..]);
    assert_eq!((w1.create_rev, w1.mod_rev, w1.version), (rv(5), rv(9), 2));
    assert!(m.contains_key("/registry/crds/example.com/widgets/demo/w2"));
    assert!(m.contains_key("/registry/crds/example.com/gadgets/g1"));
    assert!(!m.keys().any(|k| k.starts_with("/registry/example.com/")));
    // CRD (transcoded JSON → storage protobuf).
    let crd = &m["/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.example.com"];
    assert!(crd.value.starts_with(b"k8s\0"));
    // Protobuf built-in: byte-for-byte.
    let Op::Put(cm) = &h[4].op else { panic!("put") };
    assert_eq!(&m["/registry/configmaps/demo/cm1"].value[..], &cm[..]);
    assert!(
        !m.contains_key("/registry/configmaps/demo/gone"),
        "tombstoned keys stay deleted"
    );
    // Service: transcoded, decodable by the server, reservations owned by its uid.
    let svc = <Service as ApiKind>::decode_from_storage(
        &m["/registry/services/specs/demo/web"].value,
        &rk_wire::DecodeOptions::default(),
    )
    .unwrap();
    assert_eq!(svc.metadata.uid, SVC_UID);
    assert_eq!(svc.spec.cluster_ip, "10.96.0.50");
    let owner = format!("demo/{SVC_UID}");
    assert_eq!(
        &m["/registry/ranges/serviceips/10.96.0.50"].value[..],
        owner.as_bytes()
    );
    assert_eq!(
        &m["/registry/ranges/servicenodeports/30080"].value[..],
        owner.as_bytes()
    );
    // The bootstrap marker makes the first boot a full (idempotent) bootstrap.
    let marker = &m[core::str::from_utf8(BOOTSTRAP_MARKER_KEY).unwrap()];
    assert_eq!(&marker.value[..], BOOTSTRAP_MARKER_IN_PROGRESS);
    store.shutdown();
}

/// RC16FA-02-A/08-C: a finished import is never replaced, with or without --force
/// (move it aside or pass a fresh --data-dir), whether or not a store has it open;
/// the same source into a fresh dir yields the identical checkpoint.
/// It reopens a WAL right after closing it, so it runs in its own process.
#[test]
fn reimport_is_refused_with_or_without_force() {
    super::in_own_process("import_snapshot::reimport_is_refused_with_or_without_force_alone");
}

#[test]
#[ignore = "run in its own process by reimport_is_refused_with_or_without_force"]
fn reimport_is_refused_with_or_without_force_alone() {
    let root = test_dir("import-force");
    let snap = write_fixture(&root, "etcd.db", &etcd_snapshot(&history(false)));
    let dd = root.join("data");
    let (code, first, _) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{first}");

    let refused = |extra: &[&str]| {
        let mut args = vec![s(&snap), "--data-dir", s(&dd)];
        args.extend_from_slice(extra);
        let (code, v, _) = import(&args);
        assert_eq!(code, 4, "{extra:?}: {v}");
        assert_eq!(v["error"]["kind"], "refused", "{v}");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("fresh --data-dir"),
            "{v}"
        );
    };
    refused(&[]);
    let store = open_imported(&dd);
    refused(&["--force"]);
    store.shutdown();
    drop(store);
    refused(&["--force"]);
    assert!(!dd.join("rk-import.pending").exists());
    let (head, m) = entries(&open_imported(&dd));
    assert_eq!(
        (head, m.len()),
        (rv(16), 13),
        "11 keys + encryption and baseline markers"
    );

    let (code, again, _) = import(&[s(&snap), "--data-dir", s(&root.join("fresh"))]);
    assert_eq!(code, 0, "{again}");
    assert_eq!(again["checkpoint_sha256"], first["checkpoint_sha256"]);
}

/// A kine `state.db` imports exactly what the etcd snapshot of the same history does;
/// a `-wal` sidecar holding frames is refused (RC16FA-03, rc17), never applied.
#[test]
fn kine_sqlite_yields_the_identical_store_and_wal_frames_are_refused() {
    let root = test_dir("import-kine");
    let h = history(false);
    let etcd = write_fixture(&root, "etcd.db", &etcd_snapshot(&h));
    let (code, e, _) = import(&[s(&etcd), "--data-dir", s(&root.join("e")), "--dry-run"]);
    assert_eq!(code, 0, "{e}");

    let rows = kine_rows(&h);
    let base = sqlite_db(&rows[..rows.len() - 2]);
    let full = sqlite_db(&rows);
    assert_eq!(base.len(), full.len(), "same page layout");
    let db = write_fixture(&root, "state.db", &full);
    let (code, k, _) = import(&[s(&db), "--data-dir", s(&root.join("k"))]);
    assert_eq!(code, 0, "{k}");
    assert_eq!(k["format"], "sqlite");
    assert_eq!(
        k["checkpoint_sha256"], e["checkpoint_sha256"],
        "kine == etcd: {k}"
    );

    // The same history split between the database and a WAL commit is refused.
    let db = write_fixture(&root, "split.db", &base);
    write_fixture(&root, "split.db-wal", &sqlite_wal(&base, &full));
    let (code, v, _) = import(&[s(&db), "--data-dir", s(&root.join("w"))]);
    assert_eq!(code, 4, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("may contain frames"),
        "{v}"
    );
    assert!(!root.join("w").exists());
}

#[test]
fn rejects_fail_closed_and_are_listed() {
    let root = test_dir("import-rejects");
    let snap = write_fixture(&root, "etcd.db", &etcd_snapshot(&history(true)));
    let dd = root.join("data");
    let (code, v, _) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 6, "{v}");
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"]["kind"], "rejected");
    let rejects: Vec<&str> = v["rejects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["key"].as_str().unwrap())
        .collect();
    // F-320 audit2 R7-3 (ruling, deliberate change): a value-check failure
    // (`bad`: `size: "big"` against `type: integer`) no longer rejects; only
    // the envelope does.
    assert_eq!(
        rejects,
        [
            "/registry/example.com/widgets/demo/bad-json",
            "/registry/example.com/widgets/demo/bad-kind",
            "/registry/example.com/widgets/demo/bad-name",
            "/registry/example.com/widgets/demo/bad-uid",
            "/registry/unknown.io/things/demo/x"
        ]
    );
    let reasons: Vec<&str> = v["rejects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["reason"].as_str().unwrap())
        .collect();
    for (reason, want) in reasons.iter().zip([
        "stored as JSON",
        "kind `Gadget` is not `Widget`",
        "does not match its key",
        "missing metadata.uid",
    ]) {
        assert!(reason.contains(want), "{reason} lacks {want}: {v}");
    }
    assert!(!dd.exists());

    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd), "--skip-rejects"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["custom_resources"], 4);
    assert_eq!(v["rejected"], 5, "{v}");
    // `bad` is imported byte for byte and listed, without its value.
    assert_eq!(v["value_findings_total"], 1, "{v}");
    assert_eq!(
        v["value_findings"],
        json!([{"kind": "Widget", "resource": "widgets.example.com", "namespace": "demo", "name": "bad",
            "field": "spec.size", "reason": "FieldValueTypeInvalid"}]),
        "{v}"
    );
    assert!(
        err.contains("1 value check finding(s)")
            && err.contains("Widget widgets.example.com demo/bad spec.size: FieldValueTypeInvalid")
            && !err.contains("big"),
        "{err}"
    );
    let store = open_imported(&dd);
    let (_, m) = entries(&store);
    store.shutdown();
    let (_, src) = history(true)
        .into_iter()
        .filter(|e| e.key == "/registry/example.com/widgets/demo/bad")
        .find_map(|e| match e.op {
            Op::Put(v) => Some((e.rev, v)),
            Op::Del => None,
        })
        .unwrap();
    let got = m
        .get("/registry/crds/example.com/widgets/demo/bad")
        .unwrap();
    assert_eq!(&got.value[..], &src[..]);
}

#[test]
fn corrupt_and_unknown_sources_are_refused() {
    let root = test_dir("import-corrupt");
    let mut bytes = etcd_snapshot(&history(false));
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x40;
    let snap = write_fixture(&root, "etcd.db", &bytes);
    let (code, v, _) = import(&[s(&snap), "--data-dir", s(&root.join("d"))]);
    assert_eq!(code, 3, "{v}");
    assert_eq!(v["error"]["kind"], "corrupt");

    let junk = write_fixture(&root, "junk.bin", b"\x00\x01binary");
    let (code, v, _) = import(&[s(&junk), "--data-dir", s(&root.join("d"))]);
    assert_eq!(code, 5, "{v}");

    let (code, v, _) = import(&[s(&junk), "--format", "bogus", "--data-dir", "d"]);
    assert_eq!(code, 2, "{v}");
    let (code, v, _) = import(&[s(&junk)]);
    assert_eq!(code, 2, "{v}");
}

#[test]
fn json_bundle_imports_with_resource_versions() {
    let root = test_dir("import-bundle");
    // The final state of every JSON object (last write wins), as `kubectl get` shows it.
    let mut last: BTreeMap<String, Value> = BTreeMap::new();
    for e in history(false) {
        if let (Op::Put(v), true) = (
            &e.op,
            e.key.contains("example.com") || e.key.contains("/namespaces/"),
        ) {
            let mut o: Value = serde_json::from_slice(v).unwrap();
            o["metadata"]["resourceVersion"] = json!(e.rev.to_string());
            last.insert(e.key.clone(), o);
        }
    }
    let mut items: Vec<Value> = last.into_values().collect();
    items.push(json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "plain", "namespace": "demo", "uid": "d0000000-0000-4000-8000-000000000001"},
        "data": {"a": "b"}}));
    items.push(
        json!({"apiVersion": "coordination.k8s.io/v1beta1", "kind": "LeaseCandidate",
        "metadata": {"name": "nightly", "namespace": "demo", "uid": "d0000000-0000-4000-8000-000000000002"}}),
    );
    let bundle = json!({"apiVersion": "v1", "kind": "List", "items": items});
    let file = write_fixture(&root, "bundle.json", &serde_json::to_vec(&bundle).unwrap());
    let dd = root.join("data");
    let (code, v, _) = import(&[s(&file), "--data-dir", s(&dd)]);
    assert_eq!(code, 6, "an unserved kind is a reject: {v}");
    assert!(
        v["rejects"][0]["key"]
            .as_str()
            .unwrap()
            .contains("LeaseCandidate"),
        "{v}"
    );

    let (code, v, _) = import(&[s(&file), "--data-dir", s(&dd), "--skip-rejects"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["format"], "bundle");
    assert_eq!(
        (v["crds"].as_u64(), v["custom_resources"].as_u64()),
        (Some(2), Some(3))
    );
    let (_, m) = entries(&open_imported(&dd));
    let w1 = &m["/registry/crds/example.com/widgets/demo/w1"];
    assert_eq!(w1.mod_rev, rv(9), "resourceVersion becomes the revision");
    // The unversioned ConfigMap gets the next revision after the bundle's highest.
    assert_eq!(m["/registry/configmaps/demo/plain"].mod_rev, rv(17));
    let cm: Value = serde_json::from_slice(&w1.value).unwrap();
    assert!(cm["metadata"].get("resourceVersion").is_none());
}

#[test]
fn a_source_already_in_rustkube_revision_space_keeps_its_revisions() {
    let base = INITIAL_REVISION + 500;
    let src = Source {
        format: Format::Etcd,
        kvs: vec![SourceKv {
            key: b"/registry/configmaps/demo/cm1".to_vec(),
            value: configmap_pb("demo", "cm1", "a0000000-0000-4000-8000-000000000006"),
            create_rev: base,
            mod_rev: base + 3,
            version: 4,
            lease: 0,
        }],
        head_rev: base + 9,
        compacted_rev: 0,
        rejects: Vec::new(),
        notes: Vec::new(),
    };
    let p = plan::plan(&src);
    assert_eq!(p.report.revision_offset, 0);
    assert_eq!(p.head_rev, base + 9);
    let e = p
        .entries
        .iter()
        .find(|e| &e.key[..] == b"/registry/configmaps/demo/cm1")
        .unwrap();
    assert_eq!(
        (e.create_rev.get(), e.mod_rev.get(), e.version),
        (base, base + 3, 4)
    );
}

#[test]
fn bootstrap_marker_matches_the_server() {
    use rustkube_server_single::{authz, node_role};
    assert_eq!(BOOTSTRAP_MARKER_KEY, authz::KEY_BOOTSTRAP_MARKER);
    assert_eq!(BOOTSTRAP_MARKER_IN_PROGRESS, authz::MARKER_IN_PROGRESS);
    assert_eq!(
        plan::SERVER_MARKER_KEYS,
        [
            authz::KEY_BOOTSTRAP_MARKER,
            authz::KEY_RBAC_MIGRATION_MARKER,
            authz::KEY_KUBELET_CLIENT_RBAC_MIGRATION,
            authz::KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER,
            node_role::KEY_NODE_ROLE_MIGRATION_MARKER,
            authz::KEY_DRA_PDB_RBAC_MIGRATED,
            authz::KEY_LOCAL_CSI_RBAC_MARKER,
        ]
    );
}

fn skv(key: &[u8], rev: u64, value: Vec<u8>) -> SourceKv {
    SourceKv {
        key: key.to_vec(),
        value,
        create_rev: rev,
        mod_rev: rev,
        version: 1,
        lease: 0,
    }
}

fn source(kvs: Vec<SourceKv>) -> Source {
    let head_rev = kvs.iter().map(|kv| kv.mod_rev).max().unwrap_or(0);
    Source {
        format: Format::Etcd,
        kvs,
        head_rev,
        compacted_rev: 0,
        rejects: Vec::new(),
        notes: Vec::new(),
    }
}

fn plan_value(p: &plan::Plan, key: &[u8]) -> Option<(Vec<u8>, u64)> {
    p.entries
        .iter()
        .find(|e| &e.key[..] == key)
        .map(|e| (e.value.to_vec(), e.mod_rev.get()))
}

/// RC16FA-11 (r11): import records every adopted `rancher.io/local-path` PV
/// in the same plan as the PV: a K3s source mints the record from the stored
/// bytes (name, uid, claim uid, node, value); a RustKube source carries its
/// own record verbatim (the original K3s object, not the current PV); and a
/// RustKube source without one writes none, so the export refuses that PV.
#[test]
fn import_records_each_adopted_pv_and_carries_rustkube_records() {
    use rustkube::migrate::adopted_pv::{ADOPTED_PV_PREFIX, AdoptedPvRecord};
    use rustkube_server_single::authz;
    let pv = |uid: &str, size: &str| {
        serde_json::to_vec(&json!({
            "apiVersion": "v1", "kind": "PersistentVolume",
            "metadata": {"name": "pvc-r1", "uid": uid,
                "annotations": {"pv.kubernetes.io/provisioned-by": "rancher.io/local-path"}},
            "spec": {
                "capacity": {"storage": size}, "accessModes": ["ReadWriteOnce"],
                "persistentVolumeReclaimPolicy": "Retain", "storageClassName": "local-path",
                "hostPath": {"path": "/var/lib/rancher/k3s/storage/pvc-r1_default_d",
                    "type": "DirectoryOrCreate"},
                "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                    {"key": "kubernetes.io/hostname", "operator": "In",
                        "values": ["node-1"]}]}]}},
                "claimRef": {"namespace": "default", "name": "d",
                    "uid": "74000000-0000-4000-8000-000000000002"}}}))
        .unwrap()
    };
    const PV_KEY: &[u8] = b"/registry/persistentvolumes/pvc-r1";
    let rec_key = format!("{ADOPTED_PV_PREFIX}pvc-r1");
    let original = pv("74000000-0000-4000-8000-000000000001", "1Gi");

    // K3s source: minted in the same plan, at the PV's revisions.
    let p = plan::plan(&source(vec![skv(PV_KEY, 7, original)]));
    assert!(p.report.rejects.is_empty(), "{:?}", p.report.rejects);
    assert_eq!(p.report.adopted_pv_records, ["pvc-r1"]);
    let (raw, rev) = plan_value(&p, rec_key.as_bytes()).unwrap();
    let (stored, pv_rev) = plan_value(&p, PV_KEY).unwrap();
    assert_eq!(rev, pv_rev);
    let rec = AdoptedPvRecord::parse(rec_key.as_bytes(), &raw).unwrap();
    assert_eq!(rec.value, stored, "the stored PV, byte for byte");
    assert_eq!(rec.node, "node-1");
    assert_eq!(rec.uid, "74000000-0000-4000-8000-000000000001");
    assert_eq!(rec.claim_uid, "74000000-0000-4000-8000-000000000002");

    // RustKube source: its record is carried verbatim, even though the PV
    // it holds changed since (the export then refuses the difference).
    let base = INITIAL_REVISION + 100;
    let marker = || {
        skv(
            authz::KEY_BOOTSTRAP_MARKER,
            base + 1,
            authz::MARKER_V3_COMPLETE.to_vec(),
        )
    };
    let changed = pv("74000000-0000-4000-8000-000000000001", "2Gi");
    let p = plan::plan(&source(vec![
        marker(),
        skv(PV_KEY, base + 2, changed.clone()),
        skv(rec_key.as_bytes(), base + 3, raw.clone()),
    ]));
    assert_eq!(p.report.adopted_pv_records, ["pvc-r1"]);
    assert_eq!(plan_value(&p, rec_key.as_bytes()), Some((raw, base + 3)));
    assert_ne!(plan_value(&p, PV_KEY).unwrap().0, stored, "the PV changed");

    // RustKube source without a record: none is minted from the current PV.
    let p = plan::plan(&source(vec![marker(), skv(PV_KEY, base + 2, changed)]));
    assert!(p.report.adopted_pv_records.is_empty());
    assert!(plan_value(&p, rec_key.as_bytes()).is_none());
}

#[test]
fn a_completed_rustkube_source_keeps_its_bootstrap_and_migration_markers() {
    use rustkube_server_single::authz::{self, BootstrapMarker, BootstrapPlan};
    use rustkube_server_single::node_role;
    let base = INITIAL_REVISION + 100;
    let cm = || {
        skv(
            b"/registry/configmaps/demo/cm1",
            base,
            configmap_pb("demo", "cm1", "a0000000-0000-4000-8000-000000000006"),
        )
    };
    let p = plan::plan(&source(vec![
        cm(),
        skv(
            authz::KEY_BOOTSTRAP_MARKER,
            base + 1,
            authz::MARKER_V3_COMPLETE.to_vec(),
        ),
        skv(
            authz::KEY_RBAC_MIGRATION_MARKER,
            base + 2,
            authz::MIGRATION_V7_STORAGE_PROTECTION.to_vec(),
        ),
        skv(
            node_role::KEY_NODE_ROLE_MIGRATION_MARKER,
            base + 3,
            node_role::NODE_ROLE_V1_VOLUME_ATTACHMENTS.to_vec(),
        ),
        skv(
            b"/registry/rustkube.internal/other",
            base + 4,
            b"x".to_vec(),
        ),
    ]));
    assert!(p.report.rejects.is_empty(), "{:?}", p.report.rejects);
    assert_eq!(p.report.revision_offset, 0);
    let marker = plan_value(&p, BOOTSTRAP_MARKER_KEY).unwrap();
    assert_eq!(marker, (authz::MARKER_V3_COMPLETE.to_vec(), base + 1));
    assert_eq!(p.report.bootstrap_marker, "v3-complete");
    assert_eq!(
        plan_value(&p, authz::KEY_RBAC_MIGRATION_MARKER),
        Some((authz::MIGRATION_V7_STORAGE_PROTECTION.to_vec(), base + 2))
    );
    assert_eq!(
        plan_value(&p, node_role::KEY_NODE_ROLE_MIGRATION_MARKER),
        Some((
            node_role::NODE_ROLE_V1_VOLUME_ATTACHMENTS.to_vec(),
            base + 3
        ))
    );
    assert!(plan_value(&p, b"/registry/rustkube.internal/other").is_none());
    assert_eq!(p.report.preserved_markers.len(), 3);
    // The server reads the preserved marker as completed: Steady, so the default
    // bindings an administrator deleted on the source (`system:basic-user`) stay
    // deleted.
    let m = authz::parse_bootstrap_marker(&marker.0);
    assert_eq!(m, BootstrapMarker::Complete);
    assert_eq!(BootstrapPlan::decide(Some(m), 1), BootstrapPlan::Steady);

    // A K3s source (no marker) and an interrupted RustKube first boot get
    // `in-progress`: the full, idempotent bootstrap.
    let k3s = vec![skv(
        b"/registry/configmaps/demo/cm1",
        6,
        configmap_pb("demo", "cm1", "a0000000-0000-4000-8000-000000000006"),
    )];
    let interrupted = vec![
        cm(),
        skv(
            authz::KEY_BOOTSTRAP_MARKER,
            base + 1,
            authz::MARKER_IN_PROGRESS.to_vec(),
        ),
    ];
    for kvs in [k3s, interrupted] {
        let p = plan::plan(&source(kvs));
        let (v, _) = plan_value(&p, BOOTSTRAP_MARKER_KEY).unwrap();
        assert_eq!(v, BOOTSTRAP_MARKER_IN_PROGRESS);
        assert_eq!(p.report.bootstrap_marker, "in-progress");
        assert_eq!(
            BootstrapPlan::decide(Some(authz::parse_bootstrap_marker(&v)), 1),
            BootstrapPlan::Full
        );
    }
}

#[test]
fn only_the_exact_health_probe_key_is_skipped() {
    let group = "healthcare.gcp.upbound.io";
    let p = plan::plan(&source(vec![
        skv(
            b"/registry/apiextensions.k8s.io/customresourcedefinitions/consentstores.healthcare.gcp.upbound.io",
            2,
            crd(
                group,
                "consentstores",
                "ConsentStore",
                true,
                &[("v1beta1", true)],
                "c0000000-0000-4000-8000-0000000000c1",
            ),
        ),
        skv(
            b"/registry/healthcare.gcp.upbound.io/consentstores/default/c1",
            3,
            cr(
                "healthcare.gcp.upbound.io/v1beta1",
                "ConsentStore",
                Some("default"),
                "c1",
                "b0000000-0000-4000-8000-0000000000c1",
                json!({"size": 1}),
                None,
            ),
        ),
        skv(b"/registry/health", 4, br#"{"health":"true"}"#.to_vec()),
    ]));
    assert!(p.report.rejects.is_empty(), "{:?}", p.report.rejects);
    assert_eq!(p.report.custom_resources, 1);
    assert!(
        plan_value(
            &p,
            b"/registry/crds/healthcare.gcp.upbound.io/consentstores/default/c1"
        )
        .is_some()
    );
    let skipped: Vec<&str> = p.report.skipped.iter().map(|i| i.key.as_str()).collect();
    assert_eq!(skipped, ["/registry/health"]);
}

/// F-320: an existing CRD whose `status.restoreSize` is `type: string` +
/// `x-kubernetes-int-or-string` (external-snapshotter's VolumeSnapshot, which
/// upstream accepts) imports, because the import compiles CRDs with the
/// server's own `rk_crd::compile_crd`. Its objects then import with
/// `restoreSize` as an integer and as a string, unchanged.
#[test]
fn f320_typed_int_or_string_crd_and_its_objects_import() {
    let restore = json!({"type": "string", "x-kubernetes-int-or-string": true,
        "pattern": "^(\\+|-)?(([0-9]+(\\.[0-9]*)?)|(\\.[0-9]+))(([KMGTPE]i)|[numkMGTPE]|([eE](\\+|-)?(([0-9]+(\\.[0-9]*)?)|(\\.[0-9]+))))?$"});
    let mut def: Value = serde_json::from_slice(&crd(
        "snapshot.storage.k8s.io",
        "volumesnapshots",
        "VolumeSnapshot",
        true,
        &[("v1", true)],
        "c0000000-0000-4000-8000-000000000320",
    ))
    .unwrap();
    let ver = &mut def["spec"]["versions"][0];
    ver["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"]["restoreSize"] = restore;
    ver["subresources"] = json!({"status": {}});
    let group = "snapshot.storage.k8s.io";
    let snap = |name: &str, uid: &str, size: Value| {
        cr(
            "snapshot.storage.k8s.io/v1",
            "VolumeSnapshot",
            Some("default"),
            name,
            uid,
            json!({"size": 1}),
            Some(json!({"phase": "Ready", "restoreSize": size})),
        )
    };
    let as_bool = snap(
        "as-bool",
        "b0000000-0000-4000-8000-000000000323",
        json!(true),
    );
    let p = plan::plan(&source(vec![
        skv(
            b"/registry/apiextensions.k8s.io/customresourcedefinitions/volumesnapshots.snapshot.storage.k8s.io",
            2,
            serde_json::to_vec(&def).unwrap(),
        ),
        skv(
            b"/registry/snapshot.storage.k8s.io/volumesnapshots/default/as-int",
            3,
            snap("as-int", "b0000000-0000-4000-8000-000000000321", json!(1_073_741_824_i64)),
        ),
        skv(
            b"/registry/snapshot.storage.k8s.io/volumesnapshots/default/as-string",
            4,
            snap("as-string", "b0000000-0000-4000-8000-000000000322", json!("10Gi")),
        ),
        skv(
            b"/registry/snapshot.storage.k8s.io/volumesnapshots/default/as-bool",
            5,
            as_bool.clone(),
        ),
    ]));
    // A boolean is neither: the server's schema refuses it on a write, but
    // the import copies it unchanged and lists it (F-320 audit2 R7-3 ruling,
    // deliberate change: upstream keeps serving such a stored object).
    assert!(p.report.rejects.is_empty(), "{:?}", p.report.rejects);
    assert_eq!((p.report.crds.len(), p.report.custom_resources), (1, 3));
    let f = &p.report.value_findings;
    let at = |v: &plan::ValueFinding| {
        (
            v.resource.clone(),
            v.namespace.clone(),
            v.name.clone(),
            v.field.clone(),
        )
    };
    let want = (
        "volumesnapshots.snapshot.storage.k8s.io".to_owned(),
        "default".to_owned(),
        "as-bool".to_owned(),
        "status.restoreSize".to_owned(),
    );
    assert!(
        f.total >= 1
            && f.total == u64::try_from(f.items.len()).unwrap()
            && f.items
                .iter()
                .all(|v| v.kind == "VolumeSnapshot" && at(v) == want),
        "{f:?}"
    );
    for (name, size) in [
        ("as-int", json!(1_073_741_824_i64)),
        ("as-string", json!("10Gi")),
        ("as-bool", json!(true)),
    ] {
        let key = format!("/registry/crds/{group}/volumesnapshots/default/{name}");
        let (bytes, _) = plan_value(&p, key.as_bytes()).unwrap_or_else(|| panic!("{key}"));
        if name == "as-bool" {
            assert_eq!(bytes, as_bool, "reporting must not rewrite the value");
        }
        let obj: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(obj["status"]["restoreSize"], size, "{name}");
    }
}

#[test]
fn compacted_snapshot_never_moves_the_head_backwards() {
    let root = test_dir("import-compacted");
    let h = history(false);
    // Compaction removed the newest revisions (head 16 survives): finished 20, and a
    // scheduled compaction at 22 that etcd resumes at open.
    for (finished, scheduled, want) in [(20, 20, 20), (20, 22, 22)] {
        let bytes = etcd_snapshot_compacted(&h, finished, scheduled);
        let src = rustkube::migrate::bolt::read_etcd(&bytes).unwrap();
        assert_eq!((src.head_rev, src.compacted_rev), (want, want));
        let snap = write_fixture(&root, &format!("etcd-{scheduled}.db"), &bytes);
        let dd = root.join(format!("data-{scheduled}"));
        let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd)]);
        assert_eq!(code, 0, "{v} {err}");
        assert_eq!(v["source_head_rev"], want);
        assert_eq!(v["head_rev"], INITIAL_REVISION + want);
        assert_eq!(v["compacted_rev"], INITIAL_REVISION + want);
        let store = open_imported(&dd);
        let (head, m) = entries(&store);
        assert_eq!(head, rv(want));
        assert_eq!(store.compacted_rev(), rv(want));
        assert_eq!(m.len(), 13, "11 keys + encryption and baseline markers");
        store.shutdown();
    }
}

#[test]
fn partial_or_extended_sha_trailers_are_corrupt() {
    let root = test_dir("import-trailer");
    let full = etcd_snapshot(&history(false));
    let mut extended = full.clone();
    extended.push(0);
    let cases = [
        ("cut1", full[..full.len() - 1].to_vec()),
        ("cut31", full[..full.len() - 31].to_vec()),
        ("extra1", extended),
    ];
    for (name, bytes) in cases {
        let snap = write_fixture(&root, name, &bytes);
        let (code, v, _) = import(&[s(&snap), "--data-dir", s(&root.join(name)), "--dry-run"]);
        assert_eq!(code, 3, "{name}: {v}");
        assert_eq!(v["error"]["kind"], "corrupt", "{name}: {v}");
    }
    // Exactly the database without its trailer is a valid (unchecksummed) snapshot.
    let snap = write_fixture(&root, "raw.db", &full[..full.len() - 32]);
    let (code, v, _) = import(&[s(&snap), "--data-dir", s(&root.join("raw")), "--dry-run"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["notes"], json!([]));
}

const HPA_UID: &str = "a0000000-0000-4000-8000-0000000000a1";

fn hpa_meta() -> Value {
    json!({"name": "web", "namespace": "demo", "uid": HPA_UID,
        "creationTimestamp": "2026-01-02T03:04:05Z", "labels": {"app": "web"}})
}

/// An HPA as upstream stores it (`autoscaling/v2`, its storage version).
fn hpa_v2() -> Value {
    json!({"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler",
        "metadata": hpa_meta(),
        "spec": {"scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
            "minReplicas": 2, "maxReplicas": 9,
            "metrics": [
                {"type": "Resource", "resource": {"name": "cpu",
                    "target": {"type": "Utilization", "averageUtilization": 70}}},
                {"type": "Pods", "pods": {"metric": {"name": "packets-per-second"},
                    "target": {"type": "AverageValue", "averageValue": "1k"}}}],
            "behavior": {
                "scaleUp": {"stabilizationWindowSeconds": 0, "selectPolicy": "Max",
                    "policies": [{"type": "Pods", "value": 4, "periodSeconds": 15}]},
                "scaleDown": {"stabilizationWindowSeconds": 300, "selectPolicy": "Max",
                    "policies": [{"type": "Percent", "value": 100, "periodSeconds": 15}]}}},
        "status": {"currentReplicas": 2, "desiredReplicas": 3,
            "currentMetrics": [{"type": "Resource", "resource": {"name": "cpu",
                "current": {"averageUtilization": 55, "averageValue": "120m"}}}],
            "conditions": [{"type": "AbleToScale", "status": "True",
                "lastTransitionTime": "2026-01-02T03:04:05Z", "reason": "ReadyForNewScale",
                "message": "recommended size matches current size"}]}})
}

#[test]
/// RustKube stores HPAs as `autoscaling/v2`, like upstream: a v2 value imports
/// unchanged and a v1 value (JSON, or a pre-v2 protobuf envelope) is converted.
fn autoscaling_hpas_import_as_v2_storage_with_metrics_and_behavior_preserved() {
    use rk_api_autoscaling::autoscaling_v2::HorizontalPodAutoscaler as HpaV2;
    use rk_apiserver::kind::types::HorizontalPodAutoscaler as HpaV1;
    let key = "/registry/horizontalpodautoscalers/demo/web";
    let json_v2 = serde_json::to_vec(&hpa_v2()).unwrap();
    let mut w = Vec::new();
    let typed: HpaV2 =
        rk_wire::decode_json(&json_v2, &rk_wire::DecodeOptions::default(), &mut w).unwrap();
    let mut pb_v2 = Vec::new();
    rk_wire::encode_protobuf(&typed, &mut pb_v2).unwrap();
    assert!(pb_v2.starts_with(b"k8s\0"));
    let json_v1 = serde_json::to_vec(&json!({"apiVersion": "autoscaling/v1",
        "kind": "HorizontalPodAutoscaler", "metadata": hpa_meta(),
        "spec": {"scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
            "minReplicas": 2, "maxReplicas": 9, "targetCPUUtilizationPercentage": 70},
        "status": {"currentReplicas": 2, "desiredReplicas": 3}}))
    .unwrap();
    let typed_v1: HpaV1 =
        rk_wire::decode_json(&json_v1, &rk_wire::DecodeOptions::default(), &mut w).unwrap();
    let mut pb_v1 = Vec::new();
    rk_wire::encode_protobuf(&typed_v1, &mut pb_v1).unwrap();
    assert_eq!(
        rk_wire::parse_unknown(&pb_v1).unwrap().api_version,
        "autoscaling/v1"
    );
    let cases = [
        ("protobuf autoscaling/v2", pb_v2, true),
        ("JSON autoscaling/v2", json_v2, true),
        ("JSON autoscaling/v1", json_v1, false),
        ("protobuf autoscaling/v1", pb_v1, false),
    ];
    for (label, value, v2) in cases {
        let p = plan::plan(&source(vec![skv(key.as_bytes(), 7, value)]));
        assert!(
            p.report.rejects.is_empty(),
            "{label}: {:?}",
            p.report.rejects
        );
        assert_eq!(
            p.report
                .resources
                .get("horizontalpodautoscalers.autoscaling"),
            Some(&1),
            "{label}"
        );
        let (stored, _) = plan_value(&p, key.as_bytes()).unwrap();
        assert!(stored.starts_with(b"k8s\0"), "{label}");
        assert_eq!(
            rk_wire::parse_unknown(&stored).unwrap().api_version,
            "autoscaling/v2",
            "{label}: the storage version"
        );
        let hpa =
            <HpaV1 as ApiKind>::decode_from_storage(&stored, &rk_wire::DecodeOptions::default())
                .unwrap();
        assert_eq!(hpa.metadata.uid, HPA_UID, "{label}");
        assert_eq!(hpa.spec.scale_target_ref.name, "web");
        assert_eq!(
            (
                hpa.spec.min_replicas,
                hpa.spec.max_replicas,
                hpa.spec.target_cpu_utilization_percentage
            ),
            (Some(2), 9, Some(70)),
            "{label}"
        );
        assert_eq!(hpa.status.desired_replicas, 3, "{label}");
        if !v2 {
            continue;
        }
        assert_eq!(hpa.status.current_cpu_utilization_percentage, Some(55));
        let ann = hpa.metadata.annotations.as_ref().unwrap();
        assert_eq!(
            ann["autoscaling.alpha.kubernetes.io/metrics"],
            r#"[{"type":"Pods","pods":{"metricName":"packets-per-second","targetAverageValue":"1k"}}]"#,
            "{label}"
        );
        assert!(
            ann["autoscaling.alpha.kubernetes.io/current-metrics"].contains(
                r#""name":"cpu","currentAverageUtilization":55,"currentAverageValue":"120m""#
            ),
            "{label}: {ann:?}"
        );
        let behavior = &ann["autoscaling.alpha.kubernetes.io/behavior"];
        assert!(
            behavior.starts_with(r#"{"ScaleUp":{"StabilizationWindowSeconds":"#)
                && behavior
                    .contains(r#""Policies":[{"Type":"Pods","Value":4,"PeriodSeconds":15}]"#)
                && behavior.contains(
                    r#""ScaleDown":{"StabilizationWindowSeconds":300,"SelectPolicy":"Max","Policies":[{"Type":"Percent","Value":100,"PeriodSeconds":15}]"#
                ),
            "{label}: {behavior}"
        );
        assert!(
            ann["autoscaling.alpha.kubernetes.io/conditions"]
                .contains(r#""type":"AbleToScale","status":"True""#),
            "{label}: {ann:?}"
        );
    }

    // `kubectl get hpa -A -o json` prints `autoscaling/v2`: a bundle carries it too.
    let mut item = hpa_v2();
    item["metadata"]["resourceVersion"] = json!("7");
    let bundle = json!({"apiVersion": "v1", "kind": "List", "items": [item]});
    let src =
        rustkube::migrate::bundle::read_bundle(&serde_json::to_vec(&bundle).unwrap()).unwrap();
    assert!(src.rejects.is_empty(), "{:?}", src.rejects);
    let p = plan::plan(&src);
    assert!(p.report.rejects.is_empty(), "{:?}", p.report.rejects);
    assert_eq!(
        p.report
            .resources
            .get("horizontalpodautoscalers.autoscaling"),
        Some(&1)
    );
}

fn patch_etcd_bytes(mut snap: Vec<u8>, needle: &[u8], repl: &[u8]) -> Vec<u8> {
    assert_eq!(needle.len(), repl.len());
    let body_len = snap.len() - 32;
    let pos = snap[..body_len]
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("needle not found in etcd snapshot");
    snap[pos..pos + repl.len()].copy_from_slice(repl);
    let sha = ring::digest::digest(&ring::digest::SHA256, &snap[..body_len]);
    snap[body_len..].copy_from_slice(sha.as_ref());
    snap
}

fn patch_sqlite_bytes(mut db: Vec<u8>, needle: &[u8], repl: &[u8]) -> Vec<u8> {
    assert_eq!(needle.len(), repl.len());
    let pos = db
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("needle not found in sqlite db");
    db[pos..pos + repl.len()].copy_from_slice(repl);
    db
}

fn assert_mandatory_dra_reject_all_modes(
    root: &Path,
    label: &str,
    snap_path: &Path,
    want_key_substr: &str,
) {
    let msg = rustkube::migrate::dra::DRA_REJECT_MSG;
    for (mode, mode_flags) in [
        ("precheck", &["--precheck"][..]),
        ("precheck-skip", &["--precheck", "--skip-rejects"][..]),
        ("import", &[][..]),
        ("import-skip", &["--skip-rejects"][..]),
    ] {
        let dd = root.join(format!("dd-{label}-{mode}"));
        let mut args = vec![s(snap_path), "--data-dir", s(&dd)];
        args.extend_from_slice(mode_flags);
        let (code, v, _) = import(&args);
        assert_eq!(code, 6, "{label}/{mode}: expected exit 6, got {v}");
        assert_eq!(v["rejects"][0]["mandatory"], true, "{label}/{mode}: {v}");
        let reason = v["rejects"][0]["reason"].as_str().unwrap_or("");
        assert!(
            reason.contains(msg) && reason.contains(want_key_substr),
            "{label}/{mode}: expected DRA message + `{want_key_substr}`, got: {reason}"
        );
        assert!(
            !dd.exists(),
            "{label}/{mode}: target dir must remain absent"
        );
    }
}

/// Every upstream DRA storage prefix — plus leased (`lease = 7`) and
/// invalid-UTF-8-suffix (`b"/registry/deviceclasses/\xff"`) DRA keys — must
/// fail closed as a mandatory exit-6 reject in BOTH etcd snapshots and Kine
/// SQLite databases under `--precheck`, import, and `--skip-rejects`.
#[test]
fn dra_all_storage_prefixes_leased_and_bad_utf8_reject_in_etcd_and_kine() {
    let root = test_dir("import-dra-reject-prefixes");
    let cm = configmap_pb("default", "plain", "10000000-0000-4000-8000-000000000001");

    for (label, key, lease) in [
        ("deviceclasses", "/registry/deviceclasses/gpu", 0),
        ("resourceclaims", "/registry/resourceclaims/demo/c1", 0),
        (
            "resourceclaimtemplates",
            "/registry/resourceclaimtemplates/demo/t1",
            0,
        ),
        ("resourceslices", "/registry/resourceslices/node-a", 0),
        ("devicetaintrules", "/registry/devicetaintrules/drain-1", 0),
        (
            "resourcepoolstatusrequests",
            "/registry/resourcepoolstatusrequests/r1",
            0,
        ),
        (
            "leased-rpsr",
            "/registry/resourcepoolstatusrequests/r-ttl",
            7,
        ),
    ] {
        let h = vec![
            put(5, "/registry/configmaps/default/plain", cm.clone()),
            Ev {
                rev: 6,
                key: key.to_owned(),
                op: Op::Put(b"{}".to_vec()),
                lease,
            },
        ];
        let etcd = write_fixture(&root, &format!("{label}-etcd.db"), &etcd_snapshot(&h));
        let kine = write_fixture(
            &root,
            &format!("{label}-kine.db"),
            &sqlite_db(&kine_rows(&h)),
        );
        assert_mandatory_dra_reject_all_modes(&root, &format!("{label}-etcd"), &etcd, key);
        assert_mandatory_dra_reject_all_modes(&root, &format!("{label}-kine"), &kine, key);
    }

    // Invalid UTF-8 suffix under a DRA prefix (`b"/registry/deviceclasses/\xff"`).
    let placeholder = "/registry/deviceclasses/BAD_UTF8_PLACEHOLDER";
    let mut bad_bytes = b"/registry/deviceclasses/BAD_UTF8_PLACEHOLDE".to_vec();
    bad_bytes.push(0xff);
    let h_bad = vec![
        put(5, "/registry/configmaps/default/plain", cm),
        put(6, placeholder, b"{}".to_vec()),
    ];
    let etcd_bad = write_fixture(
        &root,
        "bad-utf8-etcd.db",
        &patch_etcd_bytes(etcd_snapshot(&h_bad), placeholder.as_bytes(), &bad_bytes),
    );
    let kine_bad = write_fixture(
        &root,
        "bad-utf8-kine.db",
        &patch_sqlite_bytes(
            sqlite_db(&kine_rows(&h_bad)),
            placeholder.as_bytes(),
            &bad_bytes,
        ),
    );
    assert_mandatory_dra_reject_all_modes(
        &root,
        "bad-utf8-etcd",
        &etcd_bad,
        "/registry/deviceclasses/",
    );
    assert_mandatory_dra_reject_all_modes(
        &root,
        "bad-utf8-kine",
        &kine_bad,
        "/registry/deviceclasses/",
    );
}

/// `--precheck` reads and validates a snapshot, lists per-kind counts plus
/// every skipped/rejected key with its reason, exits 0 (clean) or 6 (rejects),
/// and writes nothing (target dir untouched; `--data-dir` optional).
#[test]
fn migrate_precheck_reports_rejects_skips_and_counts_without_writing() {
    let root = test_dir("import-precheck");
    let cm = configmap_pb("default", "ok-cm", "50000000-0000-4000-8000-000000000001");

    // 1. Dirty snapshot: valid ConfigMap + skipped event + DRA keys.
    let dirty_snap = write_fixture(
        &root,
        "dirty.db",
        &etcd_snapshot(&[
            put(5, "/registry/configmaps/default/ok-cm", cm.clone()),
            put(6, "/registry/events/demo/ev1", b"{}".to_vec()),
            put(7, "/registry/devicetaintrules/drain-b2", b"{}".to_vec()),
            put(8, "/registry/resourcepoolstatusrequests/r1", b"{}".to_vec()),
        ]),
    );
    let dd_dirty = root.join("untouched-dirty");
    let o = cli(&[
        "migrate",
        "import-snapshot",
        s(&dirty_snap),
        "--data-dir",
        s(&dd_dirty),
        "--precheck",
    ]);
    assert_eq!(
        o.code, 6,
        "dirty precheck must exit 6:\n{}\n{}",
        o.stdout, o.stderr
    );
    assert!(!dd_dirty.exists(), "precheck must not create target dir");
    for needle in [
        "precheck (nothing written)",
        "per-kind counts:",
        "configmaps: 1",
        "skipped /registry/events/demo/ev1:",
        "REJECTED [mandatory] /registry/devicetaintrules/drain-b2:",
        "REJECTED [mandatory] /registry/resourcepoolstatusrequests/r1:",
        rustkube::migrate::dra::DRA_REJECT_MSG,
    ] {
        assert!(
            o.stdout.contains(needle),
            "precheck output missing `{needle}`:\n{}",
            o.stdout
        );
    }

    // `--precheck` also works without `--data-dir`.
    let o_nodir = cli(&["migrate", "import-snapshot", s(&dirty_snap), "--precheck"]);
    assert_eq!(o_nodir.code, 6, "{}", o_nodir.stdout);

    // 2. Clean non-DRA snapshot exits 0 and leaves target dir untouched.
    let clean_snap = write_fixture(
        &root,
        "clean.db",
        &etcd_snapshot(&[put(5, "/registry/configmaps/default/ok-cm", cm)]),
    );
    let dd_clean = root.join("untouched-clean");
    let o_ok = cli(&[
        "migrate",
        "import-snapshot",
        s(&clean_snap),
        "--data-dir",
        s(&dd_clean),
        "--precheck",
    ]);
    assert_eq!(
        o_ok.code, 0,
        "clean precheck must exit 0:\n{}\n{}",
        o_ok.stdout, o_ok.stderr
    );
    assert!(
        !dd_clean.exists(),
        "clean precheck must not create target dir"
    );
    assert!(o_ok.stdout.contains("configmaps: 1"), "{}", o_ok.stdout);
}

/// A legal approved CRD in `resource.k8s.io` (`widgets.resource.k8s.io` at
/// `v1alpha9`) plus a cluster-scoped Widget `w` stored at
/// `/registry/resource.k8s.io/widgets/w` must pass `--precheck` and import
/// cleanly across etcd, Kine SQLite, and JSON bundle sources, preserving `w`
/// with its UID at `/registry/crds/resource.k8s.io/widgets/w`.
#[test]
fn crd_in_resource_k8s_io_group_imports_from_etcd_kine_and_bundle() {
    let root = test_dir("import-crd-in-resource-k8s-io");
    let crd_uid = "60000000-0000-4000-8000-000000000001";
    let cr_uid = "60000000-0000-4000-8000-000000000002";
    let mut widget_crd: Value = serde_json::from_slice(&crd(
        "resource.k8s.io",
        "widgets",
        "Widget",
        false,
        &[("v1alpha9", true)],
        crd_uid,
    ))
    .unwrap();
    widget_crd["metadata"]["annotations"] = json!({
        "api-approved.kubernetes.io": "unapproved, experimental"
    });
    let crd_bytes = serde_json::to_vec(&widget_crd).unwrap();
    let cr_bytes = cr(
        "resource.k8s.io/v1alpha9",
        "Widget",
        None,
        "w",
        cr_uid,
        json!({"size": 1}),
        None,
    );
    let widget_cr: Value = serde_json::from_slice(&cr_bytes).unwrap();
    let h = vec![
        put(
            5,
            "/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.resource.k8s.io",
            crd_bytes,
        ),
        put(6, "/registry/resource.k8s.io/widgets/w", cr_bytes),
    ];
    let etcd = write_fixture(&root, "etcd.db", &etcd_snapshot(&h));
    let kine = write_fixture(&root, "state.db", &sqlite_db(&kine_rows(&h)));
    let bundle = write_fixture(
        &root,
        "bundle.json",
        &serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "List",
            "items": [widget_crd, widget_cr]
        }))
        .unwrap(),
    );

    for (label, path, fmt_flags) in [
        ("etcd", &etcd, &[][..]),
        ("kine", &kine, &[][..]),
        ("bundle", &bundle, &["--format", "bundle"][..]),
    ] {
        let dd_pre = root.join(format!("pre-{label}"));
        let mut pre_args = vec![s(path), "--data-dir", s(&dd_pre), "--precheck"];
        pre_args.extend_from_slice(fmt_flags);
        let (code, v, err) = import(&pre_args);
        assert_eq!(code, 0, "{label} precheck: {v} {err}");
        assert_eq!(v["custom_resources"], 1, "{label} precheck: {v}");
        assert_eq!(
            v["resources"]["widgets.resource.k8s.io"], 1,
            "{label} precheck: {v}"
        );
        assert!(
            !dd_pre.exists(),
            "{label}: precheck must not create target dir"
        );

        let dd_imp = root.join(format!("imp-{label}"));
        let mut imp_args = vec![s(path), "--data-dir", s(&dd_imp)];
        imp_args.extend_from_slice(fmt_flags);
        let (code, v, err) = import(&imp_args);
        assert_eq!(code, 0, "{label} import: {v} {err}");
        assert_eq!(v["custom_resources"], 1, "{label} import: {v}");
        let (_, m) = entries(&open_imported(&dd_imp));
        let stored = m
            .get("/registry/crds/resource.k8s.io/widgets/w")
            .unwrap_or_else(|| panic!("{label}: Widget missing from imported store"));
        let got: Value = serde_json::from_slice(&stored.value).unwrap();
        assert_eq!(got["metadata"]["uid"], cr_uid, "{label}: {got}");
    }
}

// ---------------------------------------------------------------- ClusterTrustBundle v1beta1

const CTB_SERVING_PB: &[u8] =
    include_bytes!("../fixtures/ctb_v1beta1/ctb_apiserver_serving_v1beta1.pb");
const CTB_SERVING_JSON: &[u8] =
    include_bytes!("../fixtures/ctb_v1beta1/ctb_apiserver_serving_v1beta1.json");
const CTB_USER_PB: &[u8] = include_bytes!("../fixtures/ctb_v1beta1/ctb_user_nosigner_v1beta1.pb");
const CTB_USER_JSON: &[u8] =
    include_bytes!("../fixtures/ctb_v1beta1/ctb_user_nosigner_v1beta1.json");
const PCR_V1BETA1_PB: &[u8] = include_bytes!("../fixtures/ctb_v1beta1/pcr_v1beta1.pb");
const PCR_V1BETA1_JSON: &[u8] = include_bytes!("../fixtures/ctb_v1beta1/pcr_v1beta1.json");
const SVM_V1BETA1_PB: &[u8] = include_bytes!("../fixtures/ctb_v1beta1/svm_v1beta1.pb");
const SVM_V1BETA1_JSON: &[u8] = include_bytes!("../fixtures/ctb_v1beta1/svm_v1beta1.json");

fn pb_len_field(tag: u32, payload: &[u8], out: &mut Vec<u8>) {
    pb_varint(u64::from((tag << 3) | 2), out);
    pb_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn wrap_k8s_unknown(api_version: &str, kind: &str, raw: &[u8]) -> Vec<u8> {
    let mut tm = Vec::new();
    if !api_version.is_empty() {
        pb_len_field(1, api_version.as_bytes(), &mut tm);
    }
    if !kind.is_empty() {
        pb_len_field(2, kind.as_bytes(), &mut tm);
    }
    let mut out = b"k8s\0".to_vec();
    pb_len_field(1, &tm, &mut out);
    pb_len_field(2, raw, &mut out);
    out
}

/// Stock K3s / upstream v1.37 `ClusterTrustBundle` stored as
/// `certificates.k8s.io/v1beta1` (upstream-generated protobuf envelope in etcd
/// and JSON in Kine, plus JSON bundle) alongside ordinary bootstrap keys must
/// import via `rustkube migrate import-snapshot` and be served by the shipped
/// `rustkube-server-single` at `/apis/certificates.k8s.io/v1/clustertrustbundles/<name>`
/// with byte-identical `signerName` and `trustBundle` and preserved metadata.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctb_v1beta1_etcd_protobuf_and_kine_json_import_and_serve_v1() {
    use rk_client_api::RequestContext;
    use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
    use rustkube_server_single::{ServerConfig, SingleNodeServer};

    let root = test_dir("import-ctb-v1beta1-serve");
    let serving_doc: Value = serde_json::from_slice(CTB_SERVING_JSON).unwrap();
    let user_doc: Value = serde_json::from_slice(CTB_USER_JSON).unwrap();

    let serving_name = serving_doc["metadata"]["name"].as_str().unwrap();
    let serving_uid = serving_doc["metadata"]["uid"].as_str().unwrap();
    let serving_signer = serving_doc["spec"]["signerName"].as_str().unwrap();
    let serving_pem = serving_doc["spec"]["trustBundle"].as_str().unwrap();
    let user_name = user_doc["metadata"]["name"].as_str().unwrap();
    let user_uid = user_doc["metadata"]["uid"].as_str().unwrap();
    let user_pem = user_doc["spec"]["trustBundle"].as_str().unwrap();

    let serving_key = format!("/registry/clustertrustbundles/{serving_name}");
    let user_key = format!("/registry/clustertrustbundles/{user_name}");

    let base_history = |serving_val: Vec<u8>, user_val: Vec<u8>| -> Vec<Ev> {
        vec![
            put(
                2,
                "/registry/namespaces/demo",
                serde_json::to_vec(&json!({
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": {
                        "name": "demo",
                        "uid": "a0000000-0000-4000-8000-000000000004",
                        "creationTimestamp": "2026-01-02T03:04:05Z"
                    },
                    "spec": {"finalizers": ["kubernetes"]},
                    "status": {"phase": "Active"}
                }))
                .unwrap(),
            ),
            put(
                3,
                "/registry/configmaps/default/plain",
                serde_json::to_vec(&json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {
                        "name": "plain",
                        "namespace": "default",
                        "uid": "a0000000-0000-4000-8000-000000000006",
                        "creationTimestamp": "2026-01-02T03:04:05Z"
                    },
                    "data": {"k": "v"}
                }))
                .unwrap(),
            ),
            put(4, "/bootstrap/0123abcd", b"k3s-bootstrap".to_vec()),
            put(5, &serving_key, serving_val),
            put(6, &user_key, user_val),
            put(
                7,
                "/registry/services/specs/default/kubernetes",
                b"{}".to_vec(),
            ),
            put(8, "/registry/ranges/serviceips", b"{}".to_vec()),
            Ev {
                rev: 9,
                key: "/registry/events/demo/ev1".to_owned(),
                op: Op::Put(b"{}".to_vec()),
                lease: 7,
            },
        ]
    };

    let etcd_snap = write_fixture(
        &root,
        "ctb-etcd.db",
        &etcd_snapshot(&base_history(CTB_SERVING_PB.to_vec(), CTB_USER_PB.to_vec())),
    );
    let kine_snap = write_fixture(
        &root,
        "ctb-kine.db",
        &sqlite_db(&kine_rows(&base_history(
            CTB_SERVING_JSON.to_vec(),
            CTB_USER_JSON.to_vec(),
        ))),
    );

    for (label, snap) in [("etcd-protobuf", &etcd_snap), ("kine-json", &kine_snap)] {
        let dd = root.join(format!("dd-{label}"));
        let (code, v, err) = import(&[s(snap), "--data-dir", s(&dd)]);
        assert_eq!(code, 0, "{label}: import failed: {v}\n{err}");
        assert_eq!(v["rejected"], 0, "{label}: {v}");
        assert_eq!(
            v["resources"]["clustertrustbundles.certificates.k8s.io"], 2,
            "{label}: {v}"
        );

        let server = Box::pin(SingleNodeServer::start(ServerConfig::for_tests(dd)))
            .await
            .unwrap_or_else(|e| panic!("{label}: SingleNodeServer::start failed: {e}"));
        let cfg = RemoteClientConfig::from_kubeconfig_file(server.kubeconfig_path())
            .unwrap()
            .with_wire_format(WirePreference::JsonOnly);
        let admin = RemoteClient::from_config(cfg).unwrap();
        let ctx = RequestContext::default();

        // 1. Shipped-server discovery check for certificates.k8s.io/v1.
        let (_fmt, disc_bytes) = admin
            .get_path(&ctx, "/apis/certificates.k8s.io/v1")
            .await
            .unwrap_or_else(|e| panic!("{label}: discovery GET failed: {e}"));
        let disc: Value = serde_json::from_slice(&disc_bytes).unwrap();
        let has_ctb = disc["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "clustertrustbundles" && r["kind"] == "ClusterTrustBundle");
        assert!(
            has_ctb,
            "{label}: discovery missing clustertrustbundles: {disc}"
        );

        // 2. Real authenticated client GET of the converted serving bundle.
        let path = format!("/apis/certificates.k8s.io/v1/clustertrustbundles/{serving_name}");
        let (_fmt, body) = admin
            .get_path(&ctx, &path)
            .await
            .unwrap_or_else(|e| panic!("{label}: GET {path} failed: {e}"));
        let got: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            got["apiVersion"], "certificates.k8s.io/v1",
            "{label}: {got}"
        );
        assert_eq!(got["kind"], "ClusterTrustBundle", "{label}: {got}");
        assert_eq!(got["metadata"]["name"], serving_name, "{label}: {got}");
        assert_eq!(got["metadata"]["uid"], serving_uid, "{label}: {got}");
        assert_eq!(
            got["metadata"]["creationTimestamp"], "2026-01-02T03:04:05Z",
            "{label}: {got}"
        );
        assert_eq!(got["metadata"]["generation"], 1, "{label}: {got}");
        assert_eq!(
            got["metadata"]["resourceVersion"],
            (INITIAL_REVISION + 5).to_string(),
            "{label}: {got}"
        );
        assert_eq!(
            got["metadata"]["labels"], serving_doc["metadata"]["labels"],
            "{label}: {got}"
        );
        assert_eq!(
            got["metadata"]["annotations"], serving_doc["metadata"]["annotations"],
            "{label}: {got}"
        );
        assert_eq!(
            got["metadata"]["ownerReferences"], serving_doc["metadata"]["ownerReferences"],
            "{label}: {got}"
        );
        assert_eq!(
            got["metadata"]["managedFields"], serving_doc["metadata"]["managedFields"],
            "{label}: {got}"
        );
        assert_eq!(
            got["spec"]["signerName"].as_str().unwrap().as_bytes(),
            serving_signer.as_bytes(),
            "{label}: signerName not byte-identical"
        );
        assert_eq!(
            got["spec"]["trustBundle"].as_str().unwrap().as_bytes(),
            serving_pem.as_bytes(),
            "{label}: trustBundle not byte-identical"
        );

        // 3. Real authenticated client GET of the signer-less user bundle.
        let user_path = format!("/apis/certificates.k8s.io/v1/clustertrustbundles/{user_name}");
        let (_fmt, user_body) = admin
            .get_path(&ctx, &user_path)
            .await
            .unwrap_or_else(|e| panic!("{label}: GET {user_path} failed: {e}"));
        let got_user: Value = serde_json::from_slice(&user_body).unwrap();
        assert_eq!(
            got_user["apiVersion"], "certificates.k8s.io/v1",
            "{label}: {got_user}"
        );
        assert_eq!(got_user["metadata"]["uid"], user_uid, "{label}: {got_user}");
        assert_eq!(
            got_user["spec"]["signerName"].as_str().unwrap_or(""),
            "",
            "{label}: {got_user}"
        );
        assert_eq!(
            got_user["spec"]["trustBundle"].as_str().unwrap().as_bytes(),
            user_pem.as_bytes(),
            "{label}: user trustBundle not byte-identical"
        );

        server.shutdown().await.unwrap();
    }

    // Also verify JSON bundle import accepts certificates.k8s.io/v1beta1 ClusterTrustBundle.
    let bundle_path = write_fixture(
        &root,
        "ctb-bundle.json",
        &serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "List",
            "items": [serving_doc]
        }))
        .unwrap(),
    );
    let dd_bundle = root.join("dd-bundle");
    let (code, v, err) = import(&[
        s(&bundle_path),
        "--format",
        "bundle",
        "--data-dir",
        s(&dd_bundle),
    ]);
    assert_eq!(code, 0, "bundle import failed: {v}\n{err}");
    assert_eq!(
        v["resources"]["clustertrustbundles.certificates.k8s.io"], 1,
        "{v}"
    );
}

/// `--precheck` exits 0 when `certificates.k8s.io/v1beta1` ClusterTrustBundles
/// are present, shows the per-kind ClusterTrustBundle count, and flags the
/// conversion with count + name + signerName without writing anything.
#[test]
fn ctb_v1beta1_precheck_flags_converted_bundles_and_exits_zero() {
    let root = test_dir("import-ctb-v1beta1-precheck");
    let serving_doc: Value = serde_json::from_slice(CTB_SERVING_JSON).unwrap();
    let user_doc: Value = serde_json::from_slice(CTB_USER_JSON).unwrap();
    let serving_name = serving_doc["metadata"]["name"].as_str().unwrap();
    let serving_signer = serving_doc["spec"]["signerName"].as_str().unwrap();
    let user_name = user_doc["metadata"]["name"].as_str().unwrap();

    let cm = configmap_pb("default", "ok-cm", "50000000-0000-4000-8000-000000000001");
    let single_snap = write_fixture(
        &root,
        "single-ctb.db",
        &etcd_snapshot(&[
            put(5, "/registry/configmaps/default/ok-cm", cm.clone()),
            put(
                6,
                &format!("/registry/clustertrustbundles/{serving_name}"),
                CTB_SERVING_PB.to_vec(),
            ),
        ]),
    );
    let dd_unused = root.join("untouched-precheck");
    let o = cli(&[
        "migrate",
        "import-snapshot",
        s(&single_snap),
        "--data-dir",
        s(&dd_unused),
        "--precheck",
    ]);
    assert_eq!(
        o.code, 0,
        "precheck with v1beta1 CTB must exit 0:\n{}\n{}",
        o.stdout, o.stderr
    );
    assert!(!dd_unused.exists(), "precheck must not create target dir");
    for needle in [
        "precheck (nothing written)",
        "0 rejected",
        "per-kind counts:",
        "clustertrustbundles.certificates.k8s.io: 1",
        "1 converted from certificates.k8s.io/v1beta1",
        serving_name,
        serving_signer,
    ] {
        assert!(
            o.stdout.contains(needle),
            "precheck output missing `{needle}`:\n{}",
            o.stdout
        );
    }
    let conv_line = o
        .stdout
        .lines()
        .find(|l| l.contains("converted from certificates.k8s.io/v1beta1"))
        .unwrap_or_else(|| panic!("missing conversion line in:\n{}", o.stdout));
    assert!(
        conv_line.contains("1 converted from certificates.k8s.io/v1beta1")
            && conv_line.contains(serving_name)
            && conv_line.contains(serving_signer),
        "conversion line missing count/name/signerName: {conv_line}"
    );

    // JSON precheck report also records converted bundles.
    let (code, j, err) = import(&[s(&single_snap), "--precheck"]);
    assert_eq!(code, 0, "{j}\n{err}");
    assert_eq!(j["ok"], true, "{j}");
    assert_eq!(j["rejected"], 0, "{j}");
    assert_eq!(j["resources"]["clustertrustbundles.certificates.k8s.io"], 1);
    let convs = j["converted_cluster_trust_bundles"].as_array().unwrap();
    assert_eq!(convs.len(), 1, "{j}");
    assert_eq!(convs[0]["name"], serving_name);
    assert_eq!(convs[0]["signer_name"], serving_signer);
    assert_eq!(convs[0]["from_version"], "certificates.k8s.io/v1beta1");

    // Two bundles (one with signerName, one signer-less) without --data-dir.
    let multi_snap = write_fixture(
        &root,
        "multi-ctb.db",
        &etcd_snapshot(&[
            put(5, "/registry/configmaps/default/ok-cm", cm),
            put(
                6,
                &format!("/registry/clustertrustbundles/{serving_name}"),
                CTB_SERVING_PB.to_vec(),
            ),
            put(
                7,
                &format!("/registry/clustertrustbundles/{user_name}"),
                CTB_USER_PB.to_vec(),
            ),
        ]),
    );
    let o2 = cli(&["migrate", "import-snapshot", s(&multi_snap), "--precheck"]);
    assert_eq!(o2.code, 0, "{}\n{}", o2.stdout, o2.stderr);
    assert!(
        o2.stdout
            .contains("clustertrustbundles.certificates.k8s.io: 2"),
        "{}",
        o2.stdout
    );
    let conv_line2 = o2
        .stdout
        .lines()
        .find(|l| l.contains("2 converted from certificates.k8s.io/v1beta1"))
        .unwrap_or_else(|| panic!("missing multi conversion line in:\n{}", o2.stdout));
    assert!(
        conv_line2.contains(serving_name)
            && conv_line2.contains(serving_signer)
            && conv_line2.contains(user_name),
        "multi conversion line incomplete: {conv_line2}"
    );
}

/// Anything in a `certificates.k8s.io/v1beta1` ClusterTrustBundle envelope or
/// payload that `v1` cannot represent must fail closed (exit 6, nothing
/// written) instead of being silently dropped.
#[test]
fn ctb_v1beta1_unrepresentable_fields_fail_closed() {
    let root = test_dir("import-ctb-v1beta1-fail-closed");
    let serving_doc: Value = serde_json::from_slice(CTB_SERVING_JSON).unwrap();
    let serving_name = serving_doc["metadata"]["name"].as_str().unwrap();
    let key = format!("/registry/clustertrustbundles/{serving_name}");

    let u = rk_wire::parse_unknown(CTB_SERVING_PB).unwrap();

    // 1. Unknown tag 99 on runtime.Unknown protobuf envelope.
    let mut bad_env_tag = CTB_SERVING_PB.to_vec();
    pb_varint(99 << 3, &mut bad_env_tag);
    pb_varint(1, &mut bad_env_tag);

    // 2. Non-empty contentEncoding ("gzip") on runtime.Unknown envelope.
    let mut bad_encoding = CTB_SERVING_PB.to_vec();
    pb_len_field(3, b"gzip", &mut bad_encoding);

    // 3. Unknown tag 99 on ClusterTrustBundle protobuf body.
    let mut body_extra_tag = u.raw.to_vec();
    pb_varint(99 << 3, &mut body_extra_tag);
    pb_varint(1, &mut body_extra_tag);
    let bad_body_tag = wrap_k8s_unknown(
        "certificates.k8s.io/v1beta1",
        "ClusterTrustBundle",
        &body_extra_tag,
    );

    // 4. Unknown tag 99 inside ClusterTrustBundleSpec (appended as second spec field).
    let mut extra_spec = Vec::new();
    pb_len_field(99, b"beta-only-data", &mut extra_spec);
    let mut body_extra_spec = u.raw.to_vec();
    pb_len_field(2, &extra_spec, &mut body_extra_spec);
    let bad_spec_tag = wrap_k8s_unknown(
        "certificates.k8s.io/v1beta1",
        "ClusterTrustBundle",
        &body_extra_spec,
    );

    // 5. Unknown tag 99 inside ObjectMeta (appended as second metadata field).
    let mut extra_meta = Vec::new();
    pb_varint(99 << 3, &mut extra_meta);
    pb_varint(7, &mut extra_meta);
    let mut body_extra_meta = u.raw.to_vec();
    pb_len_field(1, &extra_meta, &mut body_extra_meta);
    let bad_meta_tag = wrap_k8s_unknown(
        "certificates.k8s.io/v1beta1",
        "ClusterTrustBundle",
        &body_extra_meta,
    );

    // 6. Wrong kind inside v1beta1 protobuf envelope.
    let bad_pb_kind = wrap_k8s_unknown("certificates.k8s.io/v1beta1", "OtherKind", u.raw);

    // 7. Unknown top-level field in JSON v1beta1 ClusterTrustBundle.
    let mut bad_json_top = serving_doc.clone();
    bad_json_top["status"] = json!({"phase": "Active"});
    let bad_json_top_bytes = serde_json::to_vec(&bad_json_top).unwrap();

    // 8. Unknown spec field in JSON v1beta1 ClusterTrustBundle.
    let mut bad_json_spec = serving_doc.clone();
    bad_json_spec["spec"]["betaOnlyField"] = json!("must-not-drop");
    let bad_json_spec_bytes = serde_json::to_vec(&bad_json_spec).unwrap();

    // 9. Wrong kind in JSON v1beta1 ClusterTrustBundle.
    let mut bad_json_kind = serving_doc;
    bad_json_kind["kind"] = json!("WrongKind");
    let bad_json_kind_bytes = serde_json::to_vec(&bad_json_kind).unwrap();

    let cases: [(&str, Vec<u8>, &str); 9] = [
        ("pb-unknown-env-tag", bad_env_tag, "99"),
        ("pb-content-encoding", bad_encoding, "contentEncoding"),
        ("pb-unknown-body-tag", bad_body_tag, "99"),
        ("pb-unknown-spec-tag", bad_spec_tag, "99"),
        ("pb-unknown-meta-tag", bad_meta_tag, "99"),
        ("pb-wrong-kind", bad_pb_kind, "OtherKind"),
        ("json-unknown-top-field", bad_json_top_bytes, "status"),
        (
            "json-unknown-spec-field",
            bad_json_spec_bytes,
            "betaOnlyField",
        ),
        ("json-wrong-kind", bad_json_kind_bytes, "WrongKind"),
    ];

    for (label, raw, want_substr) in cases {
        let snap = write_fixture(
            &root,
            &format!("{label}.db"),
            &etcd_snapshot(&[put(5, &key, raw)]),
        );
        let dd = root.join(format!("dd-{label}"));
        let (code, v, _) = import(&[s(&snap), "--data-dir", s(&dd)]);
        assert_eq!(code, 6, "{label}: expected exit 6, got {v}");
        assert!(!dd.exists(), "{label}: target dir must remain absent");
        let reason = v["rejects"][0]["reason"].as_str().unwrap_or("");
        assert!(
            reason.contains(want_substr),
            "{label}: reject reason should mention `{want_substr}`, got: {reason}"
        );
    }
}

/// Out-of-scope beta/alpha stored forms (`PodCertificateRequest`
/// `certificates.k8s.io/v1beta1`, `StorageVersionMigration`
/// `storagemigration.k8s.io/v1beta1` and `v1alpha1`) must continue to fail
/// closed with exit 6 and a clear actionable message.
#[test]
fn pcr_and_svm_beta_still_fail_closed_with_clear_message() {
    let root = test_dir("import-pcr-svm-beta-reject");
    let svm_v1alpha1_json = serde_json::to_vec(&json!({
        "apiVersion": "storagemigration.k8s.io/v1alpha1",
        "kind": "StorageVersionMigration",
        "metadata": {
            "name": "migrate-secrets-alpha",
            "uid": "c7b00000-0000-4000-8000-000000000005",
            "creationTimestamp": "2026-01-02T03:04:05Z"
        },
        "spec": {
            "resource": {"group": "", "version": "v1", "resource": "secrets"}
        }
    }))
    .unwrap();

    let cases: [(&str, &str, &[u8], &str, &str); 5] = [
        (
            "pcr-v1beta1-pb",
            "/registry/podcertificaterequests/default/pcr-beta",
            PCR_V1BETA1_PB,
            "certificates.k8s.io/v1beta1",
            "certificates.k8s.io/v1",
        ),
        (
            "pcr-v1beta1-json",
            "/registry/podcertificaterequests/default/pcr-beta",
            PCR_V1BETA1_JSON,
            "certificates.k8s.io/v1beta1",
            "certificates.k8s.io/v1",
        ),
        (
            "svm-v1beta1-pb",
            "/registry/storageversionmigrations/migrate-secrets-beta",
            SVM_V1BETA1_PB,
            "storagemigration.k8s.io/v1beta1",
            "storagemigration.k8s.io/v1",
        ),
        (
            "svm-v1beta1-json",
            "/registry/storageversionmigrations/migrate-secrets-beta",
            SVM_V1BETA1_JSON,
            "storagemigration.k8s.io/v1beta1",
            "storagemigration.k8s.io/v1",
        ),
        (
            "svm-v1alpha1-json",
            "/registry/storageversionmigrations/migrate-secrets-alpha",
            &svm_v1alpha1_json,
            "storagemigration.k8s.io/v1alpha1",
            "storagemigration.k8s.io/v1",
        ),
    ];

    for (label, key, bytes, want_stored, want_expected) in cases {
        let snap = write_fixture(
            &root,
            &format!("{label}.db"),
            &etcd_snapshot(&[put(5, key, bytes.to_vec())]),
        );
        for (mode, extra) in [("precheck", &["--precheck"][..]), ("import", &[][..])] {
            let dd = root.join(format!("dd-{label}-{mode}"));
            let mut args = vec![s(&snap), "--data-dir", s(&dd)];
            args.extend_from_slice(extra);
            let (code, v, _) = import(&args);
            assert_eq!(code, 6, "{label}/{mode}: expected exit 6, got {v}");
            assert!(!dd.exists(), "{label}/{mode}: target dir must stay absent");
            let reason = v["rejects"][0]["reason"].as_str().unwrap_or("");
            assert!(
                reason.contains(want_stored) && reason.contains(want_expected),
                "{label}/{mode}: expected `{want_stored}` + `{want_expected}` in reason, got: {reason}"
            );
        }
    }
}

/// D-7b Item 5 (R1 B3): `rustkube migrate import-snapshot --precheck` must
/// print one line per failing PersistentVolume (name, storageClassName or
/// `<none>`, reclaimPolicy, source form, path, reason) and exit non-zero (6)
/// while writing nothing. Covers:
/// - `local-path` class + `Delete` (`hostPath`) -> FAIL (reclaim)
/// - `rancher.io/local-path` annotation + no class + `Delete` (`local`) -> FAIL (reclaim)
/// - `local-path` class + `Retain` (`hostPath` and `local`) -> PASS
/// - classless `spec.local` PV with `Retain` (no class, no provisioner
///   annotation) -> FAIL with its own reason (never silently dropped)
/// - non-local CSI PV with `Delete` -> PASS
#[test]
#[allow(clippy::too_many_lines)]
fn precheck_reports_local_path_reclaim_delete_and_classless_local_pvs() {
    let root = test_dir("import-pv-precheck");
    let make_pv = |name: &str,
                   uid: &str,
                   class: Option<&str>,
                   provisioned_by: Option<&str>,
                   reclaim: &str,
                   source: Value| {
        let mut meta = json!({ "name": name, "uid": uid });
        if let Some(p) = provisioned_by {
            meta["annotations"] = json!({ "pv.kubernetes.io/provisioned-by": p });
        }
        let mut spec = json!({
            "capacity": { "storage": "1Gi" },
            "accessModes": ["ReadWriteOnce"],
            "persistentVolumeReclaimPolicy": reclaim,
        });
        if let Some(c) = class {
            spec["storageClassName"] = json!(c);
        }
        if let Some(map) = spec.as_object_mut() {
            if let Some(src_map) = source.as_object() {
                for (k, v) in src_map {
                    map.insert(k.clone(), v.clone());
                }
            }
        }
        serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "PersistentVolume",
            "metadata": meta,
            "spec": spec,
        }))
        .unwrap()
    };

    let pv_del_hp = make_pv(
        "pv-lp-del-hp",
        "70000000-0000-4000-8000-000000000001",
        Some("local-path"),
        Some("rancher.io/local-path"),
        "Delete",
        json!({ "hostPath": { "path": "/var/lib/rancher/k3s/storage/pvc-1_default_db" } }),
    );
    let pv_del_local = make_pv(
        "pv-lp-del-local",
        "70000000-0000-4000-8000-000000000002",
        None,
        Some("rancher.io/local-path"),
        "Delete",
        json!({ "local": { "path": "/var/lib/rancher/k3s/storage/pvc-2_default_cache" } }),
    );
    let pv_ok_hp = make_pv(
        "pv-lp-retain-hp",
        "70000000-0000-4000-8000-000000000003",
        Some("local-path"),
        Some("rancher.io/local-path"),
        "Retain",
        json!({ "hostPath": { "path": "/var/lib/rancher/k3s/storage/pvc-3_default_ok" } }),
    );
    let pv_ok_local = make_pv(
        "pv-lp-retain-local",
        "70000000-0000-4000-8000-000000000004",
        Some("local-path"),
        None,
        "Retain",
        json!({ "local": { "path": "/var/lib/rancher/k3s/storage/pvc-4_default_ok2" } }),
    );
    let pv_classless_local = make_pv(
        "pv-classless-local-retain",
        "70000000-0000-4000-8000-000000000005",
        None,
        None,
        "Retain",
        json!({ "local": { "path": "/mnt/nvme/static-vol" } }),
    );
    let pv_other_csi = make_pv(
        "pv-csi-other",
        "70000000-0000-4000-8000-000000000006",
        Some("seaweedfs"),
        None,
        "Delete",
        json!({ "csi": { "driver": "seaweedfs-csi-driver", "volumeHandle": "vol-1" } }),
    );

    // 1. Mixed snapshot: 3 failing PVs + 3 passing PVs -> exit 6, nothing written.
    let mixed_snap = write_fixture(
        &root,
        "mixed-pvs.db",
        &etcd_snapshot(&[
            put(5, "/registry/persistentvolumes/pv-lp-del-hp", pv_del_hp),
            put(
                6,
                "/registry/persistentvolumes/pv-lp-del-local",
                pv_del_local,
            ),
            put(
                7,
                "/registry/persistentvolumes/pv-lp-retain-hp",
                pv_ok_hp.clone(),
            ),
            put(
                8,
                "/registry/persistentvolumes/pv-lp-retain-local",
                pv_ok_local.clone(),
            ),
            put(
                9,
                "/registry/persistentvolumes/pv-classless-local-retain",
                pv_classless_local,
            ),
            put(
                10,
                "/registry/persistentvolumes/pv-csi-other",
                pv_other_csi.clone(),
            ),
        ]),
    );
    let dd_mixed = root.join("untouched-mixed");
    let text_out = cli(&[
        "migrate",
        "import-snapshot",
        s(&mixed_snap),
        "--data-dir",
        s(&dd_mixed),
        "--precheck",
    ]);
    assert_eq!(
        text_out.code, 6,
        "precheck with failing PVs must exit 6:\n{}\n{}",
        text_out.stdout, text_out.stderr
    );
    assert!(!dd_mixed.exists(), "precheck must not create data dir");

    let pv_lines: Vec<&str> = text_out
        .stdout
        .lines()
        .filter(|l| l.trim_start().starts_with("PV ") && l.contains(" reason="))
        .collect();
    assert_eq!(
        pv_lines.len(),
        3,
        "expected exactly 3 failing PV lines, got:\n{}",
        text_out.stdout
    );

    // Check one line per failing PV: name, storageClassName (or <none>),
    // reclaimPolicy, source, path, reason.
    let classless_line = pv_lines
        .iter()
        .find(|l| l.contains("pv-classless-local-retain"))
        .expect("classless spec.local PV must be listed (never silently dropped)");
    for needle in [
        "storageClassName=<none>",
        "reclaimPolicy=Retain",
        "source=local",
        "path=/mnt/nvme/static-vol",
        "not adoptable",
    ] {
        assert!(
            classless_line.contains(needle),
            "classless PV line missing `{needle}`: {classless_line}"
        );
    }

    let del_hp_line = pv_lines
        .iter()
        .find(|l| l.contains("pv-lp-del-hp"))
        .expect("local-path Delete hostPath PV must be listed");
    for needle in [
        "storageClassName=local-path",
        "reclaimPolicy=Delete",
        "source=hostPath",
        "path=/var/lib/rancher/k3s/storage/pvc-1_default_db",
        "must be Retain",
    ] {
        assert!(
            del_hp_line.contains(needle),
            "Delete hostPath PV line missing `{needle}`: {del_hp_line}"
        );
    }

    let del_local_line = pv_lines
        .iter()
        .find(|l| l.contains("pv-lp-del-local"))
        .expect("rancher.io/local-path Delete local PV must be listed");
    for needle in [
        "storageClassName=<none>",
        "reclaimPolicy=Delete",
        "source=local",
        "path=/var/lib/rancher/k3s/storage/pvc-2_default_cache",
        "must be Retain",
    ] {
        assert!(
            del_local_line.contains(needle),
            "Delete local PV line missing `{needle}`: {del_local_line}"
        );
    }

    // Passing PVs must NOT appear in failing PV lines.
    for ok_name in ["pv-lp-retain-hp", "pv-lp-retain-local", "pv-csi-other"] {
        assert!(
            !pv_lines.iter().any(|l| l.contains(ok_name)),
            "passing PV {ok_name} must not be reported as a failure: {pv_lines:?}"
        );
    }

    // JSON output carries structured `pv_adoption_issues` with all 3 entries.
    let (json_code, v, _) = import(&[s(&mixed_snap), "--precheck"]);
    assert_eq!(json_code, 6, "{v}");
    let issues = v["pv_adoption_issues"]
        .as_array()
        .expect("pv_adoption_issues array");
    assert_eq!(issues.len(), 3, "{v}");

    // 2. Clean snapshot (only Retain local-path PVs + non-local CSI PV): exit 0.
    let clean_snap = write_fixture(
        &root,
        "clean-pvs.db",
        &etcd_snapshot(&[
            put(5, "/registry/persistentvolumes/pv-lp-retain-hp", pv_ok_hp),
            put(
                6,
                "/registry/persistentvolumes/pv-lp-retain-local",
                pv_ok_local,
            ),
            put(7, "/registry/persistentvolumes/pv-csi-other", pv_other_csi),
        ]),
    );
    let clean_out = cli(&["migrate", "import-snapshot", s(&clean_snap), "--precheck"]);
    assert_eq!(
        clean_out.code, 0,
        "clean Retain PVs snapshot must pass precheck (exit 0):\n{}\n{}",
        clean_out.stdout, clean_out.stderr
    );
    assert!(
        !clean_out.stdout.contains("PV adoption precheck failures"),
        "{}",
        clean_out.stdout
    );
}

/// Cutover preflight: NetworkPolicies in the source are never imported into a target
/// that nothing enforces (`--network-policy=off`), which would fail open.
#[test]
fn network_policies_refuse_an_unenforced_target() {
    let root = test_dir("import-netpol");
    let ns = json!({"apiVersion": "v1", "kind": "Namespace",
        "metadata": {"name": "demo", "uid": "e0000000-0000-4000-8000-000000000001"}});
    let deny = json!({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": "default-deny", "namespace": "demo",
            "uid": "e0000000-0000-4000-8000-000000000002"},
        "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}});
    let cm = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "plain", "namespace": "demo",
            "uid": "e0000000-0000-4000-8000-000000000003"},
        "data": {"a": "b"}});
    let bundle = |items: Vec<Value>| {
        serde_json::to_vec(&json!({"apiVersion": "v1", "kind": "List", "items": items})).unwrap()
    };
    let with = write_fixture(
        &root,
        "with.json",
        &bundle(vec![ns.clone(), deny, cm.clone()]),
    );
    let without = write_fixture(&root, "without.json", &bundle(vec![ns, cm]));

    // `off` with a policy in the source: refused, reported, nothing written.
    let dd = root.join("off");
    let (code, v, _) = import(&[s(&with), "--data-dir", s(&dd), "--network-policy", "off"]);
    assert_eq!(code, 4, "{v}");
    assert_eq!(v["error"]["kind"], "refused", "{v}");
    assert_eq!(v["network_policies"], 1, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("NetworkPolicy"),
        "{v}"
    );
    assert!(
        !dd.join("store").exists(),
        "a refused import writes nothing"
    );
    // The read-only precheck flags it too.
    let (code, v, _) = import(&[s(&with), "--precheck", "--network-policy", "off"]);
    assert_eq!((code, &v["error"]["kind"]), (4, &json!("refused")), "{v}");

    // The native enforcer (also the default, as on the server) or an
    // acknowledged external one imports it.
    for mode in ["", "native", "external"] {
        let dd = root.join(format!("ok-{mode}"));
        let mut args = vec![s(&with), "--data-dir", s(&dd)];
        if !mode.is_empty() {
            args.extend(["--network-policy", mode]);
        }
        let (code, v, _) = import(&args);
        assert_eq!(code, 0, "{mode}: {v}");
        assert_eq!(v["network_policies"], 1, "{v}");
        assert!(
            entries(&open_imported(&dd))
                .1
                .contains_key("/registry/networkpolicies/demo/default-deny")
        );
    }

    // `off` without any policy is fine; an unknown mode is a usage error.
    let dd = root.join("none");
    let (code, v, _) = import(&[
        s(&without),
        "--data-dir",
        s(&dd),
        "--dry-run",
        "--network-policy",
        "off",
    ]);
    assert_eq!((code, &v["network_policies"]), (0, &json!(0)), "{v}");
    let o = cli(&[
        "migrate",
        "import-snapshot",
        s(&with),
        "--data-dir",
        s(&dd),
        "--dry-run",
        "--network-policy",
        "kube-router",
    ]);
    assert_eq!(o.code, 2, "{}", o.stderr);
    let said = format!("{}{}", o.stdout, o.stderr);
    assert!(said.contains("--network-policy must be"), "{said}");
}

/// K3s `helm.cattle.io` objects import, but nothing processes them after cutover:
/// the precheck warns (listing each one) without changing the exit code.
#[test]
fn helm_chart_objects_warn_without_failing() {
    let root = test_dir("import-helm");
    let crd_value = |plural: &str, kind: &str, uid: &str| -> Value {
        serde_json::from_slice(&crd(
            "helm.cattle.io",
            plural,
            kind,
            true,
            &[("v1", true)],
            uid,
        ))
        .unwrap()
    };
    let items = vec![
        json!({"apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": "kube-system", "uid": "f0000000-0000-4000-8000-000000000001"}}),
        crd_value(
            "helmcharts",
            "HelmChart",
            "f0000000-0000-4000-8000-000000000002",
        ),
        crd_value(
            "helmchartconfigs",
            "HelmChartConfig",
            "f0000000-0000-4000-8000-000000000003",
        ),
        json!({"apiVersion": "helm.cattle.io/v1", "kind": "HelmChart",
            "metadata": {"name": "tailscale-operator", "namespace": "kube-system",
                "uid": "f0000000-0000-4000-8000-000000000004"},
            "spec": {"chart": "tailscale-operator", "version": "1.80.0",
                "repo": "https://pkgs.tailscale.com/helmcharts"}}),
        json!({"apiVersion": "helm.cattle.io/v1", "kind": "HelmChartConfig",
            "metadata": {"name": "traefik", "namespace": "kube-system",
                "uid": "f0000000-0000-4000-8000-000000000005"},
            "spec": {"valuesContent": "a: b"}}),
    ];
    let file = write_fixture(
        &root,
        "helm.json",
        &serde_json::to_vec(&json!({"apiVersion": "v1", "kind": "List", "items": items})).unwrap(),
    );

    let (code, v, _) = import(&[s(&file), "--precheck"]);
    assert_eq!(code, 0, "a warning only: {v}");
    assert_eq!(
        v["helm_charts"],
        json!([
            {"kind": "HelmChart", "namespace": "kube-system", "name": "tailscale-operator",
             "chart": "tailscale-operator", "version": "1.80.0",
             "repo": "https://pkgs.tailscale.com/helmcharts"},
            {"kind": "HelmChartConfig", "namespace": "kube-system", "name": "traefik",
             "chart": "", "version": "", "repo": ""},
        ]),
        "{v}"
    );

    let o = cli(&["migrate", "import-snapshot", s(&file), "--precheck"]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(
        o.stdout.contains("WARNING: 2 K3s Helm object(s)"),
        "{}",
        o.stdout
    );
    assert!(
        o.stdout.contains("upgrade them with `helm` directly"),
        "{}",
        o.stdout
    );
    assert!(
        o.stdout.contains(
            "HelmChart kube-system/tailscale-operator chart=tailscale-operator version=1.80.0 \
             repo=https://pkgs.tailscale.com/helmcharts"
        ),
        "{}",
        o.stdout
    );
}

// ---------------------------------------------------------------- F-329 A2-3

const CRD_KEY: &str = "/registry/apiextensions.k8s.io/customresourcedefinitions/";

/// Every mode refuses the source with exit 6 and leaves the target absent:
/// each `(key, reason)` is a mandatory reject `--skip-rejects` cannot pass,
/// and each of `deps` (a dependent custom resource) is rejected too.
fn assert_mandatory_crd_rejects(
    root: &Path,
    label: &str,
    src: &Path,
    want: &[(String, &str)],
    deps: &[&str],
) {
    for (mode, flags) in [
        ("precheck", &["--precheck"][..]),
        ("precheck-skip", &["--precheck", "--skip-rejects"][..]),
        ("import", &[][..]),
        ("import-skip", &["--skip-rejects"][..]),
    ] {
        let dd = root.join(format!("dd-{label}-{mode}"));
        let mut args = vec![s(src), "--data-dir", s(&dd)];
        args.extend_from_slice(flags);
        let (code, v, _) = import(&args);
        assert_eq!(code, 6, "{label}/{mode}: {v}");
        for (key, reason) in want {
            let r = v["rejects"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["key"] == key.as_str())
                .unwrap_or_else(|| panic!("{label}/{mode}: no reject for {key}: {v}"));
            assert_eq!(r["mandatory"], true, "{label}/{mode}: {v}");
            assert!(
                r["reason"].as_str().unwrap().contains(reason),
                "{label}/{mode}: {v}"
            );
        }
        for dep in deps {
            assert!(
                v["rejects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["key"] == *dep),
                "{label}/{mode}: {dep} must be rejected: {v}"
            );
        }
        assert!(!dd.exists(), "{label}/{mode}: nothing may be installed");
    }
}

/// CRD bundle items that cannot be imported faithfully (A2-3, A2-R3-1), each
/// with its custom resource, next to a valid unrelated ConfigMap: upstream's
/// v1 view of a legacy non-pruning CRD (`preserveUnknownFields: true`), the
/// same CRD as a `v1beta1` item (upstream serves CRDs only as `v1`), a `v1`
/// CRD whose `metadata.name` is not a string (no storage key), and an identical
/// second copy of a valid CRD (one definition: no reject).
#[test]
fn non_pruning_crd_in_a_bundle_is_a_mandatory_reject() {
    let root = test_dir("import-crd-puf-bundle");
    let fixture = |name: &str| -> Value {
        let path = format!(
            "{}/tests/fixtures/crd_v1beta1/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    };
    let crd = fixture("relics.v1.json");
    assert_eq!(crd["spec"]["preserveUnknownFields"], true);
    let beta = fixture("relics.stored.json");
    assert_eq!(beta["apiVersion"], "apiextensions.k8s.io/v1beta1");
    let cr = json!({"apiVersion": "example.com/v1", "kind": "Relic",
        "metadata": {"name": "r1", "uid": "d0000000-0000-4000-8000-0000000000a1"},
        "spec": {"free": "form"}});
    let unkeyable = json!({"apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": 7, "uid": "d0000000-0000-4000-8000-0000000000a2"},
        "spec": {"group": "example.com", "scope": "Cluster", "preserveUnknownFields": true,
            "names": {"plural": "malformeds", "singular": "malformed", "kind": "Malformed",
                "listKind": "MalformedList"},
            "versions": [{"name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object",
                    "x-kubernetes-preserve-unknown-fields": true}}}]}});
    let unkeyable_cr = json!({"apiVersion": "example.com/v1", "kind": "Malformed",
        "metadata": {"name": "m1", "uid": "d0000000-0000-4000-8000-0000000000a3"}});
    let widgets = fixture("widgets.v1.json");
    let configmap = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "keep", "namespace": "default",
            "uid": "d0000000-0000-4000-8000-0000000000a4"},
        "data": {"a": "b"}});
    let bundle = json!({"apiVersion": "v1", "kind": "List", "items": [
        crd, cr, beta, unkeyable, unkeyable_cr, widgets.clone(), widgets, configmap]});
    let file = write_fixture(&root, "bundle.json", &serde_json::to_vec(&bundle).unwrap());
    let want = [
        (
            format!("{CRD_KEY}relics.example.com"),
            rustkube::migrate::crd_v1beta1::PRESERVE_UNKNOWN_FIELDS_REASON,
        ),
        (
            "apiextensions.k8s.io/v1beta1 CustomResourceDefinition /relics.example.com".to_owned(),
            "must be apiextensions.k8s.io/v1",
        ),
        (
            "apiextensions.k8s.io/v1 CustomResourceDefinition /".to_owned(),
            "without apiVersion, kind or metadata.name",
        ),
    ];
    let deps = [
        "/registry/example.com/relics/r1",
        "/registry/example.com/malformeds/m1",
    ];
    assert_mandatory_crd_rejects(&root, "bundle", &file, &want, &deps);
    let (_, v, _) = import(&[s(&file), "--precheck", "--data-dir", s(&root.join("dd-x"))]);
    let dup = format!("{CRD_KEY}widgets.example.com");
    assert!(
        v["rejects"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["key"] != dup.as_str()),
        "an identical copy is one definition, never a reject: {v}"
    );
}

/// Two copies of one CustomResourceDefinition in a bundle: identical copies are
/// one definition (imported once, no reject); copies that differ in any field are
/// corrupt (exit 3) in every mode, so `--skip-rejects` never picks one.
#[test]
fn crd_copies_in_a_bundle_are_one_or_corrupt() {
    let root = test_dir("import-crd-copies");
    let path = format!(
        "{}/tests/fixtures/crd_v1beta1/widgets.v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let crd: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let same = json!({"apiVersion": "v1", "kind": "List", "items": [crd.clone(), crd]});
    let same = write_fixture(&root, "same.json", &serde_json::to_vec(&same).unwrap());
    for (mode, flags) in [("precheck", &["--precheck"][..]), ("import", &[][..])] {
        let dd = root.join(format!("dd-same-{mode}"));
        let mut args = vec![s(&same), "--data-dir", s(&dd)];
        args.extend_from_slice(flags);
        let (code, v, _) = import(&args);
        assert_eq!(code, 0, "same/{mode}: {v}");
        assert_eq!(v["rejects"], json!([]), "same/{mode}: {v}");
        assert_eq!(v["crds"], 1, "same/{mode}: {v}");
    }
    let mut other = crd.clone();
    other["metadata"]["labels"]["copy"] = json!("second");
    let differ = json!({"apiVersion": "v1", "kind": "List", "items": [crd, other]});
    let differ = write_fixture(&root, "differ.json", &serde_json::to_vec(&differ).unwrap());
    for (mode, flags) in [
        ("precheck", &["--precheck"][..]),
        ("precheck-skip", &["--precheck", "--skip-rejects"][..]),
        ("import", &[][..]),
        ("import-skip", &["--skip-rejects"][..]),
    ] {
        let dd = root.join(format!("dd-differ-{mode}"));
        let mut args = vec![s(&differ), "--data-dir", s(&dd)];
        args.extend_from_slice(flags);
        let (code, v, _) = import(&args);
        assert_eq!(code, 3, "differ/{mode}: {v}");
        assert_eq!(v["error"]["kind"], "corrupt", "differ/{mode}: {v}");
        assert!(!dd.exists(), "differ/{mode}: nothing may be installed");
    }
}

/// CRD values that do not decode as a CRD (A2-3, A2-R2-2): `v1beta1` JSON
/// truncated or nested deeper than the parser allows, an empty live value,
/// and `v1` JSON that fails to decode, the last two with a dependent custom
/// resource.
#[test]
fn unreadable_crd_values_are_mandatory_rejects() {
    let root = test_dir("import-crd-undecodable");
    let mut schema = String::from(r#"{"type":"string"}"#);
    for _ in 0..70 {
        schema = format!(r#"{{"type":"object","properties":{{"x":{schema}}}}}"#);
    }
    let deep = format!(
        r#"{{"apiVersion":"apiextensions.k8s.io/v1beta1","kind":"CustomResourceDefinition",
        "metadata":{{"name":"deeps.example.com","uid":"u-deep"}},
        "spec":{{"group":"example.com","version":"v1","scope":"Cluster",
         "names":{{"plural":"deeps","kind":"Deep"}},"preserveUnknownFields":false,
         "validation":{{"openAPIV3Schema":{schema}}}}}}}"#
    );
    let bad_v1 = br#"{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition",
        "metadata":{"name":"badv1s.example.com","uid":"u-badv1"},"spec":{"group":5}}"#;
    let (empty_cr, bad_v1_cr) = (
        "/registry/example.com/empties/e1",
        "/registry/example.com/badv1s/demo/b1",
    );
    let h = [
        put(5, &format!("{CRD_KEY}deeps.example.com"), deep.into_bytes()),
        put(
            6,
            &format!("{CRD_KEY}broken.example.com"),
            br#"{"apiVersion":"apiextensions.k8s.io/v1beta1","kind":"CustomResourceDefin"#.to_vec(),
        ),
        put(
            7,
            "/registry/configmaps/demo/cm1",
            configmap_pb("demo", "cm1", "a0000000-0000-4000-8000-0000000000a7"),
        ),
        put(8, &format!("{CRD_KEY}empties.example.com"), Vec::new()),
        put(9, &format!("{CRD_KEY}badv1s.example.com"), bad_v1.to_vec()),
        put(
            10,
            empty_cr,
            cr(
                "example.com/v1",
                "Empty",
                None,
                "e1",
                "b0000000-0000-4000-8000-0000000000e1",
                json!({}),
                None,
            ),
        ),
        put(
            11,
            bad_v1_cr,
            cr(
                "example.com/v1",
                "Badv1",
                Some("demo"),
                "b1",
                "b0000000-0000-4000-8000-0000000000b1",
                json!({}),
                None,
            ),
        ),
    ];
    let snap = write_fixture(&root, "etcd.db", &etcd_snapshot(&h));
    let want = [
        (format!("{CRD_KEY}deeps.example.com"), "not decodable JSON"),
        (format!("{CRD_KEY}broken.example.com"), "not decodable JSON"),
        (
            format!("{CRD_KEY}empties.example.com"),
            "neither a Kubernetes protobuf envelope nor JSON",
        ),
        (format!("{CRD_KEY}badv1s.example.com"), "JSON decode"),
    ];
    assert_mandatory_crd_rejects(&root, "etcd", &snap, &want, &[empty_cr, bad_v1_cr]);
}

/// A JSON value from the F-329 fixtures.
fn crd_fixture(name: &str) -> Value {
    let path = format!(
        "{}/tests/fixtures/crd_v1beta1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

/// `v` without `apiVersion` and `kind`, as a typed list's items may be.
fn without_type_meta(mut v: Value) -> Value {
    let o = v.as_object_mut().unwrap();
    o.remove("apiVersion");
    o.remove("kind");
    v
}

fn crd_list(api_version: &str, items: &[Value]) -> Value {
    json!({"apiVersion": api_version, "kind": "CustomResourceDefinitionList",
        "metadata": {}, "items": items})
}

/// Concatenated JSON documents, as a bundle file holds them.
fn bundle_docs(root: &Path, name: &str, docs: &[Value]) -> PathBuf {
    let text: Vec<String> = docs.iter().map(Value::to_string).collect();
    write_fixture(root, name, text.join("\n").as_bytes())
}

/// A pruning cluster-scoped CRD `things.example.com` and its custom resource.
fn things_crd() -> Vec<u8> {
    crd(
        "example.com",
        "things",
        "Thing",
        false,
        &[("v1", true)],
        "c0000000-0000-4000-8000-0000000000f1",
    )
}

fn thing_cr() -> Vec<u8> {
    cr(
        "example.com/v1",
        "Thing",
        None,
        "t1",
        "b0000000-0000-4000-8000-0000000000f1",
        json!({"size": 1}),
        None,
    )
}

fn plain_configmap() -> Ev {
    put(
        5,
        "/registry/configmaps/default/plain",
        configmap_pb("default", "plain", "10000000-0000-4000-8000-0000000000f4"),
    )
}

/// F-329 A2-R4-1: a typed `CustomResourceDefinitionList` whose item omits its
/// TypeMeta (upstream allows it): a pruning CRD and its custom resource import in
/// every mode.
#[test]
fn typed_crd_list_with_an_untyped_item_imports() {
    let root = test_dir("import-crd-typed-list-ok");
    let things: Value = serde_json::from_slice(&things_crd()).unwrap();
    let thing: Value = serde_json::from_slice(&thing_cr()).unwrap();
    let ok = bundle_docs(
        &root,
        "typed-ok.json",
        &[
            crd_list("apiextensions.k8s.io/v1", &[without_type_meta(things)]),
            thing,
        ],
    );
    for (mode, flags) in [
        ("precheck", &["--precheck"][..]),
        ("precheck-skip", &["--precheck", "--skip-rejects"][..]),
        ("import", &[][..]),
        ("import-skip", &["--skip-rejects"][..]),
    ] {
        let dd = root.join(format!("dd-typed-ok-{mode}"));
        let mut args = vec![s(&ok), "--data-dir", s(&dd)];
        args.extend_from_slice(flags);
        let (code, v, _) = import(&args);
        assert_eq!(code, 0, "typed-ok/{mode}: {v}");
        assert_eq!(v["rejects"], json!([]), "typed-ok/{mode}: {v}");
        assert_eq!(
            v["resources"]["things.example.com"], 1,
            "typed-ok/{mode}: {v}"
        );
    }
}

/// F-329 A2-R4-1: typed `CustomResourceDefinitionList`s whose items omit their
/// TypeMeta: upstream's v1 view of a non-pruning CRD, the same CRD in a `v1beta1`
/// typed list, their custom resource and a valid ConfigMap are refused (exit 6,
/// nothing installed, also with --skip-rejects).
#[test]
fn typed_crd_lists_with_untyped_unreadable_items_are_mandatory_rejects() {
    let root = test_dir("import-crd-typed-lists-refused");
    let relic = json!({"apiVersion": "example.com/v1", "kind": "Relic",
        "metadata": {"name": "r1", "uid": "d0000000-0000-4000-8000-0000000000f2"},
        "spec": {"free": "form"}});
    let configmap = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "keep", "namespace": "default",
            "uid": "d0000000-0000-4000-8000-0000000000f3"},
        "data": {"a": "b"}});
    let refused = bundle_docs(
        &root,
        "typed-refused.json",
        &[
            crd_list(
                "apiextensions.k8s.io/v1",
                &[without_type_meta(crd_fixture("relics.v1.json"))],
            ),
            crd_list(
                "apiextensions.k8s.io/v1beta1",
                &[without_type_meta(crd_fixture("relics.stored.json"))],
            ),
            relic,
            configmap,
        ],
    );
    let want = [
        (
            format!("{CRD_KEY}relics.example.com"),
            rustkube::migrate::crd_v1beta1::PRESERVE_UNKNOWN_FIELDS_REASON,
        ),
        (
            "apiextensions.k8s.io/v1beta1 CustomResourceDefinition /relics.example.com".to_owned(),
            "must be apiextensions.k8s.io/v1",
        ),
    ];
    let deps = ["/registry/example.com/relics/r1"];
    assert_mandatory_crd_rejects(&root, "typed", &refused, &want, &deps);
}

/// F-329 A2-R4-2: in etcd and kine snapshots, a CRD key with a malformed
/// (non-UTF-8) name, with its custom resource and an unrelated ConfigMap, is a
/// mandatory reject: exit 6 in every mode, nothing installed.
#[test]
fn crd_key_with_a_malformed_name_is_a_mandatory_reject() {
    let root = test_dir("import-crd-bad-key");
    let relics = serde_json::to_vec(&crd_fixture("relics.stored.json")).unwrap();
    let relic = cr(
        "example.com/v1",
        "Relic",
        None,
        "r1",
        "b0000000-0000-4000-8000-0000000000f5",
        json!({"free": "form"}),
        None,
    );
    // A placeholder key, patched to end in 0xff after encoding.
    let placeholder = format!("{CRD_KEY}relics.example.coX");
    let mut bad = placeholder.clone().into_bytes();
    *bad.last_mut().unwrap() = 0xff;
    let h = [
        plain_configmap(),
        put(6, &placeholder, relics),
        put(7, "/registry/example.com/relics/r1", relic),
    ];
    let want = [(
        format!("{CRD_KEY}relics.example.co\u{fffd}"),
        "key is not UTF-8",
    )];
    let deps = ["/registry/example.com/relics/r1"];
    for (label, snap) in [
        (
            "bad-etcd",
            patch_etcd_bytes(etcd_snapshot(&h), placeholder.as_bytes(), &bad),
        ),
        (
            "bad-kine",
            patch_sqlite_bytes(sqlite_db(&kine_rows(&h)), placeholder.as_bytes(), &bad),
        ),
    ] {
        let file = write_fixture(&root, &format!("{label}.db"), &snap);
        assert_mandatory_crd_rejects(&root, label, &file, &want, &deps);
    }
}

/// F-329 A2-R4-2: in etcd and kine snapshots, a leased CRD key, with its custom
/// resource and an unrelated ConfigMap, is a mandatory reject: exit 6 in every
/// mode, nothing installed, and no leased CRD imported as a permanent one.
#[test]
fn leased_crd_key_is_a_mandatory_reject() {
    let root = test_dir("import-crd-leased-key");
    let h = [
        plain_configmap(),
        Ev {
            rev: 6,
            key: format!("{CRD_KEY}things.example.com"),
            op: Op::Put(things_crd()),
            lease: 7,
        },
        put(7, "/registry/example.com/things/t1", thing_cr()),
    ];
    let want = [(format!("{CRD_KEY}things.example.com"), "etcd lease (TTL)")];
    let deps = ["/registry/example.com/things/t1"];
    for (label, snap) in [
        ("leased-etcd", etcd_snapshot(&h)),
        ("leased-kine", sqlite_db(&kine_rows(&h))),
    ] {
        let file = write_fixture(&root, &format!("{label}.db"), &snap);
        assert_mandatory_crd_rejects(&root, label, &file, &want, &deps);
    }
}

/// F-329 A2-R5-1/R5-2: `--skip-rejects` refuses `src` too (exit 6) and publishes
/// nothing: no unrelated key (the ConfigMap) is installed without the definition.
fn assert_skip_publishes_nothing(root: &Path, label: &str, src: &Path) {
    let dd = root.join(format!("dd-{label}-skip-first"));
    let (code, v, _) = import(&[s(src), "--data-dir", s(&dd), "--skip-rejects"]);
    assert!(
        code == 6 && !dd.exists(),
        "{label}: --skip-rejects exited {code} and published {}: {v}",
        if dd.exists() { "the target" } else { "nothing" }
    );
}

/// F-329 A2-R5-1: a bundle's (pruning) v1 CRD whose name has a `/` keys under an
/// extra path segment and is a mandatory reject, next to its custom resource and
/// a ConfigMap.
#[test]
fn bundle_crd_name_with_a_slash_is_a_mandatory_reject() {
    let root = test_dir("import-crd-slash-name");
    let mut things: Value = serde_json::from_slice(&things_crd()).unwrap();
    things["metadata"]["name"] = json!("things.example.com/extra");
    let thing: Value = serde_json::from_slice(&thing_cr()).unwrap();
    let configmap = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "keep", "namespace": "default",
            "uid": "d0000000-0000-4000-8000-0000000000f6"},
        "data": {"a": "b"}});
    let file = bundle_docs(&root, "slash.json", &[things, thing, configmap]);
    let want = [(
        format!("{CRD_KEY}things.example.com/extra"),
        "must be spec.names.plural",
    )];
    let deps = ["/registry/example.com/things/t1"];
    assert_skip_publishes_nothing(&root, "slash", &file);
    assert_mandatory_crd_rejects(&root, "slash", &file, &want, &deps);
}

/// F-329 A2-R6: `src` is refused in every mode (exit 6, each of `want` a
/// mandatory reject, each of `deps` rejected), `--skip-rejects` publishes
/// nothing, and the source file is left byte-identical.
fn assert_refused_unchanged(
    root: &Path,
    label: &str,
    src: &Path,
    want: &[(String, &str)],
    deps: &[&str],
) {
    let before = fs::read(src).unwrap();
    assert_skip_publishes_nothing(root, label, src);
    assert_mandatory_crd_rejects(root, label, src, want, deps);
    assert_eq!(
        fs::read(src).unwrap(),
        before,
        "{label}: the source changed"
    );
}

/// A stored F-329 fixture's exact text (never re-encoded) with `from` replaced
/// by `to`.
fn fixture_text_with(name: &str, from: &str, to: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/crd_v1beta1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = fs::read_to_string(path).unwrap();
    assert!(text.contains(from), "{name}: {from}");
    text.replacen(from, to, 1).into_bytes()
}

/// The Oldie custom resource of `oldies.example.com`.
fn oldie_cr() -> (&'static str, Vec<u8>) {
    (
        "/registry/example.com/oldies/ns1/o1",
        cr(
            "example.com/v1",
            "Oldie",
            Some("ns1"),
            "o1",
            "b0000000-0000-4000-8000-0000000000f9",
            json!({"mode": "manual"}),
            None,
        ),
    )
}

/// The source forms of the F-329 refusal tests.
#[derive(Clone, Copy)]
enum Form {
    Etcd,
    Kine,
    Bundle,
}

/// An unrelated ConfigMap bundle document.
const KEEP_CM: &str = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"keep","namespace":"default","uid":"d0000000-0000-4000-8000-0000000000fa"},"data":{"a":"b"}}"#;

/// One stored CRD value (`crd`, under `CRD_KEY` + `name`) next to an unrelated
/// ConfigMap and, when given, a custom resource of it, refused with `reason`.
struct Refusal {
    name: String,
    crd: Vec<u8>,
    cr: Option<(String, Vec<u8>)>,
    /// Whether a bundle keys the custom resource (and rejects it as a dependent).
    bundle_keys_cr: bool,
    reason: &'static str,
}

impl Refusal {
    fn new(name: &str, crd: Vec<u8>, reason: &'static str) -> Self {
        Self {
            name: name.to_owned(),
            crd,
            cr: None,
            bundle_keys_cr: true,
            reason,
        }
    }

    fn cr(mut self, (key, cr): (&str, Vec<u8>)) -> Self {
        self.cr = Some((key.to_owned(), cr));
        self
    }

    /// The source as `form` (bundle documents keep their exact text).
    fn write(&self, root: &Path, form: Form) -> PathBuf {
        let key = format!("{CRD_KEY}{}", self.name);
        let mut h = vec![plain_configmap(), put(6, &key, self.crd.clone())];
        h.extend(self.cr.iter().map(|(k, v)| put(7, k, v.clone())));
        match form {
            Form::Etcd => write_fixture(root, "src.db", &etcd_snapshot(&h)),
            Form::Kine => write_fixture(root, "src.db", &sqlite_db(&kine_rows(&h))),
            Form::Bundle => {
                let mut text = self.crd.clone();
                for doc in self.cr.iter().map(|(_, v)| v.as_slice()) {
                    text.push(b'\n');
                    text.extend_from_slice(doc);
                }
                text.push(b'\n');
                text.extend_from_slice(KEEP_CM.as_bytes());
                write_fixture(root, "src.json", &text)
            }
        }
    }

    /// Refused in every mode, `--skip-rejects` publishing nothing, the source
    /// unchanged ([`assert_refused_unchanged`]).
    fn refused(&self, label: &str, form: Form) {
        let root = test_dir(label);
        let file = self.write(&root, form);
        let want = [(format!("{CRD_KEY}{}", self.name), self.reason)];
        let deps: Vec<&str> = match form {
            Form::Bundle if !self.bundle_keys_cr => Vec::new(),
            _ => self.cr.iter().map(|(k, _)| k.as_str()).collect(),
        };
        assert_refused_unchanged(&root, label, &file, &want, &deps);
    }
}

/// One `#[test]` per (sub-case, source form): each has its own failing-before
/// line (F-329 A2-R7).
macro_rules! crd_refusals {
    ($($test:ident => $case:expr, $form:ident;)*) => {$(
        #[test]
        fn $test() {
            $case.refused(stringify!($test), Form::$form);
        }
    )*};
}

/// F-329 A2-R5-1: a CRD key whose suffix is not exactly the name of its (pruning)
/// definition — empty, with an extra path segment, or another name.
fn key_naming(name: &str) -> Refusal {
    Refusal::new(name, things_crd(), "does not match its key name")
        .cr(("/registry/example.com/things/t1", thing_cr()))
}

/// F-329 A2-R5-2: upstream's stored v1beta1 CRD with `scope: []` (a type error
/// upstream's decode reports; never defaulted to `Namespaced`).
fn beta_scope_mistyped() -> Refusal {
    let raw = fixture_text_with("oldies.stored.json", r#""scope":"""#, r#""scope":[]"#);
    Refusal::new(
        "oldies.example.com",
        raw,
        "cannot unmarshal array into Go struct field",
    )
    .cr(oldie_cr())
}

/// A pruning `things` CRD in `group` and its custom resource.
fn things_in(group: &str, plural: &str, reason: &'static str) -> Refusal {
    let uid = "c0000000-0000-4000-8000-0000000000f8";
    let crd = crd(group, plural, "Thing", false, &[("v1", true)], uid);
    let cr = cr(
        &format!("{group}/v1"),
        "Thing",
        None,
        "t1",
        "b0000000-0000-4000-8000-0000000000f8",
        json!({"size": 1}),
        None,
    );
    let key = format!("/registry/{group}/{plural}/t1");
    Refusal::new(&format!("{plural}.{group}"), crd, reason).cr((&key, cr))
}

/// F-329 A2-R6-1: a name that is not `<plural>.<group>` (`gizmos.example.com`
/// with plural `things`), key and `metadata.name` agreeing.
fn not_plural_group() -> Refusal {
    let mut gizmos: Value = serde_json::from_slice(&things_crd()).unwrap();
    gizmos["metadata"]["name"] = json!("gizmos.example.com");
    let raw = serde_json::to_vec(&gizmos).unwrap();
    Refusal::new("gizmos.example.com", raw, "must be spec.names.plural")
        .cr(("/registry/example.com/things/t1", thing_cr()))
}

/// F-329 A2-R6-2: a stored v1beta1 CRD whose `versions[0].subresources` is
/// mistyped, behind a valid top-level `subresources`.
fn beta_version_member_mistyped() -> Refusal {
    let raw = fixture_text_with(
        "oldies.stored.json",
        r#""version":"v1""#,
        r#""version":"v1","versions":[{"name":"v1","served":true,"storage":true,"subresources":[]}]"#,
    );
    Refusal::new(
        "oldies.example.com",
        raw,
        "cannot unmarshal array into Go struct field",
    )
    .cr(oldie_cr())
}

/// F-329 A2-R6-3: a stored v1beta1 CRD with its conversion webhook port written
/// `port` (the small oldies fixture: the test's SQLite writer keeps a source in
/// one leaf page).
fn beta_port(port: &str) -> Refusal {
    let raw = fixture_text_with(
        "oldies.stored.json",
        r#""preserveUnknownFields":false"#,
        &format!(
            r#""preserveUnknownFields":false,"conversion":{{"strategy":"Webhook","webhookClientConfig":{{"service":{{"namespace":"n","name":"w","port":{port}}}}},"conversionReviewVersions":["v1beta1"]}}"#
        ),
    );
    Refusal::new("oldies.example.com", raw, "cannot unmarshal number").cr(oldie_cr())
}

/// F-329 A2-R6-3: `metadata.generation` written `1.0` in a stored v1beta1 CRD.
fn beta_generation_fraction() -> Refusal {
    let raw = fixture_text_with(
        "oldies.stored.json",
        r#""generation":1"#,
        r#""generation":1.0"#,
    );
    Refusal::new("oldies.example.com", raw, "cannot unmarshal number").cr(oldie_cr())
}

/// F-329 A2-R6-3: `metadata.generation` written `1.0` in a v1 bundle CRD.
fn bundle_generation_fraction() -> Refusal {
    let mut things: Value = serde_json::from_slice(&things_crd()).unwrap();
    things["metadata"]["generation"] = json!(1.0);
    let raw = serde_json::to_vec(&things).unwrap();
    Refusal::new("things.example.com", raw, "cannot unmarshal number")
        .cr(("/registry/example.com/things/t1", thing_cr()))
}

/// F-329 A2-R6-4: a stored v1beta1 CRD with `scope` repeated as `to`.
fn beta_duplicate(to: &str) -> Refusal {
    let raw = fixture_text_with("oldies.stored.json", r#""scope":"""#, to);
    Refusal::new("oldies.example.com", raw, "duplicate key `scope`").cr(oldie_cr())
}

/// A group of four 61-byte labels: `things.<group>` is 254 bytes.
fn group_254() -> String {
    ["a", "b", "c", "d"].map(|c| c.repeat(61)).join(".")
}

/// F-329 A2-R7-1: an empty plural (`.example.com`, which is `<plural>.<group>`
/// for it).
fn empty_plural() -> Refusal {
    let uid = "c0000000-0000-4000-8000-0000000000fb";
    let mut v: Value = serde_json::from_slice(&crd(
        "example.com",
        "",
        "Thing",
        false,
        &[("v1", true)],
        uid,
    ))
    .unwrap();
    // No accepted names: a bundle's name table refuses a partial set as corrupt.
    v["status"].as_object_mut().unwrap().remove("acceptedNames");
    let raw = serde_json::to_vec(&v).unwrap();
    Refusal::new(".example.com", raw, "spec.names.plural: Required value")
}

/// A slim pruning `things` CRD in `group` (no custom resource: with a long
/// group, the test's SQLite writer keeps a source in one leaf page only so).
fn slim_things(group: &str, reason: &'static str) -> Refusal {
    let uid = "c0000000-0000-4000-8000-0000000000fc";
    let raw = crd(group, "things", "Thing", false, &[("v1", true)], uid);
    let mut v: Value = serde_json::from_slice(&raw).unwrap();
    v["status"].as_object_mut().unwrap().remove("conditions");
    let version = &mut v["spec"]["versions"][0];
    version.as_object_mut().unwrap().remove("subresources");
    version["schema"] = json!({"openAPIV3Schema": {"type": "object"}});
    let raw = serde_json::to_vec(&v).unwrap();
    Refusal::new(&format!("things.{group}"), raw, reason)
}

/// F-329 A2-R7-1: a 254-byte name (a DNS-1123 subdomain is at most 253).
fn name_254() -> Refusal {
    let group = group_254();
    assert_eq!(format!("things.{group}").len(), 254);
    slim_things(&group, "must be no more than 253 characters")
}

/// F-329 A2-R8-1: upstream's stored v1beta1 CRD with a pending listKind rename
/// (`spec.names.listKind` set, `status.acceptedNames.listKind` still the old one).
fn beta_pending_list_kind() -> Refusal {
    let raw = fixture_text_with(
        "oldies.stored.json",
        r#""names":{"plural":"oldies","kind":"Oldie"}"#,
        r#""names":{"plural":"oldies","kind":"Oldie","listKind":"OldieCollection"}"#,
    );
    let reason = "status.acceptedNames.listKind `OldieList` is not spec.names.listKind";
    Refusal::new("oldies.example.com", raw, reason).cr(oldie_cr())
}

/// F-329 A2-R8-1: a v1 CRD without `metadata.uid`.
fn crd_without_uid() -> Refusal {
    let mut v: Value = serde_json::from_slice(&things_crd()).unwrap();
    v["metadata"].as_object_mut().unwrap().remove("uid");
    let raw = serde_json::to_vec(&v).unwrap();
    Refusal::new("things.example.com", raw, "missing metadata.uid")
        .cr(("/registry/example.com/things/t1", thing_cr()))
}

/// The `things` CRD bundle text with `metadata.generation` spelled `spelling`.
fn things_generation(spelling: &str) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(&things_crd()).unwrap();
    v["metadata"]["generation"] = json!("GENERATION");
    let text = serde_json::to_string(&v).unwrap();
    text.replacen(r#""GENERATION""#, spelling, 1).into_bytes()
}

/// F-329 A2-R8-6: a v1 bundle CRD with `metadata.generation` spelled as a float
/// zero (`-0.0`, `-0e0`): refused like any fraction, never read as an integer.
fn bundle_generation_float_zero(spelling: &str) -> Refusal {
    Refusal::new(
        "things.example.com",
        things_generation(spelling),
        "cannot unmarshal number",
    )
    .cr(("/registry/example.com/things/t1", thing_cr()))
}

crd_refusals! {
    crd_key_empty_etcd => key_naming(""), Etcd;
    crd_key_empty_kine => key_naming(""), Kine;
    crd_key_extra_segment_etcd => key_naming("things.example.com/extra"), Etcd;
    crd_key_extra_segment_kine => key_naming("things.example.com/extra"), Kine;
    crd_key_other_name_etcd => key_naming("gizmos.example.com"), Etcd;
    crd_key_other_name_kine => key_naming("gizmos.example.com"), Kine;
    beta_crd_mistyped_scope_etcd => beta_scope_mistyped(), Etcd;
    beta_crd_mistyped_scope_kine => beta_scope_mistyped(), Kine;
    crd_group_without_a_dot_bundle => things_in("example", "things", "should be a domain with at least one dot"), Bundle;
    crd_group_without_a_dot_etcd => things_in("example", "things", "should be a domain with at least one dot"), Etcd;
    crd_group_without_a_dot_kine => things_in("example", "things", "should be a domain with at least one dot"), Kine;
    crd_plural_not_dns1035_bundle => things_in("example.com", "1things", "DNS-1035"), Bundle;
    crd_plural_not_dns1035_etcd => things_in("example.com", "1things", "DNS-1035"), Etcd;
    crd_plural_not_dns1035_kine => things_in("example.com", "1things", "DNS-1035"), Kine;
    crd_name_not_plural_group_bundle => not_plural_group(), Bundle;
    crd_name_not_plural_group_etcd => not_plural_group(), Etcd;
    crd_name_not_plural_group_kine => not_plural_group(), Kine;
    beta_crd_mistyped_version_member_etcd => beta_version_member_mistyped(), Etcd;
    beta_crd_mistyped_version_member_kine => beta_version_member_mistyped(), Kine;
    beta_crd_port_fraction_etcd => beta_port("9443.0"), Etcd;
    beta_crd_port_fraction_kine => beta_port("9443.0"), Kine;
    beta_crd_port_exponent_etcd => beta_port("9443e0"), Etcd;
    beta_crd_port_exponent_kine => beta_port("9443e0"), Kine;
    beta_crd_generation_fraction_etcd => beta_generation_fraction(), Etcd;
    beta_crd_generation_fraction_kine => beta_generation_fraction(), Kine;
    bundle_crd_generation_fraction => bundle_generation_fraction(), Bundle;
    beta_crd_duplicate_mistyped_first_etcd => beta_duplicate(r#""scope":[],"scope":"""#), Etcd;
    beta_crd_duplicate_mistyped_first_kine => beta_duplicate(r#""scope":[],"scope":"""#), Kine;
    beta_crd_duplicate_null_second_etcd => beta_duplicate(r#""scope":"Cluster","scope":null"#), Etcd;
    beta_crd_duplicate_null_second_kine => beta_duplicate(r#""scope":"Cluster","scope":null"#), Kine;
    crd_empty_plural_bundle => empty_plural(), Bundle;
    crd_empty_plural_etcd => empty_plural(), Etcd;
    crd_empty_plural_kine => empty_plural(), Kine;
    crd_name_of_254_bytes_bundle => name_254(), Bundle;
    crd_name_of_254_bytes_etcd => name_254(), Etcd;
    crd_name_of_254_bytes_kine => name_254(), Kine;
    beta_crd_pending_list_kind_rename_etcd => beta_pending_list_kind(), Etcd;
    beta_crd_pending_list_kind_rename_kine => beta_pending_list_kind(), Kine;
    crd_without_uid_bundle => crd_without_uid(), Bundle;
    crd_without_uid_etcd => crd_without_uid(), Etcd;
    crd_without_uid_kine => crd_without_uid(), Kine;
    bundle_crd_generation_negative_zero_fraction => bundle_generation_float_zero("-0.0"), Bundle;
    bundle_crd_generation_negative_zero_exponent => bundle_generation_float_zero("-0e0"), Bundle;
}

/// F-329 A2-R7-1 control: a 253-byte name (the most a DNS-1123 subdomain holds)
/// imports in every source form.
#[test]
fn crd_name_of_253_bytes_imports() {
    let group = format!("{}.{}", group_254().get(..185).unwrap(), "d".repeat(60));
    assert_eq!(format!("things.{group}").len(), 253);
    let case = slim_things(&group, "");
    for (label, form) in [
        ("etcd", Form::Etcd),
        ("kine", Form::Kine),
        ("bundle", Form::Bundle),
    ] {
        let root = test_dir(&format!("import-crd-253-{label}"));
        let file = case.write(&root, form);
        let dd = root.join("dd");
        let (code, v, _) = import(&[s(&file), "--data-dir", s(&dd)]);
        assert!(code == 0 && dd.exists(), "{label}: exited {code}: {v}");
    }
}

/// F-329 r13 (A): `text` as a bundle is corrupt input (exit 3, kind `corrupt`)
/// with or without `--skip-rejects`, nothing installed, the error holding `want`
/// (the document, the path and the key). Returns the message without serde's
/// position suffix.
fn assert_bundle_corrupt(label: &str, text: &str, want: &str) -> String {
    let root = test_dir(label);
    let file = write_fixture(&root, "src.json", text.as_bytes());
    let mut msg = String::new();
    for (mode, flags) in [("import", &[][..]), ("skip", &["--skip-rejects"][..])] {
        let dd = root.join(format!("dd-{mode}"));
        let mut args = vec![s(&file), "--data-dir", s(&dd)];
        args.extend_from_slice(flags);
        let (code, v, err) = import(&args);
        let m = v["error"]["message"].as_str().unwrap_or_default();
        assert!(
            code == 3 && v["error"]["kind"] == "corrupt" && !dd.exists() && m.contains(want),
            "{label}/{mode}: exited {code}: {v} {err}"
        );
        m.rsplit_once(" at line ")
            .map_or(m, |(head, _)| head)
            .clone_into(&mut msg);
    }
    msg
}

/// The `things` CRD bundle text with `from` replaced by `to` (once).
fn things_text(from: &str, to: &str) -> String {
    let text = String::from_utf8(things_crd()).unwrap();
    assert!(text.contains(from), "{from}");
    text.replacen(from, to, 1)
}

/// The `things` CRD with a schema `example` spelled `example` (raw JSON text).
fn things_with_example(example: &str) -> String {
    let mut v: Value = serde_json::from_slice(&things_crd()).unwrap();
    v["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["example"] = json!("EXAMPLE");
    let text = serde_json::to_string(&v).unwrap();
    text.replacen(r#""EXAMPLE""#, example, 1)
}

/// A `List` document (collection revision `rv`) holding `items`.
fn list_of(rv: &str, items: &str) -> String {
    format!(
        r#"{{"apiVersion":"v1","kind":"List","metadata":{{"resourceVersion":"{rv}"}},"items":[{items}]}}"#
    )
}

const SCOPE: &str = r#""scope":"Cluster""#;
const SCOPE_TWICE: &str = r#""scope":"Cluster","scope":"Namespaced""#;
const SCOPE_TWICE_SWAPPED: &str = r#""scope":"Namespaced","scope":"Cluster""#;

/// One `#[test]` per bundle-duplicate case: corrupt, naming document, path, key.
macro_rules! bundle_corrupt {
    ($($test:ident => $text:expr, $want:expr;)*) => {$(
        #[test]
        fn $test() {
            assert_bundle_corrupt(stringify!($test), &$text, $want);
        }
    )*};
}

bundle_corrupt! {
    bundle_dup_in_a_list_envelope => format!(
        r#"{{"apiVersion":"v1","kind":"List","metadata":{{}},"metadata":{{}},"items":[{}]}}"#,
        String::from_utf8(things_crd()).unwrap()
    ), "JSON bundle document 1: duplicate key `metadata` in one object at the top level";
    bundle_dup_own_kind_of_a_crd => things_text(
        r#""kind":"CustomResourceDefinition""#,
        r#""kind":"CustomResourceDefinition","kind":"CustomResourceDefinition""#,
    ), "JSON bundle document 1: duplicate key `kind` in one object at the top level";
    bundle_dup_in_a_crd => format!("{}\n{KEEP_CM}", things_text(SCOPE, SCOPE_TWICE)),
        "JSON bundle document 1: duplicate key `scope` in one object at spec ";
    bundle_dup_in_a_typed_list_crd_item => {
        let item = without_type_meta(serde_json::from_slice(&things_crd()).unwrap())
            .to_string()
            .replacen(SCOPE, SCOPE_TWICE, 1);
        let list = r#"{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinitionList","metadata":{},"items":[ITEM]}"#
            .replacen("ITEM", &item, 1);
        format!("{list}\n{KEEP_CM}")
    }, "JSON bundle document 1: duplicate key `scope` in one object at items[0].spec ";
    bundle_dup_deep_in_a_crd_example => format!(
        "{}\n{KEEP_CM}",
        things_with_example(r#"{"spec":{"size":1,"size":2}}"#)
    ), "JSON bundle document 1: duplicate key `size` in one object at spec.versions[0].schema.openAPIV3Schema.example.spec ";
    bundle_dup_in_a_custom_resource => format!(
        "{}\n{}\n{KEEP_CM}",
        String::from_utf8(things_crd()).unwrap(),
        String::from_utf8(thing_cr()).unwrap().replacen(r#""name":"t1""#, r#""name":"t1","name":"t1""#, 1)
    ), "JSON bundle document 2: duplicate key `name` in one object at metadata ";
    bundle_dup_in_a_configmap => format!(
        "{}\n{}",
        String::from_utf8(things_crd()).unwrap(),
        KEEP_CM.replacen(r#""a":"b""#, r#""a":"b","a":"c""#, 1)
    ), "JSON bundle document 2: duplicate key `a` in one object at data ";
    bundle_dup_crd_next_to_a_clean_copy => format!(
        "{}\n{}",
        String::from_utf8(things_crd()).unwrap(),
        things_text(SCOPE, SCOPE_TWICE)
    ), "JSON bundle document 2: duplicate key `scope` in one object at spec ";
}

/// F-329 r13 (A): bundles `a` and `b` (one repeated member's two values
/// swapped) are both corrupt with `want` and the identical message.
fn assert_order_independent(label: &str, a: &str, b: &str, want: &str) {
    let first = assert_bundle_corrupt(&format!("import-dup-order-{label}-a"), a, want);
    let second = assert_bundle_corrupt(&format!("import-dup-order-{label}-b"), b, want);
    assert_eq!(first, second, "{label}: the order changed the result");
}

/// The `things` CRD with `metadata` revisions spelled `rvs` (raw JSON text after
/// the first `"resourceVersion":`).
fn things_with_revisions(rvs: &str) -> String {
    things_text(
        r#""generation":1"#,
        &format!(r#""generation":1,"resourceVersion":{rvs}"#),
    )
}

/// The `things` CRD with another uid.
fn other_uid(text: &str) -> String {
    text.replacen(
        "c0000000-0000-4000-8000-0000000000f1",
        "c0000000-0000-4000-8000-0000000000ff",
        1,
    )
}

/// F-329 r13 (A): a definition's `scope` twice, either value first.
#[test]
fn bundle_dup_scope_order_never_changes_the_result() {
    assert_order_independent(
        "scope",
        &format!("{}\n{KEEP_CM}", things_text(SCOPE, SCOPE_TWICE)),
        &format!("{}\n{KEEP_CM}", things_text(SCOPE, SCOPE_TWICE_SWAPPED)),
        "JSON bundle document 1: duplicate key `scope` in one object at spec ",
    );
}

/// F-329 A2-R8-3: a list item's revision twice (`11` above the list's `10`
/// first, or `9` first): the identical corrupt result.
#[test]
fn bundle_dup_item_revision_order_never_changes_the_result() {
    let a = list_of(
        "10",
        &things_with_revisions(r#""11","resourceVersion":"9""#),
    );
    let b = list_of(
        "10",
        &things_with_revisions(r#""9","resourceVersion":"11""#),
    );
    assert_order_independent(
        "item-rv",
        &format!("{a}\n{KEEP_CM}"),
        &format!("{b}\n{KEEP_CM}"),
        "JSON bundle document 1: duplicate key `resourceVersion` in one object at items[0].metadata ",
    );
}

/// F-329 A2-R8-4: two conflicting definitions that both repeat `scope`, either
/// one first: corrupt, never two mandatory rejects.
#[test]
fn bundle_two_conflicting_repeated_definitions_are_corrupt_in_either_order() {
    let twice = things_text(SCOPE, SCOPE_TWICE);
    let other = other_uid(&twice);
    assert_order_independent(
        "two-marked-copies",
        &format!("{twice}\n{other}\n{KEEP_CM}"),
        &format!("{other}\n{twice}\n{KEEP_CM}"),
        "JSON bundle document 1: duplicate key `scope` in one object at spec ",
    );
}

/// F-329 A2-R8-3 control: a unique item revision above its list's collection
/// revision stays corrupt (an inconsistent export).
#[test]
fn bundle_item_above_its_list_revision_stays_corrupt() {
    let item = things_text(
        r#""generation":1"#,
        r#""generation":1,"resourceVersion":"11""#,
    );
    let text = format!("{}\n{KEEP_CM}", list_of("10", &item));
    assert_bundle_corrupt(
        "import-item-rv-above-list",
        &text,
        "resourceVersion is above its list's collection resourceVersion 10",
    );
}

/// F-329 A2-R8-5: a literal `\u0000rk-migrate:repeated-members` key, once, in a
/// schema `example` is ordinary JSON: the bundle imports and keeps it.
#[test]
fn bundle_crd_with_a_literal_marker_like_example_key_imports() {
    let root = test_dir("import-crd-literal-marker-key");
    let text = format!(
        "{}\n{KEEP_CM}",
        things_with_example(r#"{"\u0000rk-migrate:repeated-members":1}"#)
    );
    let file = write_fixture(&root, "src.json", text.as_bytes());
    let dd = root.join("dd");
    let (code, v, err) = import(&[s(&file), "--data-dir", s(&dd)]);
    assert!(code == 0 && dd.exists(), "exited {code}: {v} {err}");
    let (_, kvs) = entries(&open_imported(&dd));
    let crd = &kvs[&format!("{CRD_KEY}things.example.com")];
    assert!(
        crd.value
            .windows(27)
            .any(|w| w == b"rk-migrate:repeated-members"),
        "the example key was dropped"
    );
}

/// F-329 A2-R8-6: a v1 bundle CRD with `metadata.generation` spelled `-0` (an
/// integer token, 0 as upstream reads it) imports.
#[test]
fn bundle_crd_generation_negative_zero_imports() {
    let root = test_dir("import-crd-generation-negative-zero");
    let mut text = things_generation("-0");
    assert!(text.windows(15).any(|w| w == br#""generation":-0"#));
    text.push(b'\n');
    text.extend_from_slice(KEEP_CM.as_bytes());
    let file = write_fixture(&root, "src.json", &text);
    let dd = root.join("dd");
    let (code, v, err) = import(&[s(&file), "--data-dir", s(&dd)]);
    assert!(code == 0 && dd.exists(), "exited {code}: {v} {err}");
}

/// RC16FA-11-A end to end: a Retain `rancher.io/local-path` `hostPath` PV
/// (`DirectoryOrCreate`, with its ownership handoff) survives a real import
/// in source form, is adopted and published in place through the shipped
/// kubelet path (`claim_source` -> `HostVolumeManager` -> the built-in
/// driver over the K3s root) and written through. The rollback export of
/// that store then hands K3s the same directory as `hostPath` type
/// `Directory` with `Retain` (so a missing directory fails the mount instead
/// of being created empty), also when the directory is absent. Import writes
/// the PV's adoption record in the same transaction, and the export is built
/// from it: after the live policy was flipped to `Delete` the live PV is no
/// longer the recorded object, so the export is refused naming the field,
/// `--skip-rejects` included. Before the fix the stored bytes
/// (`DirectoryOrCreate`, any policy) passed through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::unreachable, clippy::too_many_lines)]
async fn adopted_rancher_volume_rolls_back_as_the_same_existing_directory() {
    use std::sync::Arc;

    use rk_apiserver::kind::types::PersistentVolume;
    use rk_kubelet::volumes::{
        ClaimSource, HostVolumeManager, VolumeKind, VolumeManager, VolumePlan, claim_source,
    };
    use rustkube_server_single::csi::{LocalCsi, node_csi_host_with};

    use super::export_snapshot::put as store_put;

    const KEY: &str = "/registry/persistentvolumes/pvc-rb1";
    let root = test_dir("import-rc16fa11-rollback");
    let k3s = root.join("k3s-storage");
    let vol = k3s.join("pvc-rb1_default_data");
    fs::create_dir_all(&vol).unwrap();
    fs::write(vol.join("before"), b"k3s data").unwrap();
    let pv = serde_json::to_vec(&json!({
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": "pvc-rb1", "uid": "73000000-0000-4000-8000-000000000001",
            "annotations": {"pv.kubernetes.io/provisioned-by": "rancher.io/local-path",
                "local.csi.rustkube.io/ownership-handoff": "true"}},
        "spec": {
            "capacity": {"storage": "1Gi"}, "accessModes": ["ReadWriteOnce"],
            "persistentVolumeReclaimPolicy": "Retain",
            "storageClassName": "local-path",
            "hostPath": {"path": s(&vol), "type": "DirectoryOrCreate"},
            "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                {"key": "kubernetes.io/hostname", "operator": "In", "values": ["node-1"]}]}]}},
            "claimRef": {"kind": "PersistentVolumeClaim", "namespace": "default",
                "name": "data", "uid": "73000000-0000-4000-8000-000000000002"}},
        "status": {"phase": "Bound"}}))
    .unwrap();
    let snap = write_fixture(&root, "rancher-pv.db", &etcd_snapshot(&[put(5, KEY, pv)]));
    let dd = root.join("data");
    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["adopted_pv_records"], json!(["pvc-rb1"]), "{v}");

    // The imported (source-form) PV, adopted and published in place, with
    // its adoption record written by the same import.
    let store = open_imported(&dd);
    let kvs = entries(&store).1;
    let stored = kvs[KEY].value.clone();
    let rec_key = "/registry/rustkube.internal/adopted-pvs/pvc-rb1";
    let rec = rustkube::migrate::adopted_pv::AdoptedPvRecord::parse(
        rec_key.as_bytes(),
        &kvs[rec_key].value,
    )
    .unwrap();
    assert_eq!(rec.value, stored, "the record holds the stored original");
    assert_eq!(
        (rec.uid.as_str(), rec.claim_uid.as_str(), rec.node.as_str()),
        (
            "73000000-0000-4000-8000-000000000001",
            "73000000-0000-4000-8000-000000000002",
            "node-1"
        )
    );
    assert_eq!(
        (kvs[rec_key].create_rev, kvs[rec_key].mod_rev),
        (kvs[KEY].create_rev, kvs[KEY].mod_rev),
        "written with the PV, in the same import"
    );
    store.shutdown();
    let opts = rk_wire::DecodeOptions::default();
    let pv = <PersistentVolume as ApiKind>::decode_from_storage(&stored, &opts).unwrap();
    let hp = pv.spec.persistent_volume_source.host_path.as_ref().unwrap();
    assert_eq!(
        hp.type_.as_deref(),
        Some("DirectoryOrCreate"),
        "stored as imported"
    );
    let mut cfg = rustkube_server_single::ServerConfig::for_tests(&dd);
    cfg.node_name = "node-1".to_owned();
    cfg.local_csi = true;
    cfg.disable_agent = false;
    cfg.adopt_k3s_local_path = true;
    cfg.k3s_storage_root.clone_from(&k3s);
    let local = LocalCsi::open(&cfg);
    let kubelet_root = dd.join("kubelet");
    let (host, node_csi) = node_csi_host_with(&local, &kubelet_root, "node-1");
    let node_csi = node_csi.expect("built-in driver over the adopted K3s root");
    let mgr = Arc::new(HostVolumeManager::new(&kubelet_root, false).with_csi(host));
    let csi = match claim_source("pvc-rb1", &pv) {
        ClaimSource::Csi(c) => c,
        other => unreachable!("not adopted through CSI: {other:?}"),
    };
    let plan = vec![VolumePlan {
        name: "data".to_owned(),
        kind: VolumeKind::Csi(csi),
    }];
    let m = Arc::clone(&mgr);
    let vols = tokio::task::spawn_blocking(move || m.setup("pod-rb1", &plan))
        .await
        .unwrap()
        .expect("publish the adopted directory");
    let published = vols.paths.get("data").cloned().expect("published path");
    fs::write(published.join("sentinel"), b"written on rustkube").unwrap();
    let m = Arc::clone(&mgr);
    tokio::task::spawn_blocking(move || m.teardown("pod-rb1"))
        .await
        .unwrap()
        .expect("teardown");
    node_csi.shutdown();
    drop(local);
    assert_eq!(
        fs::read(vol.join("sentinel")).unwrap(),
        b"written on rustkube"
    );

    let export = |tag: &str, extra: &[&str]| {
        let rksnap = root.join(format!("{tag}.rksnap"));
        let o = cli(&[
            "ctl",
            "snapshot",
            "save",
            s(&rksnap),
            "--data-dir",
            s(&dd),
            super::SAVE_FLAGS[0],
            super::SAVE_FLAGS[1],
            super::SAVE_FLAGS[2],
        ]);
        assert_eq!(o.code, 0, "{o:?}");
        let out = root.join(format!("{tag}.db"));
        let mut args = vec![
            "migrate",
            "export-snapshot",
            "--fence-rev",
            "1",
            s(&rksnap),
            "--out",
            s(&out),
            "--target-provider",
            "identity",
        ];
        args.extend_from_slice(extra);
        args.extend(["-o", "json"]);
        (cli(&args), out)
    };
    let exported = |out: &Path| {
        let src = rustkube::migrate::bolt::read_etcd(&fs::read(out).unwrap()).unwrap();
        let kv = src.kvs.iter().find(|k| k.key == KEY.as_bytes()).unwrap();
        <PersistentVolume as ApiKind>::decode_from_storage(&kv.value, &opts).unwrap()
    };
    let (ok, out) = export("rollback", &[]);
    assert_eq!(ok.code, 0, "{ok:?}");
    let back = exported(&out);
    let hp = back
        .spec
        .persistent_volume_source
        .host_path
        .as_ref()
        .unwrap();
    assert_eq!(hp.path, s(&vol), "the same directory");
    assert_eq!(
        hp.type_.as_deref(),
        Some("Directory"),
        "never DirectoryOrCreate"
    );
    assert_eq!(back.spec.persistent_volume_reclaim_policy, "Retain");
    assert_eq!(back.metadata.uid, pv.metadata.uid);
    let j: Value = serde_json::from_str(ok.stdout.trim()).unwrap();
    assert_eq!(j["rollback_volumes"][0]["name"], "pvc-rb1", "{j}");
    assert_eq!(j["rollback_volumes"][0]["node"], "node-1", "{j}");
    assert_eq!(
        fs::read(vol.join("sentinel")).unwrap(),
        b"written on rustkube"
    );
    // Backup and restore carry the record byte for byte (the export above
    // already read it from the saved snapshot, and refuses without it).
    let restored = root.join("restored");
    let o = cli(&[
        "ctl",
        "snapshot",
        "restore",
        s(&root.join("rollback.rksnap")),
        "--data-dir",
        s(&restored),
        "--name",
        "n1",
        "--initial-cluster",
        "n1=https://10.0.0.1:2380",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    let (_, st, _) =
        rk_raft_store_snapshot::open_restored_single_voter(&restored, wal(), RaftConfig::default())
            .unwrap();
    let back_kvs = entries(&st).1;
    st.shutdown();
    assert_eq!(
        back_kvs[rec_key].value, kvs[rec_key].value,
        "restored record"
    );

    // Absent directory: still `Directory` (K3s fails the mount), never created.
    let moved = root.join("moved-away");
    fs::rename(&vol, &moved).unwrap();
    let (absent, out) = export("absent", &[]);
    assert_eq!(absent.code, 0, "{absent:?}");
    let hp = exported(&out)
        .spec
        .persistent_volume_source
        .host_path
        .unwrap();
    assert_eq!(hp.type_.as_deref(), Some("Directory"));
    assert!(!vol.exists(), "export never creates the directory");
    fs::rename(&moved, &vol).unwrap();

    // The policy flipped to Delete after import: refused, override or not.
    let mut del = pv.clone();
    del.spec.persistent_volume_reclaim_policy = "Delete".to_owned();
    del.metadata.resource_version.clear();
    del.stamp_type_meta();
    let mut bytes = Vec::new();
    del.encode_for_storage(&mut bytes).unwrap();
    let store = open_imported(&dd);
    store_put(&store, KEY, bytes);
    store.shutdown();
    for (tag, extra) in [
        ("delete", &[][..]),
        ("delete-skip", &["--skip-rejects"][..]),
    ] {
        let (refused, out) = export(tag, extra);
        assert_ne!(refused.code, 0, "{tag}: {refused:?}");
        assert!(
            refused.stdout.contains("pvc-rb1")
                && refused
                    .stdout
                    .contains("spec.persistentVolumeReclaimPolicy"),
            "{tag}: {}",
            refused.stdout
        );
        assert!(!out.exists(), "{tag}: nothing written");
    }
    assert_eq!(
        fs::read(vol.join("sentinel")).unwrap(),
        b"written on rustkube"
    );
}

/// ROLLBACK-PV-LOCAL-SPEC: an adopted `rancher.io/local-path` PV stored by
/// K3s with `spec.local` survives a real import (kept in source form, its
/// original recorded) and the rollback export of that store hands K3s the
/// same object byte for byte: `spec.local` unchanged, never a `hostPath`
/// (upstream's local plugin already fails a mount whose source is missing,
/// `pkg/volume/local/local.go` `SetUpAt`). The export reports it as a
/// `local` rollback volume with no type rewrite. Before the fix it went back
/// as a `Directory` hostPath without `spec.local`.
#[test]
fn adopted_local_spec_pv_round_trips_byte_identical() {
    use rk_apiserver::kind::types::PersistentVolume;

    const KEY: &str = "/registry/persistentvolumes/pvc-ls1";
    let root = test_dir("import-local-spec-rollback");
    let vol = root.join("k3s-storage").join("pvc-ls1_default_data");
    fs::create_dir_all(&vol).unwrap();
    let pv_json = serde_json::to_vec(&json!({
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": "pvc-ls1", "uid": "75000000-0000-4000-8000-000000000001",
            "annotations": {"pv.kubernetes.io/provisioned-by": "rancher.io/local-path"}},
        "spec": {
            "capacity": {"storage": "1Gi"}, "accessModes": ["ReadWriteOnce"],
            "persistentVolumeReclaimPolicy": "Retain",
            "storageClassName": "local-path",
            "local": {"path": s(&vol)},
            "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                {"key": "kubernetes.io/hostname", "operator": "In", "values": ["node-1"]}]}]}},
            "claimRef": {"kind": "PersistentVolumeClaim", "namespace": "default",
                "name": "data", "uid": "75000000-0000-4000-8000-000000000002"}},
        "status": {"phase": "Bound"}}))
    .unwrap();
    let mut warnings = Vec::new();
    let opts = rk_wire::DecodeOptions::default();
    let mut pv: PersistentVolume = rk_wire::decode_json(&pv_json, &opts, &mut warnings).unwrap();
    pv.stamp_type_meta();
    let mut source = Vec::new();
    pv.encode_for_storage(&mut source).unwrap();
    let snap = write_fixture(
        &root,
        "local-spec.db",
        &etcd_snapshot(&[put(5, KEY, source.clone())]),
    );
    let dd = root.join("data");
    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["adopted_pv_records"], json!(["pvc-ls1"]), "{v}");

    // A just-imported store holds only its import checkpoint (no WAL until
    // a server first opens it): saved read-only from that checkpoint.
    let rksnap = root.join("rollback.rksnap");
    let o = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&rksnap),
        "--data-dir",
        s(&dd),
        "--from-checkpoint",
        "--created-unix-secs=1700000000",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    let out = root.join("rollback.db");
    let ex = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&out),
        "--target-provider",
        "identity",
        "-o",
        "json",
    ]);
    assert_eq!(ex.code, 0, "{ex:?}");
    let db = rustkube::migrate::bolt::read_etcd(&fs::read(&out).unwrap()).unwrap();
    let back = db.kvs.iter().find(|k| k.key == KEY.as_bytes()).unwrap();
    assert_eq!(back.value, source, "the K3s object, byte for byte");
    let j: Value = serde_json::from_str(ex.stdout.trim()).unwrap();
    assert_eq!(j["rollback_volumes"][0]["name"], "pvc-ls1", "{j}");
    assert_eq!(j["rollback_volumes"][0]["kind"], "local", "{j}");
    assert_eq!(j["rewritten_pv_types"], json!([]), "{j}");
}

/// RC16FA-10 / RC16FC-04: a bound non-local-path `hostPath` PV
/// (`DirectoryOrCreate`, its directory absent here) is refused by a real
/// import even with `--skip-rejects`: it is never served as stored, so no
/// kubelet can create an empty directory in place of its data. Before the
/// fix the override installed it unchanged (exit 0).
#[test]
fn skip_rejects_never_installs_a_pv_that_failed_adoption() {
    let root = test_dir("import-pv-skip-rejects");
    let missing = root.join("absent-data");
    let pv = serde_json::to_vec(&json!({
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": "pv-static", "uid": "71000000-0000-4000-8000-000000000001"},
        "spec": {
            "capacity": {"storage": "1Gi"}, "accessModes": ["ReadWriteOnce"],
            "persistentVolumeReclaimPolicy": "Retain",
            "storageClassName": "manual",
            "hostPath": {"path": s(&missing), "type": "DirectoryOrCreate"},
            "claimRef": {"kind": "PersistentVolumeClaim", "namespace": "default",
                "name": "data", "uid": "71000000-0000-4000-8000-000000000002"}},
        "status": {"phase": "Bound"}}))
    .unwrap();
    let snap = write_fixture(
        &root,
        "static-pv.db",
        &etcd_snapshot(&[put(5, "/registry/persistentvolumes/pv-static", pv)]),
    );
    for extra in [
        &[][..],
        &["--skip-rejects"][..],
        &["--skip-rejects", "--force"][..],
    ] {
        let dd = root.join(format!("dd-{}", extra.len()));
        let mut args = vec![s(&snap), "--data-dir", s(&dd)];
        args.extend_from_slice(extra);
        let (code, v, _) = import(&args);
        assert_eq!(code, 6, "{extra:?}: {v}");
        assert_eq!(v["ok"], false, "{extra:?}: {v}");
        let issues = v["pv_adoption_issues"].as_array().unwrap();
        assert_eq!(issues.len(), 1, "{extra:?}: {v}");
        assert_eq!(issues[0]["name"], "pv-static");
        assert_eq!(issues[0]["source_form"], "hostPath");
        assert!(!dd.join("store").exists(), "{extra:?}: nothing written");
    }
    assert!(!missing.exists(), "no directory was created");
}

/// RC16FA-06: a remote `APIService` (its `spec.service` backend, `caBundle`
/// and `uid`) survives a real import and is served by the shipped server;
/// only the automanaged local registration is skipped. Its imported
/// `Available` verdict is recomputed (False: no backend here) and a dead
/// backend never breaks discovery of the other groups. A lease-bound remote
/// registration stays a mandatory reject, `--skip-rejects` or not. Before the
/// fix the whole `/registry/apiregistration.k8s.io/` prefix was skipped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_api_service_survives_import_and_is_served() {
    use rk_client_api::RequestContext;
    use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
    use rustkube_server_single::{ServerConfig, SingleNodeServer};

    const CA_B64: &str =
        "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tClJDMTZGQTA2LUNBCi0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K";
    const REMOTE: &str = "/registry/apiregistration.k8s.io/apiservices/v1beta1.metrics.k8s.io";
    const WARDLE: &str = "/registry/apiregistration.k8s.io/apiservices/v1alpha1.wardle.example.com";
    const LOCAL: &str = "/registry/apiregistration.k8s.io/apiservices/v1.apps";
    let root = test_dir("import-rc16fa06");
    let remote = |name: &str, group: &str, version: &str, uid: &str, onstart: bool| {
        let mut meta = json!({"name": name, "uid": uid,
            "creationTimestamp": "2026-01-02T03:04:05Z"});
        if onstart {
            // A metrics-server takeover of an `onstart` name stays remote.
            meta["labels"] = json!({"kube-aggregator.kubernetes.io/automanaged": "onstart"});
        }
        serde_json::to_vec(&json!({
            "apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
            "metadata": meta,
            "spec": {"group": group, "version": version,
                "service": {"namespace": "kube-system", "name": "metrics-server", "port": 443},
                "caBundle": CA_B64, "groupPriorityMinimum": 100, "versionPriority": 100},
            // The source cluster's last verdict: stale here (no such Service).
            "status": {"conditions": [{"type": "Available", "status": "True",
                "lastTransitionTime": "2026-01-02T03:04:05Z", "reason": "Passed",
                "message": "all checks passed"}]}}))
        .unwrap()
    };
    let local = serde_json::to_vec(&json!({
        "apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
        "metadata": {"name": "v1.apps", "uid": "72000000-0000-4000-8000-000000000003",
            "labels": {"kube-aggregator.kubernetes.io/automanaged": "onstart"}},
        "spec": {"group": "apps", "version": "v1",
            "groupPriorityMinimum": 17800, "versionPriority": 15}}))
    .unwrap();
    let snap = write_fixture(
        &root,
        "apiservices.db",
        &etcd_snapshot(&[
            put(
                5,
                REMOTE,
                remote(
                    "v1beta1.metrics.k8s.io",
                    "metrics.k8s.io",
                    "v1beta1",
                    "72000000-0000-4000-8000-000000000001",
                    true,
                ),
            ),
            put(
                6,
                WARDLE,
                remote(
                    "v1alpha1.wardle.example.com",
                    "wardle.example.com",
                    "v1alpha1",
                    "72000000-0000-4000-8000-000000000002",
                    false,
                ),
            ),
            put(7, LOCAL, local),
        ]),
    );
    let dd = root.join("dd");
    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{v}\n{err}");
    assert_eq!(
        v["resources"]["apiservices.apiregistration.k8s.io"], 2,
        "{v}"
    );
    let skipped: Vec<&str> = v["skipped_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["key"].as_str().unwrap())
        .collect();
    assert_eq!(skipped, [LOCAL], "{v}");

    // A remote registration bound to an etcd lease is a mandatory reject next to
    // an unleased one: never imported as permanent, never dropped, nothing written.
    let mut leased = put(
        6,
        WARDLE,
        remote(
            "v1alpha1.wardle.example.com",
            "wardle.example.com",
            "v1alpha1",
            "72000000-0000-4000-8000-000000000002",
            false,
        ),
    );
    leased.lease = 7;
    let unleased = put(
        5,
        REMOTE,
        remote(
            "v1beta1.metrics.k8s.io",
            "metrics.k8s.io",
            "v1beta1",
            "72000000-0000-4000-8000-000000000001",
            true,
        ),
    );
    let leased_snap = write_fixture(&root, "leased.db", &etcd_snapshot(&[unleased, leased]));
    for extra in [&[][..], &["--skip-rejects"][..]] {
        let ldd = root.join(format!("leased-{}", extra.len()));
        let mut args = vec![s(&leased_snap), "--data-dir", s(&ldd)];
        args.extend_from_slice(extra);
        let (code, v, err) = import(&args);
        assert_eq!(code, 6, "{extra:?}: {v}\n{err}");
        let rejects = v["rejects"].as_array().unwrap();
        assert_eq!(rejects.len(), 1, "{extra:?}: {v}");
        assert_eq!(rejects[0]["key"], WARDLE, "{extra:?}: {v}");
        assert_eq!(rejects[0]["mandatory"], true, "{extra:?}: {v}");
        assert!(
            rejects[0]["reason"].as_str().unwrap().contains("lease"),
            "{extra:?}: {v}"
        );
        assert!(!ldd.join("store").exists(), "{extra:?}: nothing written");
    }

    let server = Box::pin(SingleNodeServer::start(ServerConfig::for_tests(dd)))
        .await
        .unwrap();
    let cfg = RemoteClientConfig::from_kubeconfig_file(server.kubeconfig_path())
        .unwrap()
        .with_wire_format(WirePreference::JsonOnly);
    let admin = RemoteClient::from_config(cfg).unwrap();
    let ctx = RequestContext::default();
    let (_, disc) = admin
        .get_path(&ctx, "/apis/apiregistration.k8s.io/v1")
        .await
        .unwrap();
    let disc: Value = serde_json::from_slice(&disc).unwrap();
    assert!(
        disc["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "apiservices"),
        "{disc}"
    );
    for (name, uid) in [
        (
            "v1beta1.metrics.k8s.io",
            "72000000-0000-4000-8000-000000000001",
        ),
        (
            "v1alpha1.wardle.example.com",
            "72000000-0000-4000-8000-000000000002",
        ),
    ] {
        let path = format!("/apis/apiregistration.k8s.io/v1/apiservices/{name}");
        let (_, body) = admin
            .get_path(&ctx, &path)
            .await
            .unwrap_or_else(|e| panic!("GET {path}: {e}"));
        let got: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(got["metadata"]["uid"], uid, "{got}");
        assert_eq!(
            got["spec"]["service"],
            json!({"namespace": "kube-system", "name": "metrics-server", "port": 443}),
            "{got}"
        );
        assert_eq!(got["spec"]["caBundle"], CA_B64, "{got}");
    }

    // Availability is recomputed on the target, never trusted from the
    // source: the imported `Available=True` flips to False (its backend
    // Service does not exist here), the dead group answers an error, and
    // built-in discovery for every other group keeps serving.
    let path = "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.metrics.k8s.io";
    let mut available = Value::Null;
    for _ in 0..60 {
        let (_, body) = admin.get_path(&ctx, path).await.unwrap();
        let got: Value = serde_json::from_slice(&body).unwrap();
        available = got["status"]["conditions"]
            .as_array()
            .and_then(|c| c.iter().find(|c| c["type"] == "Available"))
            .cloned()
            .unwrap_or(Value::Null);
        if available["status"] == "False" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert_eq!(available["status"], "False", "{available}");
    assert_eq!(available["reason"], "ServiceNotFound", "{available}");
    assert!(
        admin
            .get_path(&ctx, "/apis/metrics.k8s.io/v1beta1")
            .await
            .is_err(),
        "a dead backend's group was served"
    );
    let (_, apis) = admin.get_path(&ctx, "/apis").await.unwrap();
    let apis: Value = serde_json::from_slice(&apis).unwrap();
    assert!(
        apis["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "apps"),
        "{apis}"
    );
    for local in ["/api/v1", "/apis/apps/v1"] {
        let (_, body) = admin
            .get_path(&ctx, local)
            .await
            .unwrap_or_else(|e| panic!("GET {local} with a dead extension: {e}"));
        let d: Value = serde_json::from_slice(&body).unwrap();
        assert!(
            !d["resources"].as_array().unwrap().is_empty(),
            "{local}: {d}"
        );
    }
    Box::pin(server.shutdown()).await.unwrap();
}

/// Live K3s cutover E2E + round-trip for external `APIService` objects
/// (`v1beta1.metrics.k8s.io` -> `kube-system/metrics-server` with
/// `insecureSkipTLSVerify: true`, and KEDA's `v1beta1.external.metrics.k8s.io`
/// -> `keda/keda-operator-metrics-apiserver:6443` with `caBundle`), alongside
/// automanaged local registrations (`v1.`, `v1.apps`, `v1.batch`).
///
/// Proves:
/// 1. `import-snapshot` imports both external `APIService`s with zero rejects
///    and skips the automanaged local ones.
/// 2. After `SingleNodeServer` starts with both aggregation and built-in
///    `rk-metrics-api` enabled, both imported external `APIService`s stay
///    intact (built-in `rk-metrics-api` yields to the imported external
///    `v1beta1.metrics.k8s.io`), become `Available=True/Passed`, appear in
///    `/apis` discovery, and proxy live HTTPS requests to their respective
///    extension backends.
/// 3. `ctl snapshot save` -> `export-snapshot` -> `verify-export` faithfully
///    round-trips both external `APIService`s (UID, labels, annotations,
///    `spec.service` namespace/name/port, `caBundle`, `insecureSkipTLSVerify`,
///    and priority fields) while skipping all automanaged local ones.
/// 4. Deleting the external `v1beta1.metrics.k8s.io` cleanly restores built-in
///    `rk-metrics-api` (`Available=True/Local`) while KEDA's
///    `v1beta1.external.metrics.k8s.io` continues serving unaffected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_metrics_and_keda_apiservices_import_serve_and_roundtrip_export() {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use rk_apiserver::kind::types::APIService;
    use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, SystemClock};
    use rk_client_api::{DeleteOptions, GroupVersionResource, ObjectRef, RequestContext, RkClient};
    use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
    use rk_wire::{DecodeOptions, FieldValidation};
    use rustkube::migrate::bolt;
    use rustkube_server_single::{ServerConfig, SingleNodeServer};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::SAVE_FLAGS;

    fn b64(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for c in data.chunks(3) {
            let b = [
                c.first().copied().unwrap_or(0),
                c.get(1).copied().unwrap_or(0),
                c.get(2).copied().unwrap_or(0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
                if i <= c.len() {
                    out.push(char::from(T[((n >> shift) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    struct MockExt {
        addr: SocketAddr,
        ca_pem: String,
        seen: Arc<Mutex<Vec<(String, String)>>>,
        task: tokio::task::JoinHandle<()>,
    }
    impl Drop for MockExt {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn start_ext(svc_ns: &str, svc_name: &str, reply: fn(&str) -> (u16, String)) -> MockExt {
        let ca = ClusterCa::generate(
            &CaBootstrapConfig {
                common_name: format!("{svc_name}-ca"),
                organization: None,
                ..CaBootstrapConfig::default()
            },
            &SystemClock,
        )
        .unwrap();
        let leaf = ca
            .sign_leaf(
                &LeafCertSpec::server(
                    svc_name,
                    vec![format!("{svc_name}.{svc_ns}.svc")],
                    Vec::new(),
                ),
                &SystemClock,
            )
            .unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der.to_vec())),
            )
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = Vec::with_capacity(2048);
                    let mut chunk = [0u8; 1024];
                    loop {
                        let Ok(n) = tls.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16384 {
                            break;
                        }
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .split('?')
                        .next()
                        .unwrap_or("/")
                        .to_owned();
                    let user = req
                        .lines()
                        .skip(1)
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("x-remote-user")
                                .then(|| v.trim().to_owned())
                        })
                        .unwrap_or_default();
                    log.lock().unwrap().push((user, path.clone()));
                    let (code, body) = reply(&path);
                    let reason = if code == 200 { "OK" } else { "Not Found" };
                    let resp = format!(
                        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    if tls.write_all(resp.as_bytes()).await.is_ok() {
                        let _closed = tls.shutdown().await;
                    }
                });
            }
        });
        MockExt {
            addr,
            ca_pem: ca.cert_pem().to_owned(),
            seen,
            task,
        }
    }

    fn metrics_reply(path: &str) -> (u16, String) {
        match path {
            "/apis/metrics.k8s.io/v1beta1" => (
                200,
                json!({
                    "kind": "APIResourceList",
                    "apiVersion": "v1",
                    "groupVersion": "metrics.k8s.io/v1beta1",
                    "resources": [
                        {"name": "nodes", "singularName": "", "namespaced": false, "kind": "NodeMetrics", "verbs": ["get", "list"]},
                        {"name": "pods", "singularName": "", "namespaced": true, "kind": "PodMetrics", "verbs": ["get", "list"]}
                    ]
                })
                .to_string(),
            ),
            "/apis/metrics.k8s.io/v1beta1/nodes" => (
                200,
                json!({
                    "kind": "NodeMetricsList",
                    "apiVersion": "metrics.k8s.io/v1beta1",
                    "metadata": {},
                    "items": [{
                        "metadata": {"name": "imported-ext-metrics-node"},
                        "timestamp": "2026-01-02T03:04:05Z",
                        "window": "15s",
                        "usage": {"cpu": "250m", "memory": "128Mi"}
                    }]
                })
                .to_string(),
            ),
            _ => (404, "{}".to_owned()),
        }
    }

    fn keda_reply(path: &str) -> (u16, String) {
        match path {
            "/apis/external.metrics.k8s.io/v1beta1" => (
                200,
                json!({
                    "kind": "APIResourceList",
                    "apiVersion": "v1",
                    "groupVersion": "external.metrics.k8s.io/v1beta1",
                    "resources": [
                        {"name": "externalmetrics", "singularName": "", "namespaced": true, "kind": "ExternalMetricValueList", "verbs": ["get", "list"]}
                    ]
                })
                .to_string(),
            ),
            "/apis/external.metrics.k8s.io/v1beta1/namespaces/default/queue_depth" => (
                200,
                json!({
                    "kind": "ExternalMetricValueList",
                    "apiVersion": "external.metrics.k8s.io/v1beta1",
                    "metadata": {},
                    "items": [{
                        "metricName": "queue_depth",
                        "metricLabels": {"queue": "jobs"},
                        "timestamp": "2026-01-02T03:04:05Z",
                        "value": "42"
                    }]
                })
                .to_string(),
            ),
            _ => (404, "{}".to_owned()),
        }
    }

    let metrics_ext = start_ext("kube-system", "metrics-server", metrics_reply).await;
    let keda_ext = start_ext("keda", "keda-operator-metrics-apiserver", keda_reply).await;
    let keda_ca_b64 = b64(keda_ext.ca_pem.as_bytes());

    const P: &str = "/registry/apiregistration.k8s.io/apiservices/";
    const METRICS_UID: &str = "73000000-0000-4000-8000-000000000001";
    const KEDA_UID: &str = "73000000-0000-4000-8000-000000000002";

    let ns_json = |name: &str, uid: &str| {
        serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": name, "uid": uid, "creationTimestamp": "2026-01-02T03:04:05Z"}
        }))
        .unwrap()
    };
    let svc_json = |ns: &str, name: &str, uid: &str, ip: &str, port: i32| {
        serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": name, "namespace": ns, "uid": uid, "creationTimestamp": "2026-01-02T03:04:05Z"},
            "spec": {"clusterIP": ip, "ports": [{"name": "https", "port": port, "targetPort": port}]}
        }))
        .unwrap()
    };
    let local_as = |name: &str, group: &str, version: &str, uid: &str| {
        serde_json::to_vec(&json!({
            "apiVersion": "apiregistration.k8s.io/v1",
            "kind": "APIService",
            "metadata": {
                "name": name,
                "uid": uid,
                "labels": {"kube-aggregator.kubernetes.io/automanaged": "onstart"}
            },
            "spec": {
                "group": group,
                "version": version,
                "groupPriorityMinimum": 17800,
                "versionPriority": 15
            }
        }))
        .unwrap()
    };
    let metrics_as = serde_json::to_vec(&json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {
            "name": "v1beta1.metrics.k8s.io",
            "uid": METRICS_UID,
            "creationTimestamp": "2026-01-02T03:04:05Z",
            "labels": {"k8s-app": "metrics-server"},
            "annotations": {"meta.helm.sh/release-name": "k3s-metrics-server"}
        },
        "spec": {
            "group": "metrics.k8s.io",
            "version": "v1beta1",
            "service": {"namespace": "kube-system", "name": "metrics-server", "port": 443},
            "insecureSkipTLSVerify": true,
            "groupPriorityMinimum": 100,
            "versionPriority": 100
        },
        "status": {
            "conditions": [{
                "type": "Available",
                "status": "True",
                "lastTransitionTime": "2026-01-02T03:04:05Z",
                "reason": "Passed",
                "message": "all checks passed"
            }]
        }
    }))
    .unwrap();
    let keda_as = serde_json::to_vec(&json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {
            "name": "v1beta1.external.metrics.k8s.io",
            "uid": KEDA_UID,
            "creationTimestamp": "2026-01-02T03:04:05Z",
            "labels": {
                "app.kubernetes.io/managed-by": "Helm",
                "app.kubernetes.io/name": "v1beta1.external.metrics.k8s.io"
            },
            "annotations": {"meta.helm.sh/release-namespace": "keda"}
        },
        "spec": {
            "group": "external.metrics.k8s.io",
            "version": "v1beta1",
            "service": {
                "namespace": "keda",
                "name": "keda-operator-metrics-apiserver",
                "port": 6443
            },
            "caBundle": keda_ca_b64,
            "groupPriorityMinimum": 100,
            "versionPriority": 100
        },
        "status": {
            "conditions": [{
                "type": "Available",
                "status": "True",
                "lastTransitionTime": "2026-01-02T03:04:05Z",
                "reason": "Passed",
                "message": "all checks passed"
            }]
        }
    }))
    .unwrap();

    let root = test_dir("import-k3s-metrics-keda-roundtrip");
    let snap = write_fixture(
        &root,
        "k3s.db",
        &etcd_snapshot(&[
            put(
                5,
                "/registry/namespaces/kube-system",
                ns_json("kube-system", "73000000-0000-4000-8000-000000000010"),
            ),
            put(
                6,
                "/registry/namespaces/keda",
                ns_json("keda", "73000000-0000-4000-8000-000000000011"),
            ),
            put(
                7,
                "/registry/services/specs/kube-system/metrics-server",
                svc_json(
                    "kube-system",
                    "metrics-server",
                    "73000000-0000-4000-8000-000000000012",
                    "10.96.0.10",
                    443,
                ),
            ),
            put(
                8,
                "/registry/services/specs/keda/keda-operator-metrics-apiserver",
                svc_json(
                    "keda",
                    "keda-operator-metrics-apiserver",
                    "73000000-0000-4000-8000-000000000013",
                    "10.96.0.11",
                    6443,
                ),
            ),
            put(
                9,
                &format!("{P}v1."),
                local_as("v1.", "", "v1", "73000000-0000-4000-8000-000000000020"),
            ),
            put(
                10,
                &format!("{P}v1.apps"),
                local_as(
                    "v1.apps",
                    "apps",
                    "v1",
                    "73000000-0000-4000-8000-000000000021",
                ),
            ),
            put(
                11,
                &format!("{P}v1.batch"),
                local_as(
                    "v1.batch",
                    "batch",
                    "v1",
                    "73000000-0000-4000-8000-000000000022",
                ),
            ),
            put(12, &format!("{P}v1beta1.metrics.k8s.io"), metrics_as),
            put(13, &format!("{P}v1beta1.external.metrics.k8s.io"), keda_as),
        ]),
    );

    // 1. Import: zero rejects, 2 external APIServices imported, 3 local ones skipped.
    let dd = root.join("dd");
    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{v}\n{err}");
    assert_eq!(v["rejected"], 0, "{v}");
    assert_eq!(
        v["resources"]["apiservices.apiregistration.k8s.io"], 2,
        "{v}"
    );
    let skipped: Vec<&str> = v["skipped_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["key"].as_str().unwrap())
        .collect();
    assert_eq!(
        skipped,
        [
            format!("{P}v1."),
            format!("{P}v1.apps"),
            format!("{P}v1.batch"),
        ],
        "{v}"
    );

    // 2. Boot live server with BOTH built-in rk-metrics-api AND aggregation active.
    let make_cfg = |dir: PathBuf| {
        let mut cfg = ServerConfig::for_tests(dir);
        cfg.enable_aggregation = true;
        cfg.enable_metrics_api = true;
        cfg.allow_insecure_apiservice_tls = true;
        cfg.aggregation_resolver = Some(Arc::new(
            rk_apiserver::StaticResolver::new()
                .with(
                    "kube-system",
                    "metrics-server",
                    rk_apiserver::Target {
                        host: "127.0.0.1".to_owned(),
                        port: metrics_ext.addr.port(),
                    },
                )
                .with(
                    "keda",
                    "keda-operator-metrics-apiserver",
                    rk_apiserver::Target {
                        host: "127.0.0.1".to_owned(),
                        port: keda_ext.addr.port(),
                    },
                ),
        ));
        cfg
    };

    let server = Box::pin(SingleNodeServer::start(make_cfg(dd.clone())))
        .await
        .unwrap();
    let cfg = RemoteClientConfig::from_kubeconfig_file(server.kubeconfig_path())
        .unwrap()
        .with_wire_format(WirePreference::JsonOnly);
    let admin = RemoteClient::from_config(cfg).unwrap();
    let ctx = RequestContext::default();

    // Both imported external APIServices must become Available=True/Passed and
    // preserve their exact specs, UIDs, labels, annotations, and priorities.
    let deadline = Instant::now() + Duration::from_secs(30);
    for (name, uid) in [
        ("v1beta1.metrics.k8s.io", METRICS_UID),
        ("v1beta1.external.metrics.k8s.io", KEDA_UID),
    ] {
        let path = format!("/apis/apiregistration.k8s.io/v1/apiservices/{name}");
        let got = loop {
            let (_, body) = admin.get_path(&ctx, &path).await.unwrap();
            let v: Value = serde_json::from_slice(&body).unwrap();
            let passed = v["status"]["conditions"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|c| {
                    c["type"] == "Available" && c["status"] == "True" && c["reason"] == "Passed"
                });
            if passed {
                break v;
            }
            assert!(
                Instant::now() < deadline,
                "{name} never reached Available=True/Passed: {v}"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        assert_eq!(got["metadata"]["uid"], uid, "{got}");
        assert_eq!(got["spec"]["groupPriorityMinimum"], 100, "{got}");
        assert_eq!(got["spec"]["versionPriority"], 100, "{got}");
    }

    // Wait until /apis discovery includes both imported groups.
    let apis = loop {
        let (_, body) = admin.get_path(&ctx, "/apis").await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        let groups = v["groups"].as_array().unwrap();
        let has_metrics = groups.iter().any(|g| g["name"] == "metrics.k8s.io");
        let has_ext = groups
            .iter()
            .any(|g| g["name"] == "external.metrics.k8s.io");
        if has_metrics && has_ext {
            break v;
        }
        assert!(
            Instant::now() < deadline,
            "/apis missing imported external groups: {v}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert!(
        apis["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "external.metrics.k8s.io"),
        "{apis}"
    );

    // Live proxy through aggregation for KEDA external metrics:
    let (_, keda_body) = admin
        .get_path(
            &ctx,
            "/apis/external.metrics.k8s.io/v1beta1/namespaces/default/queue_depth",
        )
        .await
        .unwrap();
    let keda_val: Value = serde_json::from_slice(&keda_body).unwrap();
    assert_eq!(
        keda_val["items"][0]["metricName"], "queue_depth",
        "{keda_val}"
    );
    assert_eq!(keda_val["items"][0]["value"], "42", "{keda_val}");
    assert!(
        keda_ext
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|(u, p)| !u.is_empty()
                && p == "/apis/external.metrics.k8s.io/v1beta1/namespaces/default/queue_depth"),
        "KEDA extension did not receive proxied request with X-Remote-User: {:?}",
        keda_ext.seen.lock().unwrap()
    );

    // Live proxy for v1beta1.metrics.k8s.io: built-in rk-metrics-api must yield
    // to the imported external metrics-server!
    let (_, metrics_body) = admin
        .get_path(&ctx, "/apis/metrics.k8s.io/v1beta1/nodes")
        .await
        .unwrap();
    let metrics_val: Value = serde_json::from_slice(&metrics_body).unwrap();
    assert_eq!(
        metrics_val["items"][0]["metadata"]["name"], "imported-ext-metrics-node",
        "built-in rk-metrics-api must yield to imported external metrics-server: {metrics_val}"
    );

    drop(admin);
    Box::pin(server.shutdown()).await.unwrap();

    // 3. Round-trip export: ctl snapshot save -> export-snapshot -> verify-export.
    let rksnap = root.join("live.rksnap");
    let save_out = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&rksnap),
        "--data-dir",
        s(&dd),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
    ]);
    assert_eq!(
        save_out.code, 0,
        "save failed: {} {}",
        save_out.stdout, save_out.stderr
    );

    let exported_db = root.join("exported-k3s.db");
    let exp = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&exported_db),
        "--target-provider",
        "identity",
        "-o",
        "json",
    ]);
    assert_eq!(exp.code, 0, "export failed: {} {}", exp.stdout, exp.stderr);
    let ver = cli(&["migrate", "verify-export", s(&exported_db), "-o", "json"]);
    assert_eq!(
        ver.code, 0,
        "verify-export failed: {} {}",
        ver.stdout, ver.stderr
    );

    let etcd = bolt::read_etcd(&fs::read(&exported_db).unwrap()).unwrap();
    let decode_opts = DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    };
    let exported_apiservices: Vec<APIService> = etcd
        .kvs
        .iter()
        .filter(|kv| kv.key.starts_with(P.as_bytes()))
        .map(|kv| APIService::decode_from_storage(&kv.value, &decode_opts).unwrap())
        .collect();
    assert_eq!(
        exported_apiservices.len(),
        2,
        "only the 2 external APIServices must be exported, got: {:?}",
        exported_apiservices
            .iter()
            .map(|a| &a.metadata.name)
            .collect::<Vec<_>>()
    );
    let find_as = |name: &str| {
        exported_apiservices
            .iter()
            .find(|a| a.metadata.name == name)
            .unwrap_or_else(|| panic!("missing exported APIService {name}"))
    };
    let exp_metrics = find_as("v1beta1.metrics.k8s.io");
    assert_eq!(exp_metrics.metadata.uid, METRICS_UID);
    assert_eq!(
        exp_metrics
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("k8s-app"))
            .map(String::as_str),
        Some("metrics-server")
    );
    assert_eq!(
        exp_metrics
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("meta.helm.sh/release-name"))
            .map(String::as_str),
        Some("k3s-metrics-server")
    );
    let exp_m_svc = exp_metrics.spec.service.as_ref().unwrap();
    assert_eq!(
        (
            exp_m_svc.namespace.as_str(),
            exp_m_svc.name.as_str(),
            exp_m_svc.port
        ),
        ("kube-system", "metrics-server", Some(443))
    );
    assert!(exp_metrics.spec.insecure_skip_tls_verify);
    assert_eq!(
        (
            exp_metrics.spec.group_priority_minimum,
            exp_metrics.spec.version_priority
        ),
        (100, 100)
    );

    let exp_keda = find_as("v1beta1.external.metrics.k8s.io");
    assert_eq!(exp_keda.metadata.uid, KEDA_UID);
    assert_eq!(
        exp_keda
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("app.kubernetes.io/managed-by"))
            .map(String::as_str),
        Some("Helm")
    );
    assert_eq!(
        exp_keda
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("meta.helm.sh/release-namespace"))
            .map(String::as_str),
        Some("keda")
    );
    let exp_k_svc = exp_keda.spec.service.as_ref().unwrap();
    assert_eq!(
        (
            exp_k_svc.namespace.as_str(),
            exp_k_svc.name.as_str(),
            exp_k_svc.port
        ),
        ("keda", "keda-operator-metrics-apiserver", Some(6443))
    );
    assert!(!exp_keda.spec.insecure_skip_tls_verify);
    assert_eq!(
        exp_keda.spec.ca_bundle.as_deref(),
        Some(keda_ext.ca_pem.as_bytes())
    );
    assert_eq!(
        (
            exp_keda.spec.group_priority_minimum,
            exp_keda.spec.version_priority
        ),
        (100, 100)
    );

    // 4. Fallback contract: deleting external v1beta1.metrics.k8s.io hands
    //    metrics.k8s.io/v1beta1 cleanly back to built-in rk-metrics-api
    //    (Available=True/Local) while KEDA keeps serving unaffected.
    let server = Box::pin(SingleNodeServer::start(make_cfg(dd)))
        .await
        .unwrap();
    let cfg = RemoteClientConfig::from_kubeconfig_file(server.kubeconfig_path())
        .unwrap()
        .with_wire_format(WirePreference::JsonOnly);
    let admin = RemoteClient::from_config(cfg).unwrap();
    let apiservices_gvr = GroupVersionResource::new("apiregistration.k8s.io", "v1", "apiservices");
    admin
        .delete(
            &ctx,
            &ObjectRef::cluster(apiservices_gvr, "v1beta1.metrics.k8s.io"),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let fallback_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok((_, body)) = admin
            .get_path(
                &ctx,
                "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.metrics.k8s.io",
            )
            .await
        {
            let v: Value = serde_json::from_slice(&body).unwrap();
            let local_ready = v["spec"]["service"].is_null()
                && v["status"]["conditions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|c| {
                        c["type"] == "Available" && c["status"] == "True" && c["reason"] == "Local"
                    });
            if local_ready {
                break;
            }
        }
        assert!(
            Instant::now() < fallback_deadline,
            "built-in rk-metrics-api never reclaimed v1beta1.metrics.k8s.io as Available=True/Local"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (_, local_metrics) = admin
        .get_path(&ctx, "/apis/metrics.k8s.io/v1beta1/nodes")
        .await
        .unwrap();
    let local_val: Value = serde_json::from_slice(&local_metrics).unwrap();
    assert_eq!(local_val["kind"], "NodeMetricsList", "{local_val}");
    assert!(
        local_val["items"]
            .as_array()
            .into_iter()
            .flatten()
            .all(|i| i["metadata"]["name"] != "imported-ext-metrics-node"),
        "expected built-in rk-metrics-api response after deleting external metrics-server: {local_val}"
    );
    // KEDA still serves cleanly after metrics fallback!
    let (_, keda_still) = admin
        .get_path(
            &ctx,
            "/apis/external.metrics.k8s.io/v1beta1/namespaces/default/queue_depth",
        )
        .await
        .unwrap();
    let keda_still: Value = serde_json::from_slice(&keda_still).unwrap();
    assert_eq!(keda_still["items"][0]["value"], "42", "{keda_still}");

    drop(admin);
    Box::pin(server.shutdown()).await.unwrap();
}

/// Default strict TLS (`allow_insecure_apiservice_tls = false`) preserves an
/// imported K3s `v1beta1.metrics.k8s.io` (`insecureSkipTLSVerify: true`)
/// without dialing it (`Available=False/FailedDiscoveryCheck`, `503`), until
/// the operator deletes ONLY that `APIService` registration, after which the
/// local controller re-registers `Available=True/Local` while leaving the
/// `kube-system/metrics-server` Deployment/Service and any custom verified
/// `APIService` intact.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn imported_k3s_insecure_metrics_apiservice_strict_tls_and_local_fallback() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use rk_client_api::{DeleteOptions, GroupVersionResource, ObjectRef, RequestContext, RkClient};
    use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
    use rustkube_server_single::{ServerConfig, SingleNodeServer};
    use tokio::net::TcpListener;

    const METRICS_UID: &str = "uid-k3s-metrics-strict-1";
    const KEDA_UID: &str = "uid-keda-verified-strict-1";
    const KEDA_CA_B64: &str = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==";

    let d = test_dir("import-k3s-metrics-strict-tls");
    let snap = d.join("bundle.json");
    let dd = d.join("data");
    let bundle = json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": { "name": "keda", "uid": "uid-ns-keda-strict" }
            },
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "metrics-server",
                    "namespace": "kube-system",
                    "uid": "uid-dep-metrics-strict"
                },
                "spec": {
                    "replicas": 1,
                    "selector": { "matchLabels": { "k8s-app": "metrics-server" } },
                    "template": {
                        "metadata": { "labels": { "k8s-app": "metrics-server" } },
                        "spec": {
                            "containers": [{
                                "name": "metrics-server",
                                "image": "rancher/mirrored-metrics-server:v0.7.0"
                            }]
                        }
                    }
                }
            },
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "metrics-server",
                    "namespace": "kube-system",
                    "uid": "uid-svc-metrics-strict"
                },
                "spec": {
                    "clusterIP": "10.96.0.10",
                    "ports": [{ "port": 443, "targetPort": 10250 }]
                }
            },
            {
                "apiVersion": "apiregistration.k8s.io/v1",
                "kind": "APIService",
                "metadata": {
                    "name": "v1beta1.metrics.k8s.io",
                    "uid": METRICS_UID,
                    "labels": { "k8s-app": "metrics-server" }
                },
                "spec": {
                    "group": "metrics.k8s.io",
                    "version": "v1beta1",
                    "service": { "namespace": "kube-system", "name": "metrics-server", "port": 443 },
                    "insecureSkipTLSVerify": true,
                    "groupPriorityMinimum": 100,
                    "versionPriority": 100
                }
            },
            {
                "apiVersion": "apiregistration.k8s.io/v1",
                "kind": "APIService",
                "metadata": {
                    "name": "v1beta1.external.metrics.k8s.io",
                    "uid": KEDA_UID
                },
                "spec": {
                    "group": "external.metrics.k8s.io",
                    "version": "v1beta1",
                    "service": { "namespace": "keda", "name": "keda-metrics", "port": 443 },
                    "insecureSkipTLSVerify": false,
                    "caBundle": KEDA_CA_B64,
                    "groupPriorityMinimum": 100,
                    "versionPriority": 100
                }
            }
        ]
    });
    fs::write(&snap, serde_json::to_vec(&bundle).unwrap()).unwrap();

    let (imp_code, imp_v, imp_err) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(imp_code, 0, "{imp_v}\n{imp_err}");
    assert_eq!(imp_v["resources"]["apiservices.apiregistration.k8s.io"], 2);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ext_port = listener.local_addr().unwrap().port();
    let dials = Arc::new(AtomicUsize::new(0));
    let dials_task = Arc::clone(&dials);
    let accept_task = tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            dials_task.fetch_add(1, Ordering::SeqCst);
        }
    });

    let mut cfg = ServerConfig::for_tests(dd);
    assert!(
        !cfg.allow_insecure_apiservice_tls,
        "strict TLS must remain the default"
    );
    cfg.enable_aggregation = true;
    cfg.enable_metrics_api = true;
    cfg.aggregation_resolver = Some(Arc::new(rk_apiserver::StaticResolver::new().with(
        "kube-system",
        "metrics-server",
        rk_apiserver::Target {
            host: "127.0.0.1".to_owned(),
            port: ext_port,
        },
    )));

    let server = Box::pin(SingleNodeServer::start(cfg)).await.unwrap();
    let client_cfg = RemoteClientConfig::from_kubeconfig_file(server.kubeconfig_path())
        .unwrap()
        .with_wire_format(WirePreference::JsonOnly);
    let admin = RemoteClient::from_config(client_cfg).unwrap();
    let ctx = RequestContext::default();

    let metrics_path = "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.metrics.k8s.io";
    let deadline = Instant::now() + Duration::from_secs(30);
    let backup: Value = loop {
        let (_, body) = admin.get_path(&ctx, metrics_path).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        let refused = v["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| {
                c["type"] == "Available"
                    && c["status"] == "False"
                    && c["reason"] == "FailedDiscoveryCheck"
                    && c["message"]
                        .as_str()
                        .unwrap_or("")
                        .contains("insecureSkipTLSVerify")
            });
        if refused {
            break v;
        }
        assert!(
            Instant::now() < deadline,
            "v1beta1.metrics.k8s.io was not rejected under strict TLS: {v}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(backup["metadata"]["uid"], METRICS_UID);
    assert_eq!(backup["spec"]["insecureSkipTLSVerify"], true);
    assert_eq!(
        dials.load(Ordering::SeqCst),
        0,
        "strict TLS must never dial insecureSkipTLSVerify=true APIService"
    );

    let err = admin
        .get_path(&ctx, "/apis/metrics.k8s.io/v1beta1/nodes")
        .await
        .expect_err("kubectl top / metrics.k8s.io must fail with 503 while insecure registration overrides it");
    assert!(err.is_service_unavailable(), "{err}");

    // Delete ONLY the old v1beta1.metrics.k8s.io APIService registration.
    let apiservices_gvr = GroupVersionResource::new("apiregistration.k8s.io", "v1", "apiservices");
    admin
        .delete(
            &ctx,
            &ObjectRef::cluster(apiservices_gvr, "v1beta1.metrics.k8s.io"),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();

    let fallback_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok((_, body)) = admin.get_path(&ctx, metrics_path).await {
            let v: Value = serde_json::from_slice(&body).unwrap();
            let local_ready = v["spec"]["service"].is_null()
                && v["status"]["conditions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|c| {
                        c["type"] == "Available" && c["status"] == "True" && c["reason"] == "Local"
                    });
            if local_ready {
                break;
            }
        }
        assert!(
            Instant::now() < fallback_deadline,
            "local controller never re-registered v1beta1.metrics.k8s.io as Available=True/Local"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let (_, local_metrics) = admin
        .get_path(&ctx, "/apis/metrics.k8s.io/v1beta1/nodes")
        .await
        .unwrap();
    let local_val: Value = serde_json::from_slice(&local_metrics).unwrap();
    assert_eq!(local_val["kind"], "NodeMetricsList", "{local_val}");

    // Deployment, Service, and custom verified KEDA APIService remain intact.
    let (_, dep_body) = admin
        .get_path(
            &ctx,
            "/apis/apps/v1/namespaces/kube-system/deployments/metrics-server",
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&dep_body).unwrap()["metadata"]["uid"],
        "uid-dep-metrics-strict"
    );
    let (_, svc_body) = admin
        .get_path(
            &ctx,
            "/api/v1/namespaces/kube-system/services/metrics-server",
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&svc_body).unwrap()["metadata"]["uid"],
        "uid-svc-metrics-strict"
    );
    let (_, keda_body) = admin
        .get_path(
            &ctx,
            "/apis/apiregistration.k8s.io/v1/apiservices/v1beta1.external.metrics.k8s.io",
        )
        .await
        .unwrap();
    let keda_val: Value = serde_json::from_slice(&keda_body).unwrap();
    assert_eq!(keda_val["metadata"]["uid"], KEDA_UID);
    assert_eq!(keda_val["spec"]["caBundle"], KEDA_CA_B64);
    assert_ne!(keda_val["spec"]["insecureSkipTLSVerify"], Value::Bool(true));
    assert_eq!(dials.load(Ordering::SeqCst), 0);

    accept_task.abort();
    drop(admin);
    Box::pin(server.shutdown()).await.unwrap();
}

/// RC16FA-06-A: remote `APIService`s import from a JSON bundle whatever form
/// they come in (a single object, a generic `List`, and an upstream-shaped
/// `APIServiceList` whose items carry no `apiVersion`/`kind`), with and
/// without `--skip-rejects`: every remote registration is stored with its
/// exact uid, backend (port included) and `caBundle` bytes, and only the
/// automanaged local ones are skipped. Typed-list items get their TypeMeta
/// from the bundle flattening (RC16FA-04-F, which also owns refusing an item
/// that contradicts its list); this test pins what the import keeps.
#[test]
fn remote_api_services_import_from_a_bundle_as_objects_and_lists() {
    use rk_apiserver::kind::types::APIService;

    const CA_B64: &str =
        "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tClJDMTZGQTA2LUNBCi0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K";
    let root = test_dir("import-rc16fa06a-bundle");
    let remote = |name: &str, group: &str, version: &str, uid: &str| {
        json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
            "metadata": {"name": name, "uid": uid,
                "creationTimestamp": "2026-01-02T03:04:05Z"},
            "spec": {"group": group, "version": version,
                "service": {"namespace": "kube-system", "name": "metrics-server", "port": 443},
                "caBundle": CA_B64, "groupPriorityMinimum": 100, "versionPriority": 100}})
    };
    let local = |name: &str, group: &str, uid: &str| {
        json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
            "metadata": {"name": name, "uid": uid,
                "labels": {"kube-aggregator.kubernetes.io/automanaged": "onstart"}},
            "spec": {"group": group, "version": "v1",
                "groupPriorityMinimum": 17800, "versionPriority": 15}})
    };
    let remotes = [
        (
            "v1beta1.metrics.k8s.io",
            "metrics.k8s.io",
            "v1beta1",
            "72100000-0000-4000-8000-000000000001",
        ),
        (
            "v1alpha1.wardle.example.com",
            "wardle.example.com",
            "v1alpha1",
            "72100000-0000-4000-8000-000000000002",
        ),
        (
            "v1beta1.custom.metrics.k8s.io",
            "custom.metrics.k8s.io",
            "v1beta1",
            "72100000-0000-4000-8000-000000000003",
        ),
    ];
    let r = |i: usize| {
        let (n, g, v, u) = remotes[i];
        remote(n, g, v, u)
    };
    let untyped = |mut v: Value| {
        let o = v.as_object_mut().unwrap();
        o.remove("apiVersion");
        o.remove("kind");
        v
    };
    let docs = [
        // A single object.
        r(0),
        // A generic List.
        json!({"apiVersion": "v1", "kind": "List", "items": [
            r(1), local("v1.apps", "apps", "72100000-0000-4000-8000-000000000004")]}),
        // An APIServiceList as upstream serializes it: no item TypeMeta.
        json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIServiceList",
            "metadata": {}, "items": [
                untyped(r(2)),
                untyped(local("v1.batch", "batch", "72100000-0000-4000-8000-000000000005"))]}),
    ];
    let text: Vec<String> = docs.iter().map(Value::to_string).collect();
    let file = write_fixture(&root, "apiservices.json", text.join("\n").as_bytes());
    for extra in [&[][..], &["--skip-rejects"][..]] {
        let dd = root.join(format!("dd-{}", extra.len()));
        let mut args = vec![s(&file), "--data-dir", s(&dd), "--format", "bundle"];
        args.extend_from_slice(extra);
        let (code, v, err) = import(&args);
        assert_eq!(code, 0, "{extra:?}: {v}\n{err}");
        assert_eq!(v["rejected"], 0, "{extra:?}: {v}");
        assert_eq!(
            v["resources"]["apiservices.apiregistration.k8s.io"], 3,
            "{extra:?}: {v}"
        );
        let mut skipped: Vec<&str> = v["skipped_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["key"].as_str().unwrap())
            .collect();
        skipped.sort_unstable();
        assert_eq!(
            skipped,
            [
                "/registry/apiregistration.k8s.io/apiservices/v1.apps",
                "/registry/apiregistration.k8s.io/apiservices/v1.batch",
            ],
            "{extra:?}: {v}"
        );
        let (_, m) = entries(&open_imported(&dd));
        for (name, group, _, uid) in remotes {
            let key = format!("/registry/apiregistration.k8s.io/apiservices/{name}");
            let stored = m
                .get(&key)
                .unwrap_or_else(|| panic!("{extra:?}: {key} not imported"));
            let svc = <APIService as ApiKind>::decode_from_storage(
                &stored.value,
                &rk_wire::DecodeOptions::default(),
            )
            .unwrap();
            assert_eq!(svc.metadata.uid, uid, "{key}");
            assert_eq!(svc.spec.group, group, "{key}");
            let backend = svc.spec.service.as_ref().expect("remote backend kept");
            assert_eq!(
                (
                    backend.namespace.as_str(),
                    backend.name.as_str(),
                    backend.port
                ),
                ("kube-system", "metrics-server", Some(443)),
                "{key}"
            );
            assert_eq!(
                svc.spec.ca_bundle.as_deref(),
                Some(&b"-----BEGIN CERTIFICATE-----\nRC16FA06-CA\n-----END CERTIFICATE-----\n"[..]),
                "{key}: exact caBundle bytes"
            );
        }
    }
}

/// A Secret `default/<name>` holding `bytes` under `bin`, as storage JSON
/// (`json`) or the storage protobuf.
fn binary_secret(name: &str, uid: &str, bytes: &[u8], json: bool) -> Vec<u8> {
    use rk_apiserver::kind::types::Secret;
    let mut sec = Secret::default();
    name.clone_into(&mut sec.metadata.name);
    "default".clone_into(&mut sec.metadata.namespace);
    uid.clone_into(&mut sec.metadata.uid);
    "Opaque".clone_into(&mut sec.type_);
    sec.data = Some(BTreeMap::from([("bin".to_owned(), Some(bytes.to_vec()))]));
    sec.stamp_type_meta();
    let mut out = Vec::new();
    if json {
        rk_wire::encode_json(&sec, &mut out).unwrap();
    } else {
        sec.encode_for_storage(&mut out).unwrap();
    }
    out
}

fn kms_key(root: &Path, name: &str, byte: u8) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let p = root.join(name);
    fs::write(&p, [byte; 32]).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p
}

fn checkpoint_bytes(data_dir: &Path) -> Vec<u8> {
    let mut all = Vec::new();
    for e in fs::read_dir(data_dir.join("store").join("checkpoints")).unwrap() {
        all.extend(fs::read(e.unwrap().path()).unwrap());
    }
    assert!(!all.is_empty());
    all
}

/// RC16FA-05: Secrets imported with the target's KMS flags are stored as KMS
/// envelopes (no plaintext in the checkpoint), bound to that key by the
/// cluster encryption marker, and read back byte-exact (NUL and non-UTF-8
/// bytes, JSON-transcoded and protobuf sources) by the shipped server with
/// that KMS. The same data dir is refused by a server with another key or
/// without KMS, an import without KMS is refused by a KMS server, the HA
/// seed path verifies the marker, and an encrypted source value is a
/// mandatory reject. Before the fix the checkpoint held plaintext Secrets
/// and no marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kms_import_seals_secrets_and_binds_the_marker() {
    use rk_apiserver::kind::types::Secret;
    use rk_client_api::RequestContext;
    use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
    use rustkube_server_single::store::{KEY_SECRETS_ENCRYPTION_MARKER, KmsConfig};
    use rustkube_server_single::{ControlPlaneServer, ServerConfig, SingleNodeServer};

    const SENT_J: &[u8] = b"RC16FA05-JSON-SENTINEL";
    const SENT_P: &[u8] = b"RC16FA05-PB-SENTINEL";
    let root = test_dir("import-rc16fa05");
    let key = kms_key(&root, "kms.key", 0x42);
    let wrong = kms_key(&root, "wrong.key", 0x24);
    let bytes_j = [b"\x00\xff\xfe".as_slice(), SENT_J, b"\x80\x00 \xc3\x28"].concat();
    let bytes_p = [b"\xc0\x00".as_slice(), SENT_P, b"\x00\xff"].concat();
    let snap = write_fixture(
        &root,
        "secrets.db",
        &etcd_snapshot(&[
            put(
                5,
                "/registry/secrets/default/sj",
                binary_secret("sj", "73000000-0000-4000-8000-000000000001", &bytes_j, true),
            ),
            put(
                6,
                "/registry/secrets/default/sp",
                binary_secret(
                    "sp",
                    "73000000-0000-4000-8000-000000000002",
                    &bytes_p,
                    false,
                ),
            ),
        ]),
    );

    let kms_cfg = |dir: &Path, k: &Path| {
        let mut c = ServerConfig::for_tests(dir);
        c.kms = Some(KmsConfig::key_file(k));
        c
    };
    // Plaintext import: the raw sentinel is in the checkpoint, and a KMS
    // server refuses to serve it (it would hand out plaintext Secrets as if
    // they were sealed); the report and the marker say plaintext.
    let plain_dd = root.join("plain");
    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&plain_dd)]);
    assert_eq!(code, 0, "{v}\n{err}");
    let ck = checkpoint_bytes(&plain_dd);
    assert!(ck.windows(SENT_P.len()).any(|w| w == SENT_P));
    let e = Box::pin(ControlPlaneServer::start(kms_cfg(&plain_dd, &key)))
        .await
        .map(drop)
        .expect_err("a KMS server started on a plaintext import");
    assert!(e.to_string().contains("PLAINTEXT"), "{e}");
    assert_eq!(v["secrets_encryption"], "plaintext", "{v}");

    // KMS import.
    let dd = root.join("kms");
    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd), "--kms-key-file", s(&key)]);
    assert_eq!(code, 0, "{v}\n{err}");
    assert_eq!(v["secrets_encryption"], "kms", "{v}");
    assert_eq!(v["secrets_encrypted"], 2, "{v}");
    let ck = checkpoint_bytes(&dd);
    for sent in [SENT_J, SENT_P] {
        assert!(
            !ck.windows(sent.len()).any(|w| w == sent),
            "plaintext {} in the checkpoint",
            String::from_utf8_lossy(sent)
        );
    }
    {
        // Opened with the test servers' WAL geometry (`ServerConfig::for_tests`),
        // which boot this store below.
        let wal_dir = dd.join("store");
        let cfg = LinuxStoreConfig {
            dir: wal_dir.join("wal"),
            geometry: rk_wal::Geometry {
                segment_len: 4 << 20,
                slots: 4,
            },
            ..wal()
        };
        let store = RaftStore::open_linux(cfg, wal_dir.join("checkpoints"), RaftConfig::default())
            .unwrap()
            .0;
        let (_, all) = entries(&store);
        for k in [
            "/registry/secrets/default/sj",
            "/registry/secrets/default/sp",
        ] {
            assert!(
                all[k].value.starts_with(b"k8s:enc:kms:v2:local-kms:"),
                "{k}"
            );
        }
        let marker = &all[core::str::from_utf8(KEY_SECRETS_ENCRYPTION_MARKER).unwrap()];
        assert!(marker.value.starts_with(b"rk-secrets-encryption:v1:kms:"));
        store.shutdown();
    }

    // Another key, and no KMS at all: refused before serving.
    let e = Box::pin(ControlPlaneServer::start(kms_cfg(&dd, &wrong)))
        .await
        .map(drop)
        .expect_err("a server with another KMS key started on the import");
    assert!(e.to_string().contains("drift"), "{e}");
    let e = Box::pin(SingleNodeServer::start(ServerConfig::for_tests(&dd)))
        .await
        .map(drop)
        .expect_err("a server without KMS started on a KMS import");
    assert!(e.to_string().contains("WITHOUT"), "{e}");

    // The right key: real GETs decode to the exact bytes.
    let server = Box::pin(ControlPlaneServer::start(kms_cfg(&dd, &key)))
        .await
        .unwrap();
    let cfg = RemoteClientConfig::from_kubeconfig_file(server.kubeconfig_path())
        .unwrap()
        .with_wire_format(WirePreference::JsonOnly);
    let admin = RemoteClient::from_config(cfg).unwrap();
    let ctx = RequestContext::default();
    for (name, want) in [("sj", &bytes_j), ("sp", &bytes_p)] {
        let path = format!("/api/v1/namespaces/default/secrets/{name}");
        let (_, body) = admin.get_path(&ctx, &path).await.unwrap();
        let mut w = Vec::new();
        let got: Secret =
            rk_wire::decode_json(&body, &rk_wire::DecodeOptions::default(), &mut w).unwrap();
        let data = got.data.unwrap();
        assert_eq!(data["bin"].as_deref(), Some(want.as_slice()), "{name}");
    }
    Box::pin(server.shutdown()).await.unwrap();

    // HA seed of the import verifies the marker and every envelope.
    let rksnap = root.join("import.rksnap");
    let o = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&rksnap),
        "--data-dir",
        s(&dd),
        "--from-checkpoint",
        "--created-unix-secs=1700000000",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    let seed = |k: &Path, target: &Path| {
        cli(&[
            "ctl",
            "snapshot",
            "restore",
            s(&rksnap),
            "--ha-seed",
            "--initial-cluster",
            "1=127.0.0.1:7001,2=127.0.0.1:7002,3=127.0.0.1:7003",
            "--cluster-token",
            "rc16fa05",
            "--unsafe-allow-volatile",
            "--voter-id",
            "1",
            "--data-dir",
            s(target),
            "--kms-key-file",
            s(k),
            "-o",
            "json",
        ])
    };
    let refused = root.join("seed-wrong");
    assert_eq!(seed(&wrong, &refused).code, 4);
    assert!(!refused.exists());
    let o = seed(&key, &root.join("seed-ok"));
    assert_eq!(o.code, 0, "{o:?}");

    // An encrypted source value is a mandatory reject, even with --skip-rejects.
    let enc_snap = write_fixture(
        &root,
        "enc.db",
        &etcd_snapshot(&[put(
            5,
            "/registry/secrets/default/k3s",
            b"k8s:enc:aescbc:v1:key1:\x01\x02\x03\x04".to_vec(),
        )]),
    );
    let enc_dd = root.join("enc");
    let (code, v, _) = import(&[s(&enc_snap), "--data-dir", s(&enc_dd), "--skip-rejects"]);
    assert_eq!(code, 6, "{v}");
    assert_eq!(v["rejects"][0]["mandatory"], true, "{v}");
    assert!(
        v["rejects"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("k8s:enc:aescbc:v1:key1"),
        "{v}"
    );
    assert!(!enc_dd.join("store").exists());
}

/// Unpadded base64url (RFC 4648 section 5), for building JWT-shaped test tokens.
fn b64url(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let byte = |i: usize| usize::from(chunk.get(i).copied().unwrap_or(0));
        let n = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        for k in 0..=chunk.len() {
            let idx = (n >> (18 - 6 * k)) & 63;
            out.push(char::from(A.get(idx).copied().unwrap_or(b'A')));
        }
    }
    out
}

/// RC16FA-07: a populated legacy ServiceAccount token Secret (signed by the
/// source cluster's key, which RustKube never trusts) is a mandatory reject
/// by default, `--skip-rejects` included; with `--reissue-legacy-sa-tokens`
/// its token is cleared, the shipped server's token controller signs a new
/// one, and that token authenticates a real request as the ServiceAccount
/// while the source token is `401`. An immutable token Secret (which the
/// controller could never refill) is refused even in reissue mode. A token
/// in `stringData` (alone, or over `data`, which it wins on read) is
/// classified and cleared like one in `data`: the Secret is stored in its
/// canonical form, so the old token never comes back. Before the fix the
/// stale bytes were imported silently and never authenticated, an immutable
/// one was reported reissued and stayed empty, and a `stringData` token
/// bypassed both guards and survived reissue.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_sa_tokens_are_refused_or_reissued_and_authenticate() {
    use rk_apiserver::kind::types::Secret;
    use rk_client_api::{
        CollectionRef, ContentFormat, CreateOptions, EncodedBody, GroupVersionResource,
        NamespaceScope, RequestContext, RkClient,
    };
    use rk_client_remote::{
        ClientAuth, RemoteClient, RemoteClientConfig, TokenSource, WirePreference,
    };
    use rustkube_server_single::{ServerConfig, SingleNodeServer};

    const SA_UID: &str = "74000000-0000-4000-8000-000000000001";
    // A JWT signed by the source cluster's key (`kid: source`), built at run
    // time: the target never holds that key.
    let jwt = |kid: &str| {
        [
            format!(r#"{{"alg":"ES256","kid":"{kid}"}}"#).into_bytes(),
            br#"{"sub":"source"}"#.to_vec(),
            b"source".to_vec(),
        ]
        .map(|p| b64url(&p))
        .join(".")
    };
    let old_token = jwt("source");
    // RC16FA-07-A: a second source token carried in `stringData`, which the
    // API server merges over `data` (stringData wins).
    let string_token = jwt("source-stringdata");
    let root = test_dir("import-rc16fa07");
    let ns = serde_json::to_vec(&json!({"apiVersion": "v1", "kind": "Namespace",
        "metadata": {"name": "default", "uid": "74000000-0000-4000-8000-000000000000"},
        "spec": {"finalizers": ["kubernetes"]}, "status": {"phase": "Active"}}))
    .unwrap();
    let sa = serde_json::to_vec(&json!({"apiVersion": "v1", "kind": "ServiceAccount",
        "metadata": {"name": "runner", "namespace": "default", "uid": SA_UID}}))
    .unwrap();
    // `form`: where the source token is: `data`, `stringData` only, or both.
    let snap_for = |form: &str, immutable: bool| {
        let mut sec = Secret::default();
        sec.metadata.name = "runner-token".to_owned();
        sec.metadata.namespace = "default".to_owned();
        sec.metadata.uid = "74000000-0000-4000-8000-000000000002".to_owned();
        sec.metadata.annotations = Some(BTreeMap::from([
            (
                "kubernetes.io/service-account.name".to_owned(),
                "runner".to_owned(),
            ),
            (
                "kubernetes.io/service-account.uid".to_owned(),
                SA_UID.to_owned(),
            ),
        ]));
        sec.type_ = "kubernetes.io/service-account-token".to_owned();
        let mut data = BTreeMap::from([("namespace".to_owned(), Some(b"default".to_vec()))]);
        if form != "stringData" {
            data.insert("token".to_owned(), Some(old_token.as_bytes().to_vec()));
        }
        sec.data = Some(data);
        if form != "data" {
            sec.string_data = Some(BTreeMap::from([("token".to_owned(), string_token.clone())]));
        }
        sec.immutable = immutable.then_some(true);
        sec.stamp_type_meta();
        let mut sec_json = Vec::new();
        rk_wire::encode_json(&sec, &mut sec_json).unwrap();
        write_fixture(
            &root,
            &format!("legacy-{form}-{immutable}.db"),
            &etcd_snapshot(&[
                put(4, "/registry/namespaces/default", ns.clone()),
                put(5, "/registry/serviceaccounts/default/runner", sa.clone()),
                put(6, "/registry/secrets/default/runner-token", sec_json),
            ]),
        )
    };
    let skip_modes = [&[][..], &["--skip-rejects"][..]];
    for form in ["data", "stringData", "both"] {
        for immutable in [false, true] {
            let snap = snap_for(form, immutable);
            for extra in skip_modes {
                // Default mode: refused whatever the form (07), and in reissue
                // mode an immutable one too (07-A): never "reissued".
                for reissue in [false, true] {
                    let label = format!("{form} immutable={immutable} reissue={reissue} {extra:?}");
                    let dd = root.join(format!("dd-{form}-{immutable}-{reissue}-{}", extra.len()));
                    let mut args = vec![s(&snap), "--data-dir", s(&dd)];
                    if reissue {
                        args.push("--reissue-legacy-sa-tokens");
                    }
                    args.extend_from_slice(extra);
                    let (code, v, err) = import(&args);
                    if reissue && !immutable {
                        // Reissued: stored canonical, without any token.
                        assert_eq!(code, 0, "{label}: {v}\n{err}");
                        assert_eq!(
                            v["reissued_legacy_sa_tokens"],
                            json!(["default/runner-token"]),
                            "{label}: {v}"
                        );
                        if form == "both" && extra.is_empty() {
                            // Served below: never reopened with the test geometry.
                            continue;
                        }
                        let (_, m) = entries(&open_imported(&dd));
                        let stored = &m["/registry/secrets/default/runner-token"].value;
                        let got = <Secret as ApiKind>::decode_from_storage(
                            stored,
                            &rk_wire::DecodeOptions::default(),
                        )
                        .unwrap();
                        assert!(got.string_data.is_none(), "{label}: stringData kept");
                        let data = got.data.unwrap_or_default();
                        assert!(!data.contains_key("token"), "{label}: token kept");
                        assert_eq!(
                            data.get("namespace").cloned().flatten().as_deref(),
                            Some(b"default".as_slice()),
                            "{label}"
                        );
                        continue;
                    }
                    assert_eq!(code, 6, "{label}: {v}");
                    assert_eq!(
                        v["rejects"][0]["key"], "/registry/secrets/default/runner-token",
                        "{label}: {v}"
                    );
                    assert_eq!(v["rejects"][0]["mandatory"], true, "{label}: {v}");
                    let why = v["rejects"][0]["reason"].as_str().unwrap();
                    if reissue {
                        assert!(
                            why.contains("immutable") && why.contains("roll every consumer"),
                            "{label}: {why}"
                        );
                    } else {
                        assert!(why.contains("--reissue-legacy-sa-tokens"), "{label}: {why}");
                    }
                    assert!(
                        v["reissued_legacy_sa_tokens"]
                            .as_array()
                            .is_none_or(Vec::is_empty),
                        "{label}: {v}"
                    );
                    assert!(!dd.join("store").exists(), "{label}");
                }
            }
        }
    }

    // Served end to end from the both-fields source: the controller signs a
    // token unlike either source token, and neither source token works.
    let dd = root.join("dd-both-false-true-0");
    let mut config = ServerConfig::for_tests(&dd);
    config.enable_controllers = true;
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let base = RemoteClientConfig::from_kubeconfig_file(server.kubeconfig_path())
        .unwrap()
        .with_wire_format(WirePreference::JsonOnly);
    let admin = RemoteClient::from_config(base.clone()).unwrap();
    let ctx = RequestContext::default();
    let mut token = None;
    for _ in 0..120 {
        let (_, body) = admin
            .get_path(&ctx, "/api/v1/namespaces/default/secrets/runner-token")
            .await
            .unwrap();
        let mut w = Vec::new();
        let got: Secret =
            rk_wire::decode_json(&body, &rk_wire::DecodeOptions::default(), &mut w).unwrap();
        let t = got
            .data
            .and_then(|d| d.get("token").cloned().flatten())
            .filter(|t| !t.is_empty());
        if let Some(t) = t {
            token = Some(String::from_utf8(t).unwrap());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let token = token.expect("the token controller never reissued the token");
    assert_ne!(token, old_token, "the source token was kept");
    assert_ne!(token, string_token, "the stringData token came back");

    let review = |tok: &str| {
        let client = RemoteClient::from_config(base.clone().with_auth(ClientAuth::Bearer(
            TokenSource::Static(tok.to_owned().into()),
        )))
        .unwrap();
        async move {
            client
                .create(
                    &RequestContext::default(),
                    &CollectionRef::new(
                        GroupVersionResource::new(
                            "authentication.k8s.io",
                            "v1",
                            "selfsubjectreviews",
                        ),
                        NamespaceScope::Cluster,
                    ),
                    EncodedBody::new(
                        ContentFormat::Json,
                        br#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}"#
                            .to_vec(),
                    ),
                    &CreateOptions::default(),
                )
                .await
        }
    };
    let ok = review(&token)
        .await
        .expect("the reissued token did not authenticate");
    let body: Value = serde_json::from_slice(&ok.body.bytes).unwrap();
    assert_eq!(
        body["status"]["userInfo"]["username"], "system:serviceaccount:default:runner",
        "{body}"
    );
    for stale in [&old_token, &string_token] {
        let old = review(stale)
            .await
            .map(drop)
            .expect_err("a source token authenticated");
        assert!(old.is_unauthorized(), "{old}");
    }
    Box::pin(server.shutdown()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn r12_adoption_survives_pv_metadata_updates() {
    use rk_api_core::PersistentVolume;
    use rk_client_api::{
        CreateOptions, DeleteOptions, GetOptions, NamespaceScope, RequestContext, RkClient,
        UpdateOptions,
    };
    use rk_client_remote::{RemoteClient, RemoteClientConfig};
    use rk_controller_manager::resource::Kube;
    use rk_kubelet::volumes::{ClaimSource, claim_source};
    use rustkube_server_single::{ServerConfig, SingleNodeServer};

    const PROVISIONER: &str = "pv.kubernetes.io/provisioned-by";
    let root = test_dir("r12-live-pv");
    let build = |name: &str, class: &str, uid: &str| {
        serde_json::to_vec(&json!({
            "apiVersion":"v1", "kind":"PersistentVolume",
            "metadata":{"name":name,"uid":uid,
                "annotations":{(PROVISIONER):"rancher.io/local-path"}},
            "spec":{"capacity":{"storage":"1Gi"},"accessModes":["ReadWriteOnce"],
                "persistentVolumeReclaimPolicy":"Retain", "volumeMode":"Filesystem",
                "storageClassName":class,
                "hostPath":{"path":s(&root.join(format!("{name}_default_data"))),"type":"DirectoryOrCreate"},
                "nodeAffinity":{"required":{"nodeSelectorTerms":[{"matchExpressions":[
                    {"key":"kubernetes.io/hostname","operator":"In","values":["node-1"]}]}]}},
                "claimRef":{"kind":"PersistentVolumeClaim","namespace":"default",
                    "name":"data","uid":"73000000-0000-4000-8000-000000000002"}},
            "status":{"phase":"Bound"}
        })).unwrap()
    };
    let snap = write_fixture(
        &root,
        "pvs.db",
        &etcd_snapshot(&[
            put(
                5,
                "/registry/persistentvolumes/pvc-a",
                build(
                    "pvc-a",
                    "fast-local",
                    "73000000-0000-4000-8000-000000000001",
                ),
            ),
            put(
                6,
                "/registry/persistentvolumes/pvc-b",
                build(
                    "pvc-b",
                    "local-path",
                    "73000000-0000-4000-8000-000000000003",
                ),
            ),
        ]),
    );
    let dd = root.join("dd");
    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["adopted_pv_records"], json!(["pvc-a", "pvc-b"]));
    let server = Box::pin(SingleNodeServer::start(ServerConfig::for_tests(dd)))
        .await
        .unwrap();
    let admin = RemoteClient::from_config(
        RemoteClientConfig::from_kubeconfig_file(server.kubeconfig_path()).unwrap(),
    )
    .unwrap();
    let ctx = RequestContext::default();
    let opts = UpdateOptions::default();
    let get_opts = GetOptions::default();
    let get = |name: &'static str| {
        admin.get_typed::<Kube<PersistentVolume>>(&ctx, NamespaceScope::Cluster, name, &get_opts)
    };
    let mut live = get("pvc-a").await.unwrap();
    live.0
        .metadata
        .annotations
        .as_mut()
        .unwrap()
        .insert("example.org/operator".to_owned(), "keep".to_owned());
    let original = admin.update_typed(&ctx, &live, &opts).await.unwrap();
    let mut lost = original.clone();
    lost.0
        .metadata
        .annotations
        .as_mut()
        .unwrap()
        .remove(PROVISIONER);
    let result = admin.update_typed(&ctx, &lost, &opts).await;
    assert!(
        matches!(&result, Err(e) if e.is_forbidden()),
        "adopted UID lost its last classifier: {result:?}"
    );
    assert!(
        admin
            .update_status(&ctx, &lost, &opts)
            .await
            .unwrap_err()
            .is_forbidden()
    );
    let after = get("pvc-a").await.unwrap();
    assert_eq!(after.0.metadata, original.0.metadata);
    assert!(matches!(
        claim_source("pvc-a", &after.0),
        ClaimSource::Csi(_)
    ));
    assert!(!root.join("pvc-a_default_data").exists());

    let mut by_class = get("pvc-b").await.unwrap();
    let mut incompatible = by_class.clone();
    incompatible.0.spec.storage_class_name = "unrelated".to_owned();
    assert!(
        admin
            .update_typed(&ctx, &incompatible, &opts)
            .await
            .unwrap_err()
            .is_forbidden()
    );
    by_class
        .0
        .metadata
        .annotations
        .as_mut()
        .unwrap()
        .remove(PROVISIONER);
    let mut only_class = admin.update_typed(&ctx, &by_class, &opts).await.unwrap();
    only_class.0.spec.storage_class_name.clear();
    assert!(
        admin
            .update_typed(&ctx, &only_class, &opts)
            .await
            .unwrap_err()
            .is_forbidden()
    );
    assert_eq!(
        get("pvc-b").await.unwrap().0.spec.storage_class_name,
        "local-path"
    );

    // Same classifier on a native volume, then a new UID under the recorded name.
    admin
        .delete_typed::<Kube<PersistentVolume>>(
            &ctx,
            NamespaceScope::Cluster,
            "pvc-a",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    for name in ["other", "pvc-a"] {
        let mut create = original.clone();
        create.0.metadata = rk_api_meta::ObjectMeta {
            name: name.to_owned(),
            annotations: original.0.metadata.annotations.clone(),
            ..Default::default()
        };
        let mut native = admin
            .create_typed(&ctx, &create, &CreateOptions::default())
            .await
            .unwrap();
        assert_ne!(native.0.metadata.uid, original.0.metadata.uid);
        native
            .0
            .metadata
            .annotations
            .as_mut()
            .unwrap()
            .remove(PROVISIONER);
        let updated = admin.update_typed(&ctx, &native, &opts).await.unwrap();
        assert!(matches!(
            claim_source(name, &updated.0),
            ClaimSource::HostPath { .. } | ClaimSource::Local { .. }
        ));
    }
    Box::pin(server.shutdown()).await.unwrap();
}

mod rollback_s6;
