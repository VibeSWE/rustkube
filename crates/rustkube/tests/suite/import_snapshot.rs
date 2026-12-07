//! `rustkube migrate import-snapshot` against fully synthetic sources built here:
//! an etcd v3 bbolt snapshot (branch + leaf pages, inline `meta` bucket, tombstones,
//! leases, SHA-256 trailer), a kine SQLite `state.db` (interior + leaf b-tree pages,
//! overflow chains) plus a `-wal` holding committed and uncommitted frames, and a
//! JSON bundle. The imported data dir is opened exactly like the server opens it.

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

// ---------------------------------------------------------------- event log

enum Op {
    Put(Vec<u8>),
    Del,
}

struct Ev {
    rev: u64,
    key: String,
    op: Op,
    lease: i64,
}

fn put(rev: u64, key: &str, value: Vec<u8>) -> Ev {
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
        h.push(put(
            18,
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
        pb_varint(lease as u64, &mut o);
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

fn etcd_snapshot(h: &[Ev]) -> Vec<u8> {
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
        c.extend(sq_varint(rowid as u64));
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
        row("compact_rev_key", 0, 0, 0, COMPACTED as i64, 0, &[], &[]),
    )];
    replay(h, |e, prev| {
        let (c, p, old) = prev.map_or((0, 0, &[][..]), |(c, m, _, v)| (c as i64, m as i64, v));
        let r = match &e.op {
            Op::Put(v) => row(&e.key, i64::from(prev.is_none()), 0, c, p, e.lease, v, old),
            Op::Del => row(&e.key, 0, 1, c, p, 0, old, old),
        };
        rows.push((e.rev as i64, r));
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
            c.extend(sq_varint(*max as u64));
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
fn open_imported(data_dir: &Path) -> RaftStore {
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
    assert_eq!(m.len(), 11, "{:?}", m.keys().collect::<Vec<_>>());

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

#[test]
fn reimport_refuses_without_force_and_is_idempotent_with_it() {
    let root = test_dir("import-force");
    let snap = write_fixture(&root, "etcd.db", &etcd_snapshot(&history(false)));
    let dd = root.join("data");
    let (code, first, _) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{first}");

    let (code, v, _) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 4, "{v}");
    assert_eq!(v["error"]["kind"], "refused");

    // A running store holds the WAL lock: even --force is refused.
    let store = open_imported(&dd);
    let (code, v, _) = import(&[s(&snap), "--data-dir", s(&dd), "--force"]);
    assert_eq!(code, 4, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("running server"),
        "{v}"
    );
    store.shutdown();
    drop(store);

    let (code, v, _) = import(&[s(&snap), "--data-dir", s(&dd), "--force"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["checkpoint_sha256"], first["checkpoint_sha256"]);
    assert_eq!(v["previous_identical"], true, "{v}");
    let kept = PathBuf::from(v["replaced_store"].as_str().unwrap());
    assert!(kept.join("checkpoints").is_dir());
    let (head, m) = entries(&open_imported(&dd));
    assert_eq!((head, m.len()), (rv(16), 11));
}

#[test]
fn kine_sqlite_with_wal_yields_the_identical_store() {
    let root = test_dir("import-kine");
    let h = history(false);
    let etcd = write_fixture(&root, "etcd.db", &etcd_snapshot(&h));
    let (code, e, _) = import(&[s(&etcd), "--data-dir", s(&root.join("e")), "--dry-run"]);
    assert_eq!(code, 0, "{e}");

    // Base file: all but the last two events; the WAL commits the rest.
    let rows = kine_rows(&h);
    let base = sqlite_db(&rows[..rows.len() - 2]);
    let full = sqlite_db(&rows);
    assert_eq!(base.len(), full.len(), "same page layout");
    let db = write_fixture(&root, "state.db", &base);
    let (code, partial, _) = import(&[s(&db), "--data-dir", s(&root.join("p")), "--dry-run"]);
    assert_eq!(code, 0, "{partial}");
    assert_ne!(partial["checkpoint_sha256"], e["checkpoint_sha256"]);

    write_fixture(&root, "state.db-wal", &sqlite_wal(&base, &full));
    let (code, k, _) = import(&[s(&db), "--data-dir", s(&root.join("k"))]);
    assert_eq!(code, 0, "{k}");
    assert_eq!(k["format"], "sqlite");
    assert_eq!(
        k["checkpoint_sha256"], e["checkpoint_sha256"],
        "kine + WAL == etcd: {k}"
    );
    assert!(k["notes"][0].as_str().unwrap().contains("WAL"), "{k}");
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
    assert_eq!(
        rejects,
        [
            "/registry/example.com/widgets/demo/bad",
            "/registry/unknown.io/things/demo/x"
        ]
    );
    assert!(
        v["rejects"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("schema"),
        "{v}"
    );
    assert!(!dd.exists());

    let (code, v, _) = import(&[s(&snap), "--data-dir", s(&dd), "--skip-rejects"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["custom_resources"], 3);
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
        assert_eq!(m.len(), 11);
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
fn autoscaling_v2_hpas_import_as_v1_with_metrics_and_behavior_preserved() {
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
    let cases = [
        ("protobuf autoscaling/v2", pb_v2, true),
        ("JSON autoscaling/v2", json_v2, true),
        ("JSON autoscaling/v1", json_v1, false),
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

/// Upstream `k8s.io/api@v0.37.3` protobuf (`k8s\0` + `runtime.Unknown`) golden
/// fixtures generated by `crates/rustkube/tests/fixtures/dra_golden/gen.go`
/// using Go's `k8s.io/apimachinery/pkg/runtime/serializer/protobuf`.
const DRA_GOLDEN_DEVICECLASS_V1: &[u8] = include_bytes!("../fixtures/dra_golden/deviceclass_v1.pb");
const DRA_GOLDEN_DEVICETAINTRULE_V1BETA2: &[u8] =
    include_bytes!("../fixtures/dra_golden/devicetaintrule_v1beta2.pb");

fn deep_nested_json(depth: usize) -> String {
    let mut s = String::with_capacity(depth * 6 + 12);
    for _ in 0..depth {
        s.push_str(r#"{"d":"#);
    }
    s.push_str(r#""deep-130""#);
    for _ in 0..depth {
        s.push('}');
    }
    s
}

async fn start_durable_server(
    data_dir: &Path,
) -> (
    rustkube_server_single::ServerHandle,
    rk_client_remote::RemoteClient,
) {
    let mut cfg = rustkube_server_single::ServerConfig::for_tests(data_dir);
    cfg.storage = rustkube_server_single::StorageMode::Durable;
    let handle = Box::pin(rustkube_server_single::SingleNodeServer::start(cfg))
        .await
        .unwrap();
    let client_cfg =
        rk_client_remote::RemoteClientConfig::from_kubeconfig_file(handle.kubeconfig_path())
            .unwrap()
            .with_wire_format(rk_client_remote::WirePreference::JsonOnly);
    let admin = rk_client_remote::RemoteClient::from_config(client_cfg).unwrap();
    (handle, admin)
}

async fn https_get_raw(admin: &rk_client_remote::RemoteClient, path: &str) -> String {
    let ctx = rk_client_api::RequestContext::new(rk_client_api::Identity::default());
    let (_, bytes) = admin
        .get_path(&ctx, path)
        .await
        .unwrap_or_else(|e| panic!("GET {path} failed: {e}"));
    String::from_utf8(bytes.to_vec()).unwrap()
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
    extra_format: &[&str],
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
        args.extend_from_slice(extra_format);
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

    for (label, key, lease, payload) in [
        (
            "deviceclasses",
            "/registry/deviceclasses/gpu",
            0,
            DRA_GOLDEN_DEVICECLASS_V1,
        ),
        (
            "resourceclaims",
            "/registry/resourceclaims/demo/c1",
            0,
            b"{}".as_slice(),
        ),
        (
            "resourceclaimtemplates",
            "/registry/resourceclaimtemplates/demo/t1",
            0,
            b"{}".as_slice(),
        ),
        (
            "resourceslices",
            "/registry/resourceslices/node-a",
            0,
            b"{}".as_slice(),
        ),
        (
            "devicetaintrules",
            "/registry/devicetaintrules/drain-1",
            0,
            DRA_GOLDEN_DEVICETAINTRULE_V1BETA2,
        ),
        (
            "resourcepoolstatusrequests",
            "/registry/resourcepoolstatusrequests/r1",
            0,
            b"{}".as_slice(),
        ),
        (
            "resource-group-qualified",
            "/registry/resource.k8s.io/widgets/w",
            0,
            b"{}".as_slice(),
        ),
        (
            "leased-rpsr",
            "/registry/resourcepoolstatusrequests/r-ttl",
            7,
            b"{}".as_slice(),
        ),
    ] {
        let h = vec![
            put(5, "/registry/configmaps/default/plain", cm.clone()),
            Ev {
                rev: 6,
                key: key.to_owned(),
                op: Op::Put(payload.to_vec()),
                lease,
            },
        ];
        let etcd = write_fixture(&root, &format!("{label}-etcd.db"), &etcd_snapshot(&h));
        let kine = write_fixture(
            &root,
            &format!("{label}-kine.db"),
            &sqlite_db(&kine_rows(&h)),
        );
        assert_mandatory_dra_reject_all_modes(&root, &format!("{label}-etcd"), &etcd, &[], key);
        assert_mandatory_dra_reject_all_modes(&root, &format!("{label}-kine"), &kine, &[], key);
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
        &[],
        "/registry/deviceclasses/",
    );
    assert_mandatory_dra_reject_all_modes(
        &root,
        "bad-utf8-kine",
        &kine_bad,
        &[],
        "/registry/deviceclasses/",
    );
}

/// A DRA object value (protobuf or JSON) misfiled under an ordinary built-in
/// key (e.g. `/registry/configmaps/default/misfiled`) must fail closed as a
/// mandatory exit-6 reject in BOTH etcd and Kine SQLite under precheck, import,
/// and `--skip-rejects`.
#[test]
fn misfiled_dra_value_under_configmap_key_rejects_in_etcd_and_kine() {
    let root = test_dir("import-dra-misfiled");
    let cm = configmap_pb("default", "ok-cm", "20000000-0000-4000-8000-000000000001");
    let dc_json = serde_json::to_vec(&json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "DeviceClass",
        "metadata": {"name": "gpu", "uid": "20000000-0000-4000-8000-000000000002"},
        "spec": {}
    }))
    .unwrap();
    let key = "/registry/configmaps/default/misfiled";
    for (label, payload) in [
        ("pb-v1-dc", DRA_GOLDEN_DEVICECLASS_V1),
        ("pb-v1beta2-dtr", DRA_GOLDEN_DEVICETAINTRULE_V1BETA2),
        ("json-v1-dc", dc_json.as_slice()),
    ] {
        let h = vec![
            put(5, "/registry/configmaps/default/ok-cm", cm.clone()),
            put(6, key, payload.to_vec()),
        ];
        let etcd = write_fixture(&root, &format!("{label}-etcd.db"), &etcd_snapshot(&h));
        let kine = write_fixture(
            &root,
            &format!("{label}-kine.db"),
            &sqlite_db(&kine_rows(&h)),
        );
        assert_mandatory_dra_reject_all_modes(&root, &format!("{label}-etcd"), &etcd, &[], key);
        assert_mandatory_dra_reject_all_modes(&root, &format!("{label}-kine"), &kine, &[], key);
    }
}

/// Bundle DRA & duplicate-key rules:
/// * Group `resource.k8s.io` -> mandatory exit 6;
/// * Missing `apiVersion` with a DRA kind (`DeviceClass`) -> mandatory exit 6;
/// * Duplicate JSON object keys (`"items":[D],"items":[C]` with duplicate-free
///   `D`, naming `` `items` ``) -> mandatory exit 6 under precheck, import, and
///   `--skip-rejects`.
#[test]
fn dra_bundle_group_missing_version_and_duplicate_keys_are_mandatory_rejects() {
    let root = test_dir("import-dra-bundle-policy8");
    let valid_cm = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"namespace": "default", "name": "c", "uid": "30000000-0000-4000-8000-000000000001"},
        "data": {"k": "v"}
    });

    // 1. Group `resource.k8s.io` and missing-apiVersion DeviceClass -> mandatory exit 6.
    let dra_group = json!([
        &valid_cm,
        {
            "apiVersion": "resource.k8s.io/v1",
            "kind": "DeviceClass",
            "metadata": {"name": "gpu", "uid": "30000000-0000-4000-8000-000000000002"},
            "spec": {}
        }
    ]);
    let f_grp = write_fixture(
        &root,
        "dra-group.json",
        &serde_json::to_vec(&dra_group).unwrap(),
    );
    assert_mandatory_dra_reject_all_modes(
        &root,
        "bundle-dra-group",
        &f_grp,
        &["--format", "bundle"],
        "DeviceClass",
    );

    let no_ver_dc = json!([
        &valid_cm,
        {"kind": "DeviceClass", "metadata": {"name": "gpu", "uid": "u"}}
    ]);
    let f_nover = write_fixture(
        &root,
        "nover-dc.json",
        &serde_json::to_vec(&no_ver_dc).unwrap(),
    );
    assert_mandatory_dra_reject_all_modes(
        &root,
        "bundle-nover-dc",
        &f_nover,
        &["--format", "bundle"],
        "DeviceClass",
    );

    // 2. Duplicate JSON keys (`"items":[clean_dc],"items":[valid_cm]` naming `items`).
    let clean_dc = r#"{"apiVersion":"resource.k8s.io/v1","kind":"DeviceClass","metadata":{"name":"gpu","uid":"u","resourceVersion":"11"},"spec":{}}"#;
    let cm_str = serde_json::to_string(&valid_cm).unwrap();
    let dup_list =
        format!(r#"{{"apiVersion":"v1","kind":"List","items":[{clean_dc}],"items":[{cm_str}]}}"#);
    let f_dup = write_fixture(&root, "dup-items.json", dup_list.as_bytes());
    for (mode, flags) in [
        ("precheck", &["--precheck"][..]),
        ("precheck-skip", &["--precheck", "--skip-rejects"][..]),
        ("import", &[][..]),
        ("import-skip", &["--skip-rejects"][..]),
    ] {
        let dd = root.join(format!("dd-dup-{mode}"));
        let mut args = vec![s(&f_dup), "--format", "bundle", "--data-dir", s(&dd)];
        args.extend_from_slice(flags);
        let (code, v, _) = import(&args);
        assert_eq!(code, 6, "dup-items/{mode}: {v}");
        assert_eq!(v["rejects"][0]["mandatory"], true, "dup-items/{mode}: {v}");
        assert!(
            v["rejects"][0]["reason"]
                .as_str()
                .unwrap_or("")
                .contains("duplicate JSON object key `items`"),
            "dup-items/{mode}: expected `items` in {v}"
        );
        assert!(!dd.exists());
    }
}

/// Foreign-group `inventory.example.com/v1` `DeviceClass` plus its CRD imports
/// cleanly (exit 0) and serves over authenticated HTTPS through shipped
/// `SingleNodeServer` with its UID preserved, alongside `/apis/resource.k8s.io/v1`
/// discovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn foreign_deviceclass_crd_bundle_survives_and_serves_with_dra_discovery() {
    let root = test_dir("import-foreign-deviceclass");
    let inv_crd: Value = serde_json::from_slice(&crd(
        "inventory.example.com",
        "deviceclasses",
        "DeviceClass",
        false,
        &[("v1", true)],
        "30000000-0000-4000-8000-000000000010",
    ))
    .unwrap();
    let inv_cr = json!({
        "apiVersion": "inventory.example.com/v1",
        "kind": "DeviceClass",
        "metadata": {"name": "gpu", "uid": "30000000-0000-4000-8000-000000000011"},
        "spec": {"color": "green"}
    });
    let inv_bundle = json!({"apiVersion": "v1", "kind": "List", "items": [inv_crd, inv_cr]});
    let f_inv = write_fixture(
        &root,
        "foreign-dc.json",
        &serde_json::to_vec(&inv_bundle).unwrap(),
    );
    let dd_inv = root.join("dd-foreign-dc");
    let (code, v, err) = import(&[s(&f_inv), "--format", "bundle", "--data-dir", s(&dd_inv)]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["custom_resources"], 1, "{v}");

    let (server, admin) = start_durable_server(&dd_inv).await;
    let disc = https_get_raw(&admin, "/apis/resource.k8s.io/v1").await;
    for res in [
        "deviceclasses",
        "devicetaintrules",
        "resourceclaims",
        "resourceclaimtemplates",
        "resourceslices",
    ] {
        assert!(disc.contains(res), "DRA discovery missing `{res}`: {disc}");
    }
    let got: Value = serde_json::from_str(
        &https_get_raw(&admin, "/apis/inventory.example.com/v1/deviceclasses/gpu").await,
    )
    .unwrap();
    assert_eq!(
        got["metadata"]["uid"],
        "30000000-0000-4000-8000-000000000011"
    );
    server.shutdown().await.unwrap();
}

/// Non-DRA base parity with `a0a78db3`:
/// * Two identical ConfigMaps in one bundle stream exit 0 with `--skip-rejects`
///   and retain one ConfigMap;
/// * JSON `autoscaling/v1` HPA fixture matches base `a0a78db3` (exit 6,
///   non-mandatory, rejected by base's v2 JSON path);
/// * Deep 130-level non-DRA `catalog.example.com/v1 Catalog` with `items:[{}]`
///   exits 3 (`Corrupt`) with no store;
/// * Invalid UTF-8 `0xFF` in a ConfigMap string exits 3 (`Corrupt`) with no store.
#[test]
fn non_dra_base_parity_duplicate_configmaps_hpa_v1_deep_catalog_and_utf8() {
    let root = test_dir("import-non-dra-base-parity");

    // 1. Two identical ConfigMap documents in one stream: overridable under `--skip-rejects`.
    let one_cm = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"namespace":"default","name":"dup","uid":"40000000-0000-4000-8000-000000000001"},"data":{"a":"1"}}"#;
    let dup_stream = format!("{one_cm}\n{one_cm}\n");
    let f_dup_cm = write_fixture(&root, "dup-cm.json", dup_stream.as_bytes());
    let dd_dup_cm = root.join("dd-dup-cm");
    let (code, v, err) = import(&[
        s(&f_dup_cm),
        "--format",
        "bundle",
        "--data-dir",
        s(&dd_dup_cm),
        "--skip-rejects",
    ]);
    assert_eq!(
        code, 0,
        "duplicate ConfigMaps must remain overridable: {v} {err}"
    );
    assert_eq!(v["builtin_objects"], 1, "{v}");
    assert_eq!(v["rejected"], 1, "{v}");
    assert_eq!(v["rejects"][0]["mandatory"], false, "{v}");

    // 2. JSON `autoscaling/v1` HPA matches base `a0a78db3` (rejected on v2 JSON path, non-mandatory).
    let hpa_v1 = serde_json::to_vec(&json!({
        "apiVersion": "autoscaling/v1",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {
            "name": "legacy-v1",
            "namespace": "demo",
            "uid": "40000000-0000-4000-8000-000000000002",
            "creationTimestamp": "2026-01-02T03:04:05Z"
        },
        "spec": {
            "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
            "maxReplicas": 5
        }
    }))
    .unwrap();
    let f_hpa = write_fixture(
        &root,
        "hpa-v1.db",
        &etcd_snapshot(&[put(
            5,
            "/registry/horizontalpodautoscalers/demo/legacy-v1",
            hpa_v1,
        )]),
    );
    let dd_hpa = root.join("dd-hpa");
    let (code, v, _) = import(&[s(&f_hpa), "--data-dir", s(&dd_hpa)]);
    assert_eq!(code, 6, "base v2 HPA path rejects explicit v1 JSON: {v}");
    assert_eq!(v["rejects"][0]["mandatory"], false, "{v}");

    // 3. Deep 130-level non-DRA Catalog with `items:[{}]` -> exit 3 (`Corrupt`), no store.
    let deep130 = deep_nested_json(130);
    let catalog = format!(
        r#"{{"apiVersion":"catalog.example.com/v1","kind":"Catalog","metadata":{{"name":"c","uid":"u"}},"items":[{{}}],"spec":{{"payload":{deep130}}}}}"#
    );
    let f_cat = write_fixture(&root, "deep-catalog.json", catalog.as_bytes());
    let dd_cat = root.join("dd-cat");
    let (code, v, _) = import(&[s(&f_cat), "--format", "bundle", "--data-dir", s(&dd_cat)]);
    assert_eq!(code, 3, "deep non-DRA Catalog must exit 3 (Corrupt): {v}");
    assert!(!dd_cat.exists());

    // 4. Invalid UTF-8 byte 0xFF in a ConfigMap string -> exit 3 (`Corrupt`), no store.
    let mut bad_utf8 = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"namespace":"default","name":"c","uid":"40000000-0000-4000-8000-000000000009"},"data":{"x":""#.to_vec();
    bad_utf8.push(0xff);
    bad_utf8.extend_from_slice(br#""}}"#);
    let f_utf8 = write_fixture(&root, "bad-utf8.json", &bad_utf8);
    let dd_utf8 = root.join("dd-utf8");
    let (code, v, _) = import(&[s(&f_utf8), "--format", "bundle", "--data-dir", s(&dd_utf8)]);
    assert_eq!(code, 3, "invalid UTF-8 must exit 3 (Corrupt): {v}");
    assert!(!dd_utf8.exists());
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
            put(
                7,
                "/registry/devicetaintrules/drain-b2",
                DRA_GOLDEN_DEVICETAINTRULE_V1BETA2.to_vec(),
            ),
            put(8, "/registry/resource.k8s.io/widgets/w", b"{}".to_vec()),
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
        "REJECTED [mandatory] /registry/resource.k8s.io/widgets/w:",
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
