//! `rustkube migrate import-snapshot` against fully synthetic sources built here:
//! an etcd v3 bbolt snapshot (branch + leaf pages, inline `meta` bucket, tombstones,
//! leases, SHA-256 trailer), a kine SQLite `state.db` (interior + leaf b-tree pages,
//! overflow chains) plus a `-wal` holding committed and uncommitted frames, and a
//! JSON bundle. The imported data dir is opened exactly like the server opens it.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use rk_apiserver::ApiKind;
use rk_apiserver::kind::types::{
    ConfigMap, DeviceClass, DeviceTaintRule, ResourceClaim, ResourceClaimTemplate, ResourceSlice,
    Service,
};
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

fn dra_v1_fixtures(uids: [&str; 5]) -> [Value; 5] {
    [
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "DeviceTaintRule",
            "metadata": {
                "name": "drain-gpu",
                "uid": uids[0],
                "creationTimestamp": "2026-01-02T03:04:05Z"
            },
            "spec": {
                "deviceSelector": {"driver": "gpu.example.com", "pool": "node-a", "device": "gpu-0"},
                "taint": {
                    "key": "example.com/unhealthy",
                    "value": "true",
                    "effect": "NoExecute",
                    "timeAdded": "2026-01-02T03:04:05Z"
                }
            }
        }),
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "DeviceClass",
            "metadata": {"name": "gpu.example.com", "uid": uids[1]},
            "spec": {}
        }),
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "ResourceClaim",
            "metadata": {"name": "claim-a", "namespace": "demo", "uid": uids[2]},
            "spec": {}
        }),
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "ResourceClaimTemplate",
            "metadata": {"name": "tmpl-a", "namespace": "demo", "uid": uids[3]},
            "spec": {"spec": {}}
        }),
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "ResourceSlice",
            "metadata": {"name": "node-a-gpu", "uid": uids[4]},
            "spec": {
                "driver": "gpu.example.com",
                "pool": {"name": "node-a", "generation": 1, "resourceSliceCount": 1}
            }
        }),
    ]
}

#[test]
fn etcd_snapshot_imports_devicetaintrule_and_all_dra_kinds() {
    const UIDS: [&str; 5] = [
        "d0000000-0000-4000-8000-000000000001",
        "d0000000-0000-4000-8000-000000000002",
        "d0000000-0000-4000-8000-000000000003",
        "d0000000-0000-4000-8000-000000000004",
        "d0000000-0000-4000-8000-000000000005",
    ];
    let fixtures = dra_v1_fixtures(UIDS);
    let keys = [
        "/registry/devicetaintrules/drain-gpu",
        "/registry/deviceclasses/gpu.example.com",
        "/registry/resourceclaims/demo/claim-a",
        "/registry/resourceclaimtemplates/demo/tmpl-a",
        "/registry/resourceslices/node-a-gpu",
    ];
    let h: Vec<Ev> = keys
        .iter()
        .zip(&fixtures)
        .enumerate()
        .map(|(i, (k, v))| put(5 + i as u64, k, serde_json::to_vec(v).unwrap()))
        .collect();

    let root = test_dir("import-dra");
    let snap = write_fixture(&root, "etcd-dra.db", &etcd_snapshot(&h));
    let dd = root.join("data");
    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["rejected"], 0, "{v}");
    assert_eq!(v["skipped_keys"].as_array().unwrap().len(), 0, "{v}");
    assert_eq!(v["builtin_objects"], 5, "{v}");

    let store = open_imported(&dd);
    let (_, m) = entries(&store);
    let opts = rk_wire::DecodeOptions::default();

    let rule = <DeviceTaintRule as ApiKind>::decode_from_storage(&m[keys[0]].value, &opts).unwrap();
    assert_eq!(
        (rule.metadata.name.as_str(), rule.metadata.uid.as_str()),
        ("drain-gpu", UIDS[0])
    );
    assert_eq!(
        (
            rule.spec.taint.effect.as_str(),
            rule.spec.taint.key.as_str(),
            rule.spec.taint.value.as_str(),
        ),
        ("NoExecute", "example.com/unhealthy", "true")
    );
    let sel = rule.spec.device_selector.as_deref().unwrap();
    assert_eq!(
        (
            sel.driver.as_deref(),
            sel.pool.as_deref(),
            sel.device.as_deref(),
        ),
        (Some("gpu.example.com"), Some("node-a"), Some("gpu-0"))
    );
    assert_eq!(
        <DeviceClass as ApiKind>::decode_from_storage(&m[keys[1]].value, &opts)
            .unwrap()
            .metadata
            .uid,
        UIDS[1]
    );
    assert_eq!(
        <ResourceClaim as ApiKind>::decode_from_storage(&m[keys[2]].value, &opts)
            .unwrap()
            .metadata
            .uid,
        UIDS[2]
    );
    assert_eq!(
        <ResourceClaimTemplate as ApiKind>::decode_from_storage(&m[keys[3]].value, &opts)
            .unwrap()
            .metadata
            .uid,
        UIDS[3]
    );
    assert_eq!(
        <ResourceSlice as ApiKind>::decode_from_storage(&m[keys[4]].value, &opts)
            .unwrap()
            .metadata
            .uid,
        UIDS[4]
    );
    store.shutdown();

    let bundle = json!({"apiVersion": "v1", "kind": "List", "items": fixtures});
    let src =
        rustkube::migrate::bundle::read_bundle(&serde_json::to_vec(&bundle).unwrap()).unwrap();
    assert!(src.rejects.is_empty(), "{:?}", src.rejects);
    let p = plan::plan(&src);
    assert!(p.report.rejects.is_empty(), "{:?}", p.report.rejects);
    assert!(p.report.skipped.is_empty(), "{:?}", p.report.skipped);
    assert_eq!(p.report.builtin_objects, 5);
}

#[test]
fn etcd_snapshot_imports_v1_hpa_alongside_v2_storage_version() {
    use rk_apiserver::kind::types::HorizontalPodAutoscaler as HpaV1;
    use rk_apiserver::kind::types::HorizontalPodAutoscalerV2 as HpaV2;

    const V1_HPA_UID: &str = "d0000000-0000-4000-8000-0000000000b1";
    let v1_json = serde_json::to_vec(&json!({
        "apiVersion": "autoscaling/v1",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {
            "name": "legacy-v1",
            "namespace": "demo",
            "uid": V1_HPA_UID,
            "creationTimestamp": "2026-01-02T03:04:05Z"
        },
        "spec": {
            "scaleTargetRef": {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "name": "web"
            },
            "minReplicas": 2,
            "maxReplicas": 8,
            "targetCPUUtilizationPercentage": 75
        }
    }))
    .unwrap();

    let h = vec![put(
        5,
        "/registry/horizontalpodautoscalers/demo/legacy-v1",
        v1_json,
    )];
    let root = test_dir("import-hpa-v1");
    let snap = write_fixture(&root, "etcd-hpa-v1.db", &etcd_snapshot(&h));
    let dd = root.join("data");
    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["rejected"], 0, "{v}");
    assert_eq!(v["builtin_objects"], 1, "{v}");

    let store = open_imported(&dd);
    let (_, m) = entries(&store);
    let raw = &m
        .get("/registry/horizontalpodautoscalers/demo/legacy-v1")
        .expect("v1 HPA must be restored in checkpoint")
        .value;
    let v1 =
        <HpaV1 as ApiKind>::decode_from_storage(raw, &rk_wire::DecodeOptions::default()).unwrap();
    assert_eq!(v1.metadata.uid, V1_HPA_UID);
    assert_eq!(v1.spec.scale_target_ref.name, "web");
    assert_eq!(v1.spec.min_replicas, Some(2));
    assert_eq!(v1.spec.max_replicas, 8);
    assert_eq!(v1.spec.target_cpu_utilization_percentage, Some(75));
    let v2 =
        <HpaV2 as ApiKind>::decode_from_storage(raw, &rk_wire::DecodeOptions::default()).unwrap();
    assert_eq!(v2.metadata.uid, V1_HPA_UID);
    assert_eq!(v2.spec.max_replicas, 8);
    store.shutdown();
}

/// Every built-in resource served by the shipped server
/// (`registry::served(true, true, true)`) must either be importable through
/// `plan::plan` (and `bundle::read_bundle`) or explicitly listed here as
/// intentionally skipped. Adding a new served built-in kind without wiring it
/// into snapshot import fails here.
fn assert_bundle_behavior_for_served_def(def: &rk_apiserver::registry::ResourceDef, body: &[u8]) {
    let item: Value = serde_json::from_slice(body).unwrap();
    let bundle = json!({"apiVersion": "v1", "kind": "List", "items": [item]});
    let src =
        rustkube::migrate::bundle::read_bundle(&serde_json::to_vec(&bundle).unwrap()).unwrap();
    if def.group == "resource.k8s.io" {
        assert_eq!(src.rejects.len(), 1, "{:?}", src.rejects);
        assert!(src.rejects[0].mandatory);
        assert!(
            src.rejects[0]
                .reason
                .contains(rustkube::migrate::bundle::DRA_BUNDLE_REJECT),
            "{:?}",
            src.rejects
        );
    } else {
        assert!(
            src.rejects.is_empty(),
            "bundle rejected {} {}: {:?}",
            def.api_version(),
            def.resource,
            src.rejects
        );
    }
}

#[test]
fn every_served_builtin_prefix_is_importable_or_explicitly_skipped() {
    use rk_apiserver::registry::{self, ResourceId};

    const INTENTIONALLY_SKIPPED_PREFIXES: &[&str] = &[
        // Events are TTL-bound and not migrated (`static_skip`).
        "/registry/events/",
    ];

    let mut seen_prefixes = std::collections::BTreeSet::new();
    for def in registry::served(true, true, true) {
        seen_prefixes.insert(def.prefix);
        let (ns, name) = if def.id == ResourceId::CustomResourceDefinitions {
            ("", "samples.example.com")
        } else if def.namespaced {
            ("demo", "sample")
        } else {
            ("", "sample")
        };
        let key = def.key(ns, name);
        let uid = "f0000000-0000-4000-8000-000000000001";
        let body = if def.id == ResourceId::CustomResourceDefinitions {
            crd(
                "example.com",
                "samples",
                "Sample",
                true,
                &[("v1", true)],
                uid,
            )
        } else {
            let mut meta = json!({"name": name, "uid": uid});
            if def.namespaced {
                meta["namespace"] = json!(ns);
            }
            serde_json::to_vec(&json!({
                "apiVersion": def.api_version(),
                "kind": def.kind,
                "metadata": meta,
            }))
            .unwrap()
        };

        let p = plan::plan(&source(vec![skv(key.as_bytes(), 1, body.clone())]));
        if INTENTIONALLY_SKIPPED_PREFIXES.contains(&def.prefix) {
            assert!(
                p.report.rejects.is_empty(),
                "{} {} should be skipped, not rejected: {:?}",
                def.api_version(),
                def.resource,
                p.report.rejects
            );
            assert_eq!(
                p.report.skipped.len(),
                1,
                "{} {} must be skipped: {:?}",
                def.api_version(),
                def.resource,
                p.report.skipped
            );
            assert_eq!(p.report.builtin_objects, 0);
        } else {
            assert!(
                p.report.rejects.is_empty(),
                "{} {} rejected: {:?}",
                def.api_version(),
                def.resource,
                p.report.rejects
            );
            assert!(
                p.report.skipped.is_empty(),
                "{} {} unexpectedly skipped: {:?}",
                def.api_version(),
                def.resource,
                p.report.skipped
            );
            assert_eq!(
                p.report.builtin_objects,
                1,
                "{} {} not imported",
                def.api_version(),
                def.resource
            );
            assert!(
                plan_value(&p, key.as_bytes()).is_some(),
                "{} {} missing from planned entries",
                def.api_version(),
                def.resource
            );

            // JSON bundle import accepts every non-DRA served kind and rejects
            // DRA kinds as mandatory rejects (DRA requires an etcd snapshot).
            assert_bundle_behavior_for_served_def(def, &body);
        }
    }
    for prefix in INTENTIONALLY_SKIPPED_PREFIXES {
        assert!(
            seen_prefixes.contains(prefix),
            "stale INTENTIONALLY_SKIPPED_PREFIXES entry: {prefix}"
        );
    }
}

/// Upstream `k8s.io/api@v0.37.3` protobuf (`k8s\0` + `runtime.Unknown`) golden
/// fixtures generated by `crates/rustkube/tests/fixtures/dra_golden/gen.go`
/// using Go's `k8s.io/apimachinery/pkg/runtime/serializer/protobuf`.
const DRA_GOLDEN_DEVICECLASS_V1: &[u8] = include_bytes!("../fixtures/dra_golden/deviceclass_v1.pb");
const DRA_GOLDEN_RESOURCECLAIM_V1: &[u8] =
    include_bytes!("../fixtures/dra_golden/resourceclaim_v1.pb");
const DRA_GOLDEN_RESOURCECLAIMTEMPLATE_V1: &[u8] =
    include_bytes!("../fixtures/dra_golden/resourceclaimtemplate_v1.pb");
const DRA_GOLDEN_RESOURCESLICE_V1: &[u8] =
    include_bytes!("../fixtures/dra_golden/resourceslice_v1.pb");
const DRA_GOLDEN_DEVICETAINTRULE_V1: &[u8] =
    include_bytes!("../fixtures/dra_golden/devicetaintrule_v1.pb");
const DRA_GOLDEN_RESOURCESLICE_TAG13: &[u8] =
    include_bytes!("../fixtures/dra_golden/resourceslice_v1_unknown_tag13.pb");
const DRA_GOLDEN_DEVICECLASS_RAWEXT_TAG7: &[u8] =
    include_bytes!("../fixtures/dra_golden/deviceclass_v1_rawext_wrapper_tag7.pb");
const DRA_GOLDEN_DEVICECLASS_EMPTY_VERSION: &[u8] =
    include_bytes!("../fixtures/dra_golden/deviceclass_v1_empty_version.pb");
const DRA_GOLDEN_DEVICECLASS_CREATION_TS_TAG7: &[u8] =
    include_bytes!("../fixtures/dra_golden/deviceclass_v1_creation_ts_tag7.pb");
const DRA_GOLDEN_RESOURCECLAIM_V1BETA1: &[u8] =
    include_bytes!("../fixtures/dra_golden/resourceclaim_v1beta1.pb");
const DRA_GOLDEN_DEVICETAINTRULE_V1BETA2: &[u8] =
    include_bytes!("../fixtures/dra_golden/devicetaintrule_v1beta2.pb");
const DRA_GOLDEN_DEVICETAINTRULE_V1ALPHA3: &[u8] =
    include_bytes!("../fixtures/dra_golden/devicetaintrule_v1alpha3.pb");

const BIG_INT_LITERAL: &str = "18446744073709551617";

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

fn assert_import_rejected_no_store(root: &Path, label: &str, h: &[Ev], want_substrings: &[&str]) {
    let snap = write_fixture(root, &format!("{label}.db"), &etcd_snapshot(h));
    let dd = root.join(format!("data-{label}"));
    let (code, v, _) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 6, "{label}: must fail closed (exit 6): {v}");
    assert_eq!(v["rejected"], 1, "{label}: {v}");
    assert!(
        !dd.join("store").exists(),
        "{label}: rejected import must not install a store"
    );
    let reason = v["rejects"][0]["reason"].as_str().unwrap_or("");
    for sub in want_substrings {
        assert!(
            reason.contains(sub),
            "{label}: expected `{sub}` in reject reason, got: {reason}"
        );
    }
}

async fn assert_golden_dra_served(admin: &rk_client_remote::RemoteClient, deep130: &str) {
    let disc = https_get_raw(admin, "/apis/resource.k8s.io/v1").await;
    for res in [
        "deviceclasses",
        "resourceclaims",
        "resourceclaimtemplates",
        "resourceslices",
        "devicetaintrules",
    ] {
        assert!(disc.contains(res), "discovery missing `{res}`: {disc}");
    }

    for (name, rev) in [("gpu.example.com", 5u64), ("gpu-json.example.com", 10u64)] {
        let raw = https_get_raw(
            admin,
            &format!("/apis/resource.k8s.io/v1/deviceclasses/{name}"),
        )
        .await;
        assert!(
            raw.contains(&format!(r#""serial":{BIG_INT_LITERAL}"#)),
            "{name}: big integer precision lost: {raw}"
        );
        assert!(
            raw.contains(deep130),
            "{name}: 130-deep opaque parameters corrupted: {raw}"
        );
        assert!(
            raw.contains(&format!(
                r#""resourceVersion":"{}""#,
                INITIAL_REVISION + rev
            )),
            "{name}: RV mismatch: {raw}"
        );
    }

    let claim_raw = https_get_raw(
        admin,
        "/apis/resource.k8s.io/v1/namespaces/demo/resourceclaims/claim-v1",
    )
    .await;
    assert!(
        claim_raw.contains(&format!(r#""serial":{BIG_INT_LITERAL}"#)),
        "claim status.devices[].data precision lost: {claim_raw}"
    );
    let claim: Value = serde_json::from_str(&claim_raw).unwrap();
    assert_eq!(
        claim["metadata"]["uid"],
        "10000000-0000-4000-8000-000000000002"
    );
    assert_eq!(
        claim["metadata"]["resourceVersion"],
        (INITIAL_REVISION + 6).to_string()
    );
    let res0 = &claim["status"]["allocation"]["devices"]["results"][0];
    assert_eq!(res0["consumedCapacity"]["memory"], "8Gi");
    assert_eq!(res0["bindingConditions"][0], "Ready");
    assert_eq!(res0["bindingFailureConditions"][0], "Failed");
    assert_eq!(
        claim["status"]["devices"][0]["networkData"]["interfaceName"],
        "net0"
    );

    let tmpl: Value = serde_json::from_str(
        &https_get_raw(
            admin,
            "/apis/resource.k8s.io/v1/namespaces/demo/resourceclaimtemplates/tmpl-v1",
        )
        .await,
    )
    .unwrap();
    assert_eq!(
        tmpl["spec"]["spec"]["devices"]["requests"][0]["exactly"]["count"],
        2
    );

    let slice: Value = serde_json::from_str(
        &https_get_raw(
            admin,
            "/apis/resource.k8s.io/v1/resourceslices/node-a-gpu-v1",
        )
        .await,
    )
    .unwrap();
    let dev = &slice["spec"]["devices"][0];
    assert_eq!(dev["capacity"]["memory"]["value"], "16Gi");
    assert_eq!(dev["taints"][0]["effect"], "NoExecute");
    assert_eq!(
        dev["nodeAllocatableResources"]["cpu"]["mapping"]["capacityKey"],
        "cores"
    );
    assert_eq!(
        dev["nodeAllocatableResources"]["cpu"]["overhead"]["perPod"],
        "100m"
    );

    let rule: Value = serde_json::from_str(
        &https_get_raw(admin, "/apis/resource.k8s.io/v1/devicetaintrules/drain-v1").await,
    )
    .unwrap();
    assert_eq!(
        rule["metadata"]["uid"],
        "10000000-0000-4000-8000-000000000005"
    );
    assert_eq!(rule["spec"]["taint"]["effect"], "NoExecute");
    assert_eq!(rule["spec"]["deviceSelector"]["driver"], "gpu.example.com");
}

/// Imports all five upstream Go-serialized (`k8s.io/api@v0.37.3`, generated by
/// `tests/fixtures/dra_golden/gen.go`) `resource.k8s.io/v1` protobuf envelopes
/// plus a JSON-stored `DeviceClass`, boots the shipped `SingleNodeServer` on
/// the imported data dir, and verifies discovery plus real authenticated HTTPS
/// `GET` responses — including byte-exact preservation of the 65-bit integer
/// `18446744073709551617` and a 130-deep opaque `parameters` object.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dra_v1_go_golden_envelopes_import_and_serve_through_single_node_server() {
    let deep130 = deep_nested_json(130);
    let dc_json = format!(
        r#"{{"apiVersion":"resource.k8s.io/v1","kind":"DeviceClass","metadata":{{"name":"gpu-json.example.com","uid":"10000000-0000-4000-8000-000000000006","creationTimestamp":"2026-01-02T03:04:05Z"}},"spec":{{"config":[{{"opaque":{{"driver":"gpu.example.com","parameters":{{"serial":{BIG_INT_LITERAL}}}}}}},{{"opaque":{{"driver":"gpu.example.com","parameters":{deep130}}}}}]}}}}"#
    );
    let h = vec![
        put(
            5,
            "/registry/deviceclasses/gpu.example.com",
            DRA_GOLDEN_DEVICECLASS_V1.to_vec(),
        ),
        put(
            6,
            "/registry/resourceclaims/demo/claim-v1",
            DRA_GOLDEN_RESOURCECLAIM_V1.to_vec(),
        ),
        put(
            7,
            "/registry/resourceclaimtemplates/demo/tmpl-v1",
            DRA_GOLDEN_RESOURCECLAIMTEMPLATE_V1.to_vec(),
        ),
        put(
            8,
            "/registry/resourceslices/node-a-gpu-v1",
            DRA_GOLDEN_RESOURCESLICE_V1.to_vec(),
        ),
        put(
            9,
            "/registry/devicetaintrules/drain-v1",
            DRA_GOLDEN_DEVICETAINTRULE_V1.to_vec(),
        ),
        put(
            10,
            "/registry/deviceclasses/gpu-json.example.com",
            dc_json.into_bytes(),
        ),
    ];

    let root = test_dir("import-dra-v1-golden");
    let snap = write_fixture(&root, "etcd-dra-v1.db", &etcd_snapshot(&h));
    let dd = root.join("data");
    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["rejected"], 0, "{v}");
    assert_eq!(v["skipped"], 0, "{v}");
    assert_eq!(v["builtin_objects"], 6, "{v}");

    let (server, admin) = start_durable_server(&dd).await;
    assert_golden_dra_served(&admin, &deep130).await;
    server.shutdown().await.unwrap();
}

/// Non-v1 DRA envelopes (`v1beta1`, `v1beta2`, `v1alpha3`, protobuf or JSON)
/// must fail closed (exit 6, no store written) with an actionable rewrite
/// message naming the key and its `apiVersion`.
#[test]
fn dra_beta_and_alpha_envelopes_fail_closed_with_actionable_error() {
    let root = test_dir("import-dra-beta-reject");
    let beta_json = serde_json::to_vec(&json!({
        "apiVersion": "resource.k8s.io/v1beta2",
        "kind": "DeviceClass",
        "metadata": {"name": "gpu-b2", "uid": "10000000-0000-4000-8000-000000000014"},
        "spec": {}
    }))
    .unwrap();
    let cases = [
        (
            "pb-v1beta1",
            "/registry/resourceclaims/demo/claim-b1",
            "resource.k8s.io/v1beta1",
            DRA_GOLDEN_RESOURCECLAIM_V1BETA1,
            "rewrite DRA objects to storage version v1",
        ),
        (
            "pb-v1beta2",
            "/registry/devicetaintrules/drain-b2",
            "resource.k8s.io/v1beta2",
            DRA_GOLDEN_DEVICETAINTRULE_V1BETA2,
            "pins DeviceTaintRule storage to v1beta2",
        ),
        (
            "pb-v1alpha3",
            "/registry/devicetaintrules/drain-a3",
            "resource.k8s.io/v1alpha3",
            DRA_GOLDEN_DEVICETAINTRULE_V1ALPHA3,
            "pins DeviceTaintRule storage to v1beta2",
        ),
        (
            "json-v1beta2",
            "/registry/deviceclasses/gpu-b2",
            "resource.k8s.io/v1beta2",
            beta_json.as_slice(),
            "rewrite DRA objects to storage version v1",
        ),
    ];
    for (label, key, version, payload, hint) in cases {
        let h = vec![
            put(
                5,
                "/registry/resourceclaims/demo/claim-v1",
                DRA_GOLDEN_RESOURCECLAIM_V1.to_vec(),
            ),
            put(6, key, payload.to_vec()),
        ];
        assert_import_rejected_no_store(&root, label, &h, &[key, version, hint]);
    }

    let (code, v, _) = import(&[s(&root.join("pb-v1beta2.db")), "--precheck"]);
    assert_eq!(code, 6, "{v}");
    let dtr_reason = v["rejects"][0]["reason"].as_str().unwrap_or("");
    assert!(
        dtr_reason.contains("delete and recreate DeviceTaintRules after cutover")
            && dtr_reason.contains("migrate them on a source that stores v1"),
        "expected updated DeviceTaintRule cutover route, got: {dtr_reason}"
    );
    assert!(
        !dtr_reason.contains("export via") && !dtr_reason.contains("import offline"),
        "DeviceTaintRule hint must not suggest JSON export or offline bundle import: {dtr_reason}"
    );

    // JSON bundle carrying any DRA object fails closed as a mandatory reject
    // directing operators to import DRA objects from an etcd snapshot.
    let bundle = json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": [{
            "apiVersion": "resource.k8s.io/v1beta2",
            "kind": "DeviceTaintRule",
            "metadata": {"name": "drain-b2", "uid": "10000000-0000-4000-8000-000000000015"},
            "spec": {"taint": {"key": "example.com/unhealthy", "effect": "NoExecute"}}
        }]
    });
    let src =
        rustkube::migrate::bundle::read_bundle(&serde_json::to_vec(&bundle).unwrap()).unwrap();
    let p = plan::plan(&src);
    assert_eq!(p.report.rejects.len(), 1, "{:?}", p.report.rejects);
    assert!(p.report.rejects[0].mandatory);
    assert!(
        p.report.rejects[0]
            .reason
            .contains(rustkube::migrate::bundle::DRA_BUNDLE_REJECT),
        "{:?}",
        p.report.rejects
    );
}

/// Unknown protobuf tags (such as historical k8s v1.36 `Device` tag 13
/// `nodeAllocatableResourceMappings`) and unknown JSON fields on v1 DRA
/// objects must fail closed (exit 6, no store written).
#[test]
fn dra_v1_rejects_unknown_protobuf_tag_and_unknown_json_fields() {
    let root = test_dir("import-dra-strict-unknown");
    let valid_claim = put(
        5,
        "/registry/resourceclaims/demo/claim-v1",
        DRA_GOLDEN_RESOURCECLAIM_V1.to_vec(),
    );

    // 1. Go-serialized v1 ResourceSlice carrying historical protobuf tag 13.
    let h_tag13 = vec![
        valid_claim,
        put(
            6,
            "/registry/resourceslices/node-a-gpu-v1",
            DRA_GOLDEN_RESOURCESLICE_TAG13.to_vec(),
        ),
    ];
    assert_import_rejected_no_store(
        &root,
        "pb-tag13",
        &h_tag13,
        &["unknown field tag 13", "Device"],
    );

    // 2. v1 JSON ResourceSlice with tombstoned `nodeAllocatableResourceMappings`
    //    and with an injected unknown field.
    for (label, field, extra) in [
        (
            "json-tombstone",
            "nodeAllocatableResourceMappings",
            json!({"cpu": {"capacityKey": "cores"}}),
        ),
        ("json-unknown", "unknownFutureField", json!("must-fail")),
    ] {
        let mut dev = json!({"name": "gpu-0"});
        dev[field] = extra;
        let body = json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "ResourceSlice",
            "metadata": {"name": "node-a-bad", "uid": "10000000-0000-4000-8000-000000000020"},
            "spec": {
                "driver": "gpu.example.com",
                "pool": {"name": "node-a", "generation": 1, "resourceSliceCount": 1},
                "devices": [dev]
            }
        });
        let h = vec![put(
            5,
            "/registry/resourceslices/node-a-bad",
            serde_json::to_vec(&body).unwrap(),
        )];
        assert_import_rejected_no_store(&root, label, &h, &[field, "strict decoding error"]);
    }
}

fn crd_and_dra_fixture_events() -> Vec<Ev> {
    vec![
        put(
            5,
            "/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.stable.example.com",
            crd(
                "stable.example.com",
                "widgets",
                "Widget",
                true,
                &[("v1", true)],
                "20000000-0000-4000-8000-000000000010",
            ),
        ),
        put(
            6,
            "/registry/apiextensions.k8s.io/customresourcedefinitions/gadgets.resource.k8s.io.example.com",
            crd(
                "resource.k8s.io.example.com",
                "gadgets",
                "Gadget",
                false,
                &[("v1", true)],
                "20000000-0000-4000-8000-000000000011",
            ),
        ),
        put(
            7,
            "/registry/stable.example.com/widgets/demo/w1",
            cr(
                "stable.example.com/v1",
                "Widget",
                Some("demo"),
                "w1",
                "20000000-0000-4000-8000-000000000012",
                json!({"size": 1}),
                None,
            ),
        ),
        put(
            8,
            "/registry/stable.example.com/widgets/demo/w2",
            cr(
                "stable.example.com/v1",
                "Widget",
                Some("demo"),
                "w2",
                "20000000-0000-4000-8000-000000000013",
                json!({"size": 2}),
                None,
            ),
        ),
        put(
            9,
            "/registry/resource.k8s.io.example.com/gadgets/g1",
            cr(
                "resource.k8s.io.example.com/v1",
                "Gadget",
                None,
                "g1",
                "20000000-0000-4000-8000-000000000014",
                json!({"color": "blue"}),
                None,
            ),
        ),
        put(
            10,
            "/registry/resourceclaims/demo/claim-v1",
            DRA_GOLDEN_RESOURCECLAIM_V1.to_vec(),
        ),
    ]
}

/// Any unrecognized or unserved key (including unknown kinds under a recognized
/// built-in group such as `/registry/resource.k8s.io/widgets/w`, known-but-unserved
/// upstream kinds such as `ResourcePoolStatusRequest`, and orphan CRs without a
/// CRD) must fail closed (exit 6, no store). Custom resources owned by a CRD in
/// the snapshot — including a group sharing a prefix with a built-in group —
/// must import cleanly and be served via HTTPS `GET`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unrecognized_and_unserved_keys_fail_closed_while_crds_import_and_serve_get() {
    let root = test_dir("import-unknown-and-crds");
    const NO_OWNER: &str = "no served resource or imported CustomResourceDefinition owns this key";

    let widget_bad = cr(
        "resource.k8s.io/v1",
        "Widget",
        None,
        "w",
        "20000000-0000-4000-8000-000000000001",
        json!({}),
        None,
    );
    let orphan_cr = cr(
        "stable.example.com/v1",
        "Widget",
        Some("demo"),
        "orphan",
        "20000000-0000-4000-8000-000000000002",
        json!({"size": 1}),
        None,
    );
    for (label, key, payload) in [
        (
            "unknown-in-dra-group",
            "/registry/resource.k8s.io/widgets/w",
            widget_bad,
        ),
        (
            "unserved-upstream-kind",
            "/registry/resource.k8s.io/resourcepoolstatusrequests/r1",
            b"{}".to_vec(),
        ),
        (
            "orphan-cr",
            "/registry/stable.example.com/widgets/demo/orphan",
            orphan_cr,
        ),
    ] {
        assert_import_rejected_no_store(
            &root,
            label,
            &[
                put(
                    5,
                    "/registry/resourceclaims/demo/claim-v1",
                    DRA_GOLDEN_RESOURCECLAIM_V1.to_vec(),
                ),
                put(6, key, payload),
            ],
            &[NO_OWNER],
        );
    }

    let snap_ok = write_fixture(
        &root,
        "crd-and-dra.db",
        &etcd_snapshot(&crd_and_dra_fixture_events()),
    );
    let dd_ok = root.join("data-crd-ok");
    let (code, v, err) = import(&[s(&snap_ok), "--data-dir", s(&dd_ok)]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["rejected"], 0, "{v}");
    assert_eq!(v["custom_resources"], 3, "{v}");

    let (server, admin) = start_durable_server(&dd_ok).await;
    for (path, want_uid) in [
        (
            "/apis/stable.example.com/v1/namespaces/demo/widgets/w1",
            "20000000-0000-4000-8000-000000000012",
        ),
        (
            "/apis/stable.example.com/v1/namespaces/demo/widgets/w2",
            "20000000-0000-4000-8000-000000000013",
        ),
        (
            "/apis/resource.k8s.io.example.com/v1/gadgets/g1",
            "20000000-0000-4000-8000-000000000014",
        ),
        (
            "/apis/resource.k8s.io/v1/namespaces/demo/resourceclaims/claim-v1",
            "10000000-0000-4000-8000-000000000002",
        ),
    ] {
        let got: Value = serde_json::from_str(&https_get_raw(&admin, path).await).unwrap();
        assert_eq!(got["metadata"]["uid"], want_uid, "GET {path}: {got}");
    }
    server.shutdown().await.unwrap();
}

/// `--precheck` reads and validates a snapshot, lists per-kind counts plus
/// every skipped/rejected key with its reason, exits 0 (clean) or 6 (rejects),
/// and writes nothing (target dir untouched; `--data-dir` optional).
#[test]
fn migrate_precheck_reports_rejects_skips_and_counts_without_writing() {
    let root = test_dir("import-precheck");

    // 1. Dirty snapshot: valid v1 claim + skipped event + beta DRA + unknown kind.
    let dirty_snap = write_fixture(
        &root,
        "dirty.db",
        &etcd_snapshot(&[
            put(
                5,
                "/registry/resourceclaims/demo/claim-v1",
                DRA_GOLDEN_RESOURCECLAIM_V1.to_vec(),
            ),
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
        "resourceclaims.resource.k8s.io: 1",
        "skipped /registry/events/demo/ev1:",
        "REJECTED /registry/devicetaintrules/drain-b2:",
        "resource.k8s.io/v1beta2",
        "REJECTED /registry/resource.k8s.io/widgets/w:",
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

    // 2. Clean snapshot exits 0 and leaves target dir untouched.
    let clean_snap = write_fixture(
        &root,
        "clean.db",
        &etcd_snapshot(&[
            put(
                5,
                "/registry/resourceclaims/demo/claim-v1",
                DRA_GOLDEN_RESOURCECLAIM_V1.to_vec(),
            ),
            put(
                6,
                "/registry/deviceclasses/gpu.example.com",
                DRA_GOLDEN_DEVICECLASS_V1.to_vec(),
            ),
        ]),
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
    assert!(
        o_ok.stdout.contains("deviceclasses.resource.k8s.io: 1"),
        "{}",
        o_ok.stdout
    );
    assert!(
        o_ok.stdout.contains("resourceclaims.resource.k8s.io: 1"),
        "{}",
        o_ok.stdout
    );
}

fn assert_bundle_mandatory_reject(root: &Path, label: &str, body: &[u8], expected_reason: &str) {
    let f = write_fixture(root, &format!("{label}.json"), body);
    let dd = root.join(format!("data-{label}"));
    let (code, v, _) = import(&[s(&f), "--format", "bundle", "--data-dir", s(&dd)]);
    assert_eq!(code, 6, "{label}: expected exit 6, got {v}");
    assert_eq!(v["rejects"][0]["mandatory"], true, "{label}: {v}");
    assert!(
        v["rejects"][0]["reason"]
            .as_str()
            .unwrap_or("")
            .contains(expected_reason),
        "{label}: expected `{expected_reason}` in {v}"
    );
    assert!(!dd.join("store").exists(), "{label}: no store may exist");
}

/// R5 item 1 + R6 item 1 (R4-1, R4-2, R4-3): DRA items (big-int, 130-deep v1,
/// 130-deep v1beta2) and duplicate JSON object keys at any nesting level
/// (including `"items":[D],"items":[C]`) in JSON bundles are mandatory rejects
/// (exit 6, no checkpoint, even with `--skip-rejects` and `--precheck`);
/// invalid UTF-8 fails with exit 3 (`Corrupt`); and a singular CRD/CR named
/// `ShoppingList` with `"items": []` imports and serves `GET`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dra_bundle_cases_are_mandatory_rejects_and_bundle_reader_handles_shoppinglist_and_utf8() {
    let root = test_dir("import-dra-bundle-r5");
    let deep130 = deep_nested_json(130);
    let dra_msg = rustkube::migrate::bundle::DRA_BUNDLE_REJECT;

    // 1. Big-int v1, 130-deep v1, and 130-deep v1beta2 DRA bundles -> exit 6, mandatory, no store.
    let big_int_bundle = format!(
        r#"{{"apiVersion":"v1","kind":"List","items":[{{"apiVersion":"resource.k8s.io/v1","kind":"DeviceClass","metadata":{{"name":"gpu-big.example.com","uid":"30000000-0000-4000-8000-000000000001","resourceVersion":"11"}},"spec":{{"config":[{{"opaque":{{"driver":"gpu.example.com","parameters":{{"serial":{BIG_INT_LITERAL}}}}}}}]}}}}]}}"#
    );
    assert_bundle_mandatory_reject(&root, "big-int-v1", big_int_bundle.as_bytes(), dra_msg);

    let deep_v1_bundle = format!(
        r#"{{"apiVersion":"v1","kind":"List","items":[{{"apiVersion":"resource.k8s.io/v1","kind":"DeviceClass","metadata":{{"name":"gpu-deep.example.com","uid":"30000000-0000-4000-8000-000000000002"}},"spec":{{"config":[{{"opaque":{{"driver":"gpu.example.com","parameters":{deep130}}}}}]}}}}]}}"#
    );
    assert_bundle_mandatory_reject(&root, "deep-v1", deep_v1_bundle.as_bytes(), dra_msg);

    let deep_beta_bundle = format!(
        r#"{{"apiVersion":"v1","kind":"List","items":[{{"apiVersion":"resource.k8s.io/v1beta2","kind":"DeviceClass","metadata":{{"name":"gpu-deep-beta.example.com","uid":"30000000-0000-4000-8000-000000000003"}},"spec":{{"config":[{{"opaque":{{"driver":"gpu.example.com","parameters":{deep130}}}}}]}}}}]}}"#
    );
    assert_bundle_mandatory_reject(&root, "deep-beta", deep_beta_bundle.as_bytes(), dra_msg);

    // 2. R4-2: Duplicate object keys at any nesting level, including `"items":[D],"items":[C]`.
    let dup_dc = r#"{"apiVersion":"resource.k8s.io/v1","kind":"DeviceClass","metadata":{"name":"gpu","uid":"u","resourceVersion":"11","resourceVersion":"12"},"spec":{}}"#;
    let valid_cm = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"namespace":"default","name":"c","uid":"30000000-0000-4000-8000-000000000008"},"data":{"k":"v"}}"#;
    assert_bundle_mandatory_reject(
        &root,
        "dup-rv",
        dup_dc.as_bytes(),
        "duplicate JSON object key",
    );
    let dup_list_dc_first =
        format!(r#"{{"apiVersion":"v1","kind":"List","items":[{dup_dc}],"items":[{valid_cm}]}}"#);
    let f_dup = write_fixture(
        &root,
        "dup-items-dc-first.json",
        dup_list_dc_first.as_bytes(),
    );
    for (suffix, extra) in [
        ("plain", &[][..]),
        ("skip", &["--skip-rejects"][..]),
        ("precheck", &["--precheck"][..]),
        ("precheck-skip", &["--precheck", "--skip-rejects"][..]),
    ] {
        let dd = root.join(format!("data-dup-{suffix}"));
        let mut args = vec![s(&f_dup), "--format", "bundle", "--data-dir", s(&dd)];
        args.extend_from_slice(extra);
        let (code, v, _) = import(&args);
        assert_eq!(code, 6, "dup-items {suffix} must exit 6: {v}");
        assert_eq!(v["rejects"][0]["mandatory"], true, "{suffix}: {v}");
        assert!(!dd.exists(), "dup-items {suffix}: no target dir/store");
    }

    // 3. Invalid UTF-8 byte 0xFF inside a ConfigMap string -> exit 3 (Corrupt), no store.
    let mut bad_utf8 = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"namespace":"default","name":"c","uid":"30000000-0000-4000-8000-000000000009"},"data":{"x":""#.to_vec();
    bad_utf8.push(0xff);
    bad_utf8.extend_from_slice(br#""}}"#);
    let f_utf8 = write_fixture(&root, "bad-utf8.json", &bad_utf8);
    let dd_utf8 = root.join("data-utf8");
    let (code, v, _) = import(&[s(&f_utf8), "--format", "bundle", "--data-dir", s(&dd_utf8)]);
    assert_eq!(code, 3, "invalid UTF-8 must exit 3 (Corrupt): {v}");
    assert!(!dd_utf8.join("store").exists());

    // 4. Cluster-scoped `ShoppingList` CRD + singular CR carrying `"items": []` survives bundle import.
    let shop_crd: Value = serde_json::from_slice(&crd(
        "shop.example",
        "shoppinglists",
        "ShoppingList",
        false,
        &[("v1", true)],
        "30000000-0000-4000-8000-000000000010",
    ))
    .unwrap();
    let shop_cr = json!({
        "apiVersion": "shop.example/v1",
        "kind": "ShoppingList",
        "metadata": {"name": "weekly", "uid": "30000000-0000-4000-8000-000000000011"},
        "items": []
    });
    let shop_bundle = json!({"apiVersion": "v1", "kind": "List", "items": [shop_crd, shop_cr]});
    let f_shop = write_fixture(
        &root,
        "shoppinglist.json",
        &serde_json::to_vec(&shop_bundle).unwrap(),
    );
    let dd_shop = root.join("data-shop");
    let (code, v, err) = import(&[s(&f_shop), "--format", "bundle", "--data-dir", s(&dd_shop)]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["custom_resources"], 1, "{v}");

    let (server, admin) = start_durable_server(&dd_shop).await;
    let got: Value = serde_json::from_str(
        &https_get_raw(&admin, "/apis/shop.example/v1/shoppinglists/weekly").await,
    )
    .unwrap();
    assert_eq!(
        got["metadata"]["uid"],
        "30000000-0000-4000-8000-000000000011"
    );
    server.shutdown().await.unwrap();
}

/// R5 item 2 (R4-4): bundle source-reader rejects (missing `apiVersion`,
/// key-construction errors, duplicate objects) are mandatory and cannot be
/// bypassed by `--skip-rejects` or `--precheck --skip-rejects`.
#[test]
fn bundle_missing_version_dra_cannot_be_overridden_by_skip_rejects() {
    let root = test_dir("import-bundle-r4-4");
    let claim_plus_no_ver = json!([
        {
            "apiVersion": "resource.k8s.io/v1",
            "kind": "ResourceClaim",
            "metadata": {"name": "claim-v1", "namespace": "demo", "uid": "31000000-0000-4000-8000-000000000001"},
            "spec": {"devices": {"requests": []}}
        },
        {
            "kind": "DeviceClass",
            "metadata": {"name": "gpu", "uid": "u"}
        }
    ]);
    let cm_plus_no_ver = json!([
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "ok-cm", "namespace": "default", "uid": "31000000-0000-4000-8000-000000000002"},
            "data": {"k": "v"}
        },
        {
            "kind": "DeviceClass",
            "metadata": {"name": "gpu", "uid": "u"}
        }
    ]);
    for (label, doc) in [
        ("claim-plus-nover", claim_plus_no_ver),
        ("cm-plus-nover", cm_plus_no_ver),
    ] {
        let f = write_fixture(
            &root,
            &format!("{label}.json"),
            &serde_json::to_vec(&doc).unwrap(),
        );
        let dd_pre = root.join(format!("pre-{label}"));
        let (code, v, _) = import(&[
            s(&f),
            "--format",
            "bundle",
            "--data-dir",
            s(&dd_pre),
            "--precheck",
            "--skip-rejects",
        ]);
        assert_eq!(code, 6, "{label} precheck --skip-rejects: {v}");
        assert!(
            !dd_pre.exists(),
            "{label}: precheck must leave target absent"
        );

        let dd_imp = root.join(format!("imp-{label}"));
        let (code, v, _) = import(&[
            s(&f),
            "--format",
            "bundle",
            "--data-dir",
            s(&dd_imp),
            "--skip-rejects",
        ]);
        assert_eq!(code, 6, "{label} import --skip-rejects: {v}");
        assert!(!dd_imp.exists(), "{label}: import must leave target absent");
    }
}

/// Astra R3 blocker 2: DRA data-integrity rejects are MANDATORY; neither
/// `--skip-rejects` nor `--precheck --skip-rejects` may turn them into exit 0
/// or install a store.
#[test]
fn dra_mandatory_rejects_cannot_be_overridden_by_skip_rejects() {
    let root = test_dir("import-dra-mandatory");
    let snap = write_fixture(
        &root,
        "claim-plus-beta-dtr.db",
        &etcd_snapshot(&[
            put(
                5,
                "/registry/resourceclaims/demo/claim-v1",
                DRA_GOLDEN_RESOURCECLAIM_V1.to_vec(),
            ),
            put(
                6,
                "/registry/devicetaintrules/drain-b2",
                DRA_GOLDEN_DEVICETAINTRULE_V1BETA2.to_vec(),
            ),
        ]),
    );

    let dd_import = root.join("data-skip");
    let (code, v, _) = import(&[s(&snap), "--data-dir", s(&dd_import), "--skip-rejects"]);
    assert_eq!(
        code, 6,
        "--skip-rejects must not override mandatory DRA reject: {v}"
    );
    assert_eq!(v["rejects"][0]["mandatory"], true, "{v}");
    assert!(
        !dd_import.join("store").exists(),
        "store must not be installed"
    );

    let dd_pre = root.join("data-precheck-skip");
    let (code, v, _) = import(&[
        s(&snap),
        "--data-dir",
        s(&dd_pre),
        "--precheck",
        "--skip-rejects",
    ]);
    assert_eq!(
        code, 6,
        "--precheck --skip-rejects must not exit 0 on mandatory DRA reject: {v}"
    );
    assert_eq!(v["rejects"][0]["mandatory"], true, "{v}");
    assert!(!dd_pre.exists(), "precheck must leave target dir untouched");
}

fn events_group_crd_and_apiservice_events() -> (Vec<Ev>, Vec<u8>) {
    let mut events_crd: Value = serde_json::from_slice(&crd(
        "events.k8s.io",
        "widgets",
        "Widget",
        true,
        &[("v1", true)],
        "40000000-0000-4000-8000-000000000001",
    ))
    .unwrap();
    events_crd["metadata"]["annotations"] = json!({
        "api-approved.kubernetes.io": "https://github.com/kubernetes/enhancements/pull/1111"
    });
    let events_cr = cr(
        "events.k8s.io/v1",
        "Widget",
        Some("demo"),
        "w1",
        "40000000-0000-4000-8000-000000000002",
        json!({"size": 3}),
        None,
    );
    let remote_apiservice = serde_json::to_vec(&json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {
            "name": "v1alpha1.widgets.example.com",
            "uid": "40000000-0000-4000-8000-000000000003",
            "labels": {"kube-aggregator.kubernetes.io/automanaged": "onstart"},
            "creationTimestamp": "2026-01-02T03:04:05Z"
        },
        "spec": {
            "group": "widgets.example.com",
            "version": "v1alpha1",
            "groupPriorityMinimum": 1000,
            "versionPriority": 15,
            "service": {"namespace": "default", "name": "widgets-apiserver", "port": 443},
            "caBundle": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg=="
        }
    }))
    .unwrap();
    let automanaged_apiservice = serde_json::to_vec(&json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {
            "name": "v1.apps",
            "uid": "40000000-0000-4000-8000-000000000004",
            "labels": {"kube-aggregator.kubernetes.io/automanaged": "onstart"}
        },
        "spec": {
            "group": "apps",
            "version": "v1",
            "groupPriorityMinimum": 17800,
            "versionPriority": 15
        }
    }))
    .unwrap();
    let user_local_apiservice = serde_json::to_vec(&json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {
            "name": "v1.local.example.com",
            "uid": "40000000-0000-4000-8000-000000000005",
            "labels": {"kube-aggregator.kubernetes.io/automanaged": "false"},
            "annotations": {"example.com/owner": "platform-team"},
            "creationTimestamp": "2026-01-02T03:04:05Z"
        },
        "spec": {
            "group": "local.example.com",
            "version": "v1",
            "groupPriorityMinimum": 100,
            "versionPriority": 100
        }
    }))
    .unwrap();
    let h = vec![
        put(
            5,
            "/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.events.k8s.io",
            serde_json::to_vec(&events_crd).unwrap(),
        ),
        put(
            6,
            "/registry/events.k8s.io/widgets/demo/w1",
            events_cr.clone(),
        ),
        put(
            7,
            "/registry/apiregistration.k8s.io/apiservices/v1alpha1.widgets.example.com",
            remote_apiservice,
        ),
        put(
            8,
            "/registry/apiregistration.k8s.io/apiservices/v1.apps",
            automanaged_apiservice,
        ),
        put(
            9,
            "/registry/apiregistration.k8s.io/apiservices/v1.local.example.com",
            user_local_apiservice,
        ),
        put(
            10,
            "/registry/events.k8s.io/events/demo/ev1",
            b"{}".to_vec(),
        ),
    ];
    (h, events_cr)
}

/// Astra R3 blocker 3 + R4-5: CRD lookup runs BEFORE `static_skip`, and
/// `APIService` is skipped ONLY when labelled
/// `kube-aggregator.kubernetes.io/automanaged`.
/// * A valid, approved `widgets.events.k8s.io` CRD + CR survive import and GET;
/// * Both a remote `APIService` (`v1alpha1.widgets.example.com`) and a
///   user-owned local `APIService` (`v1.local.example.com`, unlabelled,
///   priorities 100, user annotation) survive import and GET untouched by
///   bootstrap, while an `automanaged` `v1.apps` APIService and built-in Event
///   are skipped;
/// * Removing the `widgets.events.k8s.io` CRD makes the orphan CR fail closed
///   with exit 6.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_in_events_group_and_remote_apiservice_survive_import_and_get() {
    let root = test_dir("import-events-crd-and-apiservice");
    let (h, events_cr) = events_group_crd_and_apiservice_events();
    let snap = write_fixture(&root, "events-crd-and-apisvc.db", &etcd_snapshot(&h));
    let dd = root.join("data-ok");
    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["rejected"], 0, "{v}");
    assert_eq!(v["custom_resources"], 1, "{v}");
    assert_eq!(v["skipped"], 2, "{v}");

    let (server, admin) = start_durable_server(&dd).await;
    let got_cr: Value = serde_json::from_str(
        &https_get_raw(&admin, "/apis/events.k8s.io/v1/namespaces/demo/widgets/w1").await,
    )
    .unwrap();
    assert_eq!(
        got_cr["metadata"]["uid"],
        "40000000-0000-4000-8000-000000000002"
    );
    assert_eq!(got_cr["spec"]["size"], 3);

    let got_apisvc: Value = serde_json::from_str(
        &https_get_raw(
            &admin,
            "/apis/apiregistration.k8s.io/v1/apiservices/v1alpha1.widgets.example.com",
        )
        .await,
    )
    .unwrap();
    assert_eq!(
        got_apisvc["metadata"]["uid"],
        "40000000-0000-4000-8000-000000000003"
    );
    assert_eq!(got_apisvc["spec"]["service"]["name"], "widgets-apiserver");
    assert_eq!(
        got_apisvc["spec"]["caBundle"],
        "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg=="
    );

    let got_local: Value = serde_json::from_str(
        &https_get_raw(
            &admin,
            "/apis/apiregistration.k8s.io/v1/apiservices/v1.local.example.com",
        )
        .await,
    )
    .unwrap();
    assert_eq!(
        got_local["metadata"]["uid"],
        "40000000-0000-4000-8000-000000000005"
    );
    assert_eq!(
        got_local["metadata"]["annotations"]["example.com/owner"],
        "platform-team"
    );
    server.shutdown().await.unwrap();

    // Removing the CRD turns `/registry/events.k8s.io/widgets/demo/w1` into an orphan -> exit 6.
    assert_import_rejected_no_store(
        &root,
        "orphan-events-widget",
        &[put(5, "/registry/events.k8s.io/widgets/demo/w1", events_cr)],
        &["no served resource or imported CustomResourceDefinition owns this key"],
    );
}

/// Astra R3 blocker 6: a DRA envelope with no `apiVersion` (JSON or protobuf)
/// and a v1 DRA golden with an extra protobuf tag on its `RawExtension`
/// wrapper must both fail closed (exit 6, mandatory reject, no store written).
#[test]
fn dra_missing_version_and_raw_extension_wrapper_extra_tag_fail_closed() {
    let root = test_dir("import-dra-unverified");

    // 1. DeviceClass snapshot JSON with metadata and NO apiVersion -> exit 6.
    let no_ver_json = serde_json::to_vec(&json!({
        "kind": "DeviceClass",
        "metadata": {
            "name": "no-ver.example.com",
            "uid": "50000000-0000-4000-8000-000000000001"
        },
        "spec": {}
    }))
    .unwrap();
    assert_import_rejected_no_store(
        &root,
        "json-no-version",
        &[put(
            5,
            "/registry/deviceclasses/no-ver.example.com",
            no_ver_json,
        )],
        &["missing apiVersion"],
    );

    // 2. v1 golden DeviceClass protobuf with empty apiVersion in runtime.Unknown -> exit 6.
    assert_import_rejected_no_store(
        &root,
        "pb-empty-version",
        &[put(
            5,
            "/registry/deviceclasses/gpu.example.com",
            DRA_GOLDEN_DEVICECLASS_EMPTY_VERSION.to_vec(),
        )],
        &["missing apiVersion"],
    );

    // 3. v1 golden DeviceClass protobuf with extra tag 7 on RawExtension wrapper -> exit 6.
    assert_import_rejected_no_store(
        &root,
        "pb-rawext-wrapper-tag7",
        &[put(
            5,
            "/registry/deviceclasses/gpu.example.com",
            DRA_GOLDEN_DEVICECLASS_RAWEXT_TAG7.to_vec(),
        )],
        &["unknown field tag 7", "RawExtension"],
    );

    // 4. R4-8: v1 golden DeviceClass protobuf with unknown varint tag 7 inside
    //    `metadata.creationTimestamp` (`Time`) -> exit 6 naming key and
    //    "non-canonical or unknown protobuf fields", no store written.
    assert_import_rejected_no_store(
        &root,
        "pb-creation-ts-tag7",
        &[put(
            5,
            "/registry/deviceclasses/gpu.example.com",
            DRA_GOLDEN_DEVICECLASS_CREATION_TS_TAG7.to_vec(),
        )],
        &[
            "/registry/deviceclasses/gpu.example.com",
            "non-canonical or unknown protobuf fields",
        ],
    );
}

fn leased_cr_and_foreign_slice_events() -> Vec<Ev> {
    let widget_crd = crd(
        "example.com",
        "widgets",
        "Widget",
        true,
        &[("v1", true)],
        "60000000-0000-4000-8000-000000000001",
    );
    let leased_crd = crd(
        "example.com",
        "ephemerals",
        "Ephemeral",
        true,
        &[("v1", true)],
        "60000000-0000-4000-8000-000000000002",
    );
    let widget_cr = cr(
        "example.com/v1",
        "Widget",
        Some("demo"),
        "w-ttl",
        "60000000-0000-4000-8000-000000000003",
        json!({"size": 1}),
        None,
    );
    let foreign_slice = serde_json::to_vec(&json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "uid": "60000000-0000-4000-8000-000000000004",
            "labels": {
                "kubernetes.io/service-name": "kubernetes",
                "endpointslice.kubernetes.io/managed-by": "admin-controller"
            },
            "creationTimestamp": "2026-01-02T03:04:05Z"
        },
        "addressType": "IPv4",
        "endpoints": [{"addresses": ["192.0.2.99"], "conditions": {"ready": true}}],
        "ports": [{"name": "https", "protocol": "TCP", "port": 6443}]
    }))
    .unwrap();
    vec![
        put(
            5,
            "/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.example.com",
            widget_crd,
        ),
        Ev {
            rev: 6,
            key: "/registry/apiextensions.k8s.io/customresourcedefinitions/ephemerals.example.com"
                .to_owned(),
            op: Op::Put(leased_crd),
            lease: 7,
        },
        Ev {
            rev: 7,
            key: "/registry/example.com/widgets/demo/w-ttl".to_owned(),
            op: Op::Put(widget_cr),
            lease: 7,
        },
        put(
            8,
            "/registry/endpointslices/default/kubernetes",
            foreign_slice,
        ),
    ]
}

/// R5 items 3 & 5 (R4-7 + R4-6):
/// * Etcd lease/TTL check runs BEFORE CRD/CR lookup (both for CRs and CRDs in
///   the first pass): an unleased Widget CRD plus a leased (`lease = 7`) Widget
///   KV produces a TTL skip and zero imported Widget entries (and a leased CRD
///   is also skipped).
/// * `default/kubernetes` `EndpointSlice` is skipped ONLY when managed by
///   `rustkube-apiserver`; an administrator-managed slice
///   (`endpointslice.kubernetes.io/managed-by=admin-controller`) with a
///   distinct address survives import and bootstrap, keeping its UID, manager
///   label and address on authenticated `GET`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leased_cr_and_crd_skip_and_foreign_default_kubernetes_slice_survives() {
    let root = test_dir("import-leased-cr-and-foreign-slice");
    let h = leased_cr_and_foreign_slice_events();
    let snap = write_fixture(&root, "leased-and-foreign-slice.db", &etcd_snapshot(&h));
    let dd = root.join("data-ok");
    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["custom_resources"], 0, "leased CR must not import: {v}");
    assert_eq!(v["crds"], 1, "leased CRD must not import: {v}");
    assert_eq!(v["skipped"], 2, "{v}");
    let skipped = v["skipped_keys"].as_array().unwrap();
    assert!(
        skipped.iter().any(|i| {
            i["key"] == "/registry/example.com/widgets/demo/w-ttl"
                && i["reason"].as_str().unwrap_or("").contains("lease (TTL)")
        }),
        "expected TTL skip for leased Widget CR: {v}"
    );
    assert!(
        skipped.iter().any(|i| {
            i["key"]
                == "/registry/apiextensions.k8s.io/customresourcedefinitions/ephemerals.example.com"
                && i["reason"].as_str().unwrap_or("").contains("lease (TTL)")
        }),
        "expected TTL skip for leased CRD: {v}"
    );

    let (server, admin) = start_durable_server(&dd).await;
    let got_slice: Value = serde_json::from_str(
        &https_get_raw(
            &admin,
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        )
        .await,
    )
    .unwrap();
    assert_eq!(
        got_slice["metadata"]["uid"],
        "60000000-0000-4000-8000-000000000004"
    );
    assert_eq!(
        got_slice["metadata"]["labels"]["endpointslice.kubernetes.io/managed-by"],
        "admin-controller"
    );
    assert_eq!(got_slice["endpoints"][0]["addresses"][0], "192.0.2.99");
    server.shutdown().await.unwrap();

    // Confirm an apiserver-owned `default/kubernetes` slice IS skipped.
    let owned_slice = serde_json::to_vec(&json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "uid": "60000000-0000-4000-8000-000000000005",
            "labels": {
                "kubernetes.io/service-name": "kubernetes",
                "endpointslice.kubernetes.io/managed-by": "rustkube-apiserver"
            }
        },
        "addressType": "IPv4",
        "endpoints": [{"addresses": ["192.0.2.1"]}]
    }))
    .unwrap();
    let p = plan::plan(&source(vec![skv(
        b"/registry/endpointslices/default/kubernetes",
        5,
        owned_slice,
    )]));
    assert!(p.report.rejects.is_empty(), "{:?}", p.report.rejects);
    assert_eq!(p.report.skipped.len(), 1, "{:?}", p.report.skipped);
    assert_eq!(p.report.builtin_objects, 0);
}

/// R6 item 3 (R4-6 upstream cutover case): an upstream-shaped
/// `default/kubernetes` EndpointSlice (only `kubernetes.io/service-name=kubernetes`,
/// no `managed-by` label, source address `192.0.2.10`) is skipped on import so
/// destination bootstrap recreates it advertising ONLY the destination API
/// address (`192.0.2.20`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_default_kubernetes_slice_is_skipped_and_recreated_with_destination_ip() {
    let root = test_dir("import-upstream-k8s-slice");
    let upstream_slice = serde_json::to_vec(&json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "uid": "61000000-0000-4000-8000-000000000001",
            "labels": {"kubernetes.io/service-name": "kubernetes"},
            "creationTimestamp": "2026-01-02T03:04:05Z"
        },
        "addressType": "IPv4",
        "endpoints": [{"addresses": ["192.0.2.10"], "conditions": {"ready": true}}],
        "ports": [{"name": "https", "protocol": "TCP", "port": 6443}]
    }))
    .unwrap();
    let snap = write_fixture(
        &root,
        "upstream-slice.db",
        &etcd_snapshot(&[put(
            5,
            "/registry/endpointslices/default/kubernetes",
            upstream_slice,
        )]),
    );
    let dd = root.join("data-dest");
    let (code, v, err) = import(&[s(&snap), "--data-dir", s(&dd)]);
    assert_eq!(code, 0, "{v} {err}");
    assert_eq!(v["skipped"], 1, "upstream slice must be skipped: {v}");
    assert_eq!(v["builtin_objects"], 0, "{v}");

    let mut cfg = rustkube_server_single::ServerConfig::for_tests(&dd);
    cfg.storage = rustkube_server_single::StorageMode::Durable;
    cfg.advertise_host = Some("192.0.2.20".to_owned());
    let server = Box::pin(rustkube_server_single::SingleNodeServer::start(cfg))
        .await
        .unwrap();
    let kc_yaml = std::fs::read_to_string(server.kubeconfig_path())
        .unwrap()
        .replace("https://192.0.2.20:", "https://127.0.0.1:");
    let client_cfg = rk_client_remote::RemoteClientConfig::from_kubeconfig_yaml(&kc_yaml)
        .unwrap()
        .with_wire_format(rk_client_remote::WirePreference::JsonOnly);
    let admin = rk_client_remote::RemoteClient::from_config(client_cfg).unwrap();

    let got: Value = serde_json::from_str(
        &https_get_raw(
            &admin,
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes",
        )
        .await,
    )
    .unwrap();
    let addrs: Vec<&str> = got["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|ep| ep["addresses"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        addrs,
        vec!["192.0.2.20"],
        "destination slice must advertise only 192.0.2.20, not source 192.0.2.10: {got}"
    );
    assert_eq!(
        got["metadata"]["labels"]["endpointslice.kubernetes.io/managed-by"],
        "rustkube-apiserver"
    );
    server.shutdown().await.unwrap();
}

/// R6 item 4 (R4-B4): DRA keys from `--format sqlite` or an auto-detected Kine
/// `state.db` are mandatory rejects (exit 6, no store) under both `--precheck`
/// and import; the identical row in an etcd snapshot passes.
#[test]
fn dra_from_kine_sqlite_is_mandatory_reject_while_etcd_snapshot_passes() {
    let root = test_dir("import-dra-kine-source-gate");
    let h = vec![put(
        5,
        "/registry/deviceclasses/gpu.example.com",
        DRA_GOLDEN_DEVICECLASS_V1.to_vec(),
    )];
    let kine = write_fixture(&root, "state.db", &sqlite_db(&kine_rows(&h)));
    let etcd = write_fixture(&root, "etcd.db", &etcd_snapshot(&h));

    for (label, extra) in [
        ("auto-precheck", &["--precheck"][..]),
        ("auto-import", &[][..]),
        ("auto-skip", &["--skip-rejects"][..]),
        ("sqlite-import", &["--format", "sqlite"][..]),
        ("sqlite-precheck", &["--format", "sqlite", "--precheck"][..]),
    ] {
        let dd = root.join(format!("data-{label}"));
        let mut args = vec![s(&kine), "--data-dir", s(&dd)];
        args.extend_from_slice(extra);
        let (code, v, _) = import(&args);
        assert_eq!(code, 6, "{label}: expected exit 6, got {v}");
        assert_eq!(v["rejects"][0]["mandatory"], true, "{label}: {v}");
        assert!(
            v["rejects"][0]["reason"]
                .as_str()
                .unwrap_or("")
                .contains("DRA objects import only from an etcd snapshot"),
            "{label}: {v}"
        );
        assert!(!dd.exists(), "{label}: no store/target dir may be written");
    }

    let dd_ok = root.join("data-etcd-ok");
    let (code, v, err) = import(&[s(&etcd), "--data-dir", s(&dd_ok)]);
    assert_eq!(code, 0, "identical etcd snapshot must pass: {v} {err}");
    assert_eq!(v["builtin_objects"], 1, "{v}");
}
