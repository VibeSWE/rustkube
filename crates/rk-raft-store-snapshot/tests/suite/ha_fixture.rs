//! Real-filesystem HA voter data dirs (`<dir>/ha/{wal,checkpoints}`) for the HA cold
//! save tests, written by `rk-raft-store`'s own HA WAL writer and hard-state sidecar
//! (the `rustkube` suite includes this file too).

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use rk_raft_store::codec::{EntryKind, PutEntry};
use rk_raft_store::ha::identity::{VoterIdentity, write_voter_identity};
use rk_raft_store::ha::lineage;
use rk_raft_store::ha::log::HaEntry;
use rk_raft_store::ha::node::{HardState, LogMark, PersistJob};
use rk_raft_store::ha::persist::{ReplayBase, WalWriter};
use rk_raft_store::{DirCheckpointOptions, DirCheckpointStore};
use rk_store_api::{INITIAL_REVISION, Revision};
use rk_wal::{
    ChainBreakPolicy, Geometry, LinuxDirectStore, LinuxStoreConfig, SyncChoice, SyncMode,
};

/// Raft cluster ID of the fixture cluster.
pub(crate) const CLUSTER: u64 = 0x5EED_F046;
/// The acknowledged object whose presence proves the fence was reached.
pub(crate) const MARKER: &str = "/registry/configmaps/default/fence-marker";

/// The fixture cluster's lineage (fresh bootstrap of voters `1, 2, 3`).
pub(crate) fn cluster_lineage() -> u64 {
    lineage::fresh(CLUSTER, &[1, 2, 3])
}

/// A committed `Put` of `key` creating revision `INITIAL_REVISION + n`.
pub(crate) fn put_entry(term: u64, index: u64, n: u64, key: &str) -> HaEntry {
    let rev = Revision(INITIAL_REVISION + n);
    HaEntry::store(
        term,
        index,
        EntryKind::Put(PutEntry {
            key: Bytes::from(key.to_owned()),
            value: Bytes::from(format!("v{n}")),
            create_rev: rev,
            mod_rev: rev,
            version: 1,
            lease_ttl_secs: None,
        }),
    )
    .unwrap()
}

/// The log of the fixture cluster: the term-start `Noop`, `keys` pods, then [`MARKER`].
pub(crate) fn cluster_log(keys: u64) -> Vec<HaEntry> {
    let mut log = vec![HaEntry::store(1, 1, EntryKind::Noop).unwrap()];
    for n in 1..=keys {
        log.push(put_entry(
            1,
            n + 1,
            n,
            &format!("/registry/pods/default/p{n}"),
        ));
    }
    log.push(put_entry(1, keys + 2, keys + 1, MARKER));
    log
}

/// Head revision of [`cluster_log`]`(keys)` (in RKSNAP `head_rev` units).
pub(crate) fn head_rev(keys: u64) -> u64 {
    INITIAL_REVISION + keys + 1
}

fn wal_cfg(data_dir: &Path) -> LinuxStoreConfig {
    LinuxStoreConfig {
        geometry: Geometry {
            segment_len: 256 * 1024,
            slots: 4,
        },
        sync: SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        allow_volatile: true,
        ..LinuxStoreConfig::new(data_dir.join("ha").join("wal"))
    }
}

/// Writes one stopped HA voter: `entries` in one group commit whose hard state carries
/// commit index `commit`, after the hard-state sidecar (and mark file) with `lineage_id`.
/// Writes voter `node`'s store (and, like the server, its F-100 member identity).
pub(crate) fn write_voter(
    data_dir: &Path,
    node: u64,
    entries: &[HaEntry],
    commit: u64,
    lineage_id: u64,
) {
    let ha = data_dir.join("ha");
    fs::create_dir_all(ha.join("wal")).unwrap();
    fs::create_dir_all(ha.join("checkpoints")).unwrap();
    let store = LinuxDirectStore::open(wal_cfg(data_dir)).unwrap();
    let mut ckpts = DirCheckpointStore::open_with(
        ha.join("checkpoints"),
        DirCheckpointOptions {
            allow_volatile: true,
        },
    )
    .unwrap();
    let (mut writer, _) = WalWriter::open(
        store,
        0,
        ChainBreakPolicy::TruncateToPrefix,
        ReplayBase::default(),
    )
    .unwrap();
    let watermark = entries
        .last()
        .map_or(LogMark::default(), |e| LogMark::at(e.index, e.term));
    let job = PersistJob {
        seq: 1,
        reset: None,
        entries: entries.to_vec(),
        hard_state: HardState {
            term: 1,
            vote: 1,
            commit,
            lineage_id,
        },
        watermark,
    };
    assert!(writer.persist(&job, &mut ckpts).is_ok(), "persist HA job");
    let id = VoterIdentity {
        node_id: node,
        cluster_id: CLUSTER,
    };
    write_voter_identity(&ha, &id).unwrap();
}

/// Three stopped voters under `root/n{1,2,3}` that committed `keys` pods and the marker:
/// voter 1 (the leader) knows the marker committed, voter 2 holds it uncommitted, voter
/// 3 lags one entry behind.
pub(crate) fn three_voters(root: &Path, keys: u64) -> Vec<PathBuf> {
    let log = cluster_log(keys);
    let last = keys + 2;
    let dirs: Vec<PathBuf> = (1..=3).map(|i| root.join(format!("n{i}"))).collect();
    write_voter(&dirs[0], 1, &log, last, cluster_lineage());
    write_voter(&dirs[1], 2, &log, last - 1, cluster_lineage());
    write_voter(
        &dirs[2],
        3,
        &log[..log.len() - 1],
        last - 2,
        cluster_lineage(),
    );
    dirs
}

/// Holds voter `data_dir`'s WAL `flock` like a running voter does.
pub(crate) fn hold_wal_lock(data_dir: &Path) -> LinuxDirectStore {
    LinuxDirectStore::open(wal_cfg(data_dir)).unwrap()
}

/// Every directory and file below `dir` with its length and FNV-1a content hash.
pub(crate) fn tree_digest(dir: &Path) -> BTreeMap<PathBuf, (u64, u64)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                out.insert(path.clone(), (0, 0));
                stack.push(path);
            } else {
                let bytes = fs::read(&path).unwrap();
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for b in &bytes {
                    h = (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3);
                }
                out.insert(path, (meta.len(), h));
            }
        }
    }
    out
}
