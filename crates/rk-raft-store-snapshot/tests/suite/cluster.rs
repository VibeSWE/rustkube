//! Exit criterion 2: the same archive restores into a 1-voter and a 3-voter cluster with
//! a fresh identity and an explicit, identical voter set on every member.

use std::fs;
use std::path::{Path, PathBuf};

use rk_raft_store::checkpoint::checkpoint_file_name;
use rk_raft_store_snapshot::{
    CHECKPOINT_SUBDIR, ClusterManifest, ErrorKind, RESTORE_INDEX, RestoreOptions, RestoreTarget,
    SaveOptions, SourceIdentity, derive_cluster_id, parse_initial_cluster, restore,
    restore_all_voters, save_live,
};
use rk_store_api::Revision;

use crate::common::{dump, open, populate, put, test_dir};

const THREE: &str = "n1=https://10.0.0.1:2380,n2=https://10.0.0.2:2380,n3=https://10.0.0.3:2380";

fn source(
    root: &Path,
    identity: Option<SourceIdentity>,
) -> (PathBuf, (Revision, Revision, Vec<rk_store_api::KvEntry>)) {
    let (store, _) = open(&root.join("src"));
    populate(&store);
    let expected = dump(&store);
    let snap = root.join("src.rksnap");
    save_live(
        &store,
        &snap,
        &SaveOptions {
            identity,
            ..SaveOptions::default()
        },
    )
    .unwrap();
    store.shutdown();
    (snap, expected)
}

fn ckpt_bytes(data: &Path) -> Vec<u8> {
    fs::read(
        data.join(CHECKPOINT_SUBDIR)
            .join(checkpoint_file_name(RESTORE_INDEX, false)),
    )
    .unwrap()
}

#[test]
fn three_voters_restore_identically_and_know_their_peers() {
    let root = test_dir("three");
    let (snap, expected) = source(&root, None);
    let voters = parse_initial_cluster(THREE).unwrap();
    let rep = restore_all_voters(
        &snap,
        &voters,
        &root.join("cluster"),
        &RestoreOptions::default(),
    )
    .unwrap();
    assert_eq!(rep.restored.len(), 3);
    assert_eq!(
        rep.cluster_id,
        derive_cluster_id(
            &rep.sha256,
            rk_raft_store_snapshot::DEFAULT_CLUSTER_TOKEN,
            &voters
        )
    );
    let dirs: Vec<PathBuf> = ["n1", "n2", "n3"]
        .iter()
        .map(|n| root.join("cluster").join(n))
        .collect();
    let first = ckpt_bytes(&dirs[0]);
    for (i, d) in dirs.iter().enumerate() {
        assert_eq!(
            ckpt_bytes(d),
            first,
            "identical checkpoint bytes on every voter"
        );
        let m = ClusterManifest::load(d).unwrap();
        assert_eq!(m.cluster_id, rep.cluster_id);
        assert_eq!(m.voters, voters);
        assert_eq!(m.node_id, format!("n{}", i + 1));
        assert_eq!(m.peers().count(), 2);
        assert!(!m.is_single_voter());
        assert_eq!((m.restore_term, m.restore_index), (1, 1));
    }
    // Every voter opens to the exact source state and continues at head + 1.
    for d in &dirs {
        let (s, _) = open(d);
        assert_eq!(dump(&s), expected);
        assert_eq!(put(&s, "/registry/x", "y"), Revision(expected.0.get() + 1));
        s.shutdown();
    }
    // Restoring again over the populated cluster is refused without force …
    let e = restore_all_voters(
        &snap,
        &voters,
        &root.join("cluster"),
        &RestoreOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused);
}

#[test]
fn per_node_restores_converge_on_one_identity_and_one_voter_works_too() {
    let root = test_dir("per-node");
    let source_id = SourceIdentity {
        cluster_id: "old-cluster".into(),
        node_id: "old-a".into(),
        voters: vec!["old-a=https://old:2380".into()],
    };
    let (snap, expected) = source(&root, Some(source_id));
    let voters = parse_initial_cluster(THREE).unwrap();
    let mut ids = Vec::new();
    for n in ["n1", "n2", "n3"] {
        // Each "host" restores only itself, independently.
        let rep = restore(
            &snap,
            &voters,
            &[RestoreTarget {
                node: n.into(),
                data_dir: root.join(format!("host-{n}")),
            }],
            &RestoreOptions::default(),
        )
        .unwrap();
        assert_eq!(rep.header.identity.cluster_id, "old-cluster");
        ids.push(rep.cluster_id);
    }
    assert!(ids.iter().all(|i| *i == ids[0]));
    assert_ne!(ids[0], "old-cluster");
    assert_eq!(
        ckpt_bytes(&root.join("host-n1")),
        ckpt_bytes(&root.join("host-n3"))
    );

    // A different token is a different cluster.
    let other = restore(
        &snap,
        &voters,
        &[RestoreTarget {
            node: "n1".into(),
            data_dir: root.join("other-n1"),
        }],
        &RestoreOptions {
            cluster_token: Some("drill-2".into()),
            ..RestoreOptions::default()
        },
    )
    .unwrap();
    assert_ne!(other.cluster_id, ids[0]);

    // Reusing the source cluster ID is refused (split-brain guard).
    let e = restore(
        &snap,
        &voters,
        &[RestoreTarget {
            node: "n1".into(),
            data_dir: root.join("bad"),
        }],
        &RestoreOptions {
            cluster_id: Some("old-cluster".into()),
            ..RestoreOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused);
    assert!(!root.join("bad").exists());

    // The same archive also restores a single-voter cluster.
    let single = parse_initial_cluster("solo=unix:///run/rk.sock").unwrap();
    let rep = restore_all_voters(
        &snap,
        &single,
        &root.join("single"),
        &RestoreOptions::default(),
    )
    .unwrap();
    let d = root.join("single").join("solo");
    assert!(ClusterManifest::load(&d).unwrap().is_single_voter());
    assert_ne!(rep.cluster_id, ids[0]);
    let (s, _) = open(&d);
    assert_eq!(dump(&s), expected);
    s.shutdown();

    // A target that is not a voter is refused before anything is written.
    let e = restore(
        &snap,
        &voters,
        &[RestoreTarget {
            node: "n9".into(),
            data_dir: root.join("n9"),
        }],
        &RestoreOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidArgument);
}
