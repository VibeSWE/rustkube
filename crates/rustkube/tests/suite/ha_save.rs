//! F-046, policy 21: the real `rustkube` binary's HA cold save
//! (`ctl snapshot save <FILE> --ha-data-dirs D1,D2,D3 --fence-rev R`) over three stopped
//! HA voter data dirs written by `rk-raft-store` itself: exit 0 with the acknowledged
//! marker in the archive at the fence; exit 4 with nothing written for a fence above
//! the provable head and for a running (WAL-locked) voter.

use std::path::Path;
use std::process::{Command, Output};

use rk_raft_store_snapshot::load_verified;
use rk_store_api::Revision;

use crate::ha_fixture::{MARKER, head_rev, hold_wal_lock, three_voters};
use crate::{Gated, s, test_dir};

const KEYS: u64 = 7;

fn save(out: &Path, dirs: &str, fence: u64) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustkube"))
        .args([
            "ctl",
            "snapshot",
            "save",
            s(out),
            "--ha-data-dirs",
            dirs,
            "--fence-rev",
            &fence.to_string(),
            "--ha-voter-count",
            "3",
            "--unsafe-allow-volatile",
            "-o",
            "json",
        ])
        .gated_output()
        .unwrap()
}

#[test]
fn the_real_binary_saves_stopped_ha_voters_at_the_fence_and_refuses_otherwise() {
    let root = test_dir("ha-save");
    let dirs = three_voters(&root, KEYS);
    let list = dirs
        .iter()
        .map(|d| d.to_str().unwrap())
        .collect::<Vec<_>>()
        .join(",");

    let above = root.join("above.rksnap");
    let st = save(&above, &list, head_rev(KEYS) + 1);
    assert_eq!(st.status.code(), Some(4), "{st:?}");
    assert!(
        String::from_utf8_lossy(&st.stdout).contains(r#""kind":"refused""#),
        "{st:?}"
    );
    assert!(!above.exists(), "nothing written below the fence");

    let locked = root.join("locked.rksnap");
    {
        let _running = hold_wal_lock(&dirs[2]);
        let st = save(&locked, &list, head_rev(KEYS));
        assert_eq!(st.status.code(), Some(4), "{st:?}");
        assert!(!locked.exists(), "nothing written while a voter runs");
    }

    let ok = root.join("ok.rksnap");
    let st = save(&ok, &list, head_rev(KEYS));
    assert_eq!(st.status.code(), Some(0), "{st:?}");
    let loaded = load_verified(&ok).unwrap();
    assert_eq!(loaded.header.head_rev, Revision(head_rev(KEYS)));
    assert!(
        loaded
            .entries
            .iter()
            .any(|e| e.key.as_ref() == MARKER.as_bytes()),
        "the acknowledged marker is in the archive"
    );

    // Usage: the fence is mandatory.
    let st = Command::new(env!("CARGO_BIN_EXE_rustkube"))
        .args(["ctl", "snapshot", "save", s(&root.join("u.rksnap"))])
        .args(["--ha-data-dirs", &list])
        .gated_output()
        .unwrap();
    assert_eq!(st.status.code(), Some(2), "{st:?}");
}

fn voter_id(dir: &Path, node: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustkube"))
        .args(["ctl", "snapshot", "voter-id", s(dir)])
        .args(["--voter-id", node, "--cluster-token", "f120-token"])
        .args(["--unsafe-allow-volatile", "-o", "json"])
        .gated_output()
        .unwrap()
}

/// F-120: `ctl snapshot voter-id` records a pre-rc3 voter's member identity once,
/// offline: refused (exit 4, nothing written) while the voter runs or when the store
/// records another identity; idempotent for the same one.
#[test]
fn the_real_binary_records_a_legacy_voters_identity_once_offline() {
    use rk_raft_store::ha::identity::{VOTER_ID_FILE, VoterIdentity, read_voter_identity};

    let root = test_dir("ha-voter-id");
    let dirs = three_voters(&root, KEYS);
    let ha = dirs[2].join("ha");
    std::fs::remove_file(ha.join(VOTER_ID_FILE)).unwrap();
    {
        let _running = hold_wal_lock(&dirs[2]);
        let st = voter_id(&dirs[2], "3");
        assert_eq!(st.status.code(), Some(4), "{st:?}");
        assert_eq!(read_voter_identity(&ha).unwrap(), None, "nothing written");
    }
    let st = voter_id(&dirs[2], "3");
    assert_eq!(st.status.code(), Some(0), "{st:?}");
    let mine = VoterIdentity {
        node_id: 3,
        cluster_id: rustkube_server_single::ha_voter::fnv1a_64_nonzero(b"f120-token"),
    };
    assert_eq!(read_voter_identity(&ha).unwrap(), Some(mine));
    assert_eq!(voter_id(&dirs[2], "3").status.code(), Some(0), "idempotent");
    let st = voter_id(&dirs[2], "2");
    assert_eq!(st.status.code(), Some(4), "{st:?}");
    assert!(
        String::from_utf8_lossy(&st.stdout).contains("already records voter 3"),
        "{st:?}"
    );
    assert_eq!(read_voter_identity(&ha).unwrap(), Some(mine));
    // Usage: the member ID is mandatory.
    let st = Command::new(env!("CARGO_BIN_EXE_rustkube"))
        .args(["ctl", "snapshot", "voter-id", s(&dirs[2])])
        .args(["--cluster-token", "t"])
        .gated_output()
        .unwrap();
    assert_eq!(st.status.code(), Some(2), "{st:?}");
}
