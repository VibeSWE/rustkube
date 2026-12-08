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
use crate::{s, test_dir};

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
        .output()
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
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(2), "{st:?}");
}
