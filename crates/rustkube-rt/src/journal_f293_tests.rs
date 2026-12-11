//! F-293: a journal written by a NEWER rt (a container extension tag, an
//! event kind, a record type, a sandbox flag or a snapshot version this rt
//! does not know) never fails the open. The object a record names is
//! quarantined (never started; see [`State::unreadable_containers`]), an
//! unidentifiable record is skipped, and the replay ring resets past it.

use super::*;
use crate::api::{ExitReason, ExitVia};

/// An extension tag no rt writes (the next free one after F-300's 0xC7
/// devices tag; an rt from before F-300 treats 0xC7 exactly like this).
const FUTURE_TAG: u8 = 0xC8;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "rk-journal-f293-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    drop(Journal::open(&d, JournalLimits::default()).unwrap());
    d
}

fn pod(s: &str) -> PodUid {
    PodUid::new(s).unwrap()
}

fn cid(s: &str) -> ContainerId {
    ContainerId::new(s).unwrap()
}

/// A container with every security extension a released rt journals:
/// privileged (0xC4), unmasked procMount (0xC5) and an AppArmor profile (0xC6).
fn secured(id: &str) -> ContainerSpec {
    ContainerSpec {
        id: Some(cid(id)),
        pod_uid: Some(pod("p1")),
        name: id.into(),
        argv: vec!["/bin/sleep".into(), "1000".into()],
        log_path: format!("/var/log/pods/p1/{id}.log"),
        privileged: true,
        unmasked_proc_mount: true,
        apparmor_profile: Some("rk-profile".into()),
        ..ContainerSpec::default()
    }
}

fn sandbox() -> SandboxSpec {
    SandboxSpec {
        pod_uid: pod("p1"),
        name: "n".into(),
        namespace: "ns".into(),
        hostname: "h".into(),
        share_pid: false,
        host_network: true,
        host_pid: false,
        host_ipc: false,
        user_ns: None,
    }
}

fn exit137() -> ExitInfo {
    ExitInfo {
        code: 137,
        signal: 9,
        reason: ExitReason::Unknown,
        via: ExitVia::Unknown,
        oom_kills: 0,
        finished_ns: 7,
    }
}

fn body(rec: &Record) -> Vec<u8> {
    let mut b = Vec::new();
    assert!(encode_record(&mut b, rec));
    b
}

fn ev(seq: u64, kind: EventKind) -> Vec<u8> {
    body(&Record::Event(Event {
        seq,
        ts_ns: seq * 10,
        kind,
    }))
}

fn write(dir: &std::path::Path, bodies: &[Vec<u8>]) {
    let mut out = Vec::new();
    let mut rec = Vec::new();
    for b in bodies {
        frame_record(&mut rec, b);
        out.extend_from_slice(&rec);
    }
    std::fs::write(dir.join(JOURNAL_FILE), out).unwrap();
}

fn with(mut b: Vec<u8>, extra: &[u8]) -> Vec<u8> {
    b.extend_from_slice(extra);
    b
}

/// Sandbox p1, a plain container `keep` and a secured container `future`
/// whose `ContainerCreated` carries `future_tail` after its last known tag,
/// both started.
fn rollback_journal(dir: &std::path::Path, future_tail: &[u8]) {
    let keep = ContainerSpec {
        apparmor_profile: None,
        privileged: false,
        unmasked_proc_mount: false,
        ..secured("keep")
    };
    let created = ev(3, EventKind::ContainerCreated(Box::new(secured("future"))));
    assert!(decode_record(&created).is_ok());
    write(
        dir,
        &[
            ev(1, EventKind::SandboxCreated(Box::new(sandbox()))),
            ev(2, EventKind::ContainerCreated(Box::new(keep))),
            with(created, future_tail),
            ev(
                4,
                EventKind::ContainerStarted {
                    id: cid("keep"),
                    pid: 42,
                },
            ),
            ev(
                5,
                EventKind::ContainerStarted {
                    id: cid("future"),
                    pid: 43,
                },
            ),
        ],
    );
}

/// The cross-version case: a newer rt's tag after the released ones.
#[test]
fn future_tag_in_container_created_quarantines_only_that_container() {
    let dir = tmpdir("future-event");
    rollback_journal(&dir, &[FUTURE_TAG, 1]);
    let (mut j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
    assert_eq!((r.records, r.unreadable, j.head_seq()), (5, 1, 5));
    let st = j.state();
    let keep = &st.containers[&cid("keep")];
    assert_eq!((keep.state, keep.pid), (ContainerState::Running, 42));
    assert_eq!(st.container_unreadable(&cid("keep")), None);
    let fut = &st.containers[&cid("future")];
    assert_eq!((fut.state, fut.pid), (ContainerState::Running, 43));
    assert!(st.container_unreadable(&cid("future")).is_some());
    // Only the base fields survive: no security extension is guessed.
    assert!(!fut.spec.privileged && !fut.spec.unmasked_proc_mount);
    assert_eq!(fut.spec.apparmor_profile, None);
    assert_eq!(fut.spec.log_path, "/var/log/pods/p1/future.log");
    assert!(st.sandboxes.contains_key(&pod("p1")));
    // The ring restarts after the unreadable event (seq 3).
    assert!(!j.can_replay_from(2));
    assert!(j.can_replay_from(3) && j.entry(4).is_some());
    // Compaction would re-encode the partial spec as readable: refused
    // until the quarantined container is exited.
    let e = j.compact().unwrap_err();
    assert!(e.to_string().contains("unreadable container future"), "{e}");
    j.append(
        EventKind::ContainerExited {
            id: cid("future"),
            exit: exit137(),
        },
        60,
    )
    .unwrap();
    j.compact().unwrap();
    drop(j);
    let (j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
    assert_eq!(r.unreadable, 0);
    let fut = &j.state().containers[&cid("future")];
    assert_eq!(fut.state, ContainerState::Exited);
    assert_eq!(fut.exit.map(|x| x.reason), Some(ExitReason::Unknown));
    assert_eq!(j.state().containers[&cid("keep")].pid, 42);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Known tags out of their canonical order (cpu_shares after the last
/// released tag) and a duplicated tag are unreadable too, never half-applied.
#[test]
fn out_of_order_or_duplicate_tags_quarantine_the_container() {
    let mut shares = vec![api::CPU_SHARES_WIRE_TAG];
    shares.extend_from_slice(&512u64.to_le_bytes());
    for (tag, tail) in [
        ("ooo", &shares[..]),
        ("dup", &[api::APPARMOR_WIRE_TAG, 0, 0, 0, 0][..]),
    ] {
        let dir = tmpdir(tag);
        rollback_journal(&dir, tail);
        let (j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!(r.unreadable, 1, "{tag}");
        let st = j.state();
        assert!(st.container_unreadable(&cid("future")).is_some(), "{tag}");
        assert!(!st.containers[&cid("future")].spec.privileged, "{tag}");
        assert_eq!(st.container_unreadable(&cid("keep")), None, "{tag}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A compacted snapshot record with a future tag: quarantined with its
/// journaled state and pid, and it still counts toward the snapshot header.
#[test]
fn future_tag_in_container_snapshot_record_quarantines_it() {
    let dir = tmpdir("future-snapshot");
    let rec = |id: &str, spec: ContainerSpec, pid: i32| ContainerRec {
        spec: ContainerSpec {
            id: Some(cid(id)),
            pod_uid: Some(pod("p1")),
            ..spec
        },
        state: ContainerState::Running,
        pid,
        created_ns: 1,
        started_ns: 2,
        exit: None,
        log_incomplete: false,
        as_of: 4,
    };
    let header = SnapshotHeader {
        version: SNAPSHOT_VERSION,
        head_seq: 9,
        sandboxes: 1,
        containers: 2,
    };
    let sb = SandboxRec {
        spec: sandbox(),
        stopped: false,
        created_ns: 1,
        as_of: 1,
    };
    let future = body(&Record::Container(Box::new(rec(
        "future",
        secured("x"),
        43,
    ))));
    write(
        &dir,
        &[
            body(&Record::SnapshotHeader(header)),
            body(&Record::Sandbox(Box::new(sb))),
            body(&Record::Container(Box::new(rec(
                "keep",
                ContainerSpec::default(),
                42,
            )))),
            with(future, &[FUTURE_TAG]),
        ],
    );
    let (j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
    assert_eq!((r.unreadable, j.head_seq()), (1, 9));
    let fut = &j.state().containers[&cid("future")];
    assert_eq!((fut.state, fut.pid), (ContainerState::Running, 43));
    assert!(j.state().container_unreadable(&cid("future")).is_some());
    assert_eq!(fut.spec.pod_uid, Some(pod("p1")));
    assert_eq!(j.state().containers[&cid("keep")].pid, 42);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An event this rt cannot read about a known container (a newer exit
/// payload): that container's state is unknown, so it is quarantined.
#[test]
fn unreadable_event_about_a_container_quarantines_it() {
    let dir = tmpdir("exit-ext");
    let exited = ev(
        3,
        EventKind::ContainerExited {
            id: cid("a"),
            exit: exit137(),
        },
    );
    write(
        &dir,
        &[
            ev(1, EventKind::ContainerCreated(Box::new(secured("a")))),
            ev(
                2,
                EventKind::ContainerStarted {
                    id: cid("a"),
                    pid: 7,
                },
            ),
            with(exited, &[FUTURE_TAG]),
        ],
    );
    let (j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
    assert_eq!((r.unreadable, j.head_seq()), (1, 3));
    let a = &j.state().containers[&cid("a")];
    assert_eq!((a.state, a.as_of), (ContainerState::Running, 3));
    assert!(j.state().container_unreadable(&cid("a")).is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

/// An unknown GLOBAL event kind (`128..`), record type or snapshot version
/// is skipped: the seq stream continues past it, the other records load.
#[test]
fn unknown_event_kind_record_type_and_snapshot_version_are_skipped() {
    let dir = tmpdir("opaque");
    let mut kind = ev(2, EventKind::ContainerRemoved(cid("a")));
    // The kind byte follows the record type, seq and ts.
    kind[17] = 0xC0;
    let mut header = body(&Record::SnapshotHeader(SnapshotHeader {
        version: SNAPSHOT_VERSION,
        head_seq: 0,
        sandboxes: 9,
        containers: 9,
    }));
    header[1] = SNAPSHOT_VERSION + 1;
    write(
        &dir,
        &[
            header,
            ev(1, EventKind::ContainerCreated(Box::new(secured("a")))),
            kind,
            vec![0x7E, 1, 2, 3],
            ev(
                3,
                EventKind::ContainerStarted {
                    id: cid("a"),
                    pid: 9,
                },
            ),
        ],
    );
    let (j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
    assert_eq!((r.records, r.unreadable, j.head_seq()), (5, 3, 3));
    let a = &j.state().containers[&cid("a")];
    assert_eq!((a.state, a.pid), (ContainerState::Running, 9));
    assert!(a.spec.privileged);
    assert!(j.state().unreadable_containers.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A sandbox flag bit a newer rt defined: the sandbox is quarantined with
/// its known flags; compaction waits until it is stopped.
#[test]
fn future_sandbox_flag_quarantines_the_sandbox() {
    let dir = tmpdir("sandbox-flag");
    let mut created = ev(1, EventKind::SandboxCreated(Box::new(sandbox())));
    // Flags: the last byte of a sandbox spec without user_ns.
    let last = created.len() - 1;
    if let Some(b) = created.get_mut(last) {
        *b |= 0x80;
    }
    write(&dir, &[created]);
    let (mut j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
    assert_eq!(r.unreadable, 1);
    let sb = &j.state().sandboxes[&pod("p1")];
    assert!(sb.spec.host_network && !sb.stopped);
    assert_eq!(sb.spec.hostname, "h");
    assert!(j.state().sandbox_unreadable(&pod("p1")).is_some());
    let e = j.compact().unwrap_err();
    assert!(e.to_string().contains("unreadable sandbox p1"), "{e}");
    j.append(EventKind::SandboxStopped(pod("p1")), 5).unwrap();
    j.compact().unwrap();
    j.append(EventKind::SandboxRemoved(pod("p1")), 6).unwrap();
    assert!(j.state().unreadable_sandboxes.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A container re-created under the same id (a fully readable spec) is no
/// longer quarantined.
#[test]
fn recreated_container_leaves_quarantine() {
    let dir = tmpdir("recreate");
    rollback_journal(&dir, &[FUTURE_TAG]);
    let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
    assert!(j.state().container_unreadable(&cid("future")).is_some());
    j.append(EventKind::ContainerRemoved(cid("future")), 9)
        .unwrap();
    assert_eq!(j.state().container_unreadable(&cid("future")), None);
    j.append(EventKind::ContainerCreated(Box::new(secured("future"))), 10)
        .unwrap();
    assert_eq!(j.state().container_unreadable(&cid("future")), None);
    assert!(j.state().containers[&cid("future")].spec.privileged);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The F-293 forward contract: an unknown container-scoped kind (`9..=63`)
/// quarantines the container its payload names, an unknown sandbox-scoped
/// kind (`64..=127`) the sandbox; neither is silently dropped.
#[test]
fn unknown_scoped_event_kinds_quarantine_their_object() {
    for (k, scoped_ctr) in [(9u8, true), (63, true), (64, false), (127, false)] {
        let dir = tmpdir(&format!("scoped-{k}"));
        // A newer rt's kind with an id-first payload: reuse a released
        // payload of the same scope and swap the kind byte.
        let mut future = if scoped_ctr {
            ev(4, EventKind::ContainerRemoved(cid("a")))
        } else {
            ev(4, EventKind::SandboxStopped(pod("p1")))
        };
        future[17] = k;
        future.extend_from_slice(&[1, 2, 3]);
        write(
            &dir,
            &[
                ev(1, EventKind::SandboxCreated(Box::new(sandbox()))),
                ev(2, EventKind::ContainerCreated(Box::new(secured("a")))),
                ev(
                    3,
                    EventKind::ContainerStarted {
                        id: cid("a"),
                        pid: 5,
                    },
                ),
                future,
            ],
        );
        let (j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!((r.unreadable, j.head_seq()), (1, 4), "kind {k}");
        let st = j.state();
        assert_eq!(
            st.container_unreadable(&cid("a")).is_some(),
            scoped_ctr,
            "kind {k}"
        );
        assert_eq!(
            st.sandbox_unreadable(&pod("p1")).is_some(),
            !scoped_ctr,
            "kind {k}"
        );
        // Not applied as anything it is not: the container is still there.
        assert_eq!(
            st.containers[&cid("a")].state,
            ContainerState::Running,
            "kind {k}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
