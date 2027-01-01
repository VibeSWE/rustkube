//! Compaction durability tests covering post-rename directory `fsync` failures,
//! retry success/failure, and pre-rename vs. post-rename error handling.

use std::os::unix::fs::MetadataExt as _;

use super::tests::{cid, lifecycle, tmpdir};
use super::*;

fn file_id(meta: &std::fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

#[test]
fn compaction_dir_sync_error_does_not_lose_accepted_events_on_reopen() {
    for block_retry in [false, true] {
        let dir = tmpdir("compact-dir-sync-replay");
        let limits = JournalLimits::default();
        let (mut j, _) = Journal::open(&dir, limits).unwrap();
        lifecycle(&mut j, "c1");
        let before = j.head_seq();
        // Reproduce an over-budget journal. The rename succeeds but the
        // parent directory fails to sync. The next append may retry compaction.
        j.max_bytes = 1;
        j.compact_with_dir_sync(|_| Err(io::Error::other("injected dir fsync EIO")))
            .expect_err("the sync error must reach the caller");
        assert_eq!(j.compactions(), 0, "retry blocked: {block_retry}");
        assert_eq!(j.write_errors(), 0, "retry blocked: {block_retry}");
        if block_retry {
            // Prevent a second rename from masking a stale file descriptor.
            std::fs::create_dir(dir.join("events.journal.tmp")).unwrap();
        }
        let result = j.append(EventKind::ContainerRemoved(cid("c1")), 5);
        let expected = result.as_ref().map_or(before, |ev| ev.seq);
        assert_eq!(j.head_seq(), expected);
        assert_eq!(
            j.compactions(),
            u64::from(!block_retry),
            "retry blocked: {block_retry}"
        );
        assert_eq!(j.write_errors(), 0, "retry blocked: {block_retry}");
        let expected_size = j.file_size();
        let expected_oldest = j.oldest_seq();
        let expected_state = j.state().clone();
        let expected_frames: Vec<(u64, Vec<u8>)> = (expected_oldest..=expected)
            .map(|seq| (seq, j.entry(seq).unwrap().frame.to_vec()))
            .collect();
        drop(j);

        let (reopened, report) = Journal::open(&dir, limits).unwrap();
        let replayed = reopened.head_seq();
        let still_present = reopened.state().containers.contains_key(&cid("c1"));
        assert_eq!(report.truncated_bytes, 0, "retry blocked: {block_retry}");
        assert_eq!(
            reopened.file_size(),
            expected_size,
            "retry blocked: {block_retry}"
        );
        assert_eq!(
            reopened.oldest_seq(),
            expected_oldest,
            "retry blocked: {block_retry}"
        );
        assert_eq!(
            reopened.state(),
            &expected_state,
            "retry blocked: {block_retry}"
        );
        for (seq, want) in expected_frames {
            assert_eq!(
                &*reopened.entry(seq).unwrap().frame,
                want.as_slice(),
                "retry blocked: {block_retry}, seq: {seq}"
            );
        }
        drop(reopened);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(replayed, expected, "retry blocked: {block_retry}");
        assert_eq!(still_present, result.is_err());
    }
}

#[test]
fn compact_propagates_dir_fsync_error_and_adopts_renamed_file() {
    let dir = tmpdir("compact-dir-fsync-err");
    let path = dir.join(JOURNAL_FILE);
    let tmp = dir.join("events.journal.tmp");
    let limits = JournalLimits::default();
    let (mut j, _) = Journal::open(&dir, limits).unwrap();
    let pod = PodUid::new("pod-dir-sync").unwrap();
    let sb = SandboxSpec {
        pod_uid: pod.clone(),
        name: "dir-sync".into(),
        namespace: "default".into(),
        hostname: "dir-sync".into(),
        share_pid: false,
        host_network: true,
        host_pid: false,
        host_ipc: false,
        user_ns: None,
    };
    j.append(EventKind::SandboxCreated(Box::new(sb)), 10)
        .unwrap();
    let compactions_before = j.compactions();
    let id_before = file_id(&j.file.metadata().unwrap());
    assert_eq!(id_before, file_id(&std::fs::metadata(&path).unwrap()));

    let err = j
        .compact_with_dir_sync(|_| Err(io::Error::other("injected dir fsync EIO")))
        .expect_err("dir fsync error must propagate");
    assert!(err.to_string().contains("injected dir fsync EIO"), "{err}");
    assert_eq!(
        j.compactions(),
        compactions_before,
        "compactions must not increment when dir fsync fails"
    );
    assert_eq!(j.write_errors(), 0);
    let visible_after_rename = std::fs::metadata(&path).unwrap();
    let id_after_rename = file_id(&visible_after_rename);
    assert_ne!(id_after_rename, id_before, "rename replaced the inode");
    assert_eq!(
        file_id(&j.file.metadata().unwrap()),
        id_after_rename,
        "live descriptor must adopt the renamed inode"
    );
    assert_eq!(
        j.file_size(),
        visible_after_rename.len(),
        "live journal size must match the renamed file"
    );

    // Retry failure (pre-rename staging blocked) keeps the adopted inode,
    // size, and counters unchanged.
    std::fs::create_dir(&tmp).unwrap();
    let retry_err = j
        .compact()
        .expect_err("blocked tmp staging must fail compaction");
    assert_eq!(
        retry_err.kind(),
        io::ErrorKind::AlreadyExists,
        "{retry_err}"
    );
    assert_eq!(j.compactions(), compactions_before);
    assert_eq!(file_id(&j.file.metadata().unwrap()), id_after_rename);
    assert_eq!(j.file_size(), visible_after_rename.len());
    std::fs::remove_dir(&tmp).unwrap();

    // A subsequent real compaction succeeds cleanly and increments the counter.
    j.compact().unwrap();
    assert_eq!(j.compactions(), compactions_before + 1);
    let visible_after_retry = std::fs::metadata(&path).unwrap();
    assert_eq!(
        file_id(&j.file.metadata().unwrap()),
        file_id(&visible_after_retry)
    );
    assert_eq!(j.file_size(), visible_after_retry.len());

    // Appending after recovery continues cleanly on the visible file.
    j.append(EventKind::SandboxStopped(pod.clone()), 11)
        .unwrap();
    let head = j.head_seq();
    let size = j.file_size();
    drop(j);
    let (reopened, report) = Journal::open(&dir, limits).unwrap();
    assert_eq!(report.truncated_bytes, 0);
    assert_eq!(reopened.head_seq(), head);
    assert_eq!(reopened.file_size(), size);
    assert!(reopened.state().sandboxes.get(&pod).unwrap().stopped);
    drop(reopened);
    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn compact_poisoned_pre_and_post_rename_errors() {
    let dir = tmpdir("compact-poison-dir-sync");
    let tmp = dir.join("events.journal.tmp");
    let limits = JournalLimits::default();
    let (mut j, _) = Journal::open(&dir, limits).unwrap();
    lifecycle(&mut j, "c1");
    let head_before = j.head_seq();
    let size_before = j.file_size();

    let _old = j.replace_file_for_test(
        std::fs::File::options()
            .write(true)
            .open("/dev/full")
            .unwrap(),
    );
    j.append(EventKind::ContainerRemoved(cid("c1")), 5)
        .unwrap_err();
    assert!(j.poisoned);
    assert_eq!(j.write_errors(), 1);

    // Pre-rename failure leaves the journal poisoned, size unchanged, and
    // never invokes dir_sync.
    std::fs::create_dir(&tmp).unwrap();
    let err = j
        .compact_with_dir_sync(|_| panic!("dir_sync must not run after pre-rename failure"))
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
    assert!(j.poisoned);
    assert_eq!(j.file_size(), size_before);
    assert_eq!(j.compactions(), 0);
    std::fs::remove_dir(&tmp).unwrap();

    // Post-rename dir_sync failure propagates the error without counting a
    // completed compaction, yet adopts the clean renamed file and clears
    // poisoned so the next append succeeds on the visible journal.
    let err = j
        .compact_with_dir_sync(|_| Err(io::Error::other("injected dir fsync EIO")))
        .unwrap_err();
    assert!(err.to_string().contains("injected dir fsync EIO"), "{err}");
    assert!(!j.poisoned);
    assert_eq!(j.compactions(), 0);
    assert_eq!(
        j.file_size(),
        std::fs::metadata(dir.join(JOURNAL_FILE)).unwrap().len()
    );

    let ev = j.append(EventKind::ContainerRemoved(cid("c1")), 6).unwrap();
    assert_eq!(ev.seq, head_before + 1);
    drop(j);

    let (reopened, report) = Journal::open(&dir, limits).unwrap();
    assert_eq!(report.truncated_bytes, 0);
    assert_eq!(reopened.head_seq(), head_before + 1);
    assert!(!reopened.state().containers.contains_key(&cid("c1")));
    drop(reopened);
    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn parse_accepts_ring_bytes_override() {
    let cfg = crate::rt::RtConfig::parse(
        [
            "--anchor",
            "a1",
            "--run-dir",
            "/run/rk-test",
            "--ring-events",
            "1024",
            "--ring-bytes",
            "524288",
            "--journal-max-bytes",
            "4194304",
        ]
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect(),
        1,
    )
    .unwrap();
    assert_eq!(cfg.journal.ring_events, 1024);
    assert_eq!(cfg.journal.ring_bytes, 524_288);
    assert_eq!(cfg.journal.max_bytes, 4_194_304);
}

#[test]
fn ring_stores_compact_container_created_while_state_keeps_full_spec() {
    let dir = tmpdir("compact-ring-created");
    let limits = JournalLimits::default();
    let (mut j, _) = Journal::open(&dir, limits).unwrap();
    let pod = PodUid::new("p1").unwrap();
    let id = cid("c-heavy");
    let mut spec = crate::api::ContainerSpec {
        id: Some(id),
        pod_uid: Some(pod.clone()),
        name: "c-heavy".to_owned(),
        ..crate::api::ContainerSpec::default()
    };
    spec.env = (0..8)
        .map(|i| format!("BIG_{i}={}", "v".repeat(2048)))
        .collect();
    spec.argv = vec!["/bin/app".into(), "--flag".into()];

    let ev = j
        .append(EventKind::ContainerCreated(Box::new(spec.clone())), 10)
        .unwrap();
    let ring_entry = j.entry(ev.seq).expect("ring entry");
    assert!(
        ring_entry.frame.len() < 512,
        "ring frame should omit heavy spec fields (got {} bytes)",
        ring_entry.frame.len()
    );
    let decoded = crate::api::decode_frame(&ring_entry.frame).unwrap();
    let crate::api::Frame::Event(ring_ev) = decoded else {
        panic!("expected Frame::Event");
    };
    let EventKind::ContainerCreated(ring_spec) = ring_ev.kind else {
        panic!("expected ContainerCreated");
    };
    assert_eq!(ring_spec.id, Some(id));
    assert_eq!(ring_spec.pod_uid.as_ref(), Some(&pod));
    assert!(ring_spec.env.is_empty() && ring_spec.argv.is_empty());
    let frame_before = ring_entry.frame.to_vec();
    // A crash before compaction leaves the full creation record on disk.
    // Reopening must restore the launch data without changing subscriber bytes.
    drop(j);
    let (mut j, _) = Journal::open(&dir, limits).unwrap();
    assert_eq!(&*j.entry(ev.seq).unwrap().frame, frame_before.as_slice());
    assert_eq!(j.state().containers[&id].spec.argv, spec.argv);
    // Active state still retains the full spec before and after compaction + reopen.
    assert_eq!(j.state().containers[&id].spec.env, spec.env);
    j.compact().unwrap();
    drop(j);
    let (reopened, _) = Journal::open(&dir, limits).unwrap();
    assert_eq!(reopened.state().containers[&id].spec.env, spec.env);
    assert_eq!(
        &*reopened.entry(ev.seq).unwrap().frame,
        frame_before.as_slice()
    );
    drop(reopened);
    drop(std::fs::remove_dir_all(&dir));
}
