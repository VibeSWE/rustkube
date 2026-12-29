//! Exited containers release their launch-only fields on live apply, replay
//! and snapshot reload.

use super::tests::{cid, exit, padded, test_devices, tmpdir};
use super::*;
use crate::api::Frame;

/// Retained heap capacity (in bytes) held by launch-only fields of `spec`.
fn launch_only_heap_bytes(spec: &ContainerSpec) -> usize {
    let vec_str = |v: &[String], cap: usize| {
        cap * std::mem::size_of::<String>() + v.iter().map(String::capacity).sum::<usize>()
    };
    let mounts_bytes = spec.mounts.capacity() * std::mem::size_of::<api::MountSpec>()
        + spec
            .mounts
            .iter()
            .map(|m| m.source_root.capacity() + m.sub_path.capacity() + m.container_path.capacity())
            .sum::<usize>();
    let devices_bytes = spec.devices.capacity() * std::mem::size_of::<api::DeviceSpec>()
        + spec
            .devices
            .iter()
            .map(|d| d.container_path.capacity())
            .sum::<usize>();
    let seccomp_bytes = match &spec.seccomp_profile {
        api::SeccompProfile::Localhost(p) => p.capacity(),
        api::SeccompProfile::Unconfined | api::SeccompProfile::RuntimeDefault => 0,
    };
    let apparmor_bytes = spec.apparmor_profile.as_ref().map_or(0, String::capacity);
    vec_str(&spec.argv, spec.argv.capacity())
        + vec_str(&spec.env, spec.env.capacity())
        + spec.working_dir.capacity()
        + spec.rootfs.capacity()
        + spec.groups.capacity() * std::mem::size_of::<u32>()
        + mounts_bytes
        + devices_bytes
        + seccomp_bytes
        + apparmor_bytes
}

fn rich_spec(id: &str) -> ContainerSpec {
    let mut s = padded(id, 16 * 1024);
    s.argv = vec![
        "/usr/bin/app".into(),
        "--flag".into(),
        "arg-payload".repeat(32),
    ];
    s.working_dir = "/srv/work/subdir".into();
    s.rootfs = "/var/lib/rk/rootfs/layer".into();
    s.readonly_rootfs = true;
    s.uid = 1000;
    s.gid = 1000;
    s.groups = vec![1001, 1002, 1003, 1004];
    s.no_new_privs = true;
    s.capabilities = 1 << 10;
    s.mounts = vec![api::MountSpec {
        source_root: "/var/lib/rk/kubelet/pods/p1/volumes/cfg".into(),
        sub_path: "nested/file".into(),
        container_path: "/etc/cfg".into(),
        read_only: true,
        subpath_symlinks_beneath: false,
        root_identity: Some((7, 42)),
        host_path: false,
        propagation: Default::default(),
        devices: false,
        source_fd: false,
        non_recursive_read_only: false,
    }];
    s.devices = test_devices();
    s.seccomp_profile = api::SeccompProfile::Localhost("profiles/audit.json".into());
    s.apparmor_profile = Some("rk-app-profile".into());
    s.stdin = true;
    s.stdin_once = true;
    s.tty = true;
    s.cpu_shares = 512;
    s.stop_signal = Some(10);
    s.oom_score_adj = Some(-500);
    s
}

fn assert_launch_fields_released(c: &ContainerRec, orig: &ContainerSpec) {
    assert_eq!(c.state, ContainerState::Exited);
    assert_eq!(launch_only_heap_bytes(&c.spec), 0);
    assert_eq!(c.spec.argv.capacity(), 0);
    assert_eq!(c.spec.env.capacity(), 0);
    assert_eq!(c.spec.working_dir.capacity(), 0);
    assert_eq!(c.spec.rootfs.capacity(), 0);
    assert_eq!(c.spec.groups.capacity(), 0);
    assert_eq!(c.spec.mounts.capacity(), 0);
    assert_eq!(c.spec.devices.capacity(), 0);
    assert_eq!(c.spec.seccomp_profile, api::SeccompProfile::Unconfined);
    assert_eq!(c.spec.apparmor_profile, None);
    // Status, recovery-drain, and scalar metadata stay intact.
    assert_eq!(c.spec.id, orig.id);
    assert_eq!(c.spec.pod_uid, orig.pod_uid);
    assert_eq!(c.spec.name, orig.name);
    assert_eq!(c.spec.log_path, orig.log_path);
    assert_eq!(c.spec.stdin, orig.stdin);
    assert_eq!(c.spec.stdin_once, orig.stdin_once);
    assert_eq!(c.spec.tty, orig.tty);
    assert_eq!(c.spec.stop_signal, orig.stop_signal);
    assert_eq!(c.spec.cpu_shares, orig.cpu_shares);
    assert_eq!(c.spec.oom_score_adj, orig.oom_score_adj);
}

/// Terminal `Exited` containers release their launch-only heap fields on
/// live apply, replay, and snapshot reload, while `Created` and `Running`
/// specs, replay-ring event payloads, isolation ledger matching, and
/// status/drain metadata stay completely intact.
#[test]
fn exited_container_releases_launch_only_heap_fields_across_replay_and_compact() {
    let dir = tmpdir("exited-trim");
    let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();

    let created_spec = rich_spec("c-created");
    let running_spec = rich_spec("c-running");
    let exited_spec = rich_spec("c-exited");
    assert!(launch_only_heap_bytes(&exited_spec) > 16 * 1024);

    j.append(
        EventKind::ContainerCreated(Box::new(created_spec.clone())),
        10,
    )
    .unwrap();
    j.append(
        EventKind::ContainerCreated(Box::new(running_spec.clone())),
        20,
    )
    .unwrap();
    j.append(
        EventKind::ContainerStarted {
            id: cid("c-running"),
            pid: 101,
        },
        21,
    )
    .unwrap();
    let exited_created = j
        .append(
            EventKind::ContainerCreated(Box::new(exited_spec.clone())),
            30,
        )
        .unwrap();
    assert_eq!(j.state().containers[&cid("c-exited")].spec, exited_spec);
    j.append(
        EventKind::ContainerStarted {
            id: cid("c-exited"),
            pid: 202,
        },
        31,
    )
    .unwrap();
    assert_eq!(j.state().containers[&cid("c-exited")].spec, exited_spec);

    let mut ledger = crate::isoledger::IsolationLedger::load_at(j.dir_fd(), j.state()).unwrap();
    ledger
        .record(cid("c-exited"), 30, crate::launch::Isolation::Full)
        .unwrap();

    j.append(
        EventKind::ContainerExited {
            id: cid("c-exited"),
            exit: exit(0),
        },
        32,
    )
    .unwrap();
    j.append(EventKind::ContainerLogIncomplete(cid("c-exited")), 33)
        .unwrap();

    let check_all = |j: &Journal, phase: &str| {
        assert_eq!(
            j.state().containers[&cid("c-created")].spec,
            created_spec,
            "{phase}: Created spec preserved"
        );
        assert_eq!(
            j.state().containers[&cid("c-running")].spec,
            running_spec,
            "{phase}: Running spec preserved"
        );
        let ex = &j.state().containers[&cid("c-exited")];
        assert_launch_fields_released(ex, &exited_spec);
        assert_eq!((ex.pid, ex.created_ns, ex.started_ns), (202, 30, 31));
        assert_eq!(ex.exit, Some(exit(0)));
        assert!(ex.log_incomplete);

        // Replay ring still carries the full original ContainerCreated event payload.
        let ring_ev = j.entry(exited_created.seq).expect("created event in ring");
        let Frame::Event(decoded) = api::decode_frame(&ring_ev.frame).unwrap() else {
            panic!("expected event frame");
        };
        assert_eq!(
            decoded.kind,
            EventKind::ContainerCreated(Box::new(exited_spec.clone())),
            "{phase}: replay ring preserves full ContainerCreated payload"
        );

        // Isolation ledger lookup by created_ns still matches the Exited container.
        let reloaded_ledger =
            crate::isoledger::IsolationLedger::load_at(j.dir_fd(), j.state()).unwrap();
        assert_eq!(
            reloaded_ledger.mode_of(&cid("c-exited"), ex.created_ns),
            Some(crate::launch::Isolation::Full),
            "{phase}: isolation ledger entry preserved"
        );
    };

    check_all(&j, "live");
    let uncompacted_size = j.file_size();
    drop(j);

    // Uncompacted reopen (event replay).
    let (mut j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
    assert_eq!(r.truncated_bytes, 0);
    check_all(&j, "replay");

    // Compacted snapshot reload.
    j.compact().unwrap();
    // Verify the compacted container snapshot record for `c-exited` is tiny
    // compared to its original >16 KiB spec.
    let mut encoded_exited = Vec::new();
    assert!(encode_record(
        &mut encoded_exited,
        &Record::Container(Box::new(j.state().containers[&cid("c-exited")].clone()))
    ));
    assert!(
        encoded_exited.len() < 512,
        "compacted exited snapshot record should be compact, got {} B",
        encoded_exited.len()
    );
    assert!(uncompacted_size > 16 * 1024);
    drop(j);

    let (j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
    assert_eq!(r.truncated_bytes, 0);
    check_all(&j, "compacted");
    drop(j);
    drop(std::fs::remove_dir_all(&dir));
}

/// Pre-existing compacted snapshots (legacy `127db85` and full current
/// layout) that stored full specs on `Exited` containers still decode
/// losslessly via [`decode_record`], release launch-only heap fields on
/// [`Journal::open`], and re-compact cleanly to a smaller file.
#[test]
fn legacy_exited_snapshots_release_launch_only_fields_on_reload() {
    use crate::api::pre_mount_fixtures as fx;

    let dir = tmpdir("legacy-exited-reload");
    drop(Journal::open(&dir, JournalLimits::default()).unwrap());

    let v127_body = fx::unhex(fx::V127_SNAPSHOT_ONE);
    let Record::Container(v127_rec) = decode_record(&v127_body).unwrap() else {
        panic!("expected container snapshot");
    };
    assert_eq!(v127_rec.state, ContainerState::Exited);
    assert!(launch_only_heap_bytes(&v127_rec.spec) > 0);

    let full_spec = rich_spec("c-old-full");
    let full_rec = ContainerRec {
        spec: full_spec.clone(),
        state: ContainerState::Exited,
        pid: 999,
        created_ns: 100,
        started_ns: 101,
        exit: Some(exit(1)),
        log_incomplete: true,
        as_of: 12,
    };
    let mut full_body = Vec::new();
    assert!(encode_record(
        &mut full_body,
        &Record::Container(Box::new(full_rec))
    ));
    assert!(full_body.len() > 16 * 1024);

    let mut hdr_body = Vec::new();
    assert!(encode_record(
        &mut hdr_body,
        &Record::SnapshotHeader(SnapshotHeader {
            version: SNAPSHOT_VERSION,
            head_seq: 12,
            sandboxes: 0,
            containers: 2,
        })
    ));

    let mut data = Vec::new();
    let mut framed = Vec::new();
    for b in [&hdr_body, &v127_body, &full_body] {
        frame_record(&mut framed, b);
        data.extend_from_slice(&framed);
    }
    let before_len = u64::try_from(data.len()).unwrap();
    std::fs::write(dir.join(JOURNAL_FILE), &data).unwrap();

    let (mut j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
    assert_eq!((r.records, r.unreadable, r.truncated_bytes), (3, 0, 0));

    let v127_id = v127_rec.spec.id.unwrap();
    assert_launch_fields_released(&j.state().containers[&v127_id], &v127_rec.spec);
    assert!(j.state().containers[&v127_id].log_incomplete);

    assert_launch_fields_released(&j.state().containers[&cid("c-old-full")], &full_spec);
    assert_eq!(j.state().containers[&cid("c-old-full")].exit, Some(exit(1)));

    j.compact().unwrap();
    let after_len = j.file_size();
    assert!(
        after_len + 16 * 1024 < before_len,
        "compacted journal should shrink after dropping exited launch fields: {before_len} -> {after_len}"
    );
    let state_before = j.state().clone();
    drop(j);

    let (reopened, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
    assert_eq!((r.unreadable, r.truncated_bytes), (0, 0));
    assert_eq!(reopened.state(), &state_before);
    drop(reopened);
    drop(std::fs::remove_dir_all(&dir));
}
