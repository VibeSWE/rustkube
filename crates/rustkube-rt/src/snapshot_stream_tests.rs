//! Snapshot streaming: wire equality with whole-snapshot encoding, bounded
//! scratch memory, and early stop on disconnect.

use super::*;
use crate::api::{ContainerSpec, ContainerState, EventKind, SandboxSpec, SandboxState};
use crate::ids::{ContainerId, PodUid};

fn legacy_snapshot_frames(
    version: u8,
    req_id: u32,
    v2: bool,
    sb: &[SandboxStatus],
    cs: &[ContainerStatus],
    head_seq: u64,
) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    if v2 {
        chunk_frames_version(
            version,
            req_id,
            sb,
            &|sandboxes, _| Response::SnapshotChunkV2 {
                sandboxes,
                containers: Vec::new(),
            },
            &mut frames,
        );
        if !cs.is_empty() {
            chunk_frames_version(
                version,
                req_id,
                cs,
                &|containers, _| Response::SnapshotChunkV2 {
                    sandboxes: Vec::new(),
                    containers,
                },
                &mut frames,
            );
        }
    } else {
        chunk_frames_version(
            version,
            req_id,
            sb,
            &|sandboxes, _| Response::SnapshotChunk {
                sandboxes,
                containers: Vec::new(),
            },
            &mut frames,
        );
        if !cs.is_empty() {
            chunk_frames_version(
                version,
                req_id,
                cs,
                &|containers, _| Response::SnapshotChunk {
                    sandboxes: Vec::new(),
                    containers,
                },
                &mut frames,
            );
        }
    }
    let mut end = Vec::new();
    api::encode_frame_version(
        &mut end,
        version,
        &Frame::Response {
            req_id,
            resp: Response::SnapshotEnd { head_seq },
        },
    );
    frames.push(end);
    frames
}

fn test_sandbox_status(i: usize, name_len: usize) -> SandboxStatus {
    SandboxStatus {
        spec: SandboxSpec {
            pod_uid: PodUid::new(&format!("pod-{i}")).unwrap(),
            name: format!("sb-{i}-{}", "s".repeat(name_len)),
            namespace: "default".into(),
            hostname: format!("host-{i}"),
            share_pid: false,
            host_network: i.is_multiple_of(2),
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        },
        state: if i.is_multiple_of(3) {
            SandboxState::NotReady
        } else {
            SandboxState::Ready
        },
        created_ns: u64::try_from(i).unwrap() + 1,
    }
}

fn test_container_status(i: usize, name_len: usize, log_len: usize) -> ContainerStatus {
    ContainerStatus {
        id: ContainerId::new(&format!("ctr-{i}")).unwrap(),
        pod_uid: PodUid::new(&format!("pod-{}", i % 16)).unwrap(),
        name: format!("c-{i}-{}", "n".repeat(name_len)),
        state: ContainerState::Running,
        pid: i32::try_from(1000 + i).unwrap(),
        created_ns: u64::try_from(i).unwrap() + 10,
        started_ns: u64::try_from(i).unwrap() + 20,
        exit: None,
        log_path: format!("/var/log/pods/p/{i}/{}", "l".repeat(log_len)),
        log_incomplete: i.is_multiple_of(5),
        logs_drained: Some(false),
    }
}

#[test]
fn snapshot_streaming_matches_legacy_frames() {
    let sb_multi: Vec<SandboxStatus> = (0..150).map(|i| test_sandbox_status(i, 1200)).collect();
    let cs_multi: Vec<ContainerStatus> = (0..150)
        .map(|i| test_container_status(i, 600, 600))
        .collect();
    let sb_large = vec![
        test_sandbox_status(0, 30_000),
        test_sandbox_status(1, 30_000),
        test_sandbox_status(2, 30_000),
        test_sandbox_status(3, 30_000),
        test_sandbox_status(4, 30_000),
    ];
    let cs_large = vec![
        test_container_status(0, 28_000, 28_000),
        test_container_status(1, 28_000, 28_000),
        test_container_status(2, 28_000, 28_000),
    ];

    let cases: [(&str, &[SandboxStatus], &[ContainerStatus]); 5] = [
        ("empty", &[], &[]),
        ("sandboxes-only", &sb_multi[..5], &[]),
        ("containers-only", &[], &cs_multi[..5]),
        ("multi-chunk", &sb_multi, &cs_multi),
        ("large-rows", &sb_large, &cs_large),
    ];

    for version in [
        api::API_VERSION_V1,
        api::API_VERSION_V2,
        api::API_VERSION_V3,
    ] {
        for v2 in [false, true] {
            for (label, sb, cs) in cases {
                let req_id = 42;
                let head_seq = 9876;
                let want = legacy_snapshot_frames(version, req_id, v2, sb, cs, head_seq);
                let mut got = Vec::new();
                let mut scratch = Vec::new();
                let ok = stream_snapshot_frames(
                    SnapshotStream {
                        version,
                        req_id,
                        v2,
                        head_seq,
                    },
                    sb,
                    cs,
                    &mut scratch,
                    |frame| {
                        got.push(frame.to_vec());
                        true
                    },
                );
                assert!(ok, "{label} v{version} v2={v2}");
                assert_eq!(got, want, "{label} v{version} v2={v2}");
                assert!(
                    got.iter().all(|f| f.len() <= api::MAX_FRAME),
                    "{label} v{version} v2={v2}"
                );
                assert!(
                    scratch.capacity() <= crate::rt::SCRATCH_CAP_LIMIT,
                    "{label} v{version} v2={v2}: oversized scratch capacity not released ({})",
                    scratch.capacity()
                );
            }
        }
    }
}

#[test]
fn snapshot_streaming_encoder_scratch_stays_bounded() {
    let sb: Vec<SandboxStatus> = (0..320).map(|i| test_sandbox_status(i, 2000)).collect();
    let mut scratch = Vec::new();
    let mut total_bytes = 0usize;
    let mut chunks = 0usize;
    let mut max_cap = 0usize;
    let mk_sb = |sandboxes: Vec<SandboxStatus>, _| Response::SnapshotChunkV2 {
        sandboxes,
        containers: Vec::new(),
    };
    let ok =
        stream_chunk_frames_version(api::API_VERSION_V3, 11, &sb, &mk_sb, &mut scratch, |buf| {
            chunks += 1;
            total_bytes += buf.len();
            max_cap = max_cap.max(buf.capacity());
            true
        });
    assert!(ok);
    assert!(chunks >= 6, "expected multiple chunks, got {chunks}");
    assert!(
        total_bytes > 600 * 1024,
        "expected >600 KiB total encoded snapshot, got {total_bytes}"
    );
    assert!(
        max_cap < total_bytes / 2,
        "encoder scratch grew to {max_cap} B vs {total_bytes} B total"
    );
    crate::rt::reset_scratch(&mut scratch);
    assert!(scratch.capacity() <= crate::rt::SCRATCH_CAP_LIMIT);
}

#[test]
fn snapshot_streaming_draining_connection_has_bounded_encoder_memory() {
    use crate::server::Conn;
    use std::sync::mpsc;

    let (mut rt, _anchor, dir) = crate::rt::testkit::rt("snap-stream");
    for i in 0..160 {
        let pod = PodUid::new(&format!("p-{i}")).unwrap();
        let sb_spec = SandboxSpec {
            pod_uid: pod.clone(),
            name: format!("sb-{i}-{}", "a".repeat(2000)),
            namespace: "default".into(),
            hostname: format!("h-{i}"),
            share_pid: false,
            host_network: true,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        };
        rt.append(EventKind::SandboxCreated(Box::new(sb_spec)))
            .unwrap();
        let c_spec = ContainerSpec {
            id: Some(ContainerId::new(&format!("c-{i}")).unwrap()),
            pod_uid: Some(pod),
            name: format!("ctr-{i}-{}", "b".repeat(2000)),
            argv: vec!["/bin/true".into()],
            log_path: format!("/var/log/pods/p-{i}/c-{i}/{}", "c".repeat(2000)),
            ..ContainerSpec::default()
        };
        rt.append(EventKind::ContainerCreated(Box::new(c_spec)))
            .unwrap();
    }
    let want_sb = rt.sandbox_statuses(false).unwrap();
    let want_cs = rt.container_statuses(None);
    let head_seq = rt.journal.head_seq();
    let want_frames =
        legacy_snapshot_frames(api::API_VERSION_V3, 77, true, &want_sb, &want_cs, head_seq);
    let total_wire: usize = want_frames.iter().map(Vec::len).sum();
    assert!(
        want_frames.len() >= 10 && total_wire > 900 * 1024,
        "expected multi-chunk snapshot >900 KiB, got {} frames / {} B",
        want_frames.len(),
        total_wire
    );

    let (ours, peer) = rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    crate::util::set_nonblocking(&ours).unwrap();
    let mut conn = Conn::new(ours, (0, 1));
    conn.proto = api::API_VERSION_V3;
    let conn_idx = rt.conns.insert(conn).unwrap();

    let (tx, rx) = mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut got = Vec::new();
        let mut buf = Vec::new();
        while let Ok(Some((n, _fds))) = crate::transport::recv_frame(&peer, &mut buf) {
            let raw = buf.get(..n).unwrap_or_default().to_vec();
            let done = matches!(
                api::decode_frame_version(&raw),
                Ok((
                    _,
                    Frame::Response {
                        resp: Response::SnapshotEnd { .. },
                        ..
                    }
                ))
            );
            got.push(raw);
            if done {
                break;
            }
        }
        drop(tx.send(got));
    });

    rt.snapshot(conn_idx, 77, true);
    assert!(
        rt.scratch.capacity() <= crate::rt::SCRATCH_CAP_LIMIT,
        "rt.scratch kept oversized capacity: {}",
        rt.scratch.capacity()
    );
    // Drain any frames that briefly hit WouldBlock while the reader thread ran.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while rt.conns.get(conn_idx).is_some_and(|c| c.queued() > 0) {
        assert!(
            std::time::Instant::now() < deadline,
            "draining connection did not flush in time"
        );
        let flow = rt.conns.get_mut(conn_idx).unwrap().flush();
        rt.after_flow(conn_idx, flow);
        std::thread::yield_now();
    }
    assert!(
        rt.conns.get(conn_idx).is_some_and(|c| c.queued() == 0),
        "connection should remain open and drained"
    );
    let got_frames = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("reader did not finish");
    reader.join().unwrap();
    assert_eq!(got_frames, want_frames);

    drop(rt);
    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn snapshot_streaming_stops_on_disconnect_and_releases_scratch() {
    use crate::server::Conn;

    // 1. Mid-stream disconnect stops encoding immediately without SnapshotEnd.
    let sb: Vec<SandboxStatus> = (0..200).map(|i| test_sandbox_status(i, 1500)).collect();
    let cs: Vec<ContainerStatus> = (0..100)
        .map(|i| test_container_status(i, 1000, 1000))
        .collect();
    let mut scratch = Vec::new();
    let mut emitted = 0usize;
    let ok = stream_snapshot_frames(
        SnapshotStream {
            version: api::API_VERSION_V2,
            req_id: 9,
            v2: true,
            head_seq: 55,
        },
        &sb,
        &cs,
        &mut scratch,
        |_| {
            emitted += 1;
            emitted < 2
        },
    );
    assert!(!ok);
    assert_eq!(emitted, 2, "must stop immediately after emit returns false");
    assert!(
        scratch.capacity() <= crate::rt::SCRATCH_CAP_LIMIT,
        "oversized scratch must be released on disconnect ({})",
        scratch.capacity()
    );

    // 2. Real `Rt::snapshot` against a closed peer drops the connection and
    //    releases oversized scratch capacity.
    let (mut rt, _anchor, dir) = crate::rt::testkit::rt("snap-disc");
    for i in 0..80 {
        let pod = PodUid::new(&format!("d-{i}")).unwrap();
        let sb_spec = SandboxSpec {
            pod_uid: pod,
            name: format!("sb-{i}-{}", "x".repeat(2000)),
            namespace: "default".into(),
            hostname: format!("h-{i}"),
            share_pid: false,
            host_network: true,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        };
        rt.append(EventKind::SandboxCreated(Box::new(sb_spec)))
            .unwrap();
    }
    let (ours, peer) = rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    drop(peer);
    let conn_idx = rt.conns.insert(Conn::new(ours, (0, 1))).unwrap();
    rt.snapshot(conn_idx, 12, false);
    assert!(
        rt.conns.get(conn_idx).is_none(),
        "disconnected connection must be dropped"
    );
    assert!(rt.scratch.capacity() <= crate::rt::SCRATCH_CAP_LIMIT);

    // 3. Backpressure over-budget (`MAX_OUT_BYTES`) on a stalled peer drops
    //    the connection mid-snapshot and releases oversized scratch.
    for i in 80..420 {
        let pod = PodUid::new(&format!("d-{i}")).unwrap();
        let sb_spec = SandboxSpec {
            pod_uid: pod,
            name: format!("sb-{i}-{}", "y".repeat(28_000)),
            namespace: "default".into(),
            hostname: format!("h-{i}"),
            share_pid: false,
            host_network: true,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        };
        rt.append(EventKind::SandboxCreated(Box::new(sb_spec)))
            .unwrap();
    }
    let (ours2, _stalled_peer) = rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    let conn_idx2 = rt.conns.insert(Conn::new(ours2, (0, 1))).unwrap();
    rt.snapshot(conn_idx2, 13, true);
    assert!(
        rt.conns.get(conn_idx2).is_none(),
        "stalled connection exceeding MAX_OUT_BYTES must be dropped"
    );
    assert!(rt.scratch.capacity() <= crate::rt::SCRATCH_CAP_LIMIT);

    drop(rt);
    drop(std::fs::remove_dir_all(&dir));
}
