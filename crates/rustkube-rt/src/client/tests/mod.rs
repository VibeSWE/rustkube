use super::*;
use crate::api::{
    API_VERSION_V1, API_VERSION_V2, ContainerState, ExitInfo, ExitReason, ExitVia, SandboxState,
};
use crate::server::Conn;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType, socketpair,
};
use std::os::fd::AsFd;

mod idle;

fn sample_exited_draining() -> ContainerStatus {
    ContainerStatus {
        id: ContainerId::new("c-1").unwrap(),
        pod_uid: PodUid::new("p-1").unwrap(),
        name: "app".into(),
        state: ContainerState::Exited,
        pid: 99,
        created_ns: 10,
        started_ns: 20,
        exit: Some(ExitInfo {
            code: 0,
            signal: 0,
            reason: ExitReason::Completed,
            via: ExitVia::AnchorWaitid,
            oom_kills: 0,
            finished_ns: 30,
        }),
        log_path: "/var/log/pods/p-1/0.log".into(),
        log_incomplete: false,
        logs_drained: Some(false),
    }
}

fn client_from_fd(fd: OwnedFd) -> Client {
    Client {
        fd,
        path: None,
        connect_timeout: transport::CONNECT_TIMEOUT,
        recv_timeout: None,
        sandbox_v2: None,
        sandbox_status_supported: None,
        next_id: 1,
        buf: Vec::new(),
        scratch: Vec::new(),
        events: VecDeque::new(),
        proto: API_VERSION_V1,
        negotiated: false,
        subscribed: false,
        legacy_attach: false,
        legacy_exec: false,
        legacy_sized_exec: false,
        sized_exec_confirmed: false,
        legacy_status_exec: false,
        status_exec_confirmed: false,
        exec_owned_confirmed: false,
        resync: None,
    }
}

fn spawn_mock_peer(
    peer_fd: OwnedFd,
    advertised_version: u8,
    st: ContainerStatus,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut out = Vec::new();
        let sb = SandboxStatus {
            spec: SandboxSpec {
                pod_uid: PodUid::new("p-1").unwrap(),
                name: "web".into(),
                namespace: "default".into(),
                hostname: "web".into(),
                share_pid: false,
                host_network: false,
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            },
            state: SandboxState::Ready,
            created_ns: 5,
        };
        while let Ok(Some((n, _))) = transport::recv_frame(&peer_fd, &mut buf) {
            let (ver, frame) = api::decode_frame_version(&buf[..n]).unwrap();
            assert!(
                ver <= advertised_version,
                "client sent v{ver} frame to v{advertised_version} server"
            );
            let Frame::Request { req_id, req } = frame else {
                panic!("expected request");
            };
            match req {
                Request::Version => {
                    assert_eq!(ver, API_VERSION_V1, "Version probe must always use v1");
                    let resp = Response::Version {
                        api: advertised_version,
                        anchor_proto: 1,
                        generation: 1,
                        pid: 1,
                        exit_info: "test".into(),
                        resource_update: false,
                    };
                    assert!(api::encode_frame_version(
                        &mut out,
                        ver,
                        &Frame::Response { req_id, resp }
                    ));
                    transport::send_frame(&peer_fd, &out, &[]).unwrap();
                }
                Request::ContainerStatus(_) => {
                    let resp = Response::Status(Box::new(st.clone()));
                    assert!(api::encode_frame_version(
                        &mut out,
                        ver,
                        &Frame::Response { req_id, resp }
                    ));
                    transport::send_frame(&peer_fd, &out, &[]).unwrap();
                }
                Request::ListContainers(_) => {
                    let resp = Response::Containers {
                        list: vec![st.clone()],
                        more: false,
                    };
                    assert!(api::encode_frame_version(
                        &mut out,
                        ver,
                        &Frame::Response { req_id, resp }
                    ));
                    transport::send_frame(&peer_fd, &out, &[]).unwrap();
                }
                Request::SnapshotV2 if advertised_version < API_VERSION_V2 => {
                    let resp = Response::Error {
                        code: ErrorCode::Unsupported,
                        message: "v1 server".into(),
                    };
                    assert!(api::encode_frame_version(
                        &mut out,
                        ver,
                        &Frame::Response { req_id, resp }
                    ));
                    transport::send_frame(&peer_fd, &out, &[]).unwrap();
                }
                Request::SnapshotV2 => {
                    let c1 = Response::SnapshotChunkV2 {
                        sandboxes: vec![sb.clone()],
                        containers: vec![st.clone()],
                    };
                    assert!(api::encode_frame_version(
                        &mut out,
                        ver,
                        &Frame::Response { req_id, resp: c1 }
                    ));
                    transport::send_frame(&peer_fd, &out, &[]).unwrap();
                    let end = Response::SnapshotEnd { head_seq: 42 };
                    assert!(api::encode_frame_version(
                        &mut out,
                        ver,
                        &Frame::Response { req_id, resp: end }
                    ));
                    transport::send_frame(&peer_fd, &out, &[]).unwrap();
                }
                Request::Snapshot => {
                    let c1 = Response::SnapshotChunk {
                        sandboxes: vec![sb.clone()],
                        containers: vec![st.clone()],
                    };
                    assert!(api::encode_frame_version(
                        &mut out,
                        ver,
                        &Frame::Response { req_id, resp: c1 }
                    ));
                    transport::send_frame(&peer_fd, &out, &[]).unwrap();
                    let end = Response::SnapshotEnd { head_seq: 42 };
                    assert!(api::encode_frame_version(
                        &mut out,
                        ver,
                        &Frame::Response { req_id, resp: end }
                    ));
                    transport::send_frame(&peer_fd, &out, &[]).unwrap();
                }
                other => panic!("unexpected req: {other:?}"),
            }
        }
    })
}

#[test]
fn mixed_version_v2_client_against_v1_and_v2_servers() {
    let st = sample_exited_draining();

    // 1. v2 client <-> v1 server: negotiates down to v1, decodes Status/List/Snapshot cleanly.
    let (a, b) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let srv = spawn_mock_peer(b, API_VERSION_V1, st.clone());
    let mut client = client_from_fd(a);
    let got_st = client.container_status(st.id).unwrap();
    assert_eq!(client.proto_version(), API_VERSION_V1);
    assert_eq!(
        got_st.logs_drained, None,
        "v1 peer must decode unknown drain state (None), never Some(true)"
    );
    let got_list = client.list_containers(None).unwrap();
    assert_eq!(got_list.len(), 1);
    assert_eq!(got_list[0].logs_drained, None);
    let (sbs, ctrs, seq) = client.snapshot().unwrap();
    assert_eq!((sbs.len(), ctrs.len(), seq), (1, 1, 42));
    assert_eq!(ctrs[0].logs_drained, None);
    drop(client);
    srv.join().unwrap();

    // 2. v2 client <-> v2 server: upgrades to v2, preserves `logs_drained = Some(false)` on Exited!
    let (a, b) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let srv = spawn_mock_peer(b, API_VERSION_V2, st.clone());
    let mut client = client_from_fd(a);
    let got_st = client.container_status(st.id).unwrap();
    assert_eq!(client.proto_version(), API_VERSION_V2);
    assert_eq!(
        got_st.logs_drained,
        Some(false),
        "v2 must preserve logs_drained=Some(false) on Exited container"
    );
    let got_list = client.list_containers(None).unwrap();
    assert_eq!(got_list[0].logs_drained, Some(false));
    let (_, ctrs, _) = client.snapshot().unwrap();
    assert_eq!(ctrs[0].logs_drained, Some(false));
    drop(client);
    srv.join().unwrap();

    // 3. v1 client <-> v2 server Conn: Conn defaults/sticks to v1 and emits exact v1 Status bytes.
    let (a, b) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let mut conn = Conn::new(b, (0, 0));
    conn.proto = API_VERSION_V1;
    let mut scratch = Vec::new();
    conn.send(
        &Frame::Response {
            req_id: 9,
            resp: Response::Status(Box::new(st.clone())),
        },
        Vec::new(),
        &mut scratch,
    );
    let mut rbuf = Vec::new();
    let (n, _) = transport::recv_frame(&a, &mut rbuf).unwrap().unwrap();
    assert_eq!(rbuf[3], API_VERSION_V1);
    let (ver, frame) = api::decode_frame_version(&rbuf[..n]).unwrap();
    assert_eq!(ver, API_VERSION_V1);
    let Frame::Response {
        resp: Response::Status(dec),
        ..
    } = frame
    else {
        panic!("expected Status");
    };
    assert_eq!(dec.id, st.id);
    assert_eq!(dec.logs_drained, None);
}

#[test]
fn v1_client_send_exec_emits_v1_wire_header_with_fds() {
    use crate::api::API_VERSION_V1;
    use crate::server::Conn;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

    let (a, b) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let mut conn = Conn::new(b, (0, 0));
    conn.proto = API_VERSION_V1;
    let mut scratch = Vec::new();
    let mut rbuf = Vec::new();

    // Both Exec (UntilSent) and ExecOwned (UntilAck) must emit v1 wire
    // headers while delivering file descriptors to a v1 client.
    for (req_id, owned) in [(10_u32, false), (11_u32, true)] {
        let (fd1, fd2) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let (g_fd, _g_peer) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let guard = crate::server::ExecGuard::new(g_fd);
        let handoff = if owned {
            crate::server::ExecHandoff::UntilAck {
                req_id,
                guard,
                timeout: Duration::from_secs(5),
            }
        } else {
            crate::server::ExecHandoff::UntilSent(guard)
        };
        let flow = conn.send_exec(
            &Frame::Response {
                req_id,
                resp: Response::Exec {
                    pid: 4242,
                    tty: true,
                },
            },
            vec![fd1, fd2],
            handoff,
            &mut scratch,
        );
        assert_eq!(flow, crate::server::Flow::Drained);
        let (n, rx_fds) = transport::recv_frame(&a, &mut rbuf).unwrap().unwrap();
        assert_eq!(
            rbuf[3], API_VERSION_V1,
            "send_exec must use connection proto v1 (owned={owned})"
        );
        assert_eq!(rx_fds.len(), 2);
        let (ver, frame) = api::decode_frame_version(&rbuf[..n]).unwrap();
        assert_eq!(ver, API_VERSION_V1);
        assert_eq!(
            frame,
            Frame::Response {
                req_id,
                resp: Response::Exec {
                    pid: 4242,
                    tty: true,
                },
            }
        );
        if owned {
            assert!(conn.ack_exec(req_id));
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn mixed_version_client_falls_back_to_v1_list_sandboxes_and_snapshot() {
    let dir = std::env::temp_dir().join(format!("rk-rt-client-v1-compat-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("rt.sock");
    let listener = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    rustix::net::bind(&listener, &SocketAddrUnix::new(&sock).unwrap()).unwrap();
    rustix::net::listen(&listener, 8).unwrap();

    let expected_sb = SandboxStatus {
        spec: SandboxSpec {
            pod_uid: PodUid::new("pod-legacy").unwrap(),
            name: "app".into(),
            namespace: "default".into(),
            hostname: "app-host".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        },
        state: SandboxState::Ready,
        created_ns: 777,
    };
    let sb_for_srv = expected_sb.clone();

    // Simulate an OLD pre-userns runtime: closes the connection on any
    // unknown request op (ListSandboxesV2 / SnapshotV2), and replies with
    // pure v1 frames for Request::Version / Request::ListSandboxes / Request::Snapshot.
    let server = std::thread::spawn(move || {
        let mut served_list = false;
        let mut served_snap = false;
        while !(served_list && served_snap) {
            let conn = rustix::net::accept(&listener).unwrap();
            let mut buf = [0u8; 4096];
            while let Ok((n, _)) = rustix::net::recv(&conn, &mut buf, RecvFlags::empty()) {
                if n == 0 {
                    break;
                }
                match api::decode_frame(buf.get(..n).unwrap_or(&[])) {
                    Ok(Frame::Request {
                        req_id,
                        req: Request::Version,
                    }) => {
                        let mut out = Vec::new();
                        assert!(api::encode_frame(
                            &mut out,
                            &Frame::Response {
                                req_id,
                                resp: Response::Version {
                                    api: API_VERSION_V1,
                                    anchor_proto: 1,
                                    generation: 1,
                                    pid: 1,
                                    exit_info: "v1".into(),
                                    resource_update: false,
                                },
                            }
                        ));
                        rustix::net::send(&conn, &out, SendFlags::empty()).unwrap();
                    }
                    Ok(Frame::Request {
                        req_id,
                        req: Request::ListSandboxes,
                    }) => {
                        let mut out = Vec::new();
                        assert!(api::encode_frame(
                            &mut out,
                            &Frame::Response {
                                req_id,
                                resp: Response::Sandboxes {
                                    list: vec![sb_for_srv.clone()],
                                    more: false,
                                },
                            }
                        ));
                        rustix::net::send(&conn, &out, SendFlags::empty()).unwrap();
                        served_list = true;
                    }
                    Ok(Frame::Request {
                        req_id,
                        req: Request::Snapshot,
                    }) => {
                        let mut chunk = Vec::new();
                        assert!(api::encode_frame(
                            &mut chunk,
                            &Frame::Response {
                                req_id,
                                resp: Response::SnapshotChunk {
                                    sandboxes: vec![sb_for_srv.clone()],
                                    containers: Vec::new(),
                                },
                            }
                        ));
                        rustix::net::send(&conn, &chunk, SendFlags::empty()).unwrap();
                        let mut end = Vec::new();
                        assert!(api::encode_frame(
                            &mut end,
                            &Frame::Response {
                                req_id,
                                resp: Response::SnapshotEnd { head_seq: 9 },
                            }
                        ));
                        rustix::net::send(&conn, &end, SendFlags::empty()).unwrap();
                        served_snap = true;
                    }
                    // Old server drops connection on unknown v2 ops.
                    _ => break,
                }
            }
        }
    });

    let mut client = Client::connect(&sock).unwrap();
    let listed = client.list_sandboxes().unwrap();
    assert_eq!(listed, vec![expected_sb.clone()]);
    assert_eq!(client.sandbox_v2, Some(false));
    let (snap_sb, snap_cs, head) = client.snapshot().unwrap();
    assert_eq!(snap_sb, vec![expected_sb]);
    assert!(snap_cs.is_empty());
    assert_eq!(head, 9);

    drop(client);
    server.join().unwrap();
    std::fs::remove_dir_all(&dir).ok();
}

/// Answers each request with the next scripted `(response, fd count)` and
/// returns every request it received (`Version` probes are answered as a
/// v1 peer and not recorded).
fn spawn_scripted_peer(
    peer_fd: OwnedFd,
    script: Vec<(Response, usize)>,
) -> std::thread::JoinHandle<Vec<Request>> {
    std::thread::spawn(move || {
        let (mut buf, mut out, mut seen) = (Vec::new(), Vec::new(), Vec::new());
        let mut script = script.into_iter();
        while let Ok(Some((n, _))) = transport::recv_frame(&peer_fd, &mut buf) {
            let (ver, frame) = api::decode_frame_version(&buf[..n]).unwrap();
            let Frame::Request { req_id, req } = frame else {
                panic!("expected request");
            };
            let (resp, nfds) = if matches!(req, Request::Version) {
                let resp = Response::Version {
                    api: API_VERSION_V1,
                    anchor_proto: 1,
                    generation: 1,
                    pid: 1,
                    exit_info: "test".into(),
                    resource_update: false,
                };
                (resp, 0)
            } else {
                seen.push(req);
                script.next().expect("unscripted request")
            };
            let fds: Vec<OwnedFd> = (0..nfds)
                .map(|_| OwnedFd::from(std::fs::File::open("/dev/null").unwrap()))
                .collect();
            let borrowed: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
            assert!(api::encode_frame_version(
                &mut out,
                ver,
                &Frame::Response { req_id, resp }
            ));
            transport::send_frame(&peer_fd, &out, &borrowed).unwrap();
        }
        seen
    })
}

fn api_err_resp(code: ErrorCode) -> (Response, usize) {
    let message = "scripted".to_owned();
    (Response::Error { code, message }, 0)
}

fn pair() -> (OwnedFd, OwnedFd) {
    socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap()
}

/// Bug 2 regression (`kubectl exec -it -- stty size` saw `0 0`): a sized
/// TTY exec probes `ExecOwnedTty` support once (empty argv: nothing
/// runs), then carries the client's size so rt sizes the pty before fork.
#[test]
fn sized_tty_exec_probes_once_then_sends_exec_owned_tty() {
    let (a, b) = pair();
    let exec = (
        Response::Exec {
            pid: 4242,
            tty: true,
        },
        2,
    );
    let srv = spawn_scripted_peer(
        b,
        vec![
            api_err_resp(ErrorCode::NotFound), // ExecAck{0} probe: ExecOwned ok
            api_err_resp(ErrorCode::Unsupported), // ExecWithStatus probe: predates it
            api_err_resp(ErrorCode::InvalidArgument), // ExecOwnedTty probe
            exec.clone(),
            (Response::Ok, 0),
            exec,
            (Response::Ok, 0),
        ],
    );
    let mut client = client_from_fd(a);
    let id = ContainerId::new("c-1").unwrap();
    let argv = vec!["stty".to_owned(), "size".to_owned()];
    for _ in 0..2 {
        let session = client
            .exec_sized(id, argv.clone(), true, Some((43, 132)))
            .unwrap();
        assert_eq!((session.pid, session.stdio.len()), (4242, 1));
    }
    drop(client);
    let seen = srv.join().unwrap();
    assert_eq!(seen.len(), 7, "{seen:?}");
    assert!(matches!(seen[1], Request::ExecWithStatus { .. }));
    assert_eq!(
        seen[2],
        Request::ExecOwnedTty {
            id,
            argv: Vec::new(),
            rows: 1,
            cols: 1
        }
    );
    let sized = Request::ExecOwnedTty {
        id,
        argv,
        rows: 43,
        cols: 132,
    };
    assert_eq!((&seen[3], &seen[5]), (&sized, &sized));
    assert!(matches!(seen[4], Request::ExecAck { .. }));
}

/// An rt that knows [`Request::ExecWithStatus`] gets it (probed once with
/// an empty argv, nothing runs), carrying the tty size itself (no
/// `ExecOwnedTty` probe); a reply with `exit_relay` hands the LAST fd over
/// as the exit-status socket, the rest stay the classic stdio.
#[test]
fn exec_with_status_probes_once_and_splits_the_relay_fd() {
    let (a, b) = pair();
    let srv = spawn_scripted_peer(
        b,
        vec![
            api_err_resp(ErrorCode::NotFound), // ExecAck{0}: ExecOwned ok
            api_err_resp(ErrorCode::InvalidArgument), // ExecWithStatus probe
            (
                Response::ExecWithStatus {
                    pid: 11,
                    tty: false,
                    exit_relay: true,
                },
                5,
            ),
            (Response::Ok, 0),
            (
                Response::ExecWithStatus {
                    pid: 12,
                    tty: true,
                    exit_relay: false,
                },
                2,
            ),
            (Response::Ok, 0),
        ],
    );
    let mut client = client_from_fd(a);
    let id = ContainerId::new("c-1").unwrap();
    let argv = vec!["true".to_owned()];
    let piped = client.exec(id, argv.clone(), false).unwrap();
    assert_eq!((piped.pid, piped.stdio.len()), (11, 3));
    assert!(piped.exit_relay.is_some());
    let tty = client
        .exec_sized(id, argv.clone(), true, Some((24, 80)))
        .unwrap();
    assert_eq!((tty.pid, tty.stdio.len()), (12, 1));
    assert!(tty.exit_relay.is_none());
    drop(client);
    let seen = srv.join().unwrap();
    assert_eq!(seen.len(), 6, "{seen:?}");
    assert_eq!(
        seen[1],
        Request::ExecWithStatus {
            id,
            argv: Vec::new(),
            tty: false,
            rows: 0,
            cols: 0
        }
    );
    assert_eq!(
        seen[2],
        Request::ExecWithStatus {
            id,
            argv: argv.clone(),
            tty: false,
            rows: 0,
            cols: 0
        }
    );
    assert!(matches!(seen[3], Request::ExecAck { exec_req_id } if exec_req_id > 0));
    assert_eq!(
        seen[4],
        Request::ExecWithStatus {
            id,
            argv,
            tty: true,
            rows: 24,
            cols: 80
        }
    );
}

fn relay_session(relay: OwnedFd, pid: i32) -> ExecSession {
    let me = rustix::process::getpid();
    let pidfd = rustix::process::pidfd_open(me, rustix::process::PidfdFlags::empty()).unwrap();
    ExecSession::new(pid, pidfd, Vec::new(), Some(relay))
}

/// The relayed status: one record → the Kubernetes code (signal →
/// `128 + n`), read once and cached; no record yet → `None` without
/// blocking; EOF or a record for another pid → `None` for good.
#[test]
fn exit_relay_record_is_read_once_and_eof_means_unavailable() {
    let id = ContainerId::new("c-1").unwrap();
    let (r, w) = pair();
    let s = relay_session(r, 77);
    assert_eq!(s.try_exit_code(), None, "nothing relayed yet");
    assert!(crate::launch::relay_exit_status(w.as_fd(), id, 77, 9));
    assert_eq!(s.try_exit_code(), Some(137));
    drop(w);
    assert_eq!(s.try_exit_code(), Some(137), "cached after EOF");

    let (r, w) = pair();
    let s = relay_session(r, 78);
    assert!(crate::launch::relay_exit_status(w.as_fd(), id, 78, 3 << 8));
    assert_eq!(s.try_exit_code(), Some(3));

    let (r, w) = pair();
    let s = relay_session(r, 79);
    drop(w); // the relay died without a status
    assert_eq!(s.try_exit_code(), None);

    let (r, w) = pair();
    let s = relay_session(r, 80);
    assert!(crate::launch::relay_exit_status(w.as_fd(), id, 81, 0));
    assert_eq!(s.try_exit_code(), None, "a foreign pid is never taken");
}

/// An rt that refuses the sized request keeps working through the plain
/// `ExecOwned` (no size), and an unsized / non-TTY exec never probes.
#[test]
fn sized_tty_exec_falls_back_to_exec_owned_and_unsized_never_probes() {
    let (a, b) = pair();
    let srv = spawn_scripted_peer(
        b,
        vec![
            api_err_resp(ErrorCode::NotFound),
            api_err_resp(ErrorCode::Unsupported), // ExecWithStatus probe
            api_err_resp(ErrorCode::Unsupported),
            (Response::Exec { pid: 7, tty: true }, 2),
            (Response::Ok, 0),
        ],
    );
    let mut client = client_from_fd(a);
    let id = ContainerId::new("c-1").unwrap();
    let argv = vec!["sh".to_owned()];
    client
        .exec_sized(id, argv.clone(), true, Some((24, 80)))
        .unwrap();
    drop(client);
    let seen = srv.join().unwrap();
    assert_eq!(seen.len(), 5, "{seen:?}");
    assert!(matches!(seen[1], Request::ExecWithStatus { .. }));
    assert!(matches!(seen[2], Request::ExecOwnedTty { .. }));
    assert_eq!(
        seen[3],
        Request::ExecOwned {
            id,
            argv: argv.clone(),
            tty: true
        }
    );

    let (a, b) = pair();
    let srv = spawn_scripted_peer(
        b,
        vec![
            api_err_resp(ErrorCode::NotFound),
            api_err_resp(ErrorCode::Unsupported), // ExecWithStatus probe
            (Response::Exec { pid: 8, tty: true }, 2),
            (Response::Ok, 0),
        ],
    );
    let mut client = client_from_fd(a);
    client
        .exec_sized(id, argv.clone(), true, Some((0, 80)))
        .unwrap();
    drop(client);
    let seen = srv.join().unwrap();
    assert_eq!(seen.len(), 4, "{seen:?}");
    assert_eq!(
        seen[2],
        Request::ExecOwned {
            id,
            argv,
            tty: true
        }
    );
}

#[test]
fn create_container_with_fds_requires_v3_and_passes_scm_rights() {
    use crate::api::{API_VERSION_V3, MountSpec};
    use std::os::fd::AsFd as _;

    let pair = || {
        socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
    };
    let (r_fd, _w_fd) = rustix::pipe::pipe().unwrap();
    let make_spec = || ContainerSpec {
        id: Some(ContainerId::new("c-fd").unwrap()),
        pod_uid: Some(PodUid::new("p-fd").unwrap()),
        argv: vec!["/bin/true".into()],
        rootfs: "/r".into(),
        mounts: vec![MountSpec {
            source_root: "/tmp/host".into(),
            container_path: "/mnt".into(),
            root_identity: Some((1, 2)),
            host_path: true,
            source_fd: true,
            ..MountSpec::default()
        }],
        ..ContainerSpec::default()
    };

    // Against a v2 server, client negotiates v2 and refuses fd-passed mounts before sending.
    let (a, b) = pair();
    let srv_v2 = spawn_mock_peer(b, API_VERSION_V2, sample_exited_draining());
    let mut client = client_from_fd(a);
    let err = client
        .create_container_with_fds(make_spec(), &[r_fd.as_fd()])
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported, "{err}");
    assert_eq!(client.proto_version(), API_VERSION_V2);
    drop(client);
    srv_v2.join().unwrap();

    // Against a v3 server, client negotiates v3 and attaches the fds via SCM_RIGHTS.
    let (a, b) = pair();
    let srv_v3 = std::thread::spawn(move || {
        let mut rbuf = Vec::new();
        let mut wbuf = Vec::new();
        let mut got_fds = 0usize;
        while let Ok(Some((n, rx_fds))) = transport::recv_frame(&b, &mut rbuf) {
            let (ver, Frame::Request { req_id, req }) =
                api::decode_frame_version(&rbuf[..n]).unwrap()
            else {
                panic!("expected request");
            };
            let (reply_ver, resp) = match req {
                Request::Version => (
                    API_VERSION_V1,
                    Response::Version {
                        api: API_VERSION_V3,
                        anchor_proto: 1,
                        generation: 1,
                        pid: 1,
                        exit_info: String::new(),
                        resource_update: false,
                    },
                ),
                Request::CreateContainer(_) => {
                    assert_eq!(ver, API_VERSION_V3);
                    got_fds = rx_fds.len();
                    (API_VERSION_V3, Response::Ok)
                }
                other => panic!("unexpected req: {other:?}"),
            };
            assert!(api::encode_frame_version(
                &mut wbuf,
                reply_ver,
                &Frame::Response { req_id, resp }
            ));
            transport::send_frame(&b, &wbuf, &[]).unwrap();
        }
        got_fds
    });
    let mut client = client_from_fd(a);
    client
        .create_container_with_fds(make_spec(), &[r_fd.as_fd()])
        .unwrap();
    assert_eq!(client.proto_version(), API_VERSION_V3);
    drop(client);
    assert_eq!(srv_v3.join().unwrap(), 1);
}

/// F-295: a scripted rt on a unix socket: the `n`-th accepted
/// connection is served as the rt `rts[n]` (`(generation, pid)` in its
/// `Version` answer); every other request gets `answer(n, req)`, where
/// `None` drops the connection (an rt killed mid-request, or one that
/// predates the request). Returns the socket path and the server thread.
fn scripted_rt(
    tag: &str,
    rts: Vec<(u32, i32)>,
    answer: impl Fn(usize, &Request) -> Option<Response> + Send + 'static,
) -> (PathBuf, std::thread::JoinHandle<()>) {
    scripted_rt_api(tag, API_VERSION_V1, rts, answer)
}

/// [`scripted_rt`] whose `Version` reports API `api`.
fn scripted_rt_api(
    tag: &str,
    api: u8,
    rts: Vec<(u32, i32)>,
    answer: impl Fn(usize, &Request) -> Option<Response> + Send + 'static,
) -> (PathBuf, std::thread::JoinHandle<()>) {
    let dir = std::env::temp_dir().join(format!("rk-rt-f295-{tag}-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("rt.sock");
    let listener = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    rustix::net::bind(&listener, &SocketAddrUnix::new(&sock).unwrap()).unwrap();
    rustix::net::listen(&listener, 8).unwrap();
    let srv = std::thread::spawn(move || {
        for (n, (generation, pid)) in rts.into_iter().enumerate() {
            let conn = rustix::net::accept(&listener).unwrap();
            let mut buf = [0u8; 4096];
            while let Ok((len, _)) = rustix::net::recv(&conn, &mut buf, RecvFlags::empty()) {
                let Ok(Frame::Request { req_id, req }) =
                    api::decode_frame(buf.get(..len).unwrap_or(&[]))
                else {
                    break;
                };
                let resp = if matches!(req, Request::Version) {
                    Response::Version {
                        api,
                        anchor_proto: 1,
                        generation,
                        pid,
                        exit_info: "f295".into(),
                        resource_update: false,
                    }
                } else if let Some(r) = answer(n, &req) {
                    r
                } else {
                    break;
                };
                let mut out = Vec::new();
                assert!(api::encode_frame(
                    &mut out,
                    &Frame::Response { req_id, resp }
                ));
                rustix::net::send(&conn, &out, SendFlags::empty()).unwrap();
            }
        }
    });
    (sock, srv)
}

fn userns_sandbox() -> SandboxStatus {
    SandboxStatus {
        spec: SandboxSpec {
            pod_uid: PodUid::new("pod-userns").unwrap(),
            name: "app".into(),
            namespace: "default".into(),
            hostname: "app".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: Some(crate::api::UserNsMapping {
                host_start: 65_536,
                length: 65_536,
            }),
        },
        state: SandboxState::Ready,
        created_ns: 1,
    }
}

/// The scripted answer of an rt that serves both sandbox lists.
fn serve_lists(req: &Request) -> Option<Response> {
    let list = vec![userns_sandbox()];
    match req {
        Request::ListSandboxesV2 => Some(Response::SandboxesV2 { list, more: false }),
        Request::ListSandboxes => Some(Response::Sandboxes { list, more: false }),
        _ => None,
    }
}

/// F-295 (failing before: the drop downgraded the client to the v1 list
/// for good, which carries no `user_ns`): the rt is killed under the
/// first `ListSandboxesV2` of a fresh client and its successor (another
/// generation) serves the retried request.
#[test]
fn rt_killed_under_the_first_v2_list_never_downgrades() {
    let (sock, srv) = scripted_rt("killed", vec![(1, 100), (2, 200)], |n, req| {
        if n == 0 { None } else { serve_lists(req) }
    });
    let mut client = Client::connect(&sock).unwrap();
    let listed = client.list_sandboxes().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].spec.user_ns,
        userns_sandbox().spec.user_ns,
        "the hostUsers: false sandbox keeps its user namespace"
    );
    assert_eq!(client.sandbox_v2, Some(true));
    drop(client);
    srv.join().unwrap();
}

/// F-295: when the rt changes between the drop and the retried request's
/// drop (two restarts), nothing is decided: the call fails, the client
/// stays undecided and the next call gets the v2 list.
#[test]
fn rt_restarting_twice_leaves_v2_undecided() {
    let (sock, srv) = scripted_rt("twice", vec![(1, 100), (2, 200), (3, 300)], |n, req| {
        if n < 2 { None } else { serve_lists(req) }
    });
    let mut client = Client::connect(&sock).unwrap();
    assert!(
        client.list_sandboxes().is_err(),
        "undecided: the call fails"
    );
    assert_eq!(client.sandbox_v2, None, "never downgraded on a changed rt");
    let listed = client.list_sandboxes().unwrap();
    assert_eq!(listed[0].spec.user_ns, userns_sandbox().spec.user_ns);
    assert_eq!(client.sandbox_v2, Some(true));
    drop(client);
    srv.join().unwrap();
}

/// F-295: an explicit `Unsupported` answer is proof on its own.
#[test]
fn unsupported_v2_list_answer_downgrades() {
    let (sock, srv) = scripted_rt("unsupported", vec![(1, 100)], |_, req| match req {
        Request::ListSandboxesV2 => Some(Response::Error {
            code: ErrorCode::Unsupported,
            message: "unknown".into(),
        }),
        other => serve_lists(other),
    });
    let mut client = Client::connect(&sock).unwrap();
    let listed = client.list_sandboxes().unwrap();
    assert_eq!(listed[0].spec.user_ns, None, "v1 carries no user_ns");
    assert_eq!(client.sandbox_v2, Some(false));
    drop(client);
    srv.join().unwrap();
}

/// F-295 follow-up (failing before: a v3 rt dropping `ListSandboxesV2`
/// twice, or answering `Unsupported`, downgraded the client to v1): an
/// rt that reports API v3 or later never predates the v2 sandbox
/// requests, so the client stays undecided and reports an error.
#[test]
fn v3_rt_refusing_v2_lists_never_downgrades() {
    let (sock, srv) = scripted_rt_api(
        "v3-drops",
        api::API_VERSION_V3,
        vec![(1, 100), (1, 100), (1, 100)],
        |_, req| match req {
            Request::ListSandboxesV2 => None,
            other => serve_lists(other),
        },
    );
    let mut client = Client::connect(&sock).unwrap();
    let e = client.list_sandboxes().unwrap_err();
    assert!(e.to_string().contains("API v3+"), "{e}");
    assert_eq!(client.sandbox_v2, None, "a v3 rt is never downgraded to v1");
    drop(client);
    srv.join().unwrap();

    let (sock, srv) = scripted_rt_api(
        "v3-unsupported",
        api::API_VERSION_V3,
        vec![(1, 100)],
        |_, req| match req {
            Request::ListSandboxesV2 => Some(Response::Error {
                code: ErrorCode::Unsupported,
                message: "unknown".into(),
            }),
            other => serve_lists(other),
        },
    );
    let mut client = Client::connect(&sock).unwrap();
    assert!(client.list_sandboxes().is_err());
    assert_eq!(client.sandbox_v2, None, "a v3 rt is never downgraded to v1");
    drop(client);
    srv.join().unwrap();
}

/// F-295: the `ExecOwned` probe follows the same rule (failing before:
/// two drops by DIFFERENT rts set `legacy_exec`).
#[test]
fn exec_owned_probe_downgrades_only_for_the_same_rt() {
    let not_found = || {
        Some(Response::Error {
            code: ErrorCode::NotFound,
            message: "no such exec".into(),
        })
    };
    // Killed once: the successor answers.
    let (sock, srv) = scripted_rt("exec-killed", vec![(1, 100), (2, 200)], move |n, _| {
        if n == 0 { None } else { not_found() }
    });
    let mut client = Client::connect(&sock).unwrap();
    client.probe_exec_owned().unwrap();
    assert!(client.exec_owned_confirmed && !client.legacy_exec);
    drop(client);
    srv.join().unwrap();
    // Two drops by different rts: undecided, never legacy.
    let (sock, srv) = scripted_rt("exec-twice", vec![(1, 100), (2, 200), (3, 300)], |_, _| {
        None
    });
    let mut client = Client::connect(&sock).unwrap();
    assert!(client.probe_exec_owned().is_err());
    assert!(!client.legacy_exec, "never downgraded on a changed rt");
    drop(client);
    srv.join().unwrap();
    // Two drops by the same rt: it predates `ExecOwned`.
    let (sock, srv) = scripted_rt("exec-old", vec![(1, 100), (1, 100), (1, 100)], |_, _| None);
    let mut client = Client::connect(&sock).unwrap();
    client.probe_exec_owned().unwrap();
    assert!(client.legacy_exec);
    drop(client);
    srv.join().unwrap();
}

#[test]
fn release_idle_buffers_drops_oversized_frame_buffers() {
    // The receive buffer grows to fit the datagram, so send a list larger
    // than the idle limit instead of relying on a MAX_FRAME allocation.
    const SANDBOXES: usize = 256;
    let (sock, srv) = scripted_rt("idle-bufs", vec![(1, 100)], |_, req| match req {
        Request::ListSandboxesV2 => Some(Response::SandboxesV2 {
            list: vec![userns_sandbox(); SANDBOXES],
            more: false,
        }),
        _ => None,
    });
    let mut client = Client::connect(&sock).unwrap();
    assert_eq!(client.list_sandboxes().unwrap().len(), SANDBOXES);
    assert!(client.buf.len() > IDLE_BUF_CAP);
    client.scratch.resize(64 * 1024, 0);
    assert!(client.scratch.capacity() > IDLE_BUF_CAP);

    client.release_idle_buffers();
    assert_eq!(client.buf.capacity(), 0);
    assert_eq!(client.scratch.capacity(), 0);

    // Small reusable buffers (<= IDLE_BUF_CAP) are cleared without dropping.
    client.buf.reserve(1024);
    client.buf.extend_from_slice(&[1, 2, 3]);
    client.release_idle_buffers();
    assert!(client.buf.is_empty());
    assert!(client.buf.capacity() >= 1024);

    drop(client);
    srv.join().unwrap();
}
