//! proptest strategies shared by the api and journal suites.
use super::*;
use proptest::prelude::*;

pub(crate) fn id() -> impl Strategy<Value = ContainerId> {
    "[A-Za-z0-9_][A-Za-z0-9._-]{0,20}".prop_map(|s| ContainerId::new(&s).unwrap())
}

pub(crate) fn pod() -> impl Strategy<Value = PodUid> {
    "[a-z0-9][a-z0-9-]{0,40}".prop_map(|s| PodUid::new(&s).unwrap())
}

pub(crate) fn exit() -> impl Strategy<Value = ExitInfo> {
    (
        any::<i32>(),
        0i32..64,
        prop_oneof![
            Just(ExitReason::Completed),
            Just(ExitReason::Error),
            Just(ExitReason::OomKilled),
            Just(ExitReason::Unknown)
        ],
        prop_oneof![
            Just(ExitVia::PidfdInfoExit),
            Just(ExitVia::AnchorWaitid),
            Just(ExitVia::Unknown),
            Just(ExitVia::Synthesized)
        ],
        any::<u64>(),
        any::<u64>(),
    )
        .prop_map(
            |(code, signal, reason, via, oom_kills, finished_ns)| ExitInfo {
                code,
                signal,
                reason,
                via,
                oom_kills,
                finished_ns,
            },
        )
}

pub(crate) fn spec() -> impl Strategy<Value = ContainerSpec> {
    (
        proptest::option::of(id()),
        proptest::option::of(pod()),
        ".{0,12}",
        proptest::collection::vec(".{0,8}", 0..4),
        proptest::collection::vec("[A-Z]{1,4}=.{0,6}", 0..4),
        proptest::collection::vec(any::<u32>(), 0..3),
        any::<(bool, bool, u32, u32, u64, u64, u32, u32, u32)>(),
        any::<(bool, bool, bool)>(),
    )
        .prop_map(
            |(id, pod_uid, name, argv, env, groups, t, st)| ContainerSpec {
                id,
                pod_uid,
                name,
                argv,
                env,
                working_dir: "/w".into(),
                rootfs: String::new(),
                readonly_rootfs: t.0,
                uid: t.2,
                gid: t.3,
                groups,
                no_new_privs: t.1,
                capabilities: t.4,
                memory_max: t.5,
                pids_max: t.6,
                cpu_quota_us: t.7,
                cpu_period_us: t.8,
                log_path: "/var/log/pods/x/0.log".into(),
                mounts: Vec::new(),
                stdin: st.0,
                stdin_once: st.1,
                tty: st.2,
                cpu_shares: 0,
                pid_target: None,
                seccomp_profile: SeccompProfile::Unconfined,
                privileged: false,
                unmasked_proc_mount: false,
                apparmor_profile: None,
                devices: Vec::new(),
                stop_signal: None,
                oom_score_adj: None,
                single_process_oom_kill: false,
                cpuset_cpus: String::new(),
            },
        )
}

pub(crate) fn event_kind() -> impl Strategy<Value = EventKind> {
    prop_oneof![
        (
            pod(),
            ".{0,8}",
            any::<bool>(),
            any::<bool>(),
            (any::<bool>(), any::<bool>()),
            proptest::option::of((any::<u32>(), any::<u32>()))
        )
            .prop_map(
                |(p, h, s, hn, (hp, hi), u)| EventKind::SandboxCreated(Box::new(SandboxSpec {
                    pod_uid: p,
                    name: "n".into(),
                    namespace: "ns".into(),
                    hostname: h,
                    share_pid: s,
                    host_network: hn,
                    host_pid: hp,
                    host_ipc: hi,
                    user_ns: u.map(|(host_start, length)| UserNsMapping { host_start, length }),
                }))
            ),
        pod().prop_map(EventKind::SandboxStopped),
        pod().prop_map(EventKind::SandboxRemoved),
        spec().prop_map(|s| EventKind::ContainerCreated(Box::new(s))),
        (id(), any::<i32>()).prop_map(|(id, pid)| EventKind::ContainerStarted { id, pid }),
        (id(), exit()).prop_map(|(id, exit)| EventKind::ContainerExited { id, exit }),
        id().prop_map(EventKind::ContainerRemoved),
        id().prop_map(EventKind::ContainerLogIncomplete),
    ]
}

pub(crate) fn event() -> impl Strategy<Value = Event> {
    (any::<u64>(), any::<u64>(), event_kind()).prop_map(|(seq, ts_ns, kind)| Event {
        seq,
        ts_ns,
        kind,
    })
}

pub(crate) fn status() -> impl Strategy<Value = ContainerStatus> {
    (
        id(),
        pod(),
        proptest::option::of(exit()),
        any::<(i32, u64, u64, bool, bool)>(),
    )
        .prop_map(|(id, pod_uid, exit, t)| ContainerStatus {
            id,
            pod_uid,
            name: "c".into(),
            state: if exit.is_some() {
                ContainerState::Exited
            } else {
                ContainerState::Running
            },
            pid: t.0,
            created_ns: t.1,
            started_ns: t.2,
            exit,
            log_path: "/l".into(),
            log_incomplete: t.3,
            logs_drained: Some(t.4),
        })
}

pub(crate) fn request() -> impl Strategy<Value = Request> {
    prop_oneof![
        Just(Request::Version),
        Just(Request::ListSandboxes),
        Just(Request::ListSandboxesV2),
        pod().prop_map(Request::SandboxStatus),
        Just(Request::ListSandboxesV3),
        Just(Request::Snapshot),
        Just(Request::SnapshotV2),
        Just(Request::Reexec),
        Just(Request::Capabilities),
        spec().prop_map(|s| Request::CreateContainer(Box::new(s))),
        id().prop_map(Request::StartContainer),
        (id(), any::<u32>()).prop_map(|(id, grace_ms)| Request::StopContainer { id, grace_ms }),
        id().prop_map(Request::RemoveContainer),
        proptest::option::of(pod()).prop_map(Request::ListContainers),
        id().prop_map(Request::ContainerStatus),
        id().prop_map(Request::Attach),
        (id(), any::<bool>()).prop_map(|(id, stdin)| Request::AttachStreams { id, stdin }),
        (id(), any::<u64>(), any::<u32>(), any::<u32>(), any::<u64>()).prop_map(
            |(id, m, q, p, s)| Request::UpdateContainerResources {
                id,
                memory_max: m,
                cpu_quota_us: q,
                cpu_period_us: p,
                cpu_shares: s,
            },
        ),
        (id(), "[0-9]{1,3}(,[0-9]{1,3}){0,3}")
            .prop_map(|(id, cpus)| Request::SetContainerCpuset { id, cpus }),
        (
            pod(),
            any::<u64>(),
            any::<u32>(),
            any::<u32>(),
            any::<u64>()
        )
            .prop_map(|(pod_uid, m, q, p, s)| Request::UpdatePodResources {
                pod_uid,
                memory_max: m,
                cpu_quota_us: q,
                cpu_period_us: p,
                cpu_shares: s,
            }),
        (
            id(),
            proptest::collection::vec(".{0,6}", 0..3),
            any::<bool>()
        )
            .prop_map(|(id, argv, tty)| Request::Exec { id, argv, tty }),
        (
            id(),
            proptest::collection::vec(".{0,6}", 0..3),
            any::<bool>()
        )
            .prop_map(|(id, argv, tty)| Request::ExecOwned { id, argv, tty }),
        (
            id(),
            proptest::collection::vec(".{0,6}", 0..3),
            any::<u16>(),
            any::<u16>()
        )
            .prop_map(|(id, argv, rows, cols)| Request::ExecOwnedTty {
                id,
                argv,
                rows,
                cols
            }),
        (
            id(),
            proptest::collection::vec(".{0,6}", 0..3),
            any::<bool>(),
            any::<u16>(),
            any::<u16>()
        )
            .prop_map(|(id, argv, tty, rows, cols)| Request::ExecWithStatus {
                id,
                argv,
                tty,
                rows,
                cols
            }),
        any::<u32>().prop_map(|exec_req_id| Request::ExecAck { exec_req_id }),
        any::<u64>().prop_map(|from_seq| Request::SubscribeEvents { from_seq }),
        (pod(), any::<u32>())
            .prop_map(|(pod_uid, grace_ms)| Request::StopSandbox { pod_uid, grace_ms }),
        pod().prop_map(Request::RemoveSandbox),
    ]
}

pub(crate) fn response() -> impl Strategy<Value = Response> {
    prop_oneof![
        Just(Response::Ok),
        ".{0,10}".prop_map(|m| Response::Error {
            code: ErrorCode::NotFound,
            message: m
        }),
        (proptest::collection::vec(status(), 0..3), any::<bool>())
            .prop_map(|(list, more)| Response::Containers { list, more }),
        status().prop_map(|s| Response::Status(Box::new(s))),
        (any::<i32>(), any::<bool>()).prop_map(|(pid, tty)| Response::Exec { pid, tty }),
        any::<u64>().prop_map(|bits| Response::Capabilities { bits }),
        (any::<i32>(), any::<bool>(), any::<bool>()).prop_map(|(pid, tty, exit_relay)| {
            Response::ExecWithStatus {
                pid,
                tty,
                exit_relay,
            }
        }),
        (any::<u64>(), any::<u64>()).prop_map(|(a, b)| Response::Subscribed {
            from_seq: a,
            head_seq: b
        }),
        (any::<u64>(), any::<u64>()).prop_map(|(a, b)| Response::ResyncRequired {
            oldest_seq: a,
            head_seq: b
        }),
        proptest::collection::vec(status(), 0..3).prop_map(|containers| {
            Response::SnapshotChunk {
                sandboxes: Vec::new(),
                containers,
            }
        }),
        any::<u64>().prop_map(|head_seq| Response::SnapshotEnd { head_seq }),
        any::<(bool, bool)>().prop_map(|(has_stdin, tty)| Response::Attach { has_stdin, tty }),
    ]
}
