//! Exit resolution against a slow or closed anchor link ([`Rt::try_resolve`]).

use super::*;
use std::time::Duration;

/// One running container whose pidfd fired `waited` ago on a kernel without
/// `PIDFD_INFO_EXIT` (the conformance host's 6.8), with no `Reaped` note read yet.
fn pending_exit(tag: &str, waited: Duration) -> (Rt, OwnedFd, PathBuf, ContainerId, usize) {
    let (mut rt, peer, dir) = crate::rt::testkit::rt(tag);
    rt.support = exitinfo::ExitInfoSupport::NoIoctl;
    let pod = PodUid::new("p1").unwrap();
    let id = ContainerId::new("c1").unwrap();
    let mut child = Command::new("/bin/true").spawn().unwrap();
    let pid = i32::try_from(child.id()).unwrap();
    let pidfd = rustix::process::pidfd_open(
        rustix::process::Pid::from_child(&child),
        rustix::process::PidfdFlags::empty(),
    )
    .unwrap();
    child.wait().unwrap();
    for ev in [
        EventKind::SandboxCreated(Box::new(crate::api::SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        })),
        EventKind::ContainerCreated(Box::new(ContainerSpec {
            id: Some(id),
            pod_uid: Some(pod),
            argv: vec!["/bin/true".into()],
            ..ContainerSpec::default()
        })),
        EventKind::ContainerStarted { id, pid },
    ] {
        rt.append(ev).unwrap();
    }
    let (out, _w0) = rustix::pipe::pipe().unwrap();
    let (err, _w1) = rustix::pipe::pipe().unwrap();
    let i = rt
        .adopt(id, pid, [pidfd, out, err], None, None, false, false)
        .unwrap();
    rt.slots[i].as_mut().unwrap().phase =
        Phase::Pending(Instant::now().checked_sub(waited).unwrap());
    (rt, peer, dir, id, i)
}

fn journaled_exit(rt: &Rt, id: &ContainerId) -> Option<(i32, ExitVia)> {
    let c = rt.journal.state().containers.get(id)?;
    c.exit.as_ref().map(|e| (e.code, e.via))
}

fn reaped_ok(rt: &Rt, peer: &OwnedFd, id: ContainerId) {
    let note = Msg {
        status: Some(0),
        ..Msg::for_id(Op::Reaped, id, rt.live(&id).unwrap().pid)
    };
    wire::send(peer, &note, &[]).unwrap();
}

/// Conformance under load (ConfigMap subpath, kernel 6.8): the anchor reaped the
/// container with status 0, but rt was busy past the deadline and finalized the exit
/// without reading the queued `Reaped` note: a false 137 `ContainerStatusUnknown`.
#[test]
fn stalled_rt_reads_queued_reaped_note_before_giving_up() {
    let (mut rt, peer, dir, id, i) = pending_exit("exitstall", Duration::from_secs(60));
    reaped_ok(&rt, &peer, id);
    assert!(rt.try_resolve(i));
    assert_eq!(journaled_exit(&rt, &id), Some((0, ExitVia::AnchorWaitid)));
    drop(std::fs::remove_dir_all(&dir));
}

/// The same false 137 when the anchor is the slow side: a live link keeps the exit
/// pending until the note lands.
#[test]
fn slow_anchor_keeps_exit_pending_until_reaped_note() {
    let (mut rt, peer, dir, id, i) = pending_exit("exitslow", Duration::from_secs(5));
    assert!(
        !rt.try_resolve(i),
        "no verdict while the anchor may be slow"
    );
    assert_eq!(journaled_exit(&rt, &id), None);
    reaped_ok(&rt, &peer, id);
    assert!(rt.anchor_ready());
    assert!(rt.try_resolve(i));
    assert_eq!(journaled_exit(&rt, &id), Some((0, ExitVia::AnchorWaitid)));
    drop(std::fs::remove_dir_all(&dir));
}

/// A status that never comes still settles as 137, but only over a live link: once the
/// anchor is gone the exit stays pending for the next rt, whose replay carries it.
#[test]
fn lost_exit_settles_only_over_a_live_anchor_link() {
    let (mut rt, peer, dir, id, i) = pending_exit("exitlost", Duration::from_secs(60));
    assert!(rt.try_resolve(i));
    assert_eq!(journaled_exit(&rt, &id), Some((137, ExitVia::Unknown)));
    drop(std::fs::remove_dir_all(&dir));
    drop(peer);

    let (mut rt, peer, dir, id, i) = pending_exit("exiteof", Duration::from_secs(60));
    // Not `drop`: a parallel test's `fork` can hold a dup of `peer` until its `exec`.
    rustix::net::shutdown(&peer, rustix::net::Shutdown::Both).unwrap();
    assert!(!rt.try_resolve(i));
    assert_eq!(journaled_exit(&rt, &id), None);
    drop(std::fs::remove_dir_all(&dir));
}
