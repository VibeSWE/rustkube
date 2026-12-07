//! Kubelet API request handlers (sandbox + container lifecycle, queries, streams).
//!
//! Every handler answers exactly once: immediately, or — for `StopContainer` /
//! `StopSandbox` — deferred until the exit is journaled ([`crate::supervise::Waiter`]).
//! Lists and snapshots are split into frames that each fit [`crate::api::MAX_FRAME`].

use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::Stdio;

use crate::api::{
    self, ContainerSpec, ContainerState, ContainerStatus, ErrorCode, EventKind, Frame, Request,
    Response, SandboxSpec, SandboxState, SandboxStatus,
};
use crate::emit;
use crate::ids::{self, ContainerId, PodUid};
use crate::journal::ContainerRec;
use crate::launch::{self, Isolation, LaunchSpec};
use crate::rt::Rt;
use crate::supervise::{ApiErr, WaitFor, Waiter, api_err};

/// Items per list frame before size-based splitting.
const LIST_CHUNK: usize = 64;
/// How long `RemoveContainer` drains a still-draining exited container in-line before
/// refusing with a retryable `FailedPrecondition`.
const REMOVE_DRAIN_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// P1-2: the first isolation field of `s` the active mode `iso` cannot
/// enforce, or `None`. `--isolation none` launches plain host processes: it
/// never applies a rootfs (or its read-only remount), bind mounts, a
/// uid/gid/supplementary-group identity or a capability set (`0` is the
/// full-isolation "drop every capability" contract). Such a spec is refused
/// at create **and** re-validated before every launch or exec of a
/// *persisted* container, so a journal written under `--isolation full` and
/// reopened under `--isolation none` never turns a confined container into
/// an unconfined host process. (`none` cannot create a spec carrying any of
/// these fields, so every such persisted spec came from a stricter mode.)
#[must_use]
pub fn isolation_violation(s: &ContainerSpec, iso: Isolation) -> Option<&'static str> {
    if iso == Isolation::Full {
        return None;
    }
    [
        (!s.rootfs.is_empty(), "rootfs"),
        (s.readonly_rootfs, "readOnlyRootFilesystem"),
        (!s.mounts.is_empty(), "mounts"),
        (s.uid != 0, "uid"),
        (s.gid != 0, "gid"),
        (!s.groups.is_empty(), "supplementary groups"),
        (s.capabilities != 0, "capability set"),
        (s.pid_target.is_some(), "pid_target"),
        (!s.seccomp_profile.is_unconfined(), "seccompProfile"),
        (s.privileged, "privileged"),
        (s.unmasked_proc_mount, "procMount"),
    ]
    .into_iter()
    .find_map(|(set, field)| set.then_some(field))
}

/// Validates a container spec against the runtime's isolation mode, including that
/// both its `ContainerCreated` event and its per-container compacted snapshot record
/// fit [`crate::journal::MAX_RECORD`] ([`crate::journal::container_fits`]), so a
/// container that was accepted can always be compacted.
///
/// # Errors
/// `InvalidArgument` with the reason.
pub fn validate_container_spec(s: &ContainerSpec, iso: Isolation) -> Result<(), ApiErr> {
    let bad = |m: &str| Err(api_err(ErrorCode::InvalidArgument, m));
    if s.id.is_none() || s.pod_uid.is_none() {
        return bad("id and pod_uid are required");
    }
    if s.argv.is_empty() || s.argv.iter().any(|a| a.contains('\0')) {
        return bad("argv must be non-empty and NUL-free");
    }
    if s.env
        .iter()
        .any(|e| e.contains('\0') || e.split_once('=').is_none_or(|(k, _)| k.is_empty()))
    {
        return bad("env entries must be KEY=VALUE");
    }
    for (what, p) in [
        ("rootfs", &s.rootfs),
        ("working_dir", &s.working_dir),
        ("log_path", &s.log_path),
    ] {
        if !p.is_empty() && !ids::is_normalized_absolute(Path::new(p)) {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                format!("{what} must be a normalized absolute path"),
            ));
        }
    }
    if let Some(field) = isolation_violation(s, iso) {
        return Err(api_err(
            ErrorCode::InvalidArgument,
            format!(
                "{field} requires --isolation full (rootfs and mounts require --isolation full)"
            ),
        ));
    }
    if s.readonly_rootfs && s.rootfs.is_empty() {
        // Host-binary mode has no root of its own to make read-only: refuse instead of
        // reporting a read-only root that is not.
        return bad("readonly_rootfs requires a rootfs");
    }
    if !s.mounts.is_empty() && s.rootfs.is_empty() {
        return bad("mounts require a rootfs");
    }
    for m in &s.mounts {
        if m.source_root.is_empty()
            || m.source_root.contains('\0')
            || !ids::is_normalized_absolute(Path::new(&m.source_root))
        {
            return bad("mount source_root must be a normalized absolute NUL-free path");
        }
        if !is_strict_relative(&m.sub_path) {
            return bad("mount sub_path must be relative without '.', '..' or empty components");
        }
        if m.container_path.is_empty()
            || m.container_path == "/"
            || m.container_path.contains('\0')
            || !ids::is_normalized_absolute(Path::new(&m.container_path))
        {
            return bad(
                "mount container_path must be a non-root normalized absolute NUL-free path",
            );
        }
        if m.is_legacy_unpinned() {
            // P1-1/P1-4: a mount without a pinned root identity is a path-only
            // (`127db85`) grant; it is never authorized for a launch.
            return bad(LEGACY_MOUNT_NEEDS_AUTHORIZATION);
        }
        if crate::launch::is_proc_destination(Path::new(&m.container_path)) {
            // P1-2: `/proc` is the kernel interface the read-only-root check and
            // the payload rely on; no volume may shadow any part of it.
            return bad("mount container_path must not be /proc or below it");
        }
        if crate::launch::is_cgroup_view_path(Path::new(&m.container_path)) {
            // The container's read-only `cgroup2` view (`/sys/fs/cgroup`) is
            // never covered by a volume (the launcher re-checks after resolution).
            return bad("mount container_path must not cover /sys/fs/cgroup");
        }
        // Any propagating mode (`HostToContainer` or `Bidirectional`, across
        // every volume type: `hostPath`, passed-fd, CSI publish, `emptyDir`,
        // etc.) requires an explicitly privileged container holding every
        // capability (`PRIVILEGED_CAPS`) and a writable mount; the sandbox's
        // user namespace is checked in `create_container` and the launcher
        // re-checks everything.
        if let Err(e) = crate::launch::check_mount_propagation(
            m.propagation,
            s.privileged,
            Some(s.capabilities),
            m.read_only,
            false,
        ) {
            return Err(api_err(ErrorCode::InvalidArgument, e.to_string()));
        }
    }
    let mut dsts: Vec<&str> = s.mounts.iter().map(|m| m.container_path.as_str()).collect();
    dsts.sort_unstable();
    if dsts.windows(2).any(|w| w.first() == w.get(1)) {
        // P1-3: two binds on one destination would leave the first one
        // shadowed (its final-destination mount-id check could never pass).
        return bad("duplicate mount container_path");
    }
    if s.cpu_period_us > 0
        && !(crate::cgroup::MIN_CPU_US..=crate::cgroup::MAX_CPU_PERIOD_US)
            .contains(&s.cpu_period_us)
    {
        return bad("cpu_period_us must be in 1000..=1000000");
    }
    if s.cpu_quota_us > 0 && s.cpu_quota_us < crate::cgroup::MIN_CPU_US {
        return bad("cpu_quota_us must be 0 or >= 1000");
    }
    if s.pid_target.is_some() && s.pid_target == s.id {
        return bad("pid_target cannot reference the container itself");
    }
    if let crate::api::SeccompProfile::Localhost(ref path) = s.seccomp_profile {
        return Err(api_err(
            ErrorCode::Unsupported,
            format!("seccompProfile Localhost({path:?}) is not supported by rustkube-rt"),
        ));
    }
    if !crate::journal::container_fits(s) {
        return bad(
            "request too large to journal: event or compacted snapshot record exceeds MAX_RECORD",
        );
    }
    Ok(())
}

/// A user-namespaced (`hostUsers: false`) sandbox never gets a
/// propagating (`HostToContainer` / `Bidirectional`) bind
/// ([`crate::launch::check_mount_propagation`]).
///
/// # Errors
/// `InvalidArgument`.
pub fn check_userns_propagation(s: &ContainerSpec) -> Result<(), ApiErr> {
    for m in &s.mounts {
        crate::launch::check_mount_propagation(
            m.propagation,
            s.privileged,
            Some(s.capabilities),
            m.read_only,
            true,
        )
        .map_err(|e| api_err(ErrorCode::InvalidArgument, e.to_string()))?;
    }
    Ok(())
}

/// Error text for a mount without a pinned `root_identity` (a path-only
/// grant decoded from a pre-confinement `127db85` record).
pub const LEGACY_MOUNT_NEEDS_AUTHORIZATION: &str = "mount has no pinned root_identity \
     (path-only grant from a pre-upgrade record): fresh kubelet authorization required, \
     recreate the container";

/// `true` for an empty path or a strictly relative one whose components are
/// all normal names (no `.`/`..`/empty components, no leading `/`, no NUL).
#[must_use]
pub fn is_strict_relative(p: &str) -> bool {
    p.is_empty()
        || (p.len() <= 4096
            && !p.contains('\0')
            && p.split('/')
                .all(|c| !c.is_empty() && c != "." && c != ".." && c.len() <= 255))
}

/// Strict `--volume-root` confinement with NO `host_path` exemption:
/// * every path-based mount (`!m.source_fd`) requires rt's `--volume-root`,
///   must NOT have `m.host_path` set (path-based `hostPath` requests are
///   rejected, never exempted), and its `source_root` must lie strictly below
///   `--volume-root` (re-opened from the pinned `--volume-root` fd at every
///   launch);
/// * every fd-passed mount (`m.source_fd == true`) is authorized by the
///   kubelet-supplied `SCM_RIGHTS` file descriptor (never opened by pathname
///   in rt or the launcher); `passed_fds` must match the exact count of
///   `source_fd == true` mounts.
///
/// Checked at create and again at every start (against the current flags and
/// live passed fds).
///
/// # Errors
/// `InvalidArgument` with the reason.
pub fn validate_mount_roots(
    s: &ContainerSpec,
    volume_root: Option<&Path>,
    passed_fds: usize,
) -> Result<(), ApiErr> {
    let expected_fds = s.mounts.iter().filter(|m| m.source_fd).count();
    if passed_fds != expected_fds {
        return Err(api_err(
            ErrorCode::InvalidArgument,
            format!(
                "mount source_fd count mismatch: spec requires {expected_fds} passed fd(s), got {passed_fds}"
            ),
        ));
    }
    for m in &s.mounts {
        if m.source_fd {
            continue;
        }
        if m.host_path {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                format!(
                    "hostPath mount source_root {:?} requires a passed source fd (source_fd=true); path-based hostPath mounts are not exempted from --volume-root",
                    m.source_root
                ),
            ));
        }
        let Some(root) = volume_root else {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                "mounts require rt --volume-root (none configured: bind mounts disabled)",
            ));
        };
        let src = Path::new(&m.source_root);
        if !ids::is_strictly_below(src, root) {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                format!(
                    "mount source_root {:?} is not strictly below rt --volume-root",
                    m.source_root
                ),
            ));
        }
    }
    Ok(())
}

/// Validates a sandbox spec (hostname: `[A-Za-z0-9.-]{1,64}`, or empty when
/// `host_network` is true to preserve the host's hostname).
///
/// # Errors
/// `InvalidArgument` / `Unsupported`.
pub fn validate_sandbox_spec(s: &SandboxSpec) -> Result<(), ApiErr> {
    if s.share_pid {
        return Err(api_err(
            ErrorCode::Unsupported,
            "shared pid namespace is not supported",
        ));
    }
    if s.host_network && s.user_ns.is_some() {
        // Upstream forbids `hostNetwork` with `hostUsers: false`.
        return Err(api_err(
            ErrorCode::InvalidArgument,
            "host network sandbox cannot use a pod user namespace",
        ));
    }
    let h = s.hostname.as_bytes();
    // An empty hostname under `hostNetwork` keeps the host's hostname.
    if (h.is_empty() && !s.host_network)
        || h.len() > 64
        || !h
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'-')
    {
        return Err(api_err(
            ErrorCode::InvalidArgument,
            "hostname must match [A-Za-z0-9.-]{1,64}",
        ));
    }
    if let Some(u) = s.user_ns {
        if let Err(why) = crate::userns::validate_mapping(u) {
            return Err(api_err(ErrorCode::InvalidArgument, why));
        }
    }
    Ok(())
}

/// Splits `items` into frames that each encode within `MAX_FRAME` at [`api::API_VERSION`];
/// `mk(chunk, last)`.
pub fn chunk_frames<T: Clone>(
    req_id: u32,
    items: &[T],
    mk: &dyn Fn(Vec<T>, bool) -> Response,
    out: &mut Vec<Vec<u8>>,
) {
    chunk_frames_version(api::API_VERSION, req_id, items, mk, out);
}

/// Splits `items` into frames that each encode within `MAX_FRAME` at protocol `version`;
/// `mk(chunk, last)`.
pub fn chunk_frames_version<T: Clone>(
    version: u8,
    req_id: u32,
    items: &[T],
    mk: &dyn Fn(Vec<T>, bool) -> Response,
    out: &mut Vec<Vec<u8>>,
) {
    let mut scratch = Vec::new();
    let mut rest = items;
    if rest.is_empty() {
        api::encode_frame_version(
            &mut scratch,
            version,
            &Frame::Response {
                req_id,
                resp: mk(Vec::new(), true),
            },
        );
        out.push(scratch);
        return;
    }
    while !rest.is_empty() {
        let mut n = rest.len().min(LIST_CHUNK);
        loop {
            let (head, tail) = rest.split_at(n);
            let resp = mk(head.to_vec(), tail.is_empty());
            api::encode_frame_version(&mut scratch, version, &Frame::Response { req_id, resp });
            if scratch.len() <= api::MAX_FRAME || n == 1 {
                out.push(std::mem::take(&mut scratch));
                rest = tail;
                break;
            }
            n /= 2;
        }
    }
}

/// Maps a refused journal append to the API error (`InvalidInput` = does not fit).
#[cold]
#[inline(never)]
fn journal_err(e: &std::io::Error) -> ApiErr {
    if e.kind() == std::io::ErrorKind::InvalidInput {
        api_err(
            ErrorCode::InvalidArgument,
            format!("request too large to journal: {e}"),
        )
    } else {
        api_err(ErrorCode::Internal, format!("journal: {e}"))
    }
}

fn container_status(
    rec: &ContainerRec,
    id: ContainerId,
    incomplete: bool,
    logs_drained: bool,
) -> Option<ContainerStatus> {
    Some(ContainerStatus {
        id,
        pod_uid: rec.spec.pod_uid.clone()?,
        name: rec.spec.name.clone(),
        state: rec.state,
        pid: rec.pid,
        created_ns: rec.created_ns,
        started_ns: rec.started_ns,
        exit: rec.exit,
        log_path: rec.spec.log_path.clone(),
        log_incomplete: incomplete,
        logs_drained: Some(logs_drained),
    })
}

impl Rt {
    fn conn_proto(&self, i: usize) -> u8 {
        self.conns.get(i).map_or(api::API_VERSION_V1, |c| c.proto)
    }

    /// Queues one response (+ fds) on connection `i`.
    pub(crate) fn reply(&mut self, i: usize, req_id: u32, resp: Response, fds: Vec<OwnedFd>) {
        let flow = match self.conns.get_mut(i) {
            Some(c) => c.send(&Frame::Response { req_id, resp }, fds, &mut self.scratch),
            None => return,
        };
        self.after_flow(i, flow);
    }

    /// Queues an exec response (+ fds) on connection `i` with runtime-side kill
    /// ownership: if sending fails or the connection drops before handoff
    /// completes (and, for `owned`, before [`Request::ExecAck`] arrives), the
    /// exec'd process is immediately `SIGKILL`ed via its pidfd.
    fn reply_exec(
        &mut self,
        i: usize,
        req_id: u32,
        resp: Response,
        fds: Vec<OwnedFd>,
        owned: bool,
    ) {
        let guard = match fds.first().map(OwnedFd::try_clone) {
            Some(Ok(pidfd)) => crate::server::ExecGuard::new(pidfd),
            _ => {
                if let Some(pidfd) = fds.first() {
                    let _ =
                        rustix::process::pidfd_send_signal(pidfd, rustix::process::Signal::KILL);
                }
                return self.reply_result(
                    i,
                    req_id,
                    Err(api_err(ErrorCode::Internal, "dup exec pidfd failed")),
                );
            }
        };
        let handoff = if owned {
            crate::server::ExecHandoff::UntilAck {
                req_id,
                guard,
                timeout: crate::server::EXEC_ACK_TIMEOUT,
            }
        } else {
            crate::server::ExecHandoff::UntilSent(guard)
        };
        let flow = match self.conns.get_mut(i) {
            Some(c) => c.send_exec(
                &Frame::Response { req_id, resp },
                fds,
                handoff,
                &mut self.scratch,
            ),
            // Connection already closed: dropping `handoff` SIGKILLs the exec process.
            None => return,
        };
        self.after_flow(i, flow);
    }

    fn reply_raw(&mut self, i: usize, frames: Vec<Vec<u8>>) {
        for f in frames {
            let flow = match self.conns.get_mut(i) {
                Some(c) => c.push_raw(f.into_boxed_slice(), Vec::new()),
                None => return,
            };
            self.after_flow(i, flow);
        }
    }

    fn reply_result(&mut self, i: usize, req_id: u32, r: Result<Response, ApiErr>) {
        let resp = r.unwrap_or_else(|(code, message)| Response::Error { code, message });
        self.reply(i, req_id, resp, Vec::new());
    }

    /// Dispatches one request (plus any `SCM_RIGHTS` fds attached to it).
    pub(crate) fn handle(&mut self, i: usize, req_id: u32, req: Request, fds: Vec<OwnedFd>) {
        if !matches!(req, Request::CreateContainer(_)) && !fds.is_empty() {
            drop(fds);
            self.reply_result(
                i,
                req_id,
                Err(api_err(
                    ErrorCode::InvalidArgument,
                    "unexpected file descriptors attached to request",
                )),
            );
            return;
        }
        match req {
            Request::Version => {
                let resp = Response::Version {
                    api: api::API_VERSION,
                    anchor_proto: crate::wire::VERSION,
                    generation: self.cfg.generation,
                    pid: rustix::process::getpid().as_raw_nonzero().get(),
                    exit_info: self.support.as_str().to_owned(),
                    resource_update: self.cfg.isolation == Isolation::Full,
                };
                self.reply(i, req_id, resp, Vec::new());
            }
            Request::CreateSandbox(spec) => {
                let r = self.create_sandbox(&spec).map(|()| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            Request::StopSandbox { pod_uid, grace_ms } => {
                self.stop_sandbox(i, req_id, &pod_uid, grace_ms);
            }
            Request::RemoveSandbox(pod) => {
                let r = self.remove_sandbox(&pod).map(|()| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            Request::ListSandboxes => {
                let list = self.sandbox_statuses();
                let ver = self.conn_proto(i);
                let mut frames = Vec::new();
                chunk_frames_version(
                    ver,
                    req_id,
                    &list,
                    &|list, last| Response::Sandboxes { list, more: !last },
                    &mut frames,
                );
                self.reply_raw(i, frames);
            }
            Request::ListSandboxesV2 => {
                let list = self.sandbox_statuses();
                let mut frames = Vec::new();
                chunk_frames(
                    req_id,
                    &list,
                    &|list, last| Response::SandboxesV2 { list, more: !last },
                    &mut frames,
                );
                self.reply_raw(i, frames);
            }
            Request::CreateContainer(spec) => {
                let ver = self.conn_proto(i);
                let r = self
                    .create_container(*spec, fds, ver)
                    .map(|()| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            Request::StartContainer(id) => {
                let r = self.start_container(id).map(|_| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            Request::StopContainer { id, grace_ms } => self.stop_container(i, req_id, id, grace_ms),
            Request::RemoveContainer(id) => {
                let r = self.remove_container(&id).map(|()| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            other => self.handle_query(i, req_id, other),
        }
    }

    fn handle_query(&mut self, i: usize, req_id: u32, req: Request) {
        match req {
            Request::ListContainers(pod) => {
                let list = self.container_statuses(pod.as_ref());
                let ver = self.conn_proto(i);
                let mut frames = Vec::new();
                chunk_frames_version(
                    ver,
                    req_id,
                    &list,
                    &|list, last| Response::Containers { list, more: !last },
                    &mut frames,
                );
                self.reply_raw(i, frames);
            }
            Request::ContainerStatus(id) => {
                let r = self
                    .container_statuses(None)
                    .into_iter()
                    .find(|s| s.id == id)
                    .map(|s| Response::Status(Box::new(s)))
                    .ok_or_else(|| api_err(ErrorCode::NotFound, "no such container"));
                self.reply_result(i, req_id, r);
            }
            Request::Exec { id, argv, tty } => {
                let r = self.exec(id, argv, tty);
                self.finish_exec(i, req_id, tty, false, r);
            }
            Request::ExecOwned { id, argv, tty } => {
                let r = self.exec(id, argv, tty);
                self.finish_exec(i, req_id, tty, true, r);
            }
            Request::ExecOwnedTty {
                id,
                argv,
                rows,
                cols,
            } => {
                let r = self.exec_sized(id, argv, true, Some((rows, cols)));
                self.finish_exec(i, req_id, true, true, r);
            }
            Request::ExecAck { exec_req_id } => self.handle_exec_ack(i, req_id, exec_req_id),
            Request::Attach(id) => match self.attach_legacy(&id) {
                Ok(fd) => self.reply(i, req_id, Response::Ok, vec![fd]),
                Err(e) => self.reply_result(i, req_id, Err(e)),
            },
            Request::AttachStreams { id, stdin } => match self.attach_streams(&id, stdin) {
                Ok((fds, has_stdin, tty)) => {
                    self.reply(i, req_id, Response::Attach { has_stdin, tty }, fds);
                }
                Err(e) => self.reply_result(i, req_id, Err(e)),
            },
            Request::UpdateContainerResources {
                id,
                memory_max,
                cpu_quota_us,
                cpu_period_us,
                cpu_shares,
            } => {
                let limits = crate::cgroup::LeafLimits {
                    memory_max,
                    pids_max: 0,
                    cpu_quota_us,
                    cpu_period_us,
                    cpu_shares,
                };
                let r = self
                    .update_container_resources(&id, &limits)
                    .map(|()| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            Request::UpdatePodResources {
                pod_uid,
                memory_max,
                cpu_quota_us,
                cpu_period_us,
                cpu_shares,
            } => {
                let limits = crate::cgroup::LeafLimits {
                    memory_max,
                    pids_max: 0,
                    cpu_quota_us,
                    cpu_period_us,
                    cpu_shares,
                };
                let r = self
                    .update_pod_resources(&pod_uid, &limits)
                    .map(|()| Response::Ok);
                self.reply_result(i, req_id, r);
            }
            Request::SubscribeEvents { from_seq } => self.subscribe(i, req_id, from_seq),
            Request::Snapshot => self.snapshot(i, req_id, false),
            Request::SnapshotV2 => self.snapshot(i, req_id, true),
            Request::Reexec => {
                self.reply(i, req_id, Response::Ok, Vec::new());
                if let Some(c) = self.conns.get_mut(i) {
                    let _ = c.flush();
                }
                self.reexec = true;
            }
            _ => self.reply_result(
                i,
                req_id,
                Err(api_err(ErrorCode::Unsupported, "unexpected request")),
            ),
        }
    }

    fn finish_exec(
        &mut self,
        i: usize,
        req_id: u32,
        tty: bool,
        owned: bool,
        res: Result<(i32, Vec<OwnedFd>), ApiErr>,
    ) {
        match res {
            Ok((pid, fds)) => {
                self.reply_exec(i, req_id, Response::Exec { pid, tty }, fds, owned);
            }
            Err(e) => self.reply_result(i, req_id, Err(e)),
        }
    }

    fn handle_exec_ack(&mut self, i: usize, req_id: u32, exec_req_id: u32) {
        // R3 P1-3: `Ok` only when this ack really transferred kill
        // ownership of a live exec. An ack for a token rt no longer
        // holds — unknown, or already expired (`EXEC_ACK_TIMEOUT`
        // dropped the guard and SIGKILLed the process) — is an
        // explicit `NotFound`, so the client never reports a
        // successful handoff of a process rt already killed.
        let acked = self
            .conns
            .get_mut(i)
            .is_some_and(|c| c.ack_exec(exec_req_id));
        let r = if acked {
            Ok(Response::Ok)
        } else {
            Err(api_err(
                ErrorCode::NotFound,
                format!(
                    "exec {exec_req_id} is not awaiting an ack on this connection \
                     (unknown, or its ack deadline passed and the process was killed)"
                ),
            ))
        };
        self.reply_result(i, req_id, r);
    }

    fn subscribe(&mut self, i: usize, req_id: u32, from_seq: u64) {
        let (head, oldest) = (self.journal.head_seq(), self.journal.oldest_seq());
        if !self.journal.can_replay_from(from_seq) || from_seq > head {
            let resp = Response::ResyncRequired {
                oldest_seq: oldest,
                head_seq: head,
            };
            return self.reply(i, req_id, resp, Vec::new());
        }
        self.reply(
            i,
            req_id,
            Response::Subscribed {
                from_seq,
                head_seq: head,
            },
            Vec::new(),
        );
        let flow = match self.conns.get_mut(i) {
            Some(c) => {
                c.next_seq = Some(from_seq + 1);
                c.pump_events(&self.journal, &mut self.scratch)
            }
            None => return,
        };
        self.after_flow(i, flow);
    }

    fn snapshot(&mut self, i: usize, req_id: u32, v2: bool) {
        let sb = self.sandbox_statuses();
        let cs = self.container_statuses(None);
        let ver = self.conn_proto(i);
        let mut frames = Vec::new();
        if v2 {
            chunk_frames_version(
                ver,
                req_id,
                &sb,
                &|sandboxes, _| Response::SnapshotChunkV2 {
                    sandboxes,
                    containers: Vec::new(),
                },
                &mut frames,
            );
            if !cs.is_empty() {
                chunk_frames_version(
                    ver,
                    req_id,
                    &cs,
                    &|containers, _| Response::SnapshotChunkV2 {
                        sandboxes: Vec::new(),
                        containers,
                    },
                    &mut frames,
                );
            }
        } else {
            chunk_frames_version(
                ver,
                req_id,
                &sb,
                &|sandboxes, _| Response::SnapshotChunk {
                    sandboxes,
                    containers: Vec::new(),
                },
                &mut frames,
            );
            if !cs.is_empty() {
                chunk_frames_version(
                    ver,
                    req_id,
                    &cs,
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
            ver,
            &Frame::Response {
                req_id,
                resp: Response::SnapshotEnd {
                    head_seq: self.journal.head_seq(),
                },
            },
        );
        frames.push(end);
        self.reply_raw(i, frames);
    }

    fn sandbox_statuses(&self) -> Vec<SandboxStatus> {
        self.journal
            .state()
            .sandboxes
            .values()
            .map(|s| {
                let mut spec = s.spec.clone();
                if self.cfg.isolation == Isolation::Full {
                    if let Some(m) = spec.user_ns {
                        let verified = self
                            .sandbox_path(&spec.pod_uid)
                            .is_some_and(|dir| crate::userns::verify_sandbox_userns_pin(&dir, m));
                        if !verified {
                            spec.user_ns = None;
                        }
                    }
                }
                SandboxStatus {
                    spec,
                    state: if s.stopped {
                        SandboxState::NotReady
                    } else {
                        SandboxState::Ready
                    },
                    created_ns: s.created_ns,
                }
            })
            .collect()
    }

    fn container_statuses(&self, pod: Option<&PodUid>) -> Vec<ContainerStatus> {
        self.journal
            .state()
            .containers
            .iter()
            .filter(|(_, c)| pod.is_none() || c.spec.pod_uid.as_ref() == pod)
            .filter_map(|(id, c)| {
                let live = self.live(id);
                let incomplete = c.log_incomplete
                    || self.log_incomplete.contains(id)
                    || live.is_some_and(crate::supervise::Live::log_incomplete);
                let logs_drained = c.state == ContainerState::Exited
                    && live.is_none_or(crate::supervise::Live::logs_drained);
                container_status(c, *id, incomplete, logs_drained)
            })
            .collect()
    }

    fn create_container(
        &mut self,
        spec: ContainerSpec,
        fds: Vec<OwnedFd>,
        proto: u8,
    ) -> Result<(), ApiErr> {
        use std::os::fd::AsFd as _;
        if (!fds.is_empty() || spec.mounts.iter().any(|m| m.source_fd))
            && proto < api::API_VERSION_V3
        {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                "fd-passed mounts require RT API version 3",
            ));
        }
        validate_container_spec(&spec, self.cfg.isolation)?;
        let (Some(id), Some(pod)) = (spec.id, spec.pod_uid.clone()) else {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                "id and pod_uid are required",
            ));
        };
        if self.journal.state().containers.contains_key(&id) || self.live(&id).is_some() {
            return Err(api_err(ErrorCode::AlreadyExists, "container exists"));
        }
        let Some(sb) = self
            .journal
            .state()
            .sandboxes
            .get(&pod)
            .filter(|s| !s.stopped)
        else {
            return Err(api_err(
                ErrorCode::FailedPrecondition,
                "sandbox missing or stopped",
            ));
        };
        if let Some(m) = sb.spec.user_ns {
            crate::userns::validate_container_ids(m, spec.uid, spec.gid, &spec.groups)
                .map_err(|why| api_err(ErrorCode::InvalidArgument, why))?;
            check_userns_propagation(&spec)?;
        }
        if let Some(target_id) = spec.pid_target {
            let live_ok = self.live(&target_id).is_some_and(|l| {
                l.phase == crate::supervise::Phase::Running && l.pod.as_ref() == Some(&pod)
            });
            if !live_ok {
                return Err(api_err(
                    ErrorCode::FailedPrecondition,
                    format!("target container {target_id} is not running in pod {pod}"),
                ));
            }
        }
        let mut spec = spec;
        if spec.log_path.is_empty() {
            spec.log_path = self
                .default_log_path(&pod, &id)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
        }
        validate_mount_roots(&spec, self.cfg.volume_root.as_deref(), fds.len())?;
        let mut fd_iter = fds.into_iter();
        let mut mount_fds: Vec<Option<OwnedFd>> = Vec::with_capacity(spec.mounts.len());
        for m in &spec.mounts {
            if m.source_fd {
                let fd = fd_iter.next().ok_or_else(|| {
                    api_err(ErrorCode::InvalidArgument, "missing passed mount source fd")
                })?;
                crate::launch::validate_passed_mount_fd(fd.as_fd(), m.root_identity)
                    .map_err(|e| api_err(ErrorCode::InvalidArgument, e.to_string()))?;
                mount_fds.push(Some(fd));
            } else {
                mount_fds.push(None);
            }
        }
        if fd_iter.next().is_some() {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                "extra passed mount source fds",
            ));
        }
        if !ids::is_strictly_below(Path::new(&spec.log_path), &self.cfg.log_root) {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                "log_path must be strictly below the runtime's --log-root",
            ));
        }
        // The defaulted `log_path` adds bytes: re-check that the event *and* the
        // container's compacted snapshot record still fit (never truncated, and never
        // a container that a later compaction could not snapshot).
        if !crate::journal::container_fits(&spec) {
            return Err(api_err(
                ErrorCode::InvalidArgument,
                "request too large to journal: event or compacted snapshot record exceeds MAX_RECORD",
            ));
        }
        // R4 P1-1: the creating isolation mode is durable BEFORE the
        // container is journaled, so no journaled container lacks it; R5
        // P1-5: bound to this instance's `created_ns` (the event timestamp).
        let created_ns = crate::util::now_ns();
        self.iso_ledger
            .record(id, created_ns, self.cfg.isolation)
            .map_err(|e| {
                api_err(
                    ErrorCode::Internal,
                    format!("persist isolation ledger: {e}"),
                )
            })?;
        self.append_at(EventKind::ContainerCreated(Box::new(spec)), created_ns)
            .map_err(|e| journal_err(&e))?;
        if mount_fds.iter().any(Option::is_some) {
            self.pending_mount_fds.insert(id, mount_fds);
        }
        Ok(())
    }

    fn stop_container(&mut self, i: usize, req_id: u32, id: ContainerId, grace_ms: u32) {
        if !self.journal.state().containers.contains_key(&id) {
            return self.reply_result(
                i,
                req_id,
                Err(api_err(ErrorCode::NotFound, "no such container")),
            );
        }
        if !self.begin_stop(&id, grace_ms) {
            return self.reply(i, req_id, Response::Ok, Vec::new());
        }
        self.waiters.push(Waiter {
            conn: i,
            serial: self.serial(i),
            req_id,
            what: WaitFor::Exit(id),
        });
    }

    /// `UpdateContainerResources`: rewrites the limits of container `id`'s own leaf.
    ///
    /// Only a container that is `Running` **and** supervised by this rt (a live slot
    /// that has not exited) is touched, and only through the leaf rt itself recorded
    /// for that slot — never a path derived from the request. The journalled
    /// [`ContainerSpec`] keeps its creation-time limits: the cgroup files are the
    /// source of truth for a running container, and a restart creates a new record.
    fn update_container_resources(
        &mut self,
        id: &ContainerId,
        limits: &crate::cgroup::LeafLimits,
    ) -> Result<(), ApiErr> {
        let Some(rec) = self.journal.state().containers.get(id) else {
            return Err(api_err(ErrorCode::NotFound, "no such container"));
        };
        let live = self
            .live(id)
            .filter(|l| l.phase != crate::supervise::Phase::Done);
        let (ContainerState::Running, Some(live)) = (rec.state, live) else {
            return Err(api_err(
                ErrorCode::FailedPrecondition,
                "container is not running",
            ));
        };
        let Some(leaf) = live.leaf.clone() else {
            return Err(api_err(
                ErrorCode::Unsupported,
                "container has no cgroup leaf (isolation none)",
            ));
        };
        // `cpu_shares == 0` (no CPU request) is the container leaf's best-effort
        // `MinShares` floor; any explicit shares fail closed without `+cpu`.
        let unset = crate::cgroup::UnsetShares::BestEffortFloor;
        crate::cgroup::update_limits(&leaf, limits, unset).map_err(|e| {
            let code = match e.kind() {
                std::io::ErrorKind::InvalidInput => ErrorCode::FailedPrecondition,
                std::io::ErrorKind::Unsupported => ErrorCode::Unsupported,
                _ => ErrorCode::Internal,
            };
            api_err(code, format!("update container resources: {e}"))
        })?;
        emit!(
            "RK rt resources_updated id={id} memory_max={} cpu_quota_us={} cpu_period_us={} cpu_shares={}",
            limits.memory_max,
            limits.cpu_quota_us,
            limits.cpu_period_us,
            limits.cpu_shares
        );
        Ok(())
    }

    /// `UpdatePodResources`: rewrites the limits of a ready pod sandbox's
    /// parent cgroup (`pod-<uid>`).
    fn update_pod_resources(
        &mut self,
        pod_uid: &PodUid,
        limits: &crate::cgroup::LeafLimits,
    ) -> Result<(), ApiErr> {
        let Some(sb) = self.journal.state().sandboxes.get(pod_uid) else {
            return Err(api_err(ErrorCode::NotFound, "no such sandbox"));
        };
        if sb.stopped {
            return Err(api_err(
                ErrorCode::FailedPrecondition,
                "sandbox is not ready",
            ));
        }
        if self.cfg.isolation != Isolation::Full {
            return Err(api_err(
                ErrorCode::Unsupported,
                "sandbox has no pod cgroup (isolation none)",
            ));
        }
        let pod_cg = ids::pod_cgroup(&self.cfg.cgroup_parent, pod_uid)
            .map_err(|e| api_err(ErrorCode::InvalidArgument, e))?;
        let unset = crate::cgroup::UnsetShares::Keep;
        crate::cgroup::update_limits(&pod_cg, limits, unset).map_err(|e| {
            let code = match e.kind() {
                std::io::ErrorKind::InvalidInput => ErrorCode::FailedPrecondition,
                std::io::ErrorKind::Unsupported => ErrorCode::Unsupported,
                _ => ErrorCode::Internal,
            };
            api_err(code, format!("update pod resources: {e}"))
        })?;
        emit!(
            "RK rt pod_resources_updated pod={pod_uid} memory_max={} cpu_quota_us={} cpu_period_us={} cpu_shares={}",
            limits.memory_max,
            limits.cpu_quota_us,
            limits.cpu_period_us,
            limits.cpu_shares
        );
        Ok(())
    }

    /// Removes an exited (or never-started) container's record and leaf.
    ///
    /// Refused while the container's slot still drains its pipes: the id stays taken
    /// until the old incarnation released its anchor slot, so a new container reusing
    /// the id can never be torn down by the old one's finalization.
    fn remove_container(&mut self, id: &ContainerId) -> Result<(), ApiErr> {
        let Some(rec) = self.journal.state().containers.get(id) else {
            return Ok(()); // idempotent, like CRI
        };
        let pod = rec.spec.pod_uid.clone();
        if rec.state == ContainerState::Running
            || self
                .live(id)
                .is_some_and(|l| l.phase != crate::supervise::Phase::Done)
        {
            return Err(api_err(
                ErrorCode::FailedPrecondition,
                "container is running",
            ));
        }
        if let Some(i) = self.live_index(id) {
            // Exited, but a leftover process still holds stdout/stderr: kill what is
            // left in its leaf and drain in-line (bounded). Removing the record while
            // the slot drains would let a re-created id race the old incarnation.
            if let Some(leaf) = self.live(id).and_then(|l| l.leaf.clone()) {
                let _ = crate::cgroup::kill_all(&leaf);
            }
            if !self.drain_blocking(i, REMOVE_DRAIN_BUDGET) {
                return Err(api_err(
                    ErrorCode::FailedPrecondition,
                    "container output is still draining; retry",
                ));
            }
        }
        let leaf = pod.as_ref().and_then(|p| self.existing_leaf_for(p, id));
        self.append(EventKind::ContainerRemoved(*id))
            .map_err(|e| journal_err(&e))?;
        self.pending_mount_fds.remove(id);
        self.iso_ledger.forget(id);
        if let Some(leaf) = leaf {
            let _ = self.remove_leaf(*id, leaf);
        }
        self.log_incomplete.remove(id);
        Ok(())
    }

    fn create_sandbox(&mut self, spec: &SandboxSpec) -> Result<(), ApiErr> {
        validate_sandbox_spec(spec)?;
        if spec.user_ns.is_some() && self.cfg.isolation != Isolation::Full {
            return Err(api_err(
                ErrorCode::Unsupported,
                "user namespaces require --isolation full",
            ));
        }
        let pod = &spec.pod_uid;
        if self.journal.state().sandboxes.contains_key(pod) {
            return Err(api_err(ErrorCode::AlreadyExists, "sandbox exists"));
        }
        // A removed incarnation's pod cgroup still parked in `busy_pods` must never be
        // reused: its queued retry would later clean up (`rmdir` children, or the
        // orphan sweep's `cgroup.kill`) the *new* sandbox's directory. One synchronous
        // cleanup pass; still busy ⇒ a retryable refusal.
        if let Some(path) = self.busy_pods.get(pod).cloned() {
            let r = self.remove_pod_cgroup(pod.clone(), path);
            emit!("RK rt sandbox_create_busy_pod_cleanup pod={pod} result={r}");
            if self.busy_pods.contains_key(pod) {
                return Err(api_err(
                    ErrorCode::Unavailable,
                    "sandbox cgroup cleanup still in progress",
                ));
            }
        }
        let dir = self
            .sandbox_path(pod)
            .ok_or_else(|| api_err(ErrorCode::InvalidArgument, "bad pod uid"))?;
        let internal = |e: std::io::Error| api_err(ErrorCode::Internal, e.to_string());
        let parent = self.run_dir().join("sandboxes");
        crate::journal::prepare_private_dir(&parent).map_err(internal)?;
        crate::journal::prepare_private_dir(&dir).map_err(internal)?;
        let pod_cg = if self.cfg.isolation == Isolation::Full {
            Some(
                ids::pod_cgroup(&self.cfg.cgroup_parent, pod)
                    .map_err(|e| api_err(ErrorCode::InvalidArgument, e))?,
            )
        } else {
            None
        };
        // Every failure below undoes what was set up: pins, sandbox dir, pod cgroup.
        let res = (|| -> Result<(), ApiErr> {
            if let Some(cg) = &pod_cg {
                crate::cgroup::prepare_delegating(cg).map_err(internal)?;
                self.pin_namespaces(&dir, spec).map_err(|e| {
                    api_err(ErrorCode::Internal, format!("sandbox namespaces: {e}"))
                })?;
            }
            self.append(EventKind::SandboxCreated(Box::new(spec.clone())))
                .map_err(|e| journal_err(&e))?;
            Ok(())
        })();
        if let Err(e) = res {
            launch::unpin_sandbox(&dir);
            let _ = std::fs::remove_dir(&dir);
            if let Some(cg) = pod_cg {
                let r = self.remove_pod_cgroup(pod.clone(), cg);
                emit!("RK rt sandbox_create_rolled_back pod={pod} pod_cgroup={r}");
            }
            return Err(e);
        }
        emit!(
            "RK rt sandbox_created pod={pod} dir={} host_network={}",
            dir.display(),
            spec.host_network
        );
        Ok(())
    }

    /// Runs `rustkube-launch sandbox` (fresh net/ipc/uts, plus user when
    /// `user_ns` is `Some`, pinned by nsfs bind mounts; `hostNetwork`:
    /// ipc/uts only, the pod keeps the host netns).
    fn pin_namespaces(&self, dir: &Path, sb: &SandboxSpec) -> std::io::Result<()> {
        let spec = LaunchSpec {
            isolation: Some(self.cfg.isolation),
            sandbox: Some(dir.to_path_buf()),
            host_network: sb.host_network,
            hostname: (!sb.hostname.is_empty()).then(|| sb.hostname.clone()),
            userns: sb.user_ns,
            ..LaunchSpec::default()
        };
        let out = std::process::Command::new(&self.cfg.launch_bin)
            .arg("sandbox")
            .args(spec.to_args())
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ))
        }
    }

    fn stop_sandbox(&mut self, i: usize, req_id: u32, pod: &PodUid, grace_ms: u32) {
        if !self.journal.state().sandboxes.contains_key(pod) {
            return self.reply(i, req_id, Response::Ok, Vec::new()); // idempotent
        }
        let ids: Vec<ContainerId> = self
            .slots
            .iter()
            .flatten()
            .filter(|l| l.pod.as_ref() == Some(pod))
            .map(|l| l.id)
            .collect();
        for id in &ids {
            self.begin_stop(id, grace_ms);
        }
        self.waiters.push(Waiter {
            conn: i,
            serial: self.serial(i),
            req_id,
            what: WaitFor::PodStopped(pod.clone()),
        });
        self.wake_waiters();
    }

    /// All pod containers exited: journal `SandboxStopped`, then unpin the namespaces
    /// (a failed append leaves the sandbox Ready *and* pinned: never half-stopped).
    ///
    /// # Errors
    /// The journal append failed.
    pub(crate) fn finish_stop_sandbox(&mut self, pod: &PodUid) -> Result<(), ApiErr> {
        let stopped = self
            .journal
            .state()
            .sandboxes
            .get(pod)
            .is_none_or(|s| s.stopped);
        if stopped {
            return Ok(());
        }
        self.append(EventKind::SandboxStopped(pod.clone()))
            .map_err(|e| journal_err(&e))?;
        let unpinned = self
            .sandbox_path(pod)
            .map_or(0, |d| launch::unpin_sandbox(&d));
        emit!("RK rt sandbox_stopped pod={pod} ns_unpinned={unpinned}");
        Ok(())
    }

    fn remove_sandbox(&mut self, pod: &PodUid) -> Result<(), ApiErr> {
        if !self.journal.state().sandboxes.contains_key(pod) {
            return Ok(());
        }
        if self.pod_has_running(pod) {
            return Err(api_err(
                ErrorCode::FailedPrecondition,
                "sandbox has running containers; stop it first",
            ));
        }
        self.finish_stop_sandbox(pod)?;
        let ids: Vec<ContainerId> = self
            .journal
            .state()
            .containers
            .iter()
            .filter(|(_, c)| c.spec.pod_uid.as_ref() == Some(pod))
            .map(|(id, _)| *id)
            .collect();
        for id in &ids {
            self.remove_container(id)?;
        }
        self.append(EventKind::SandboxRemoved(pod.clone()))
            .map_err(|e| journal_err(&e))?;
        if let Some(d) = self.sandbox_path(pod) {
            launch::unpin_sandbox(&d);
            let _ = std::fs::remove_dir(&d);
        }
        let mut pod_cgroup = "none";
        if self.cfg.isolation == Isolation::Full {
            if let Ok(p) = ids::pod_cgroup(&self.cfg.cgroup_parent, pod) {
                // `Busy` (a leaf still draining) is parked and retried by `tick`.
                pod_cgroup = self.remove_pod_cgroup(pod.clone(), p);
            }
        }
        emit!(
            "RK rt sandbox_removed pod={pod} containers_removed={} pod_cgroup={pod_cgroup}",
            ids.len()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R4 P1-1: `CreateContainer` durably records the creating
    /// `--isolation` mode in the ledger next to the journal (before the
    /// container is journaled); `RemoveContainer` forgets it.
    #[test]
    fn create_records_and_remove_forgets_isolation_mode() {
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("isoledger-create");
        let pod = PodUid::new("p1").unwrap();
        let id = ContainerId::new("c1").unwrap();
        rt.create_sandbox(&crate::api::SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            user_ns: None,
        })
        .unwrap();
        rt.create_container(
            ContainerSpec {
                id: Some(id),
                pod_uid: Some(pod),
                argv: vec!["/bin/true".into()],
                ..ContainerSpec::default()
            },
            Vec::new(),
            api::API_VERSION,
        )
        .unwrap();
        let created_ns = rt.journal.state().containers[&id].created_ns;
        assert_eq!(
            rt.iso_ledger.mode_of(&id, created_ns),
            Some(Isolation::None)
        );
        let ledger = dir.join("journal").join(crate::isoledger::LEDGER_FILE);
        assert_eq!(
            std::fs::read_to_string(&ledger).unwrap(),
            format!("rk-isolation-ledger v2\nc1\t{created_ns}\tnone\n")
        );
        rt.remove_container(&id).unwrap();
        assert_eq!(rt.iso_ledger.mode_of(&id, created_ns), None);
        assert_eq!(
            std::fs::read_to_string(&ledger).unwrap(),
            "rk-isolation-ledger v2\n"
        );
        drop(std::fs::remove_dir_all(&dir));
    }

    /// R4: a pod UID whose previous incarnation's cgroup is still parked in
    /// `busy_pods` cannot be recreated (one synchronous cleanup pass, then a retryable
    /// `Unavailable`); and a stale `busy_pods` entry for a *live* sandbox is dropped by
    /// the retry loop without touching its directory.
    #[test]
    fn create_sandbox_vs_busy_pod_cgroup() {
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("busypod");
        let pod = PodUid::new("p1").unwrap();
        let cg = dir.join("cg").join("pod-p1");
        let leftover = cg.join("ctr-old");
        std::fs::create_dir_all(&leftover).unwrap();
        // Non-empty child ⇒ `rmdir` fails ⇒ the pod cgroup stays `Busy`.
        std::fs::write(leftover.join("cgroup.procs"), "1").unwrap();
        rt.busy_pods.insert(pod.clone(), cg.clone());
        let spec = SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            user_ns: None,
        };
        let (code, msg) = rt.create_sandbox(&spec).unwrap_err();
        assert_eq!(code, ErrorCode::Unavailable);
        assert!(
            msg.contains("sandbox cgroup cleanup still in progress"),
            "{msg}"
        );
        assert!(!rt.journal.state().sandboxes.contains_key(&pod));
        assert!(rt.busy_pods.contains_key(&pod) && leftover.exists());
        // Cleanup can finish now: the synchronous pass removes it and the create works.
        std::fs::remove_file(leftover.join("cgroup.procs")).unwrap();
        rt.create_sandbox(&spec).unwrap();
        assert!(!rt.busy_pods.contains_key(&pod) && !cg.exists());
        assert!(rt.journal.state().sandboxes.contains_key(&pod));
        // Suspenders: a stale entry for the recreated (live) sandbox is dropped by the
        // retry loop; its (empty, hence removable) leaf is never touched.
        let live_leaf = cg.join("ctr-new");
        std::fs::create_dir_all(&live_leaf).unwrap();
        rt.busy_pods.insert(pod.clone(), cg.clone());
        rt.last_busy_retry = std::time::Instant::now()
            .checked_sub(crate::rt::BUSY_RETRY)
            .unwrap();
        rt.tick();
        assert!(!rt.busy_pods.contains_key(&pod));
        assert!(
            live_leaf.exists(),
            "retry must never clean up a live sandbox's cgroup"
        );
        drop(std::fs::remove_dir_all(&dir));
    }

    /// R3 P1-3: `ExecAck` answers `Ok` only for an exec still awaiting its
    /// ack on this connection. A late ack (the deadline already expired and
    /// rt killed the process) and an unknown token (incl. the client's `0`
    /// capability probe) get `Error{NotFound}` — never `Ok` for a process rt
    /// already killed.
    #[test]
    fn exec_ack_is_refused_once_expired_or_unknown() {
        use crate::server::{Conn, EXEC_ACK_TIMEOUT, ExecGuard, ExecHandoff};
        use std::os::unix::process::ExitStatusExt as _;

        let (mut rt, _anchor, dir) = crate::rt::testkit::rt("execack");
        let (ours, peer) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        let i = rt.conns.insert(Conn::new(ours, (0, 1))).unwrap();
        let sleeper = || {
            let child = std::process::Command::new("/bin/sleep")
                .arg("60")
                .spawn()
                .unwrap();
            let pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
            let pidfd =
                rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).unwrap();
            (child, pidfd)
        };
        let mut scratch = Vec::new();
        let mut send_exec = |rt: &mut Rt, req_id: u32, timeout: std::time::Duration| {
            let (child, pidfd) = sleeper();
            let frame = Frame::Response {
                req_id,
                resp: Response::Exec {
                    pid: i32::try_from(child.id()).unwrap(),
                    tty: false,
                },
            };
            let flow = rt.conns.get_mut(i).unwrap().send_exec(
                &frame,
                vec![pidfd.try_clone().unwrap()],
                ExecHandoff::UntilAck {
                    req_id,
                    guard: ExecGuard::new(pidfd),
                    timeout,
                },
                &mut scratch,
            );
            assert_eq!(flow, crate::server::Flow::Drained);
            child
        };
        let mut buf = Vec::new();
        let mut answer = |want_req: u32| loop {
            let (n, _fds) = crate::transport::recv_frame(&peer, &mut buf)
                .unwrap()
                .unwrap();
            match api::decode_frame(buf.get(..n).unwrap()).unwrap() {
                Frame::Response { req_id, resp } if req_id == want_req => return resp,
                _ => {}
            }
        };

        // 1. The ack deadline passed: rt killed the exec; the late ack is refused.
        let mut late = send_exec(&mut rt, 5, std::time::Duration::ZERO);
        let expired = rt
            .conns
            .expire_exec_acks(std::time::Instant::now() + std::time::Duration::from_millis(1));
        assert_eq!(expired, 1);
        assert_eq!(late.wait().unwrap().signal(), Some(9));
        rt.handle(i, 6, Request::ExecAck { exec_req_id: 5 }, Vec::new());
        assert!(
            matches!(
                answer(6),
                Response::Error {
                    code: ErrorCode::NotFound,
                    ..
                }
            ),
            "late ExecAck must not be answered Ok"
        );

        // 2. Unknown token (the client's side-effect-free capability probe).
        rt.handle(i, 7, Request::ExecAck { exec_req_id: 0 }, Vec::new());
        assert!(matches!(
            answer(7),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));

        // 3. A timely ack transfers ownership: `Ok`, and the process survives.
        let mut kept = send_exec(&mut rt, 8, EXEC_ACK_TIMEOUT);
        rt.handle(i, 9, Request::ExecAck { exec_req_id: 8 }, Vec::new());
        assert_eq!(answer(9), Response::Ok);
        // A second ack for the same exec is no longer pending.
        rt.handle(i, 10, Request::ExecAck { exec_req_id: 8 }, Vec::new());
        assert!(matches!(
            answer(10),
            Response::Error {
                code: ErrorCode::NotFound,
                ..
            }
        ));
        assert!(kept.try_wait().unwrap().is_none());
        let _ = kept.kill();
        let _ = kept.wait();
        drop(std::fs::remove_dir_all(&dir));
    }

    fn spec() -> ContainerSpec {
        ContainerSpec {
            id: ContainerId::new("c1"),
            pod_uid: PodUid::new("p1"),
            argv: vec!["/bin/true".into()],
            env: vec!["A=b".into()],
            ..ContainerSpec::default()
        }
    }

    #[test]
    fn container_spec_validation() {
        assert!(validate_container_spec(&spec(), Isolation::Full).is_ok());
        let cases: [fn(&mut ContainerSpec); 8] = [
            |s| s.readonly_rootfs = true,
            |s| s.argv.clear(),
            |s| s.env = vec!["=x".into()],
            |s| s.env = vec!["NOEQ".into()],
            |s| s.rootfs = "rel/path".into(),
            |s| s.log_path = "/a/../b".into(),
            |s| s.id = None,
            |s| s.argv = vec!["a\0b".into()],
        ];
        for f in cases {
            let mut s = spec();
            f(&mut s);
            assert_eq!(
                validate_container_spec(&s, Isolation::Full).unwrap_err().0,
                ErrorCode::InvalidArgument,
                "{s:?}"
            );
        }
        let mut s = spec();
        s.rootfs = "/rootfs".into();
        assert!(validate_container_spec(&s, Isolation::Full).is_ok());
        assert!(validate_container_spec(&s, Isolation::None).is_err());
        // P1-2: `none` never accepts an identity/capability contract it
        // cannot apply (so a persisted spec carrying one came from `full`).
        assert!(validate_container_spec(&spec(), Isolation::None).is_ok());
        let identity: [fn(&mut ContainerSpec); 4] = [
            |s| s.uid = 65534,
            |s| s.gid = 65534,
            |s| s.groups = vec![1],
            |s| s.capabilities = 1 << 10,
        ];
        for f in identity {
            let mut s = spec();
            f(&mut s);
            let (code, msg) = validate_container_spec(&s, Isolation::None).unwrap_err();
            assert_eq!(code, ErrorCode::InvalidArgument);
            assert!(msg.contains("requires --isolation full"), "{msg}");
            assert!(validate_container_spec(&s, Isolation::Full).is_ok());
        }
    }

    /// P1-1/P1-2/P1-3/P1-4: every mount must carry a pinned identity (a
    /// legacy path-only grant needs fresh authorization), never target
    /// `/proc`, and never share a destination with another mount.
    #[test]
    fn mount_contract_validation() {
        use crate::api::MountSpec;
        let mount = |dst: &str| MountSpec {
            source_root: "/v/pods/u/volumes/x/y".into(),
            sub_path: String::new(),
            container_path: dst.into(),
            read_only: false,
            subpath_symlinks_beneath: false,
            root_identity: Some((1, 2)),
            host_path: false,
            propagation: Default::default(),
            source_fd: false,
        };
        let mut s = spec();
        s.rootfs = "/rootfs".into();
        s.mounts = vec![mount("/a"), mount("/a/b")];
        validate_container_spec(&s, Isolation::Full).unwrap();
        for bad_mounts in [
            vec![MountSpec {
                root_identity: None,
                ..mount("/a")
            }],
            vec![mount("/proc")],
            vec![mount("/proc/self/mountinfo")],
            // The read-only `cgroup2` view and its ancestors (Astra R1 #3).
            vec![mount("/sys")],
            vec![mount("/sys/fs")],
            vec![mount("/sys/fs/cgroup")],
            vec![mount("/sys/fs/cgroup/cpu.max")],
            vec![mount("/a"), mount("/a")],
        ] {
            s.mounts = bad_mounts;
            let e = validate_container_spec(&s, Isolation::Full).unwrap_err();
            assert_eq!(e.0, ErrorCode::InvalidArgument, "{:?}", s.mounts);
        }
        s.mounts = vec![MountSpec {
            root_identity: None,
            ..mount("/a")
        }];
        let e = validate_container_spec(&s, Isolation::Full).unwrap_err();
        assert!(e.1.contains("fresh kubelet authorization"), "{}", e.1);
        // `/procfoo` is not under `/proc`; `/sysfs-x` and `/sys/kernel/x` do
        // not cover `/sys/fs/cgroup`.
        for ok in ["/procfoo", "/sysfs-x", "/sys/kernel/x", "/sys/fs/cgroupx"] {
            s.mounts = vec![mount(ok)];
            validate_container_spec(&s, Isolation::Full).unwrap();
        }
        let e = {
            s.mounts = vec![mount("/sys/fs/cgroup")];
            validate_container_spec(&s, Isolation::Full).unwrap_err()
        };
        assert!(e.1.contains("/sys/fs/cgroup"), "{}", e.1);
    }

    /// rt refuses an unauthorized propagating bind at create (before
    /// anything is journaled): `Bidirectional` needs the explicit
    /// `privileged` flag **and** every capability; any propagating mode
    /// needs a writable mount and never rides a user-namespaced sandbox;
    /// `None` is accepted for any container.
    #[test]
    fn mount_propagation_is_authorized_at_create() {
        use crate::api::MountSpec;
        use rk_mount::MountPropagation as P;
        let mount = |p: P, ro: bool| MountSpec {
            source_root: "/v/pods/u/volumes/x/y".into(),
            sub_path: String::new(),
            container_path: "/plugins".into(),
            read_only: ro,
            subpath_symlinks_beneath: false,
            root_identity: Some((1, 2)),
            host_path: false,
            propagation: p,
            source_fd: false,
        };
        let mut s = spec();
        s.rootfs = "/rootfs".into();
        for privileged in [false, true] {
            s.privileged = privileged;
            for caps in [0, crate::launch::PRIVILEGED_CAPS] {
                s.capabilities = caps;
                for ro in [false, true] {
                    s.mounts = vec![mount(P::None, ro)];
                    validate_container_spec(&s, Isolation::Full).unwrap();
                    check_userns_propagation(&s).unwrap();
                }
            }
        }
        // B1 (Astra R2 P0): BOTH `HostToContainer` and `Bidirectional` need
        // the explicit `privileged` flag **and** every capability across EVERY
        // volume type (CSI publish / in-root `!host_path && !source_fd`,
        // `hostPath`, and passed-fd): neither flag alone authorizes it, and
        // submounts propagated in later are neither read-only nor idmapped.
        for p in [P::HostToContainer, P::Bidirectional] {
            for (host_path, source_fd) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let mut m = mount(p, false);
                m.host_path = host_path;
                m.source_fd = source_fd;
                s.mounts = vec![m];
                for (privileged, caps) in [
                    (false, 0),
                    (false, crate::launch::PRIVILEGED_CAPS),
                    (true, crate::launch::PRIVILEGED_CAPS & !(1 << 21)),
                    (true, 0),
                ] {
                    s.privileged = privileged;
                    s.capabilities = caps;
                    let (code, msg) = validate_container_spec(&s, Isolation::Full).unwrap_err();
                    assert_eq!(code, ErrorCode::InvalidArgument);
                    assert!(
                        msg.contains("privileged"),
                        "{p:?} hp={host_path} fd={source_fd} {privileged} {caps:x}: {msg}"
                    );
                }
                s.privileged = true;
                s.capabilities = crate::launch::PRIVILEGED_CAPS;
                validate_container_spec(&s, Isolation::Full).unwrap();
                let (code, msg) = check_userns_propagation(&s).unwrap_err();
                assert_eq!(code, ErrorCode::InvalidArgument);
                assert!(msg.contains("hostUsers: false"), "{msg}");

                let mut m_ro = mount(p, true);
                m_ro.host_path = host_path;
                m_ro.source_fd = source_fd;
                s.mounts = vec![m_ro];
                let (code, msg) = validate_container_spec(&s, Isolation::Full).unwrap_err();
                assert_eq!(code, ErrorCode::InvalidArgument);
                assert!(msg.contains("read-only"), "{msg}");
            }
        }
    }

    #[test]
    fn sandbox_spec_validation() {
        let mut s = SandboxSpec {
            pod_uid: PodUid::new("p1").unwrap(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "web-0.example".into(),
            share_pid: false,
            host_network: false,
            user_ns: None,
        };
        assert!(validate_sandbox_spec(&s).is_ok());
        s.hostname = "bad host".into();
        assert!(validate_sandbox_spec(&s).is_err());
        s.hostname = "h".into();
        s.host_network = true;
        assert!(
            validate_sandbox_spec(&s).is_ok(),
            "B4: hostNetwork is served"
        );
        s.user_ns = Some(crate::api::UserNsMapping {
            host_start: 65_536,
            length: 65_536,
        });
        assert_eq!(
            validate_sandbox_spec(&s).unwrap_err().0,
            ErrorCode::InvalidArgument
        );
        s.user_ns = None;
        s.share_pid = true;
        assert_eq!(
            validate_sandbox_spec(&s).unwrap_err().0,
            ErrorCode::Unsupported
        );
        // hostNetwork allows an empty hostname (preserves host hostname).
        s.share_pid = false;
        s.host_network = true;
        s.hostname.clear();
        assert!(validate_sandbox_spec(&s).is_ok());

        // Strict --volume-root confinement with NO host_path exemption:
        // a hostPath mount outside --volume-root is accepted ONLY when
        // `source_fd: true` AND the matching SCM_RIGHTS fd count is present;
        // any path-based hostPath or out-of-root mount is rejected.
        let mut cs = spec();
        cs.rootfs = "/rootfs".into();
        cs.mounts = vec![crate::api::MountSpec {
            source_root: "/etc/hosts".into(),
            sub_path: String::new(),
            container_path: "/etc/hosts".into(),
            read_only: false,
            subpath_symlinks_beneath: false,
            root_identity: Some((1, 2)),
            host_path: true,
            propagation: Default::default(),
            source_fd: false,
        }];
        let vr = Some(Path::new("/var/lib/rk/kubelet/pods"));
        // Path-based hostPath without a passed fd is ALWAYS rejected (no exemption).
        for root in [vr, None] {
            let e = validate_mount_roots(&cs, root, 0).unwrap_err();
            assert_eq!(e.0, ErrorCode::InvalidArgument);
            assert!(e.1.contains("passed source fd"), "{}", e.1);
        }
        // Even with `source_fd: true`, failing to pass the fd is rejected.
        cs.mounts[0].source_fd = true;
        let e = validate_mount_roots(&cs, vr, 0).unwrap_err();
        assert_eq!(e.0, ErrorCode::InvalidArgument);
        assert!(e.1.contains("source_fd count mismatch"), "{}", e.1);
        // With `source_fd: true` and matching passed fd count: accepted (even without --volume-root).
        validate_mount_roots(&cs, vr, 1).unwrap();
        validate_mount_roots(&cs, None, 1).unwrap();
        // Extra fds are rejected.
        assert!(validate_mount_roots(&cs, vr, 2).is_err());

        // Path-based non-hostPath mounts strictly require --volume-root.
        cs.mounts[0].host_path = false;
        cs.mounts[0].source_fd = false;
        assert!(validate_mount_roots(&cs, vr, 0).is_err());
        assert!(validate_mount_roots(&cs, None, 0).is_err());
        cs.mounts[0].source_root = "/var/lib/rk/kubelet/pods/p/volumes/v".into();
        validate_mount_roots(&cs, vr, 0).unwrap();
        assert!(validate_mount_roots(&cs, None, 0).is_err());
        assert!(validate_mount_roots(&cs, vr, 1).is_err());
    }

    /// B4: a `hostNetwork` sandbox is created (never `Unsupported`), reported
    /// with `host_network` by `ListSandboxes`, runs the create → stop → remove
    /// lifecycle with a container and leaves no sandbox state behind; its
    /// `host_network` survives a journal reopen (what launches pending across
    /// an rt restart read to keep the container in the host netns).
    #[test]
    fn host_network_sandbox_lifecycle_and_journal() {
        use crate::journal::{Journal, JournalLimits};
        let spec = |pod: &PodUid| SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: true,
            user_ns: None,
        };
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("hostnet");
        let pod = PodUid::new("hn").unwrap();
        rt.create_sandbox(&spec(&pod)).unwrap();
        assert!(rt.journal.state().sandboxes[&pod].spec.host_network);
        assert!(
            rt.sandbox_statuses()
                .iter()
                .any(|s| s.spec == spec(&pod) && s.state == SandboxState::Ready)
        );
        let id = ContainerId::new("c1").unwrap();
        rt.create_container(
            ContainerSpec {
                id: Some(id),
                pod_uid: Some(pod.clone()),
                argv: vec!["/bin/true".into()],
                ..ContainerSpec::default()
            },
            Vec::new(),
            api::API_VERSION,
        )
        .unwrap();
        rt.finish_stop_sandbox(&pod).unwrap();
        assert!(
            rt.sandbox_statuses()
                .iter()
                .any(|s| s.spec == spec(&pod) && s.state == SandboxState::NotReady)
        );
        rt.remove_sandbox(&pod).unwrap();
        assert!(!rt.journal.state().sandboxes.contains_key(&pod));
        assert!(!rt.journal.state().containers.contains_key(&id));
        assert!(!rt.sandbox_path(&pod).unwrap().exists());

        let kept = PodUid::new("hn-kept").unwrap();
        rt.create_sandbox(&spec(&kept)).unwrap();
        drop(rt);
        let journal = Journal::open(&dir.join("journal"), JournalLimits::default())
            .unwrap()
            .0;
        assert_eq!(journal.state().sandboxes[&kept].spec, spec(&kept));
        drop(journal);
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn chunking_fits_frames_and_marks_last() {
        let big: Vec<SandboxStatus> = (0..300)
            .map(|i| SandboxStatus {
                spec: SandboxSpec {
                    pod_uid: PodUid::new(&format!("p{i}")).unwrap(),
                    name: "x".repeat(1000),
                    namespace: "ns".into(),
                    hostname: "h".into(),
                    share_pid: false,
                    host_network: false,
                    user_ns: None,
                },
                state: SandboxState::Ready,
                created_ns: i,
            })
            .collect();
        let mut frames = Vec::new();
        let mk = |list: Vec<SandboxStatus>, last: bool| Response::Sandboxes { list, more: !last };
        chunk_frames(7, &big, &mk, &mut frames);
        assert!(frames.len() >= 3);
        assert!(frames.iter().all(|f| f.len() <= api::MAX_FRAME));
        let mut rebuilt = Vec::new();
        for (k, f) in frames.iter().enumerate() {
            let Frame::Response {
                req_id: 7,
                resp: Response::Sandboxes { list, more },
            } = api::decode_frame(f).unwrap()
            else {
                panic!("frame");
            };
            assert_eq!(!more, k + 1 == frames.len());
            rebuilt.extend(list);
        }
        assert_eq!(rebuilt, big);
        frames.clear();
        chunk_frames::<SandboxStatus>(1, &[], &mk, &mut frames);
        assert_eq!(frames.len(), 1);
    }

    #[test]
    fn user_ns_and_pid_target_validation_enforced() {
        let mut sb = SandboxSpec {
            pod_uid: PodUid::new("p1").unwrap(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            user_ns: Some(crate::api::UserNsMapping {
                host_start: 65_536,
                length: 65_536,
            }),
        };
        assert!(validate_sandbox_spec(&sb).is_ok());
        sb.user_ns = Some(crate::api::UserNsMapping {
            host_start: 0,
            length: 65_536,
        });
        assert_eq!(
            validate_sandbox_spec(&sb).unwrap_err().0,
            ErrorCode::InvalidArgument
        );

        // `pid_target` requires `--isolation full` and cannot target itself.
        let mut s = spec();
        s.pid_target = s.id;
        assert_eq!(
            validate_container_spec(&s, Isolation::Full).unwrap_err().0,
            ErrorCode::InvalidArgument
        );
        s.pid_target = ContainerId::new("other");
        assert!(validate_container_spec(&s, Isolation::Full).is_ok());
        assert_eq!(
            validate_container_spec(&s, Isolation::None).unwrap_err().0,
            ErrorCode::InvalidArgument
        );

        // `--isolation none` refuses user-namespaced sandboxes cleanly.
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("userns-none");
        let sb_valid = SandboxSpec {
            pod_uid: PodUid::new("p-userns").unwrap(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            user_ns: Some(crate::api::UserNsMapping {
                host_start: 65_536,
                length: 65_536,
            }),
        };
        assert_eq!(
            rt.create_sandbox(&sb_valid).unwrap_err().0,
            ErrorCode::Unsupported
        );
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Seam test (P0 #7, upstream runc model):
    /// * a `hostPath` outside `--volume-root` works ONLY through a passed
    ///   `SCM_RIGHTS` fd (`source_fd: true`, API v3);
    /// * RT rejects path-based out-of-root mounts (`host_path: false`),
    ///   path-based `hostPath` mounts (`host_path: true, source_fd: false` —
    ///   no exemption), fd-less `source_fd: true` requests, and bad fds;
    /// * a `hostPath` traversed through a symlink works with upstream
    ///   semantics (`openat2(O_PATH, RESOLVE_NO_MAGICLINKS)`);
    /// * after an `rt` restart (journal recovered, `pending_mount_fds` empty),
    ///   `StartContainer` fails closed rather than opening by pathname;
    /// * `RemoveContainer` drops `pending_mount_fds` cleanly.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn host_path_requires_passed_fd_over_uds_and_rejects_path_only_or_missing_fd() {
        use crate::api::{API_VERSION_V2, API_VERSION_V3, MountSpec};
        use std::os::fd::AsFd as _;
        use std::os::unix::fs::MetadataExt as _;

        let (mut rt, _anchor, dir) = crate::rt::testkit::rt("hp-fd-seam");
        let vroot = dir.join("pods");
        let outside = dir.join("outside-host");
        let real_target = dir.join("real-target");
        let sym_link = dir.join("sym-host");
        let rootfs = dir.join("rootfs");
        for d in [&vroot, &outside, &real_target, &rootfs] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::os::unix::fs::symlink(&real_target, &sym_link).unwrap();

        rt.cfg.isolation = Isolation::Full;
        rt.cfg.volume_root = Some(vroot.clone());
        let pod = PodUid::new("p-hp-seam").unwrap();
        rt.append(EventKind::SandboxCreated(Box::new(SandboxSpec {
            pod_uid: pod.clone(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            user_ns: None,
        })))
        .unwrap();

        let open_hp = |p: &Path| {
            rustix::fs::openat2(
                rustix::fs::CWD,
                p,
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
                rustix::fs::ResolveFlags::NO_MAGICLINKS,
            )
            .unwrap()
        };
        let stat_id = |p: &Path| {
            let m = std::fs::metadata(p).unwrap();
            (m.dev(), m.ino())
        };
        let make_spec = |id: &str, m: MountSpec| ContainerSpec {
            id: Some(ContainerId::new(id).unwrap()),
            pod_uid: Some(pod.clone()),
            name: id.into(),
            argv: vec!["/bin/true".into()],
            rootfs: rootfs.to_string_lossy().into_owned(),
            mounts: vec![m],
            ..ContainerSpec::default()
        };

        // 1. Out-of-root path-based mount (host_path: false): rejected.
        let path_out = MountSpec {
            source_root: outside.to_string_lossy().into_owned(),
            container_path: "/mnt".into(),
            root_identity: Some(stat_id(&outside)),
            host_path: false,
            source_fd: false,
            ..MountSpec::default()
        };
        assert_eq!(
            rt.create_container(make_spec("c-out", path_out), Vec::new(), API_VERSION_V3)
                .unwrap_err()
                .0,
            ErrorCode::InvalidArgument
        );

        // 2. Path-based hostPath without passed fd (host_path: true, source_fd: false):
        //    REJECTED, not exempted — even when `RtConfig::parse` accepted the
        //    deprecated `--allow-host-path <outside>` rolling-upgrade flag!
        let parsed_legacy = crate::rt::RtConfig::parse(
            [
                "--anchor",
                "a",
                "--run-dir",
                "/run/rk",
                "--volume-root",
                &vroot.to_string_lossy(),
                "--allow-host-path",
                &outside.to_string_lossy(),
            ]
            .into_iter()
            .map(std::ffi::OsString::from)
            .collect(),
            1,
        )
        .unwrap();
        assert_eq!(parsed_legacy.volume_root.as_deref(), Some(vroot.as_path()));
        let path_hp = MountSpec {
            source_root: outside.to_string_lossy().into_owned(),
            container_path: "/mnt".into(),
            root_identity: Some(stat_id(&outside)),
            host_path: true,
            source_fd: false,
            ..MountSpec::default()
        };
        let (code, msg) = rt
            .create_container(make_spec("c-hp-nofd", path_hp), Vec::new(), API_VERSION_V3)
            .unwrap_err();
        assert_eq!(code, ErrorCode::InvalidArgument);
        assert!(msg.contains("passed source fd"), "{msg}");

        // 3. source_fd: true with 0 fds attached: REJECTED.
        let fd_hp = MountSpec {
            source_root: outside.to_string_lossy().into_owned(),
            container_path: "/mnt".into(),
            root_identity: Some(stat_id(&outside)),
            host_path: true,
            source_fd: true,
            ..MountSpec::default()
        };
        assert_eq!(
            rt.create_container(
                make_spec("c-fd-missing", fd_hp.clone()),
                Vec::new(),
                API_VERSION_V3
            )
            .unwrap_err()
            .0,
            ErrorCode::InvalidArgument
        );

        // 4. source_fd: true on pre-v3 connection: REJECTED.
        assert_eq!(
            rt.create_container(
                make_spec("c-fd-v2", fd_hp.clone()),
                vec![open_hp(&outside)],
                API_VERSION_V2
            )
            .unwrap_err()
            .0,
            ErrorCode::InvalidArgument
        );

        // 5. source_fd: true with wrong inode fd: REJECTED.
        assert_eq!(
            rt.create_container(
                make_spec("c-fd-wrong", fd_hp.clone()),
                vec![open_hp(&real_target)],
                API_VERSION_V3
            )
            .unwrap_err()
            .0,
            ErrorCode::InvalidArgument
        );

        // 6. source_fd: true with valid pinned O_PATH fd (outside --volume-root): ACCEPTED.
        let ok_id = ContainerId::new("c-fd-ok").unwrap();
        rt.create_container(
            make_spec("c-fd-ok", fd_hp),
            vec![open_hp(&outside)],
            API_VERSION_V3,
        )
        .unwrap();
        assert!(rt.pending_mount_fds.contains_key(&ok_id));

        // 7. hostPath through a symlink resolved by kubelet: ACCEPTED, identity = target inode.
        let sym_id = ContainerId::new("c-fd-sym").unwrap();
        let sym_fd = open_hp(&sym_link);
        let sym_st = rustix::fs::fstat(sym_fd.as_fd()).unwrap();
        assert_eq!((sym_st.st_dev, sym_st.st_ino), stat_id(&real_target));
        let sym_m = MountSpec {
            source_root: sym_link.to_string_lossy().into_owned(),
            container_path: "/mnt-sym".into(),
            root_identity: Some((sym_st.st_dev, sym_st.st_ino)),
            host_path: true,
            source_fd: true,
            ..MountSpec::default()
        };
        rt.create_container(make_spec("c-fd-sym", sym_m), vec![sym_fd], API_VERSION_V3)
            .unwrap();
        assert!(rt.pending_mount_fds.contains_key(&sym_id));

        // 8. Simulate rt restart losing pending_mount_fds: StartContainer fails closed.
        rt.pending_mount_fds.remove(&ok_id);
        let (code, msg) = rt.start_container(ok_id).unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition);
        assert!(msg.contains("recreate container"), "{msg}");

        // 9. RemoveContainer drops pending_mount_fds cleanly.
        rt.remove_container(&sym_id).unwrap();
        assert!(!rt.pending_mount_fds.contains_key(&sym_id));

        drop(std::fs::remove_dir_all(&dir));
    }
}
