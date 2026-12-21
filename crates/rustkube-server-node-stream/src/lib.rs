//! The embedded kubelet's streaming runtime seam
//! ([`rk_kubelet_streaming::StreamingBackend`]): what `/containerLogs`,
//! `/exec`, `/attach` and `/portForward` of the node's kubelet endpoint
//! (`rustkube_server_single`'s `node_proxy`) reach.
//!
//! Every target is resolved from the **runtime's own records**, never from a
//! name guess: the sandbox of `{namespace}/{pod}` (and, when the request names
//! it, that exact pod UID; the newest one otherwise), then that sandbox's
//! container attempts of the named container. The API server always names the
//! UID of the Pod object it resolved (`/exec|attach/{ns}/{pod}/{uid}/{c}`,
//! `/portForward/{ns}/{pod}/{uid}`, `/containerLogs/…?podUID=`), so a
//! same-name replacement Pod is never served by a previous Pod's sandbox that
//! is still running (`404` until the replacement's own sandbox exists).
//!
//! Nothing here parks a blocking-pool thread for a session's lifetime, and no
//! blocking job ever waits for another one: runtime lookups are awaited on the
//! async runtime (also for logs, [`StreamingBackend::resolve_log_target`]),
//! and an exec's exit is awaited on its pidfd's epoll readiness.
//!
//! * **`rustkube-rt`** ([`NodeRuntime::Rt`], production): exec starts the
//!   process inside the running container (`setns`) and hands its stdio / PTY
//!   master over as file descriptors (killed through its pidfd when the session
//!   ends first — also when the client left while the launch was in flight);
//!   attach streams the container's stdout and stderr on separate pipes; the
//!   runtime starts every container with stdin on `/dev/null` (its container
//!   config carries no `stdin`), so — like containerd for a container without
//!   `stdin: true` — attached input is accepted and discarded; port-forward
//!   dials `localhost:<port>` inside the sandbox's pinned network namespace;
//!   logs are the CRI files the runtime writes under the kubelet's log root
//!   (`<ns>_<pod>_<uid>/<container>/<attempt>.log`).
//! * **`--fake-runtime`** ([`NodeRuntime::Fake`], the in-memory runtime: no
//!   processes, no filesystem, no pod network) answers with a deterministic
//!   **simulation**, so the whole connect-subresource path (API authz,
//!   admission, kubelet TLS + authz, SPDY / WebSocket framing, TTY resize,
//!   exit codes) is exercised by real clients without touching the host:
//!   * exec runs a tiny built-in command set ([`FAKE_COMMANDS`]) on pipes or a
//!     real PTY — unknown commands fail with exit code `127` on stderr; no
//!     host process is ever started;
//!   * attach is the container's simulated main process: with stdin it
//!     echoes its input (`cat`), without it prints one line and stays
//!     attached until the container stops;
//!   * port-forward reaches an in-process stand-in for the pod port that
//!     answers an HTTP request with `rustkube fake runtime: <ns>/<pod> port
//!     <port>` and echoes any other byte stream;
//!   * logs: each started container attempt gets a one-line CRI log file
//!     under the kubelet log root, written on first read.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::KubeletPodLookup;
use rk_kubelet::apparmor::{exec_check, resolve_by_name};
use rk_kubelet::fake::FakeRuntime;
use rk_kubelet::runtime::{
    AppArmorProfile, ContainerInfo, ContainerRunState, LocalhostAppArmorSupport, PodRuntime,
    SandboxInfo,
};
use rk_kubelet::status::CONTAINER_ID_PREFIX;
use rk_kubelet_streaming::backend::{
    AttemptState, BoxFuture, ContainerLogStatus, PortForwardTarget,
};
use rk_kubelet_streaming::{
    BackendError, ConfinedLogTarget, ContainerRef, ErrorKind, PodRef, PreparedExec, ProcessIo,
    ProcessStdio, StreamProxyKind, StreamRequest, StreamingBackend, TerminalSize,
};
use rustkube_kubelet_rt::{RtPodRuntime, StreamingExec};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::Instant;

mod cri_stream;

/// The commands the fake runtime's exec simulation understands (also inside
/// `sh -c '<cmd>; <cmd> …'`, where `echo … >&2` writes to stderr).
pub(crate) const FAKE_COMMANDS: &[&str] = &[
    "echo",
    "cat",
    "true",
    "false",
    "exit",
    "hostname",
    "sleep",
    "stty size",
    "pwd",
];

/// Port-forward dial timeout inside a pod network namespace.
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest a simulated attach without stdin stays attached.
const FAKE_ATTACH_MAX: Duration = Duration::from_secs(3600);
/// How often attach re-checks that its container is still running.
const ATTACH_POLL: Duration = Duration::from_millis(500);
/// How often (and how many times) an exited exec's status is re-queried
/// while the kernel has not published it yet.
const EXIT_STATUS_POLL: Duration = Duration::from_millis(10);
const EXIT_STATUS_TRIES: u32 = 200;
/// Longest `sleep` the exec simulation accepts.
const FAKE_SLEEP_MAX: u64 = 3600;
/// Largest HTTP request head the fake pod port reads before answering.
const FAKE_HTTP_HEAD_MAX: usize = 64 * 1024;

/// The container runtime the node's kubelet drives (the embedded node's, or
/// a joined `rustkube agent`'s; see `rustkube_server_single::node_kubelet_server`).
#[derive(Clone)]
pub enum NodeRuntime {
    /// `--fake-runtime`: the in-memory runtime (simulated streams).
    Fake(Arc<FakeRuntime>),
    /// `rustkube-rt` over its socket.
    Rt(Arc<RtPodRuntime>),
    /// Opt-in CRI v1 runtime (`--features cri`, `--cri-endpoint`).
    #[cfg(feature = "cri")]
    Cri(Arc<rustkube_cri_client::CriPodRuntime>),
}

impl NodeRuntime {
    async fn sandboxes(&self) -> Result<Vec<SandboxInfo>, BackendError> {
        match self {
            Self::Fake(r) => r.list_sandboxes().await,
            Self::Rt(r) => r.list_sandboxes().await,
            #[cfg(feature = "cri")]
            Self::Cri(r) => r.list_sandboxes().await,
        }
        .map_err(|e| runtime_error(&e))
    }

    async fn containers(&self, pod_uid: &str) -> Result<Vec<ContainerInfo>, BackendError> {
        match self {
            Self::Fake(r) => r.list_containers(Some(pod_uid)).await,
            Self::Rt(r) => r.list_containers(Some(pod_uid)).await,
            #[cfg(feature = "cri")]
            Self::Cri(r) => r.list_containers(Some(pod_uid)).await,
        }
        .map_err(|e| runtime_error(&e))
    }
}

/// F-303: why a `requested` container is not running, when the runtime
/// definitively cannot apply its `Localhost` profile.
fn not_running_reason(
    requested: &AppArmorProfile,
    support: &LocalhostAppArmorSupport,
) -> Option<String> {
    match (requested, support) {
        (AppArmorProfile::Localhost(name), LocalhostAppArmorSupport::Missing) => Some(format!(
            "exec refused: AppArmor profile localhost/{name} cannot be applied: {}",
            rk_kubelet::runtime::APPARMOR_RESTART_HINT
        )),
        _ => None,
    }
}

/// [`NodeStreamingBackend::apparmor_exec_gate`] on one runtime.
async fn apparmor_gate_on<R: PodRuntime>(
    rt: &R,
    id: &str,
    requested: &AppArmorProfile,
) -> Result<(), String> {
    match requested {
        AppArmorProfile::Localhost(name) if name.is_empty() => {
            match rt.localhost_apparmor_support().await {
                LocalhostAppArmorSupport::Applies => Ok(()),
                _ => Err(
                    "exec refused: the container's AppArmor profile is not known and \
                     the runtime does not provably apply Localhost AppArmor profiles"
                        .to_owned(),
                ),
            }
        }
        _ => exec_check(rt, id, requested).await,
    }
}

#[cold]
#[inline(never)]
fn runtime_error(e: &rk_kubelet::Error) -> BackendError {
    let kind = match e.kind() {
        rk_kubelet::ErrorKind::NotFound => ErrorKind::NotFound,
        rk_kubelet::ErrorKind::Invalid => ErrorKind::BadRequest,
        _ => ErrorKind::Unavailable,
    };
    BackendError::new(kind, e.to_string())
}

#[cold]
#[inline(never)]
fn io_error(what: &str, e: &io::Error) -> BackendError {
    BackendError::internal(format!("{what}: {e}"))
}

/// [`StreamingBackend`] of the in-process kubelet (see the module docs).
pub struct NodeStreamingBackend {
    runtime: NodeRuntime,
    /// Kubelet's current Pods and cached `PodStatus`es (`Some` in the live
    /// server; `None` in standalone runtime unit tests).
    pods: Option<KubeletPodLookup>,
    /// `KubeletConfig::log_root` (configured `--log-root`, defaulting to
    /// `<data-dir>/logs`).
    log_root: PathBuf,
}

impl NodeStreamingBackend {
    #[cfg(test)]
    pub(crate) const fn new(runtime: NodeRuntime, log_root: PathBuf) -> Self {
        Self {
            runtime,
            pods: None,
            log_root,
        }
    }

    /// The live server's backend: `runtime` plus the kubelet's Pod lookup
    /// (exact-UID target resolution) and its configured pod log root.
    pub const fn with_pods(
        runtime: NodeRuntime,
        pods: KubeletPodLookup,
        log_root: PathBuf,
    ) -> Self {
        Self {
            runtime,
            pods: Some(pods),
            log_root,
        }
    }

    /// The pod's sandbox on this node: the one of the exact UID the request
    /// names (a sandbox of the same name but another UID — a previous Pod still
    /// being torn down — is never chosen), else the newest one of that name.
    async fn sandbox(&self, pod: &PodRef) -> Result<SandboxInfo, BackendError> {
        let resolved_uid = pod.uid.as_deref().map(|u| {
            self.pods
                .as_ref()
                .map_or_else(|| u.to_owned(), |p| p.runtime_uid(u))
        });
        self.runtime
            .sandboxes()
            .await?
            .into_iter()
            .filter(|s| {
                s.namespace == pod.namespace
                    && s.name == pod.name
                    && resolved_uid.as_deref().is_none_or(|u| u == s.pod_uid)
            })
            .max_by_key(|s| s.created_ns)
            .ok_or_else(|| match &pod.uid {
                Some(uid) => BackendError::not_found(format!(
                    "pod {}/{} (uid {uid}) not found on this node",
                    pod.namespace, pod.name
                )),
                None => BackendError::not_found(format!(
                    "pod {}/{} not found on this node",
                    pod.namespace, pod.name
                )),
            })
    }

    /// Every attempt of `target`'s container, oldest first.
    async fn attempts(
        &self,
        target: &ContainerRef,
    ) -> Result<(SandboxInfo, Vec<ContainerInfo>), BackendError> {
        let sb = self.sandbox(&target.pod).await?;
        let mut cs: Vec<ContainerInfo> = self
            .runtime
            .containers(&sb.pod_uid)
            .await?
            .into_iter()
            .filter(|c| c.name == target.container)
            .collect();
        cs.sort_by_key(|c| c.attempt);
        Ok((sb, cs))
    }

    /// The running current attempt (exec / attach target).
    async fn running(
        &self,
        target: &ContainerRef,
    ) -> Result<(SandboxInfo, ContainerInfo), BackendError> {
        let (sb, cs) = self.attempts(target).await?;
        let Some(c) = cs.into_iter().last() else {
            return Err(BackendError::not_found(format!(
                "container {:?} not found in pod {}/{}",
                target.container, target.pod.namespace, target.pod.name
            )));
        };
        if c.state != ContainerRunState::Running {
            return Err(BackendError::bad_request(format!(
                "container {:?} in pod {}/{} is not running",
                target.container, target.pod.namespace, target.pod.name
            )));
        }
        Ok((sb, c))
    }

    /// The attempt whose log `previous` selects: the newest started attempt,
    /// or the one before it.
    async fn log_attempt(
        &self,
        target: &ContainerRef,
        previous: bool,
    ) -> Result<(SandboxInfo, ContainerInfo), BackendError> {
        let (sb, cs) = self.attempts(target).await?;
        let mut started = cs.into_iter().filter(|c| c.started_ns != 0).rev();
        let current = started.next().ok_or_else(|| {
            BackendError::bad_request(format!(
                "container {:?} in pod {}/{} is waiting to start",
                target.container, target.pod.namespace, target.pod.name
            ))
        })?;
        if !previous {
            return Ok((sb, current));
        }
        started.next().map(|c| (sb, c)).ok_or_else(|| {
            BackendError::bad_request(format!(
                "previous terminated container {:?} in pod {}/{} not found",
                target.container, target.pod.namespace, target.pod.name
            ))
        })
    }

    /// Resolves `target`'s log file asynchronously, using `PodStatus` when
    /// `self.pods` is present (exact upstream `validateContainerLogStatus`,
    /// preserving `--previous` during `CrashLoopBackOff` and Pod UID binding,
    /// and falling back safely to confined CRI log files on disk when a
    /// completed pod's runtime record is gone) and falling back to
    /// runtime-only attempt lookup in standalone unit tests.
    async fn resolve_target(
        &self,
        target: &ContainerRef,
        previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError> {
        if !previous {
            if let Some(uid) = self.synthetic_control_plane_pod(&target.pod) {
                return Box::pin(self.synthetic_log_target(target, &uid)).await;
            }
        }
        let (sb, c) = if let Some(pods) = &self.pods {
            let pod_ref = &target.pod;
            let Some((pod, pod_status)) = pods.pod_and_status(&pod_ref.namespace, &pod_ref.name)
            else {
                return Err(BackendError::not_found(format!(
                    "pod {:?} cannot be found - no logs available",
                    pod_ref.name
                )));
            };
            let pod_uid = pod.metadata.uid.clone();
            if pod_uid.is_empty() {
                return Err(BackendError::not_found(format!(
                    "pod {:?} has no UID",
                    pod_ref.name
                )));
            }
            if let Some(req_uid) = &pod_ref.uid {
                if req_uid != &pod_uid {
                    return Err(BackendError::not_found(format!(
                        "pod {}/{} uid mismatch (requested {req_uid}, kubelet has {pod_uid})",
                        pod_ref.namespace, pod_ref.name
                    )));
                }
            }
            let runtime_uid = pods.runtime_uid(&pod_uid);
            let pod_dir = format!("{}_{}_{runtime_uid}", pod_ref.namespace, pod_ref.name);
            let full_cid = match validate_container_log_status(
                &pod_ref.name,
                &pod_status,
                &target.container,
                previous,
            ) {
                Ok(cid) => cid,
                Err(status_err) if previous => {
                    if let Some(prev_target) = self
                        .fallback_previous_disk_log(
                            &pod_status,
                            &runtime_uid,
                            &pod_dir,
                            &target.container,
                        )
                        .await?
                    {
                        return Ok(prev_target);
                    }
                    return Err(status_err);
                }
                Err(e) => return Err(e),
            };
            let raw_cid = full_cid
                .strip_prefix(CONTAINER_ID_PREFIX)
                .unwrap_or(full_cid.as_str());
            let sb = self.runtime.sandboxes().await?.into_iter().find(|s| {
                s.pod_uid == runtime_uid
                    && s.namespace == pod_ref.namespace
                    && s.name == pod_ref.name
            });
            let runtime_hit = if let Some(sb) = sb {
                self.runtime
                    .containers(&runtime_uid)
                    .await?
                    .into_iter()
                    .find(|c| c.id == raw_cid && c.name == target.container)
                    .map(|c| (sb, c))
            } else {
                None
            };
            if let Some(hit) = runtime_hit {
                hit
            } else {
                let Some(attempt) =
                    verified_attempt_from_cid(&runtime_uid, &target.container, raw_cid)
                else {
                    return Err(BackendError::not_found(format!(
                        "container {:?} ({raw_cid}) in pod {}/{} not found in runtime",
                        target.container, pod_ref.namespace, pod_ref.name
                    )));
                };
                return self
                    .verify_disk_log_target(pod_dir, &target.container, attempt, pod_ref, raw_cid)
                    .await;
            }
        } else {
            self.log_attempt(target, previous).await?
        };
        let attempt_state = attempt_state_from_container(&c);
        let log = ConfinedLogTarget::cri(
            self.log_root.clone(),
            format!("{}_{}_{}", sb.namespace, sb.name, sb.pod_uid),
            c.name.clone(),
            format!("{}.log", c.attempt),
        )?
        .with_attempt_state(attempt_state);
        if matches!(self.runtime, NodeRuntime::Fake(_)) && c.attempt == 0 {
            let (path, line) = (log.full_path(), fake_log_line(&sb, &c));
            // Only synthesize a fake initial log file when the container's log
            // directory does not exist yet (never interfere with real CRI log
            // files or rotation/restart-wait tests).
            tokio::task::spawn_blocking(move || {
                if path.parent().is_some_and(Path::exists) {
                    return Ok(());
                }
                ensure_fake_log(&path, &line)
            })
            .await
            .map_err(|e| BackendError::internal(format!("fake log task failed: {e}")))?
            .map_err(|e| io_error("write fake runtime container log", &e))?;
        }
        Ok(log)
    }

    async fn verify_disk_log_target(
        &self,
        pod_dir: String,
        container: &str,
        attempt: u32,
        pod_ref: &PodRef,
        raw_cid: &str,
    ) -> Result<ConfinedLogTarget, BackendError> {
        let confined = ConfinedLogTarget::cri(
            self.log_root.clone(),
            pod_dir,
            container.to_owned(),
            format!("{attempt}.log"),
        )?
        .with_attempt_state(AttemptState::Terminated);
        let check = confined.clone();
        let verified = tokio::task::spawn_blocking(move || check.verify_regular_file())
            .await
            .map_err(|e| BackendError::internal(format!("verify log target task failed: {e}")))?;
        match verified {
            Ok(()) => Ok(confined),
            Err(e) if e.kind() == ErrorKind::NotFound => Err(BackendError::not_found(format!(
                "container {container:?} ({raw_cid}) in pod {}/{} not found in runtime or log root",
                pod_ref.namespace, pod_ref.name
            ))),
            Err(e) => Err(e),
        }
    }

    async fn fallback_previous_disk_log(
        &self,
        pod_status: &v1::PodStatus,
        pod_uid: &str,
        pod_dir: &str,
        container: &str,
    ) -> Result<Option<ConfinedLogTarget>, BackendError> {
        let Some(cs) = pod_status
            .container_statuses
            .iter()
            .chain(pod_status.init_container_statuses.iter())
            .chain(pod_status.ephemeral_container_statuses.iter())
            .find(|cs| cs.name == container)
        else {
            return Ok(None);
        };
        let current_cid = cs
            .state
            .terminated
            .as_deref()
            .map(|t| t.container_id.as_str())
            .filter(|id| !id.is_empty())
            .or_else(|| (!cs.container_id.is_empty()).then_some(cs.container_id.as_str()));
        let Some(full_cid) = current_cid else {
            return Ok(None);
        };
        let raw_cid = full_cid
            .strip_prefix(CONTAINER_ID_PREFIX)
            .unwrap_or(full_cid);
        let Some(prev_attempt) =
            verified_attempt_from_cid(pod_uid, container, raw_cid).and_then(|n| n.checked_sub(1))
        else {
            return Ok(None);
        };
        let confined = ConfinedLogTarget::cri(
            self.log_root.clone(),
            pod_dir.to_owned(),
            container.to_owned(),
            format!("{prev_attempt}.log"),
        )?
        .with_attempt_state(AttemptState::Terminated);
        let check = confined.clone();
        let verified = tokio::task::spawn_blocking(move || check.verify_regular_file())
            .await
            .map_err(|e| BackendError::internal(format!("verify log target task failed: {e}")))?;
        match verified {
            Ok(()) => Ok(Some(confined)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Probes log-drain completion for the exact bound attempt being followed,
    /// including when a successor attempt has already started.
    async fn resolve_followed(
        &self,
        target: &ContainerRef,
        followed_dirs: Vec<String>,
        followed_file_name: String,
    ) -> Result<ContainerLogStatus, BackendError> {
        let Some((followed_uid, followed_attempt)) =
            parse_followed_attempt(target, &followed_dirs, &followed_file_name)
        else {
            return self.resolve_status(target).await;
        };
        let containers = self.runtime.containers(followed_uid).await?;
        let bound = containers
            .into_iter()
            .find(|c| c.name == target.container && u64::from(c.attempt) == followed_attempt);
        let attempt_state = match bound {
            Some(c) => attempt_state_from_container(&c),
            None => AttemptState::Terminated,
        };
        let confined =
            ConfinedLogTarget::new(self.log_root.clone(), followed_dirs, followed_file_name)?
                .with_attempt_state(attempt_state);
        Ok(ContainerLogStatus::Active(confined))
    }

    async fn resolve_status(
        &self,
        target: &ContainerRef,
    ) -> Result<ContainerLogStatus, BackendError> {
        match self.resolve_target(target, false).await {
            Ok(confined) => Ok(ContainerLogStatus::Active(confined)),
            Err(e) if e.is_missing_log_file_only() => Ok(ContainerLogStatus::Rotating),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(ContainerLogStatus::Gone),
            Err(e) => Err(e),
        }
    }

    /// `tty_size` is the client's initial terminal size for a deferred TTY exec
    /// ([`StreamingBackend::exec_tty`]); `rustkube-rt` applies it to the PTY before
    /// the process starts. `bound` is the container ID that deferred exec's
    /// pre-upgrade [`StreamingBackend::check_exec`] validated: the exec runs in
    /// exactly that container (by ID) or fails — never in a replacement a restart
    /// created under the same name since.
    async fn exec_inner(
        &self,
        target: &ContainerRef,
        req: &StreamRequest,
        bound: Option<&str>,
        tty_size: Option<TerminalSize>,
    ) -> Result<ProcessIo, BackendError> {
        let (_, c) = match self.running(target).await {
            Ok(found) => found,
            Err(e) => return Err(self.apparmor_not_running(target, e).await),
        };
        if let Some(id) = bound {
            if c.id != id {
                return Err(BackendError::bad_request(format!(
                    "container {:?} in pod {}/{} was restarted after the exec was validated \
                     (container {id} is gone, {} replaced it); not executing in the replacement",
                    target.container, target.pod.namespace, target.pod.name, c.id
                )));
            }
        }
        self.apparmor_exec_gate(target, &c).await?;
        match &self.runtime {
            NodeRuntime::Fake(rt) => {
                // The runtime validates and records the exec (as for probes);
                // the session itself is the simulation.
                rt.exec_sync(&c.id, &req.command, Duration::from_secs(1))
                    .await
                    .map_err(|e| runtime_error(&e))?;
                spawn_sim(
                    req,
                    Program::Exec(req.command.clone()),
                    sim_ctx(rt, target, &c),
                )
            }
            NodeRuntime::Rt(rt) => rt_exec(rt, &c, req, tty_size).await,
            #[cfg(feature = "cri")]
            NodeRuntime::Cri(_) => Err(BackendError::new(
                ErrorKind::Unavailable,
                "exec is not served by the opt-in CRI runtime backend",
            )),
        }
    }

    /// F-303: an exec into a container whose requested `AppArmor` profile is
    /// `Localhost` runs only when the runtime applies `Localhost` profiles
    /// AND the container's init process is verified to run under it
    /// ([`rk_kubelet::apparmor::exec_check`]); any other answer (an adopted
    /// older runtime, a probe that failed, an unverifiable label) refuses
    /// it. Other profiles are never checked. When the kubelet does not know
    /// the pod's spec, the exec needs a runtime that applies `Localhost`
    /// profiles (it then confines the exec as its container).
    async fn apparmor_exec_gate(
        &self,
        target: &ContainerRef,
        c: &ContainerInfo,
    ) -> Result<(), BackendError> {
        let Some(pods) = &self.pods else {
            return Ok(());
        };
        let requested = pods
            .pod_and_status(&target.pod.namespace, &target.pod.name)
            .filter(|(pod, _)| pods.runtime_uid(&pod.metadata.uid) == c.pod_uid)
            .map(|(pod, _)| resolve_by_name(&pod, &target.container));
        let requested = match requested {
            Some(Ok(p)) => p,
            // Unknown spec or profile: as strict as `Localhost`, minus the
            // label check (there is no name to compare against).
            Some(Err(_)) | None => AppArmorProfile::Localhost(String::new()),
        };
        let checked = match &self.runtime {
            NodeRuntime::Fake(rt) => apparmor_gate_on(&**rt, &c.id, &requested).await,
            NodeRuntime::Rt(rt) => apparmor_gate_on(&**rt, &c.id, &requested).await,
            // Exec is not served by the CRI backend.
            #[cfg(feature = "cri")]
            NodeRuntime::Cri(_) => Ok(()),
        };
        checked.map_err(|why| {
            BackendError::bad_request(format!(
                "container {:?} in pod {}/{}: {why}",
                target.container, target.pod.namespace, target.pod.name
            ))
        })
    }

    /// F-303: an exec into a `Localhost` `AppArmor` container that is not
    /// running because the adopted runtime cannot apply its profile (the
    /// kubelet stopped it and cannot recreate it) says so, with the restart
    /// hint, instead of only "not running". Any other failure is unchanged.
    async fn apparmor_not_running(&self, target: &ContainerRef, e: BackendError) -> BackendError {
        let Some(pods) = &self.pods else {
            return e;
        };
        let Some(Ok(requested)) = pods
            .pod_and_status(&target.pod.namespace, &target.pod.name)
            .map(|(pod, _)| resolve_by_name(&pod, &target.container))
        else {
            return e;
        };
        let support = match &self.runtime {
            NodeRuntime::Fake(rt) => rt.localhost_apparmor_support().await,
            NodeRuntime::Rt(rt) => rt.localhost_apparmor_support().await,
            #[cfg(feature = "cri")]
            NodeRuntime::Cri(_) => return e,
        };
        match not_running_reason(&requested, &support) {
            Some(why) => BackendError::bad_request(format!("{e}: {why}")),
            None => e,
        }
    }

    async fn attach_inner(
        &self,
        target: &ContainerRef,
        req: &StreamRequest,
    ) -> Result<ProcessIo, BackendError> {
        let (_, c) = self.running(target).await?;
        let stdin_once = self.container_stdin_once(target, &c);
        match &self.runtime {
            NodeRuntime::Fake(rt) => spawn_sim(req, Program::Attach, sim_ctx(rt, target, &c)),
            NodeRuntime::Rt(rt) => rt_attach(rt, &c, req, stdin_once).await,
            #[cfg(feature = "cri")]
            NodeRuntime::Cri(_) => Err(BackendError::new(
                ErrorKind::Unavailable,
                "attach is not served by the opt-in CRI runtime backend",
            )),
        }
    }

    /// Looks up `stdinOnce` for the target container in the pod spec (default
    /// `false` per Kubernetes `Container.stdinOnce` semantics).
    fn container_stdin_once(&self, target: &ContainerRef, c: &ContainerInfo) -> bool {
        let Some(pods) = &self.pods else {
            return false;
        };
        let Some((pod, _)) = pods.pod_and_status(&target.pod.namespace, &target.pod.name) else {
            return false;
        };
        if pods.runtime_uid(&pod.metadata.uid) != c.pod_uid {
            return false;
        }
        let spec = &pod.spec;
        spec.containers
            .as_deref()
            .unwrap_or_default()
            .iter()
            .chain(&spec.init_containers)
            .find(|ct| ct.name == target.container)
            .map(|ct| ct.stdin_once)
            .or_else(|| {
                spec.ephemeral_containers
                    .iter()
                    .find(|ct| ct.ephemeral_container_common.name == target.container)
                    .map(|ct| ct.ephemeral_container_common.stdin_once)
            })
            .unwrap_or(false)
    }

    /// Resolves `(pod_uid, pinned_sandbox, optional_netns)` for `/portForward`:
    /// * missing pod in kubelet view -> `404` (`pkg/kubelet/server/server.go:1253`:
    ///   `pod does not exist`);
    /// * requested UID mismatch -> `404` (`pkg/kubelet/server/server.go:1257`:
    ///   `pod not found`);
    /// * runtime has no ready sandbox yet -> `500 InternalError` matching upstream
    ///   `pkg/kubelet/kubelet_pods.go:2899` +
    ///   `pkg/kubelet/kuberuntime/kuberuntime_sandbox.go:352`;
    /// * when `expected_sandbox` is `Some`, requires the active sandbox's
    ///   `created_ns` (and netns `(dev, ino)` if pinned) to match the exact sandbox
    ///   selected at session creation (`kuberuntime_sandbox.go:355`), so a
    ///   replacement sandbox under the same Pod UID never receives new streams.
    async fn resolve_port_forward_sandbox(
        &self,
        pod: &PodRef,
        expected_sandbox: Option<&str>,
    ) -> Result<(String, PinnedSandboxId, Option<PathBuf>), BackendError> {
        if let Some(uid) = self.synthetic_control_plane_pod(pod) {
            return Ok((
                uid,
                PinnedSandboxId {
                    created_ns: 0,
                    netns_dev_ino: None,
                },
                None,
            ));
        }
        let expected = match expected_sandbox {
            Some(raw) => Some(PinnedSandboxId::parse(raw).ok_or_else(|| {
                BackendError::internal(format!("invalid pinned sandbox id {raw:?}"))
            })?),
            None => None,
        };
        let (uid, sb) = if let Some(pods) = &self.pods {
            let Some((current, _status)) = pods.pod_and_status(&pod.namespace, &pod.name) else {
                return Err(BackendError::not_found("pod does not exist"));
            };
            let api_uid = current.metadata.uid.clone();
            if api_uid.is_empty() || pod.uid.as_ref().is_some_and(|u| *u != api_uid) {
                return Err(BackendError::not_found("pod not found"));
            }
            let uid = pods.runtime_uid(&api_uid);
            let matching = self
                .runtime
                .sandboxes()
                .await?
                .into_iter()
                .filter(|s| {
                    s.ready
                        && s.pod_uid == uid
                        && s.namespace == pod.namespace
                        && s.name == pod.name
                })
                .max_by_key(|s| s.created_ns);
            let Some(sb) = matching else {
                return Err(BackendError::internal(format!(
                    "failed to find sandboxID for pod {}/{}_{uid}",
                    pod.namespace, pod.name
                )));
            };
            (uid, sb)
        } else {
            let sb = self.sandbox(pod).await?;
            if !sb.ready {
                return Err(BackendError::internal(format!(
                    "failed to find sandboxID for pod {}/{}_{}",
                    pod.namespace, pod.name, sb.pod_uid
                )));
            }
            let uid = sb.pod_uid.clone();
            (uid, sb)
        };
        let (netns, netns_dev_ino) = match &self.runtime {
            NodeRuntime::Rt(rt) => {
                let netns = rt.sandbox_netns(&uid);
                let netns_for_stat = netns.clone();
                let dev_ino =
                    tokio::task::spawn_blocking(move || stat_netns_dev_ino(&netns_for_stat))
                        .await
                        .ok()
                        .flatten();
                (Some(netns), dev_ino)
            }
            NodeRuntime::Fake(_) => (None, None),
            #[cfg(feature = "cri")]
            NodeRuntime::Cri(_) => (None, None),
        };
        if let Some(want) = expected {
            if sb.created_ns != want.created_ns {
                return Err(BackendError::internal(format!(
                    "sandbox for pod {}/{}_{uid} was replaced (pinned {}, current {})",
                    pod.namespace, pod.name, want.created_ns, sb.created_ns
                )));
            }
            if let (Some(want_di), Some(got_di)) = (want.netns_dev_ino, netns_dev_ino) {
                if want_di != got_di {
                    return Err(BackendError::internal(format!(
                        "sandbox netns for pod {}/{}_{uid} was replaced",
                        pod.namespace, pod.name
                    )));
                }
            }
            return Ok((uid, want, netns));
        }
        let pinned = PinnedSandboxId {
            created_ns: sb.created_ns,
            netns_dev_ino,
        };
        Ok((uid, pinned, netns))
    }

    async fn dial_pinned(
        &self,
        pod: &PodRef,
        expected_sandbox: Option<&str>,
        port: u16,
    ) -> Result<OwnedFd, BackendError> {
        if self.synthetic_control_plane_pod(pod).is_some() {
            let addr = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| io_error("connect synthetic control-plane metrics", &e))?;
            drop(stream.set_nodelay(true));
            let std = stream
                .into_std()
                .map_err(|e| io_error("synthetic control-plane socket", &e))?;
            return Ok(OwnedFd::from(std));
        }
        let (_uid, pinned, netns) = self
            .resolve_port_forward_sandbox(pod, expected_sandbox)
            .await?;
        match &self.runtime {
            NodeRuntime::Fake(_) => fake_dial(pod, port).await,
            NodeRuntime::Rt(_) => {
                let netns = netns.ok_or_else(|| {
                    BackendError::internal("missing sandbox netns path for rustkube-rt")
                })?;
                tokio::task::spawn_blocking(move || {
                    rk_kubelet_streaming::scm::dial_in_netns_pinned(
                        &netns,
                        pinned.netns_dev_ino,
                        port,
                        DIAL_TIMEOUT,
                    )
                })
                .await
                .map_err(|e| BackendError::internal(format!("netns dial task failed: {e}")))?
            }
            #[cfg(feature = "cri")]
            NodeRuntime::Cri(_) => Err(BackendError::new(
                ErrorKind::Unavailable,
                "portforward is not served by the opt-in CRI runtime backend",
            )),
        }
    }

    async fn dial_inner(&self, pod: &PodRef, port: u16) -> Result<OwnedFd, BackendError> {
        self.dial_pinned(pod, None, port).await
    }
}

fn stat_netns_dev_ino(path: &Path) -> Option<(u64, u64)> {
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// Parsed pinned sandbox identity (`<created_ns>` or `<created_ns>:<dev>:<ino>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PinnedSandboxId {
    created_ns: u64,
    netns_dev_ino: Option<(u64, u64)>,
}

impl PinnedSandboxId {
    fn encode(self) -> String {
        match self.netns_dev_ino {
            Some((dev, ino)) => format!("{}:{dev}:{ino}", self.created_ns),
            None => self.created_ns.to_string(),
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.split(':');
        let created_ns = parts.next()?.parse::<u64>().ok()?;
        let netns_dev_ino = match (parts.next(), parts.next(), parts.next()) {
            (None, None, None) => None,
            (Some(d), Some(i), None) => Some((d.parse::<u64>().ok()?, i.parse::<u64>().ok()?)),
            _ => return None,
        };
        Some(Self {
            created_ns,
            netns_dev_ino,
        })
    }
}

impl StreamingBackend for NodeStreamingBackend {
    fn exec<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(self.exec_inner(target, req, None, None))
    }

    /// `rustkube-rt` creates an exec's PTY together with the process, so a TTY exec
    /// waits for the client's initial size and the process never sees a 0x0 window
    /// (`stty size` would fail). The fake runtime's simulation already waits for the
    /// first resize itself.
    fn defers_tty_exec(&self) -> bool {
        matches!(self.runtime, NodeRuntime::Rt(_))
    }

    /// Binds the exact running container instance (its runtime ID) the deferred
    /// TTY exec will start in.
    fn check_exec<'a>(
        &'a self,
        target: &'a ContainerRef,
        _req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<PreparedExec, BackendError>> {
        Box::pin(async move {
            self.running(target)
                .await
                .map(|(_, c)| PreparedExec::bound(c.id))
        })
    }

    fn exec_tty<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
        prepared: PreparedExec,
        size: Option<TerminalSize>,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(async move {
            // A backend-produced handle always binds an ID; an unbound one is
            // refused rather than resolved anew.
            let Some(id) = prepared.container_id() else {
                return Err(BackendError::internal(
                    "deferred TTY exec without a validated container ID",
                ));
            };
            self.exec_inner(target, req, Some(id), size).await
        })
    }

    fn attach<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        Box::pin(self.attach_inner(target, req))
    }

    fn resolve_port_forward_pod<'a>(
        &'a self,
        pod: &'a PodRef,
    ) -> BoxFuture<'a, Result<PodRef, BackendError>> {
        Box::pin(async move {
            let (uid, _pinned, _netns) = self.resolve_port_forward_sandbox(pod, None).await?;
            Ok(PodRef {
                namespace: pod.namespace.clone(),
                name: pod.name.clone(),
                uid: Some(uid),
            })
        })
    }

    fn resolve_port_forward_target<'a>(
        &'a self,
        pod: &'a PodRef,
    ) -> BoxFuture<'a, Result<PortForwardTarget, BackendError>> {
        Box::pin(async move {
            if let Some(uid) = self.synthetic_control_plane_pod(pod) {
                return Ok(PortForwardTarget {
                    pod: PodRef {
                        namespace: pod.namespace.clone(),
                        name: pod.name.clone(),
                        uid: Some(uid),
                    },
                    sandbox_id: Some("synthetic".to_owned()),
                });
            }
            let (uid, pinned, _netns) = self.resolve_port_forward_sandbox(pod, None).await?;
            Ok(PortForwardTarget {
                pod: PodRef {
                    namespace: pod.namespace.clone(),
                    name: pod.name.clone(),
                    uid: Some(uid),
                },
                sandbox_id: Some(pinned.encode()),
            })
        })
    }

    fn dial<'a>(
        &'a self,
        pod: &'a PodRef,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        Box::pin(self.dial_inner(pod, port))
    }

    fn dial_target<'a>(
        &'a self,
        target: &'a PortForwardTarget,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        Box::pin(self.dial_pinned(&target.pod, target.sandbox_id.as_deref(), port))
    }

    /// Never used by the streaming server, which resolves log targets through
    /// [`Self::resolve_log_target`]: the runtime lookup is asynchronous (the
    /// `rustkube-rt` client queues blocking-pool jobs), and driving it with
    /// `block_on` from a blocking thread deadlocks once every pool worker waits
    /// that way (R1 P1-1).
    fn log_target(
        &self,
        _target: &ContainerRef,
        _previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError> {
        Err(BackendError::internal(
            "the node's log targets are resolved asynchronously (resolve_log_target)",
        ))
    }

    fn resolve_log_target(
        self: Arc<Self>,
        target: ContainerRef,
        previous: bool,
    ) -> BoxFuture<'static, Result<ConfinedLogTarget, BackendError>> {
        Box::pin(async move { self.resolve_target(&target, previous).await })
    }

    fn resolve_log_status(
        self: Arc<Self>,
        target: ContainerRef,
    ) -> BoxFuture<'static, Result<ContainerLogStatus, BackendError>> {
        Box::pin(async move { self.resolve_status(&target).await })
    }

    fn resolve_followed_status(
        self: Arc<Self>,
        target: ContainerRef,
        followed_dirs: Vec<String>,
        followed_file_name: String,
    ) -> BoxFuture<'static, Result<ContainerLogStatus, BackendError>> {
        Box::pin(async move {
            self.resolve_followed(&target, followed_dirs, followed_file_name)
                .await
        })
    }

    fn kubelet_pods(&self) -> BoxFuture<'static, Result<bytes::Bytes, BackendError>> {
        Box::pin(core::future::ready(encode_pod_list(
            self.pods.as_ref(),
            false,
        )))
    }

    fn kubelet_running_pods(&self) -> BoxFuture<'static, Result<bytes::Bytes, BackendError>> {
        Box::pin(core::future::ready(encode_pod_list(
            self.pods.as_ref(),
            true,
        )))
    }

    fn stream_proxy_url<'a>(
        &'a self,
        kind: StreamProxyKind<'a>,
    ) -> BoxFuture<'a, Result<Option<String>, BackendError>> {
        Box::pin(cri_stream::resolve_cri_stream_url(self, kind))
    }
}

/// Encode the kubelet's desired pods (or only running pods) as a
/// `v1.PodList` JSON document for kubelet `/pods` and `/runningpods/`.
fn encode_pod_list(
    lookup: Option<&KubeletPodLookup>,
    running_only: bool,
) -> Result<bytes::Bytes, BackendError> {
    let mut items = lookup.map(KubeletPodLookup::pods).unwrap_or_default();
    if running_only {
        items.retain(|p| p.status.phase == "Running");
    }
    let list = v1::PodList {
        type_meta: v1::PodList::type_meta(),
        metadata: rk_api_meta::ListMeta::default(),
        items: Some(items),
    };
    let mut out = Vec::new();
    rk_wire::encode_json(&list, &mut out)
        .map_err(|e| BackendError::internal(format!("encode kubelet PodList: {e}")))?;
    Ok(bytes::Bytes::from(out))
}

/// Upstream `pkg/kubelet/kubelet_pods.go:1559` (`validateContainerLogStatus`):
/// selects the container ID to read logs from based on the container's current
/// `PodStatus` (including `lastState.terminated` for `--previous` and during
/// `CrashLoopBackOff`).
fn validate_container_log_status(
    pod_name: &str,
    pod_status: &v1::PodStatus,
    container_name: &str,
    previous: bool,
) -> Result<String, BackendError> {
    let status = pod_status
        .container_statuses
        .iter()
        .chain(pod_status.init_container_statuses.iter())
        .chain(pod_status.ephemeral_container_statuses.iter())
        .find(|cs| cs.name == container_name);
    let Some(cs) = status else {
        return Err(BackendError::bad_request(format!(
            "container {container_name:?} in pod {pod_name:?} is not available"
        )));
    };
    let last_terminated = cs.last_state.terminated.as_deref();
    let waiting = cs.state.waiting.as_deref();
    let running = cs.state.running.as_deref();
    let terminated = cs.state.terminated.as_deref();

    if previous {
        return match last_terminated {
            Some(t) if !t.container_id.is_empty() => Ok(t.container_id.clone()),
            _ => Err(BackendError::bad_request(format!(
                "previous terminated container {container_name:?} in pod {pod_name:?} not found"
            ))),
        };
    }
    if running.is_some() {
        if cs.container_id.is_empty() {
            return Err(BackendError::bad_request(format!(
                "container {container_name:?} in pod {pod_name:?} is waiting to start - no logs yet"
            )));
        }
        return Ok(cs.container_id.clone());
    }
    if let Some(t) = terminated {
        if !t.container_id.is_empty() {
            return Ok(t.container_id.clone());
        }
        if let Some(lt) = last_terminated.filter(|lt| !lt.container_id.is_empty()) {
            return Ok(lt.container_id.clone());
        }
        return Err(BackendError::bad_request(format!(
            "container {container_name:?} in pod {pod_name:?} is terminated"
        )));
    }
    if let Some(lt) = last_terminated {
        if !lt.container_id.is_empty() {
            return Ok(lt.container_id.clone());
        }
        return Err(BackendError::bad_request(format!(
            "container {container_name:?} in pod {pod_name:?} is terminated"
        )));
    }
    if let Some(w) = waiting {
        let msg = match w.reason.as_str() {
            "ErrImagePull" => format!(
                "container {container_name:?} in pod {pod_name:?} is waiting to start: image can't be pulled"
            ),
            "ImagePullBackOff" => format!(
                "container {container_name:?} in pod {pod_name:?} is waiting to start: trying and failing to pull image"
            ),
            reason => format!(
                "container {container_name:?} in pod {pod_name:?} is waiting to start: {reason}"
            ),
        };
        return Err(BackendError::bad_request(msg));
    }
    Err(BackendError::bad_request(format!(
        "container {container_name:?} in pod {pod_name:?} is waiting to start - no logs yet"
    )))
}

/// Extracts `(pod_uid, attempt)` from a followed CRI target's relative components
/// (`dirs = ["<ns>_<pod>_<uid>", "<container>"]`, `file_name = "<attempt>.log"`).
fn parse_followed_attempt<'a>(
    target: &ContainerRef,
    followed_dirs: &'a [String],
    followed_file_name: &str,
) -> Option<(&'a str, u64)> {
    let pod_dir = followed_dirs.first()?;
    let prefix = format!("{}_{}_", target.pod.namespace, target.pod.name);
    let uid = pod_dir.strip_prefix(&prefix)?;
    if uid.is_empty() {
        return None;
    }
    let attempt = followed_file_name
        .strip_suffix(".log")?
        .parse::<u64>()
        .ok()?;
    Some((uid, attempt))
}

/// Extracts and verifies the container restart attempt from a kubelet-issued
/// container ID (`k<fnv1a64(pod_uid, container)>-<attempt>`).
fn verified_attempt_from_cid(pod_uid: &str, container: &str, raw_cid: &str) -> Option<u32> {
    let (_, suffix) = raw_cid.rsplit_once('-')?;
    let attempt = suffix.parse::<u32>().ok()?;
    (rk_kubelet::runtime::container_id(pod_uid, container, attempt) == raw_cid).then_some(attempt)
}

/// Map a runtime container's `(state, logs_drained)` to [`AttemptState`], preserving
/// unknown drain state (`logs_drained = None`, protocol v1 peer) as
/// [`AttemptState::ExitedDrainUnknown`] so a v2 kubelet never truncates a delayed final
/// write from an exited v1 runtime.
const fn attempt_state_from_container(c: &ContainerInfo) -> AttemptState {
    match (c.state, c.logs_drained) {
        (ContainerRunState::Exited, Some(true)) => AttemptState::Terminated,
        (ContainerRunState::Exited, None) => AttemptState::ExitedDrainUnknown,
        _ => AttemptState::Running,
    }
}

// ---------------------------------------------------------------------------
// rustkube-rt
// ---------------------------------------------------------------------------

async fn rt_exec(
    rt: &RtPodRuntime,
    c: &ContainerInfo,
    req: &StreamRequest,
    tty_size: Option<TerminalSize>,
) -> Result<ProcessIo, BackendError> {
    let mut exec = rt
        .exec_streaming_sized(
            &c.id,
            req.command.clone(),
            req.tty,
            tty_size.map(|s| (s.height, s.width)),
        )
        .await
        .map_err(|e| runtime_error(&e))?;
    let mut fds = core::mem::take(&mut exec.stdio).into_iter();
    let stdio = if req.tty {
        let master = fds
            .next()
            .ok_or_else(|| BackendError::internal("rustkube-rt exec returned no PTY master"))?;
        ProcessStdio::Pty { master }
    } else {
        let (stdin, stdout, stderr) = (fds.next(), fds.next(), fds.next());
        ProcessStdio::Pipes {
            // Not requested: dropped here, so the process sees EOF at once.
            stdin: stdin.filter(|_| req.stdin),
            // Both outputs are always handed over: one the client did not ask
            // for is drained (discarded) by the streaming server, never left
            // unread (the process would block once its pipe fills) nor closed
            // (it could die of `SIGPIPE`).
            stdout,
            stderr,
        }
    };
    // The exit future owns the process: dropping it (the session ended first)
    // kills it ([`StreamingExec`] is kill-on-drop).
    let exit = Box::pin(wait_exec_exit(exec));
    Ok(ProcessIo {
        stdio,
        exit,
        detach_on_stdin_close: false,
    })
}

/// Awaits the exec'd process' exit on its pidfd's epoll readiness: no thread
/// is parked while it runs (R1 P1-2).
async fn wait_exec_exit(exec: StreamingExec) -> Result<i32, BackendError> {
    let pidfd = exec
        .pidfd()
        .try_clone_to_owned()
        .map_err(|e| io_error("exec pidfd", &e))?;
    // `OwnedFd` exclusively owns the descriptor for the lifetime of `AsyncFd`.
    #[allow(deprecated)]
    let pidfd = AsyncFd::with_interest(pidfd, tokio::io::Interest::READABLE)
        .map_err(|e| io_error("watch exec pidfd", &e))?;
    let ready = pidfd
        .readable()
        .await
        .map_err(|e| io_error("wait for exec exit", &e))?;
    drop(ready);
    for _ in 0..EXIT_STATUS_TRIES {
        if let Some(code) = exec.try_exit_code() {
            return Ok(code);
        }
        tokio::time::sleep(EXIT_STATUS_POLL).await;
    }
    Err(BackendError::internal(
        "exec exit status unavailable (kernel without PIDFD_INFO_EXIT)",
    ))
}

async fn rt_attach(
    rt: &Arc<RtPodRuntime>,
    c: &ContainerInfo,
    req: &StreamRequest,
    stdin_once: bool,
) -> Result<ProcessIo, BackendError> {
    // R3 P1-5: upstream CRI `ValidateAttachRequest` ("tty and stderr cannot
    // both be true": one terminal cannot be split into two streams). kubectl
    // never sends it (it asks `stderr: !tty`), so `kubectl attach` without `-t`
    // to a TTY container (`tty: false, stderr: true`) is still served, as by
    // containerd: the terminal output arrives on stdout, stderr stays empty.
    if req.tty && req.stderr {
        return Err(BackendError::bad_request(
            "tty and stderr cannot both be true",
        ));
    }
    // A `tty: true` request never consumes a non-TTY container's `stdinOnce`
    // stdin before it is refused below (a TTY container's stdin is the
    // terminal, handed out regardless and never closed by `stdinOnce`).
    let mut out = rt
        .attach_streams(&c.id, req.stdin && !req.tty)
        .await
        .map_err(|e| runtime_error(&e))?;
    if let Some(master) = out.tty_master.take() {
        return Ok(rt_attach_tty(rt, c, req, out.stdout, master, out.stdin));
    }
    if req.tty {
        return Err(BackendError::bad_request(format!(
            "container {} was not started with tty: true; attach without a terminal",
            c.name
        )));
    }
    // When the container was started with `stdin: true` (and its stdin has not
    // yet been closed by `stdinOnce`), the runtime hands back the write end of
    // the container's stdin pipe. Otherwise (container `stdin: false`, closed
    // `stdinOnce`, or an older runtime), accept and discard attached input as
    // containerd does for a container without an open stdin.
    let has_container_stdin = out.stdin.is_some();
    let (sink, stdin) = if !req.stdin {
        (None, None)
    } else if let Some(fd) = out.stdin {
        (None, Some(fd))
    } else {
        let (sink, theirs) = stream_pair()?;
        (Some(sink), Some(theirs))
    };
    let watch = attach_exit_watch(rt, c);
    let exit = Box::pin(async move {
        let discard = async {
            if let Some(sink) = &sink {
                let mut buf = vec![0_u8; 8192];
                while matches!(sink.read(&mut buf).await, Ok(n) if n > 0) {}
            }
            core::future::pending::<()>().await;
        };
        tokio::select! {
            r = watch => r,
            () = discard => Ok(0),
        }
    });
    Ok(ProcessIo {
        stdio: ProcessStdio::Pipes {
            stdin,
            stdout: Some(out.stdout),
            // `None` only from an rt predating the split (stdout carries both).
            stderr: out.stderr,
        },
        exit,
        // F-359: match upstream `containerd` `ContainerIO.Attach` — when the
        // container keeps stdin open (`stdin: true, stdinOnce: false`, e.g.
        // `kubectl run --attach --leave-stdin-open`), closing client stdin
        // detaches this attach session while leaving the container running.
        detach_on_stdin_close: req.stdin && has_container_stdin && !stdin_once,
    })
}

/// Attach to a running `tty: true` container (R3 P1-5): output from the rt's
/// fan-out pipe, input and resize on the terminal master. Input for a
/// container started without `stdin: true` is accepted and discarded (the
/// streaming server drops it when `stdin` is `None`).
fn rt_attach_tty(
    rt: &Arc<RtPodRuntime>,
    c: &ContainerInfo,
    req: &StreamRequest,
    output: OwnedFd,
    master: OwnedFd,
    stdin: Option<OwnedFd>,
) -> ProcessIo {
    let stdin = stdin.filter(|_| req.stdin);
    let detach_on_stdin_close = stdin.is_some();
    let watch = attach_exit_watch(rt, c);
    ProcessIo {
        stdio: ProcessStdio::AttachTty {
            output,
            master,
            stdin,
        },
        exit: Box::pin(watch),
        detach_on_stdin_close,
    }
}

/// Resolves once the attached container stops running.
///
/// Upstream CRI `Attach` (`staging/src/k8s.io/kubelet/pkg/cri/streaming/remotecommand/attach.go`)
/// does not propagate the container's exit code as a `NonZeroExitCode` stream
/// status (unlike `Exec`), so stopping cleanly returns `Ok(0)`.
fn attach_exit_watch(
    rt: &Arc<RtPodRuntime>,
    c: &ContainerInfo,
) -> impl core::future::Future<Output = Result<i32, BackendError>> + Send + 'static {
    let rt = Arc::clone(rt);
    let (pod_uid, id) = (c.pod_uid.clone(), c.id.clone());
    async move {
        loop {
            tokio::time::sleep(ATTACH_POLL).await;
            let cs = rt
                .list_containers(Some(&pod_uid))
                .await
                .map_err(|e| runtime_error(&e))?;
            match cs.into_iter().find(|c| c.id == id) {
                Some(c) if c.state == ContainerRunState::Running => {}
                Some(_) | None => return Ok(0),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// --fake-runtime simulation
// ---------------------------------------------------------------------------

/// What a simulated session runs.
enum Program {
    Exec(Vec<String>),
    Attach,
}

/// The simulated container a session runs in.
struct SimCtx {
    runtime: Arc<FakeRuntime>,
    namespace: String,
    pod: String,
    container: String,
    /// The exact runtime container (attempt) the session targets.
    container_id: String,
}

fn sim_ctx(rt: &Arc<FakeRuntime>, target: &ContainerRef, c: &ContainerInfo) -> SimCtx {
    SimCtx {
        runtime: Arc::clone(rt),
        namespace: target.pod.namespace.clone(),
        pod: target.pod.name.clone(),
        container: target.container.clone(),
        container_id: c.id.clone(),
    }
}

impl SimCtx {
    fn container_running(&self) -> bool {
        self.runtime
            .containers()
            .iter()
            .any(|c| c.id == self.container_id && c.state == ContainerRunState::Running)
    }
}

/// Aborts a simulated session's task when its session drops the exit future:
/// nothing (task, timers, descriptors) outlives the stream (R1 P1-6).
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A non-blocking descriptor driven by the reactor.
struct FdStream(AsyncFd<OwnedFd>);

impl FdStream {
    fn new(fd: OwnedFd) -> io::Result<Self> {
        rustix::io::ioctl_fionbio(&fd, true)?;
        // `OwnedFd` exclusively owns the descriptor for the lifetime of `AsyncFd`.
        #[allow(deprecated)]
        let fd = AsyncFd::new(fd)?;
        Ok(Self(fd))
    }

    /// Some bytes; `0` at EOF (a PTY slave whose master closed reports `EIO`,
    /// which is EOF too).
    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.0.readable().await?;
            match guard
                .try_io(|fd| rustix::io::read(fd.get_ref(), &mut *buf).map_err(io::Error::from))
            {
                Ok(Err(e)) if e.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error()) => {
                    return Ok(0);
                }
                Ok(r) => return r,
                Err(_would_block) => {}
            }
        }
    }

    async fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let mut guard = self.0.writable().await?;
            match guard.try_io(|fd| rustix::io::write(fd.get_ref(), data).map_err(io::Error::from))
            {
                Ok(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(Ok(n)) => data = data.get(n..).unwrap_or_default(),
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => {}
            }
        }
        Ok(())
    }

    /// Whether the peer is gone (non-blocking probe; consumes nothing on a
    /// live, idle peer).
    fn peer_closed(&self) -> bool {
        let mut b = [0_u8; 1];
        match rustix::io::read(self.0.get_ref(), &mut b) {
            Ok(0) => true,
            Ok(_) => false,
            Err(e) => e != rustix::io::Errno::AGAIN,
        }
    }

    /// The terminal size of a PTY slave (`None` when unset or not a TTY).
    fn winsize(&self) -> Option<(u16, u16)> {
        rustix::termios::tcgetwinsize(self.0.get_ref())
            .ok()
            .filter(|w| w.ws_row > 0 && w.ws_col > 0)
            .map(|w| (w.ws_row, w.ws_col))
    }
}

/// The simulated process' stdio.
enum SimIo {
    Pipes {
        stdin: Option<FdStream>,
        stdout: Option<FdStream>,
        stderr: Option<FdStream>,
    },
    Tty(FdStream),
}

impl SimIo {
    /// Writes to stdout (errors mean the client is gone: ignored, as a
    /// process ignoring `EPIPE` would).
    async fn out(&self, b: &[u8]) {
        let fd = match self {
            Self::Pipes { stdout, .. } => stdout.as_ref(),
            Self::Tty(t) => Some(t),
        };
        if let Some(fd) = fd {
            drop(fd.write_all(b).await);
        }
    }

    async fn err(&self, b: &[u8]) {
        let fd = match self {
            Self::Pipes { stderr, .. } => stderr.as_ref(),
            Self::Tty(t) => Some(t),
        };
        if let Some(fd) = fd {
            drop(fd.write_all(b).await);
        }
    }

    const fn has_stdin(&self) -> bool {
        matches!(self, Self::Pipes { stdin: Some(_), .. } | Self::Tty(_))
    }

    /// Stdin bytes; `0` at EOF or without stdin.
    async fn read(&self, buf: &mut [u8]) -> usize {
        let fd = match self {
            Self::Pipes { stdin, .. } => stdin.as_ref(),
            Self::Tty(t) => Some(t),
        };
        match fd {
            Some(fd) => fd.read(buf).await.unwrap_or(0),
            None => 0,
        }
    }

    /// `cat`: stdin to stdout until EOF.
    async fn copy_stdin(&self) {
        let mut buf = vec![0_u8; 8192];
        loop {
            let n = self.read(&mut buf).await;
            let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
                return;
            };
            self.out(chunk).await;
        }
    }

    fn client_gone(&self) -> bool {
        match self {
            Self::Pipes { stdout, stderr, .. } => stdout
                .as_ref()
                .or(stderr.as_ref())
                .is_none_or(FdStream::peer_closed),
            // Nothing to consume without stdin: a closed master reads `EIO`.
            Self::Tty(t) => t.peer_closed(),
        }
    }
}

/// `(ours, theirs)` ends of a connected stream pair.
fn stream_pair() -> Result<(FdStream, OwnedFd), BackendError> {
    let (a, b) = std::os::unix::net::UnixStream::pair().map_err(|e| io_error("socketpair", &e))?;
    let ours = FdStream::new(OwnedFd::from(a)).map_err(|e| io_error("socketpair", &e))?;
    Ok((ours, OwnedFd::from(b)))
}

/// `(master, slave)` of a new pseudo-terminal.
fn open_pty() -> Result<(OwnedFd, FdStream), BackendError> {
    use rustix::fs::{Mode, OFlags};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let pty = |e: rustix::io::Errno| io_error("allocate pty", &e.into());
    let master =
        openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).map_err(pty)?;
    grantpt(&master).map_err(pty)?;
    unlockpt(&master).map_err(pty)?;
    let name = ptsname(&master, Vec::new()).map_err(pty)?;
    let slave = rustix::fs::open(
        name.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(pty)?;
    let slave = FdStream::new(slave).map_err(|e| io_error("pty slave", &e))?;
    Ok((master, slave))
}

/// Starts a simulated session (see the module docs) on fresh pipes or a PTY.
fn spawn_sim(
    req: &StreamRequest,
    program: Program,
    ctx: SimCtx,
) -> Result<ProcessIo, BackendError> {
    let (io, stdio) = if req.tty {
        let (master, slave) = open_pty()?;
        (SimIo::Tty(slave), ProcessStdio::Pty { master })
    } else {
        let pair = |wanted: bool| wanted.then(stream_pair).transpose();
        let (stdin, stdout, stderr) = (pair(req.stdin)?, pair(req.stdout)?, pair(req.stderr)?);
        let split =
            |p: Option<(FdStream, OwnedFd)>| p.map_or((None, None), |(a, b)| (Some(a), Some(b)));
        let ((in_ours, in_theirs), (out_ours, out_theirs), (err_ours, err_theirs)) =
            (split(stdin), split(stdout), split(stderr));
        (
            SimIo::Pipes {
                stdin: in_ours,
                stdout: out_ours,
                stderr: err_ours,
            },
            ProcessStdio::Pipes {
                stdin: in_theirs,
                stdout: out_theirs,
                stderr: err_theirs,
            },
        )
    };
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let code = match program {
            Program::Exec(argv) => Box::pin(run_exec(&argv, &io, &ctx)).await,
            Program::Attach => Box::pin(run_attach(&io, &ctx)).await,
        };
        // Every stdio end closes before the exit code is reported, so the
        // streams drain to EOF first.
        drop(io);
        let _sent = tx.send(code);
    });
    let guard = AbortOnDrop(task.abort_handle());
    let exit = Box::pin(async move {
        let _guard = guard;
        rx.await
            .map_err(|_closed| BackendError::internal("fake runtime session ended"))
    });
    Ok(ProcessIo {
        stdio,
        exit,
        detach_on_stdin_close: false,
    })
}

/// The simulated main process: `cat` with stdin, else attached until the
/// container stops (or the client leaves).
async fn run_attach(io: &SimIo, ctx: &SimCtx) -> i32 {
    if io.has_stdin() {
        io.copy_stdin().await;
        return 0;
    }
    let banner = format!(
        "rustkube fake runtime: attached to container {} of pod {}/{}\n",
        ctx.container, ctx.namespace, ctx.pod
    );
    io.out(banner.as_bytes()).await;
    let deadline = Instant::now() + FAKE_ATTACH_MAX;
    while Instant::now() < deadline && ctx.container_running() && !io.client_gone() {
        tokio::time::sleep(ATTACH_POLL).await;
    }
    0
}

/// Outcome of one simulated command.
enum Flow {
    /// Continue with the next command (last status).
    Next(i32),
    /// `exit N`.
    Exit(i32),
}

async fn run_exec(argv: &[String], io: &SimIo, ctx: &SimCtx) -> i32 {
    let Some((cmd, args)) = argv.split_first() else {
        io.err(b"rustkube fake runtime: no command\n").await;
        return 126;
    };
    let name = cmd.rsplit('/').next().unwrap_or(cmd);
    if matches!(name, "sh" | "bash" | "ash" | "dash") {
        return match (args.first().map(String::as_str), args.get(1)) {
            (Some("-c"), Some(script)) => run_script(script, io, ctx).await,
            _ => {
                // An interactive shell: echo stdin back, like `cat`.
                io.copy_stdin().await;
                0
            }
        };
    }
    match Box::pin(run_simple(name, args, false, io, ctx)).await {
        Flow::Next(c) | Flow::Exit(c) => c,
    }
}

/// `sh -c '<cmd>; <cmd>…'` (`;` / newline separated, simple quoting).
async fn run_script(script: &str, io: &SimIo, ctx: &SimCtx) -> i32 {
    let mut status = 0;
    for part in script.split([';', '\n']) {
        let mut words = split_words(part);
        if words.is_empty() {
            continue;
        }
        let to_stderr = words.last().is_some_and(|w| w == ">&2" || w == "1>&2");
        if to_stderr {
            words.pop();
        }
        let Some((cmd, args)) = words.split_first() else {
            continue;
        };
        match Box::pin(run_simple(cmd, args, to_stderr, io, ctx)).await {
            Flow::Next(c) => status = c,
            Flow::Exit(c) => return c,
        }
    }
    status
}

/// Splits `s` into words (single / double quotes group, no expansion).
fn split_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut in_word = false;
    for ch in s.chars() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(ch);
                in_word = true;
            }
            (None, c) if c.is_whitespace() => {
                if in_word {
                    out.push(core::mem::take(&mut cur));
                    in_word = false;
                }
            }
            (None, c) => {
                cur.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        out.push(cur);
    }
    out
}

async fn run_simple(
    name: &str,
    args: &[String],
    to_stderr: bool,
    io: &SimIo,
    ctx: &SimCtx,
) -> Flow {
    let say = |text: String| async move {
        if to_stderr {
            io.err(text.as_bytes()).await;
        } else {
            io.out(text.as_bytes()).await;
        }
    };
    match name {
        "echo" => {
            let (newline, words) = match args.split_first() {
                Some((n, rest)) if n == "-n" => (false, rest),
                _ => (true, args),
            };
            let mut text = words.join(" ");
            if newline {
                text.push('\n');
            }
            say(text).await;
            Flow::Next(0)
        }
        "cat" if args.is_empty() => {
            io.copy_stdin().await;
            Flow::Next(0)
        }
        "cat" => {
            for a in args {
                io.err(format!("cat: {a}: No such file or directory\n").as_bytes())
                    .await;
            }
            Flow::Next(1)
        }
        "true" | ":" => Flow::Next(0),
        "false" => Flow::Next(1),
        "exit" => Flow::Exit(
            args.first()
                .and_then(|a| a.parse::<i32>().ok())
                .map_or(0, |c| c & 0xff),
        ),
        "hostname" => {
            say(format!("{}\n", ctx.pod)).await;
            Flow::Next(0)
        }
        "pwd" => {
            say("/\n".to_owned()).await;
            Flow::Next(0)
        }
        "sleep" => match args.first().and_then(|a| a.parse::<u64>().ok()) {
            Some(secs) => {
                tokio::time::sleep(Duration::from_secs(secs.min(FAKE_SLEEP_MAX))).await;
                Flow::Next(0)
            }
            None => {
                io.err(b"sleep: invalid time interval\n").await;
                Flow::Next(1)
            }
        },
        "stty" if args.first().map(String::as_str) == Some("size") => Box::pin(stty_size(io)).await,
        _ => {
            let msg = format!(
                "{name}: command not found (rustkube fake runtime: no container filesystem; built-ins: {})\n",
                FAKE_COMMANDS.join(", ")
            );
            io.err(msg.as_bytes()).await;
            Flow::Next(127)
        }
    }
}

/// `stty size` on the session's TTY: waits briefly for the client's first
/// resize message (sent right after the stream opens) before answering.
async fn stty_size(io: &SimIo) -> Flow {
    let SimIo::Tty(t) = io else {
        io.err(b"stty: 'standard input': Inappropriate ioctl for device\n")
            .await;
        return Flow::Next(1);
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut size = t.winsize();
    while size.is_none() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
        size = t.winsize();
    }
    let (rows, cols) = size.unwrap_or((0, 0));
    io.out(format!("{rows} {cols}\n").as_bytes()).await;
    Flow::Next(0)
}

/// A connected TCP socket to an in-process stand-in for `pod`'s `port`.
async fn fake_dial(pod: &PodRef, port: u16) -> Result<OwnedFd, BackendError> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|e| io_error("fake pod port listen", &e))?;
    let addr = listener
        .local_addr()
        .map_err(|e| io_error("fake pod port address", &e))?;
    let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
    drop(listener);
    let client = client.map_err(|e| io_error("fake pod port connect", &e))?;
    let (server, _) = accepted.map_err(|e| io_error("fake pod port accept", &e))?;
    let body = format!(
        "rustkube fake runtime: {}/{} port {port}\n",
        pod.namespace, pod.name
    );
    tokio::spawn(serve_fake_port(server, body));
    let std = client
        .into_std()
        .map_err(|e| io_error("fake pod port socket", &e))?;
    Ok(OwnedFd::from(std))
}

/// Answers an HTTP request with `body`, echoes anything else.
async fn serve_fake_port(mut conn: TcpStream, body: String) {
    let mut head = Vec::new();
    let mut buf = vec![0_u8; 8192];
    loop {
        let n = match conn.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        let chunk = buf.get(..n).unwrap_or_default();
        if head.is_empty() && !looks_like_http(chunk) {
            // A raw byte stream: echo it until EOF.
            if conn.write_all(chunk).await.is_err() {
                return;
            }
            return echo_rest(conn).await;
        }
        head.extend_from_slice(chunk);
        if head.windows(4).any(|w| w == b"\r\n\r\n") || head.len() > FAKE_HTTP_HEAD_MAX {
            break;
        }
    }
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    if conn.write_all(resp.as_bytes()).await.is_ok() {
        drop(conn.shutdown().await);
        // Drain whatever the client still sends so the close is orderly.
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, conn.read(&mut buf)).await {
            if n == 0 {
                break;
            }
        }
    }
}

/// Echoes `conn` until EOF.
async fn echo_rest(mut conn: TcpStream) {
    let mut buf = vec![0_u8; 8192];
    loop {
        let n = match conn.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        if conn
            .write_all(buf.get(..n).unwrap_or_default())
            .await
            .is_err()
        {
            return;
        }
    }
}

fn looks_like_http(chunk: &[u8]) -> bool {
    [
        &b"GET "[..],
        b"HEAD ",
        b"POST ",
        b"PUT ",
        b"PATCH ",
        b"DELETE ",
        b"OPTIONS ",
    ]
    .iter()
    .any(|m| chunk.starts_with(m))
}

/// The one CRI line a fake container attempt logs.
fn fake_log_line(sb: &SandboxInfo, c: &ContainerInfo) -> Vec<u8> {
    let ns = i64::try_from(c.started_ns).unwrap_or(i64::MAX);
    let ts = rk_api_meta::wellknown::MicroTime::from_unix(
        ns.div_euclid(1_000_000_000),
        ns.rem_euclid(1_000_000_000),
    );
    let mut line = Vec::with_capacity(128);
    ts.write_rfc3339_micro(&mut line);
    line.extend_from_slice(
        format!(
            " stdout F rustkube fake runtime: started container {} (attempt {}) of pod {}/{}\n",
            c.name, c.attempt, sb.namespace, sb.name
        )
        .as_bytes(),
    );
    line
}

/// Creates the attempt's log file with `line` unless it exists.
fn ensure_fake_log(path: &Path, line: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(dir)?;
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(path)
    {
        Ok(mut f) => f.write_all(line),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

mod synthetic_control_plane;

#[cfg(test)]
mod mirror_log_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal `rustkube-rt` API server on a real `SOCK_SEQPACKET` socket:
    /// answers list / exec / attach the way rt does (exec spawns a real host
    /// process and hands over `[pidfd, stdin_w, stdout_r, stderr_r]`).
    mod fake_rt {
        use std::os::fd::{AsFd as _, OwnedFd};
        use std::path::PathBuf;
        use std::process::{Child, Command, Stdio};
        use std::sync::mpsc::{Receiver, SyncSender};
        use std::sync::{Arc, Mutex};

        use rustkube_rt::api::{
            self, ContainerState, ContainerStatus, ErrorCode, Frame, Request, Response,
            SandboxSpec, SandboxState, SandboxStatus,
        };
        use rustkube_rt::ids::{ContainerId, PodUid};
        use rustkube_rt::transport;

        /// `(launched, release)`: an exec reply waits for `release` after the
        /// process was started and `launched` was signalled.
        pub(super) type ExecGate = (SyncSender<()>, Receiver<()>);

        #[derive(Default)]
        pub(super) struct State {
            pub(super) sandboxes: Vec<SandboxStatus>,
            pub(super) containers: Vec<ContainerStatus>,
            pub(super) exec_gate: Option<ExecGate>,
            /// Every process an exec started.
            pub(super) children: Vec<Child>,
            /// The container ID of every exec request received (in order).
            pub(super) exec_ids: Vec<String>,
            /// Attach pipe write ends (kept open).
            pub(super) attach_writers: Vec<OwnedFd>,
            /// Optional container stdin pipe write end (`stdin: true`).
            pub(super) container_stdin: Option<OwnedFd>,
            /// Mirrors `stdinOnce` for `container_stdin`.
            pub(super) container_stdin_once: bool,
            /// Simulate a pre-upgrade `rustkube-rt` that rejects unknown op `17`
            /// (`AttachStreams`) by dropping the connection, and answers legacy
            /// `Attach` with 1 merged FD.
            pub(super) legacy_attach_only: bool,
            /// A `tty: true` container: `AttachStreams` answers the way rt does
            /// for one (`[output, dead stderr, master]`, `tty: true`).
            pub(super) tty_master: Option<OwnedFd>,
            /// The TTY container was started with `stdin: true`.
            pub(super) tty_stdin: bool,
        }

        pub(super) struct FakeRt {
            pub(super) dir: tempfile::TempDir,
            pub(super) socket: PathBuf,
            pub(super) state: Arc<Mutex<State>>,
        }

        pub(super) fn sandbox(uid: &str, ns: &str, name: &str, created_ns: u64) -> SandboxStatus {
            SandboxStatus {
                spec: SandboxSpec {
                    pod_uid: PodUid::new(uid).unwrap(),
                    name: name.to_owned(),
                    namespace: ns.to_owned(),
                    hostname: name.to_owned(),
                    share_pid: false,
                    host_network: false,
                    host_pid: false,
                    host_ipc: false,
                    user_ns: None,
                },
                state: SandboxState::Ready,
                created_ns,
            }
        }

        pub(super) fn running(id: &str, uid: &str, name: &str) -> ContainerStatus {
            ContainerStatus {
                id: ContainerId::new(id).unwrap(),
                pod_uid: PodUid::new(uid).unwrap(),
                name: name.to_owned(),
                state: ContainerState::Running,
                pid: 1,
                created_ns: 1,
                started_ns: 2,
                exit: None,
                log_path: String::new(),
                log_incomplete: false,
                logs_drained: Some(false),
            }
        }

        impl FakeRt {
            pub(super) fn start(state: State) -> Self {
                let dir = tempfile::tempdir().unwrap();
                let socket = dir.path().join("rt.sock");
                let listener = transport::listen(&socket).unwrap();
                // `listen` hands out a non-blocking listener (rt polls it);
                // this thread blocks in `accept` instead.
                rustix::io::ioctl_fionbio(&listener, false).unwrap();
                let state = Arc::new(Mutex::new(state));
                let st = Arc::clone(&state);
                std::thread::spawn(move || {
                    while let Ok(conn) = rustix::net::accept(&listener) {
                        let st = Arc::clone(&st);
                        std::thread::spawn(move || serve(&conn, &st));
                    }
                });
                Self { dir, socket, state }
            }

            pub(super) fn runtime(&self) -> Arc<RtPodRuntime> {
                Arc::new(RtPodRuntime::new(rustkube_kubelet_rt::RtRuntimeConfig {
                    socket: self.socket.clone(),
                    run_dir: self.dir.path().to_path_buf(),
                    state_dir: self.dir.path().join("state"),
                    ..rustkube_kubelet_rt::RtRuntimeConfig::default()
                }))
            }
        }

        use rustkube_kubelet_rt::RtPodRuntime;

        fn serve(conn: &OwnedFd, st: &Mutex<State>) {
            let mut buf = Vec::new();
            let mut out = Vec::new();
            while let Ok(Some((n, _fds))) = transport::recv_frame(conn, &mut buf) {
                let Ok((ver, Frame::Request { req_id, req })) =
                    api::decode_frame_version(&buf[..n])
                else {
                    return;
                };
                let Some((resp, fds)) = answer(req, st) else {
                    return;
                };
                assert!(api::encode_frame_version(
                    &mut out,
                    ver,
                    &Frame::Response { req_id, resp }
                ));
                let borrowed: Vec<_> = fds.iter().map(|f| f.as_fd()).collect();
                if transport::send_frame(conn, &out, &borrowed).is_err() {
                    return;
                }
            }
        }

        #[allow(clippy::too_many_lines)]
        fn answer(req: Request, st: &Mutex<State>) -> Option<(Response, Vec<OwnedFd>)> {
            Some(match req {
                Request::Version => (
                    Response::Version {
                        api: api::API_VERSION,
                        anchor_proto: 1,
                        generation: 1,
                        pid: 1,
                        exit_info: "fake".into(),
                        resource_update: false,
                    },
                    Vec::new(),
                ),
                Request::ListSandboxes => {
                    let list = st.lock().unwrap().sandboxes.clone();
                    (Response::Sandboxes { list, more: false }, Vec::new())
                }
                Request::ListSandboxesV2 => {
                    let list = st.lock().unwrap().sandboxes.clone();
                    (Response::SandboxesV2 { list, more: false }, Vec::new())
                }
                Request::ListContainers(pod) => {
                    let list = st
                        .lock()
                        .unwrap()
                        .containers
                        .iter()
                        .filter(|c| pod.as_ref().is_none_or(|p| *p == c.pod_uid))
                        .cloned()
                        .collect();
                    (Response::Containers { list, more: false }, Vec::new())
                }
                Request::Exec { id, argv, .. } | Request::ExecOwned { id, argv, .. } => {
                    st.lock().unwrap().exec_ids.push(id.as_str().to_owned());
                    let mut child = Command::new(&argv[0])
                        .args(&argv[1..])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .unwrap();
                    let pid =
                        rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
                    let pidfd =
                        rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
                            .unwrap();
                    let fds = vec![
                        pidfd,
                        OwnedFd::from(child.stdin.take().unwrap()),
                        OwnedFd::from(child.stdout.take().unwrap()),
                        OwnedFd::from(child.stderr.take().unwrap()),
                    ];
                    let gate = {
                        let mut g = st.lock().unwrap();
                        g.children.push(child);
                        g.exec_gate.take()
                    };
                    if let Some((launched, release)) = gate {
                        launched.send(()).unwrap();
                        release.recv().unwrap();
                    }
                    (
                        Response::Exec {
                            pid: pid.as_raw_nonzero().get(),
                            tty: false,
                        },
                        fds,
                    )
                }
                Request::ExecAck { .. } => (Response::Ok, Vec::new()),
                Request::AttachStreams { stdin, .. } => {
                    let mut g = st.lock().unwrap();
                    if g.legacy_attach_only {
                        return None;
                    }
                    let tty_master = g.tty_master.as_ref().map(|m| m.try_clone().unwrap());
                    if let Some(master) = tty_master {
                        let (out_r, out_w) = rustix::pipe::pipe().unwrap();
                        let (err_r, err_w) = rustix::pipe::pipe().unwrap();
                        drop(err_w);
                        rustix::io::write(&out_w, b"tty-output\n").unwrap();
                        g.attach_writers.push(out_w);
                        let has_stdin = g.tty_stdin;
                        let resp = Response::Attach {
                            has_stdin,
                            tty: true,
                        };
                        return Some((resp, vec![out_r, err_r, master]));
                    }
                    let (out_r, out_w) = rustix::pipe::pipe().unwrap();
                    let (err_r, err_w) = rustix::pipe::pipe().unwrap();
                    rustix::io::write(&out_w, b"attach-stdout\n").unwrap();
                    rustix::io::write(&err_w, b"attach-stderr\n").unwrap();
                    g.attach_writers.extend([out_w, err_w]);
                    let stdin_fd = if stdin {
                        if g.container_stdin_once {
                            g.container_stdin.take()
                        } else {
                            g.container_stdin.as_ref().map(|f| f.try_clone().unwrap())
                        }
                    } else {
                        None
                    };
                    let has_stdin = stdin_fd.is_some();
                    let mut fds = vec![out_r, err_r];
                    if let Some(fd) = stdin_fd {
                        fds.push(fd);
                    }
                    (
                        Response::Attach {
                            has_stdin,
                            tty: false,
                        },
                        fds,
                    )
                }
                Request::Attach(_) => {
                    let (merged_r, merged_w) = rustix::pipe::pipe().unwrap();
                    rustix::io::write(&merged_w, b"attach-stdout\nattach-stderr\n").unwrap();
                    st.lock().unwrap().attach_writers.push(merged_w);
                    (Response::Ok, vec![merged_r])
                }
                other => (
                    Response::Error {
                        code: ErrorCode::Unsupported,
                        message: format!("fake rt: {other:?}"),
                    },
                    Vec::new(),
                ),
            })
        }
    }

    const UID_A: &str = "aaaaaaaa-0000-4000-8000-00000000000a";
    const UID_B: &str = "bbbbbbbb-0000-4000-8000-00000000000b";

    fn target(uid: Option<&str>) -> ContainerRef {
        ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: "web".to_owned(),
                uid: uid.map(str::to_owned),
            },
            container: "app".to_owned(),
        }
    }

    /// One running `web` pod (UID A) with container `app` (attempt 0) whose
    /// CRI log holds `line`.
    fn rt_backend(line: &str) -> (fake_rt::FakeRt, Arc<NodeStreamingBackend>) {
        let rt = fake_rt::FakeRt::start(fake_rt::State {
            sandboxes: vec![fake_rt::sandbox(UID_A, "default", "web", 1)],
            containers: vec![fake_rt::running("c-app-0", UID_A, "app")],
            ..fake_rt::State::default()
        });
        let log_root = rt.dir.path().join("logs");
        let dir = log_root.join(format!("default_web_{UID_A}")).join("app");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("0.log"),
            format!("2026-01-01T00:00:00.000000000Z stdout F {line}\n"),
        )
        .unwrap();
        let backend = Arc::new(NodeStreamingBackend::new(
            NodeRuntime::Rt(rt.runtime()),
            log_root,
        ));
        (rt, backend)
    }

    /// A multi-thread runtime whose blocking pool has exactly ONE thread.
    fn one_blocking_worker() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap()
    }

    async fn read_log(backend: Arc<NodeStreamingBackend>, uid: Option<&str>) -> Vec<u8> {
        let (_stop, stop_rx) = tokio::sync::watch::channel(false);
        let mut rx = rk_kubelet_streaming::logs::stream_logs(
            backend,
            target(uid),
            rk_kubelet_streaming::logs::LogOptions::default(),
            Duration::from_millis(20),
            stop_rx,
            None,
        )
        .await
        .unwrap();
        let mut got = Vec::new();
        while let Some(chunk) = rx.recv().await {
            got.extend_from_slice(&chunk.unwrap());
        }
        got
    }

    /// R1 P1-1: concurrent log reads through the `rustkube-rt` runtime (whose
    /// lookups are blocking-pool jobs) complete on a ONE-thread blocking pool:
    /// the lookup is awaited on the async runtime, never `block_on`'d from a
    /// blocking job waiting for another one (the old code deadlocked here
    /// even for a single read).
    #[test]
    fn rt_log_reads_never_deadlock_a_one_thread_blocking_pool() {
        let (_rt, backend) = rt_backend("hello-log");
        one_blocking_worker().block_on(async {
            let reads: Vec<_> = (0..8)
                .map(|_| tokio::spawn(read_log(Arc::clone(&backend), Some(UID_A))))
                .collect();
            for r in reads {
                let got = tokio::time::timeout(Duration::from_secs(20), r)
                    .await
                    .expect("log read deadlocked the blocking pool")
                    .unwrap();
                assert_eq!(got, b"hello-log\n");
            }
        });
    }

    /// R1 P1-2: an open exec session holds NO blocking thread while its
    /// process runs: on a one-thread blocking pool an unrelated runtime call
    /// (rt status listing) completes at once; ending the session kills the
    /// process.
    #[test]
    fn open_rt_exec_session_parks_no_blocking_thread() {
        let (rt, backend) = rt_backend("x");
        let runtime = rt.runtime();
        one_blocking_worker().block_on(async {
            let req = StreamRequest {
                command: vec!["/bin/sh".into(), "-c".into(), "exec sleep 30".into()],
                stdin: true,
                stdout: true,
                ..StreamRequest::default()
            };
            let io = backend.exec(&target(Some(UID_A)), &req).await.unwrap();
            let ProcessIo { stdio, exit, .. } = io;
            let session = tokio::spawn(exit);
            // Let the session start waiting for the exit.
            tokio::time::sleep(Duration::from_millis(100)).await;
            for _ in 0..3 {
                let listed = tokio::time::timeout(Duration::from_secs(5), runtime.list_sandboxes())
                    .await
                    .expect("an idle exec session starved the blocking pool");
                assert_eq!(listed.unwrap().len(), 1);
            }
            assert!(!session.is_finished(), "the process is still running");
            session.abort();
            let _aborted = session.await;
            drop(stdio);
        });
        let mut child = rt.state.lock().unwrap().children.pop().unwrap();
        let status = child.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(9),
            "the dropped session's process was SIGKILLed"
        );
    }

    /// Rule 3: a deferred TTY exec is bound to the exact container ID
    /// `check_exec` validated before the upgrade (upstream `GetExec`). When
    /// the container restarts between the upgrade and the client's first
    /// resize, the start fails (the session reports `Failure`) and NO exec
    /// reaches the replacement; a container that died without a replacement
    /// fails too. A fresh validation binds (and runs in) the replacement.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deferred_tty_exec_never_runs_in_a_restarted_replacement() {
        let (rt, backend) = rt_backend("x");
        let t = target(Some(UID_A));
        let req = StreamRequest {
            command: vec!["/bin/true".into()],
            stdout: true,
            ..StreamRequest::default()
        };
        let size = Some(TerminalSize {
            width: 80,
            height: 24,
        });
        let prepared = backend.check_exec(&t, &req).await.unwrap();
        assert_eq!(prepared.container_id(), Some("c-app-0"));

        // Restart after the upgrade, before the first resize.
        {
            let mut g = rt.state.lock().unwrap();
            g.containers[0].state = rustkube_rt::api::ContainerState::Exited;
            g.containers.push(fake_rt::running("c-app-1", UID_A, "app"));
        }
        let e = backend
            .exec_tty(&t, &req, prepared, size)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("restarted"), "{e}");
        assert!(
            rt.state.lock().unwrap().exec_ids.is_empty(),
            "nothing was exec'd in the replacement"
        );

        // An unbound handle is refused, never re-resolved by name.
        let e = backend
            .exec_tty(&t, &req, PreparedExec::default(), size)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Internal, "{e}");

        // A fresh validation binds the replacement and runs exactly there.
        let fresh = backend.check_exec(&t, &req).await.unwrap();
        assert_eq!(fresh.container_id(), Some("c-app-1"));
        let io = backend.exec_tty(&t, &req, fresh, size).await.unwrap();
        drop(io);
        assert_eq!(rt.state.lock().unwrap().exec_ids, ["c-app-1"]);

        // Died without a replacement: still never resolved anew.
        rt.state.lock().unwrap().containers[1].state = rustkube_rt::api::ContainerState::Exited;
        let e = backend
            .exec_tty(&t, &req, PreparedExec::bound("c-app-1"), size)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("not running"), "{e}");
        assert_eq!(rt.state.lock().unwrap().exec_ids, ["c-app-1"]);
    }

    /// R1 P1-6 (rustkube-rt): a client that leaves while the exec launch is
    /// in flight (the runtime started the process but the handoff did not
    /// complete) leaves nothing running: the launched process is killed as
    /// soon as the abandoned launch completes.
    #[test]
    fn exec_abandoned_between_launch_and_handoff_is_killed() {
        let (launched_tx, launched_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let (rt, backend) = rt_backend("x");
        rt.state.lock().unwrap().exec_gate = Some((launched_tx, release_rx));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let req = StreamRequest {
                command: vec!["/bin/sh".into(), "-c".into(), "exec sleep 30".into()],
                stdout: true,
                ..StreamRequest::default()
            };
            let t = target(Some(UID_A));
            let fut = backend.exec(&t, &req);
            let launched = tokio::task::spawn_blocking(move || {
                launched_rx.recv_timeout(Duration::from_secs(20))
            });
            tokio::select! {
                r = fut => panic!("exec finished before the handoff: {r:?}"),
                l = launched => l.unwrap().unwrap(),
            }
            // The exec future was dropped mid-launch; now let the handoff land.
            release_tx.send(()).unwrap();
        });
        let mut child = rt.state.lock().unwrap().children.pop().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the abandoned exec's process is still running"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(9)
        );
        drop(runtime);
    }

    /// R1 P1-3: with Pod B (the API's current object) not yet on the node and
    /// a same-name Pod A still running, a request naming B never reaches A
    /// (exec, attach, port-forward, logs: `404`); naming A still works.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn same_name_previous_pod_is_never_reached() {
        let (_rt, backend) = rt_backend("pod-a-log");
        let req = StreamRequest {
            command: vec!["/bin/true".into()],
            stdout: true,
            ..StreamRequest::default()
        };
        let b = target(Some(UID_B));
        let e = backend.exec(&b, &req).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
        let e = backend.attach(&b, &req).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
        let e = backend.dial(&b.pod, 80).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
        let e = Arc::clone(&backend)
            .resolve_log_target(b, false)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
        assert_eq!(
            read_log(Arc::clone(&backend), Some(UID_A)).await,
            b"pod-a-log\n"
        );
    }

    /// R1 P1-4: production attach keeps stdout and stderr apart (each on its
    /// own runtime pipe) and accepts stdin (discarded: the container's stdin
    /// is `/dev/null`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rt_attach_keeps_streams_separate_and_accepts_stdin() {
        let (_rt, backend) = rt_backend("x");
        let req = StreamRequest {
            stdin: true,
            stdout: true,
            stderr: true,
            ..StreamRequest::default()
        };
        let ProcessIo { stdio, exit, .. } =
            backend.attach(&target(Some(UID_A)), &req).await.unwrap();
        // The session drives the exit future (which also drains stdin).
        let session = tokio::spawn(exit);
        let ProcessStdio::Pipes {
            stdin: Some(stdin),
            stdout: Some(stdout),
            stderr: Some(stderr),
        } = stdio
        else {
            panic!("attach must hand over stdin, stdout and stderr: {stdio:?}");
        };
        let read = |fd: OwnedFd| {
            let mut buf = [0_u8; 64];
            let n = rustix::io::read(&fd, &mut buf).unwrap();
            buf[..n].to_vec()
        };
        assert_eq!(read(stdout), b"attach-stdout\n");
        assert_eq!(read(stderr), b"attach-stderr\n");
        let stdin = FdStream::new(stdin).unwrap();
        for _ in 0..64 {
            tokio::time::timeout(Duration::from_secs(10), stdin.write_all(&[b'x'; 4096]))
                .await
                .expect("attached stdin is drained, never blocks")
                .unwrap();
        }
        assert!(!session.is_finished());
        session.abort();
    }

    /// R2 P1-4: production attach delivers attached stdin bytes directly into a
    /// container started with `stdin: true` — keeping stdin open across attaches
    /// for `stdinOnce: false` and closing it (EOF) on first disconnect for
    /// `stdinOnce: true`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rt_attach_delivers_stdin_for_stdin_containers() {
        let (rt, backend) = rt_backend("x");
        let req = StreamRequest {
            stdin: true,
            stdout: true,
            stderr: true,
            ..StreamRequest::default()
        };

        // stdin: true, stdinOnce: false -> stays open across two attach sessions.
        let (in_r, in_w) = rustix::pipe::pipe().unwrap();
        {
            let mut g = rt.state.lock().unwrap();
            g.container_stdin = Some(in_w);
            g.container_stdin_once = false;
        }
        let in_r = FdStream::new(in_r).unwrap();
        let mut buf = [0_u8; 64];

        let io1 = backend.attach(&target(Some(UID_A)), &req).await.unwrap();
        let ProcessStdio::Pipes {
            stdin: Some(stdin1),
            ..
        } = io1.stdio
        else {
            panic!("expected pipes with stdin");
        };
        rustix::io::write(&stdin1, b"first\n").unwrap();
        drop(stdin1);
        drop(io1.exit);
        let n = in_r.read(&mut buf).await.unwrap();
        assert_eq!(buf.get(..n).unwrap(), b"first\n");

        let io2 = backend.attach(&target(Some(UID_A)), &req).await.unwrap();
        let ProcessStdio::Pipes {
            stdin: Some(stdin2),
            ..
        } = io2.stdio
        else {
            panic!("expected pipes with stdin on second attach");
        };
        rustix::io::write(&stdin2, b"second\n").unwrap();
        drop(stdin2);
        drop(io2.exit);
        let n = in_r.read(&mut buf).await.unwrap();
        assert_eq!(buf.get(..n).unwrap(), b"second\n");

        // stdin: true, stdinOnce: true -> EOF immediately after first attach disconnects.
        let (once_r, once_w) = rustix::pipe::pipe().unwrap();
        {
            let mut g = rt.state.lock().unwrap();
            g.container_stdin = Some(once_w);
            g.container_stdin_once = true;
        }
        let once_r = FdStream::new(once_r).unwrap();
        let io3 = backend.attach(&target(Some(UID_A)), &req).await.unwrap();
        let ProcessStdio::Pipes {
            stdin: Some(stdin3),
            ..
        } = io3.stdio
        else {
            panic!("expected pipes with stdin");
        };
        rustix::io::write(&stdin3, b"only-once\n").unwrap();
        let n = once_r.read(&mut buf).await.unwrap();
        assert_eq!(buf.get(..n).unwrap(), b"only-once\n");
        drop(stdin3);
        drop(io3.exit);
        let eof = tokio::time::timeout(Duration::from_secs(5), once_r.read(&mut buf))
            .await
            .expect("stdinOnce must deliver EOF after first attach disconnects")
            .unwrap();
        assert_eq!(eof, 0);
    }

    /// A PTY pair standing in for a `tty: true` container's terminal.
    fn pty_pair() -> (OwnedFd, OwnedFd) {
        use rustix::pty::OpenptFlags;
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
        let master = rustix::pty::openpt(flags).unwrap();
        rustix::pty::grantpt(&master).unwrap();
        rustix::pty::unlockpt(&master).unwrap();
        let slave = rustix::pty::ioctl_tiocgptpeer(&master, flags).unwrap();
        (master, slave)
    }

    /// R3 P1-5: attaching to a `tty: true` container hands over the rt's
    /// output pipe plus the terminal master: input typed into the session
    /// reaches the container's terminal, resizes apply to it, and output comes
    /// from the fan-out pipe. `kubectl attach` without `-t` (`tty: false,
    /// stderr: true`) is served the same way (stderr stays empty), and input
    /// is dropped when the session did not ask for stdin.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rt_attach_tty_container_drives_the_terminal() {
        let (rt, backend) = rt_backend("x");
        let (master, slave) = pty_pair();
        {
            let mut g = rt.state.lock().unwrap();
            g.tty_master = Some(master);
            g.tty_stdin = true;
        }
        let req = StreamRequest {
            stdin: true,
            stdout: true,
            tty: true,
            ..StreamRequest::default()
        };
        let ProcessIo { stdio, exit, .. } =
            backend.attach(&target(Some(UID_A)), &req).await.unwrap();
        drop(exit);
        let ProcessStdio::AttachTty {
            output,
            master,
            stdin: Some(stdin),
        } = stdio
        else {
            panic!("a tty attach must hand over output, master and stdin: {stdio:?}");
        };
        let mut buf = [0_u8; 64];
        let n = rustix::io::read(&output, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"tty-output\n");
        rustix::io::write(&stdin, b"typed\n").unwrap();
        let n = rustix::io::read(&slave, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"typed\n");
        let size = rustix::termios::Winsize {
            ws_row: 33,
            ws_col: 91,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        rustix::termios::tcsetwinsize(&master, size).unwrap();
        let ws = rustix::termios::tcgetwinsize(&slave).unwrap();
        assert_eq!((ws.ws_col, ws.ws_row), (91, 33));

        let no_t = StreamRequest {
            stdin: false,
            stdout: true,
            stderr: true,
            ..StreamRequest::default()
        };
        let io = backend.attach(&target(Some(UID_A)), &no_t).await.unwrap();
        assert!(
            matches!(io.stdio, ProcessStdio::AttachTty { stdin: None, .. }),
            "kubectl attach without -t is served without input: {:?}",
            io.stdio
        );
    }

    /// R3 P1-5: `tty` + `stderr` is refused (upstream CRI), and so is a
    /// terminal attach to a container started without a TTY, without
    /// consuming that container's `stdinOnce` stdin.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rt_attach_refuses_tty_mismatches() {
        let (rt, backend) = rt_backend("x");
        let (_in_r, in_w) = rustix::pipe::pipe().unwrap();
        {
            let mut g = rt.state.lock().unwrap();
            g.container_stdin = Some(in_w);
            g.container_stdin_once = true;
        }
        let both = StreamRequest {
            stdout: true,
            stderr: true,
            tty: true,
            ..StreamRequest::default()
        };
        let e = backend
            .attach(&target(Some(UID_A)), &both)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::BadRequest, "{e}");
        assert!(e.to_string().contains("tty and stderr"), "{e}");

        let tty_on_pipes = StreamRequest {
            stdin: true,
            stdout: true,
            tty: true,
            ..StreamRequest::default()
        };
        let e = backend
            .attach(&target(Some(UID_A)), &tty_on_pipes)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::BadRequest, "{e}");
        assert!(e.to_string().contains("not started with tty"), "{e}");
        assert!(
            rt.state.lock().unwrap().container_stdin.is_some(),
            "a refused tty attach must not consume the stdinOnce stdin"
        );
    }

    /// R2 P1-5: a new client talking to an older runtime (that rejects
    /// `AttachStreams` by dropping the connection) falls back cleanly to legacy
    /// 1-FD merged `Attach` and receives both stdout and stderr.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rt_attach_falls_back_to_legacy_single_fd_runtime() {
        let (rt, backend) = rt_backend("x");
        rt.state.lock().unwrap().legacy_attach_only = true;
        let req = StreamRequest {
            stdout: true,
            stderr: true,
            ..StreamRequest::default()
        };
        let ProcessIo { stdio, exit, .. } =
            backend.attach(&target(Some(UID_A)), &req).await.unwrap();
        drop(exit);
        let ProcessStdio::Pipes {
            stdin: None,
            stdout: Some(stdout),
            stderr: None,
        } = stdio
        else {
            panic!("legacy fallback must return single merged stdout fd: {stdio:?}");
        };
        let mut buf = [0_u8; 64];
        let n = rustix::io::read(&stdout, &mut buf).unwrap();
        assert_eq!(buf.get(..n).unwrap(), b"attach-stdout\nattach-stderr\n");
    }

    /// R1 P1-6 (`--fake-runtime`): dropping a simulated session's exit future
    /// (the session ended) aborts the simulation at once — its stdio closes
    /// even though the simulated command would sleep for an hour.
    #[tokio::test(start_paused = true)]
    async fn dropped_fake_session_aborts_its_simulation() {
        let fake = Arc::new(FakeRuntime::default());
        let ctx = SimCtx {
            runtime: Arc::clone(&fake),
            namespace: "default".into(),
            pod: "web".into(),
            container: "app".into(),
            container_id: "c-app-0".into(),
        };
        let req = StreamRequest {
            command: vec!["sleep".into(), "3600".into()],
            stdout: true,
            ..StreamRequest::default()
        };
        let io = spawn_sim(&req, Program::Exec(req.command.clone()), ctx).unwrap();
        let ProcessStdio::Pipes {
            stdout: Some(stdout),
            ..
        } = io.stdio
        else {
            panic!("pipes");
        };
        assert_eq!(
            Arc::strong_count(&fake),
            2,
            "the simulation holds its context"
        );
        drop(io.exit);
        let stdout = FdStream::new(stdout).unwrap();
        let mut buf = [0_u8; 16];
        // Paused clock: an un-aborted simulation would only end after the
        // simulated hour; the 5 s timeout fires long before that.
        let n = tokio::time::timeout(Duration::from_secs(5), stdout.read(&mut buf))
            .await
            .expect("the simulation outlived its session")
            .unwrap();
        assert_eq!(n, 0, "stdout closed (EOF)");
        assert_eq!(Arc::strong_count(&fake), 1, "the simulation task is gone");
    }

    /// F-303: the exec gate by itself (independent of adoption). A
    /// `Localhost` exec runs only on a runtime that applies `Localhost`
    /// profiles AND a verified init label; a runtime that cannot (adopted
    /// older release), an undecided probe, or an unverifiable / wrong label
    /// refuses it with an error naming `AppArmor`. Every other profile is
    /// never gated, whatever the runtime answers.
    #[tokio::test]
    async fn localhost_exec_gate_fails_closed_and_never_gates_other_profiles() {
        use rk_kubelet::runtime::{
            ContainerConfig, LocalhostAppArmorSupport as S, SandboxConfig, SecurityConfig,
        };
        let rt = FakeRuntime::default();
        rt.set_localhost_apparmor(Some(S::Applies));
        rt.create_sandbox(&SandboxConfig {
            pod_uid: "u1".into(),
            name: "web".into(),
            namespace: "default".into(),
            ..SandboxConfig::default()
        })
        .await
        .unwrap();
        let localhost = AppArmorProfile::Localhost("rk-test".into());
        rt.create_container(&ContainerConfig {
            pod_uid: "u1".into(),
            name: "app".into(),
            id: "c-app".into(),
            security: SecurityConfig {
                apparmor_profile: localhost.clone(),
                ..SecurityConfig::default()
            },
            ..ContainerConfig::default()
        })
        .await
        .unwrap();
        rt.start_container("c-app").await.unwrap();
        let others = [
            AppArmorProfile::Unset,
            AppArmorProfile::Unconfined,
            AppArmorProfile::RuntimeDefault,
        ];

        // Capable runtime, verified label: allowed.
        apparmor_gate_on(&rt, "c-app", &localhost).await.unwrap();
        // ... but a wrong label is refused.
        rt.set_apparmor_label("c-app", Some("unconfined"));
        let e = apparmor_gate_on(&rt, "c-app", &localhost)
            .await
            .unwrap_err();
        assert!(e.contains("AppArmor"), "{e}");
        rt.set_apparmor_label("c-app", None);

        for support in [S::Missing, S::Unknown("probe timed out".into())] {
            rt.set_localhost_apparmor(Some(support.clone()));
            let e = apparmor_gate_on(&rt, "c-app", &localhost)
                .await
                .unwrap_err();
            assert!(e.contains("AppArmor"), "{support:?}: {e}");
            // An unknown spec is as strict as `Localhost`.
            let unknown_spec = AppArmorProfile::Localhost(String::new());
            assert!(apparmor_gate_on(&rt, "c-app", &unknown_spec).await.is_err());
            for p in &others {
                apparmor_gate_on(&rt, "c-app", p)
                    .await
                    .unwrap_or_else(|e| panic!("{support:?} {p:?} gated: {e}"));
            }
        }
        // An unverifiable label (read failure) is refused too.
        rt.set_localhost_apparmor(Some(S::Applies));
        rt.fail_apparmor_label_reads(1);
        assert!(apparmor_gate_on(&rt, "c-app", &localhost).await.is_err());
    }

    /// F-303: a `Localhost` container the kubelet stopped because the
    /// adopted runtime cannot apply its profile: the "not running" exec
    /// error names `AppArmor` and the restart; nothing else is reworded.
    #[test]
    fn not_running_exec_names_apparmor_only_for_a_definitive_missing() {
        use rk_kubelet::runtime::LocalhostAppArmorSupport as S;
        let localhost = AppArmorProfile::Localhost("rk-test".into());
        let why = not_running_reason(&localhost, &S::Missing).expect("named");
        assert!(why.contains("AppArmor profile localhost/rk-test"), "{why}");
        assert!(why.contains("--stop-runtime-on-exit"), "{why}");
        assert_eq!(not_running_reason(&localhost, &S::Applies), None);
        assert_eq!(
            not_running_reason(&localhost, &S::Unknown("x".into())),
            None
        );
        for p in [
            AppArmorProfile::Unset,
            AppArmorProfile::Unconfined,
            AppArmorProfile::RuntimeDefault,
        ] {
            assert_eq!(not_running_reason(&p, &S::Missing), None, "{p:?}");
        }
    }

    #[test]
    fn split_words_groups_quotes() {
        assert_eq!(
            split_words(r#"echo "a b" 'c'  d"#),
            ["echo", "a b", "c", "d"]
        );
        assert_eq!(split_words("  "), Vec::<String>::new());
        assert_eq!(split_words("echo ''"), ["echo", ""]);
    }

    #[test]
    fn http_sniffing() {
        assert!(looks_like_http(b"GET / HTTP/1.1\r\n"));
        assert!(!looks_like_http(b"\x16\x03\x01"));
        assert!(!looks_like_http(b"GE"));
    }

    #[test]
    fn fake_log_file_is_created_once() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ns_p_uid").join("c").join("0.log");
        ensure_fake_log(&p, b"first\n").unwrap();
        ensure_fake_log(&p, b"second\n").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"first\n");
    }

    fn test_pod_lookup(
        namespace: &str,
        name: &str,
        uid: &str,
        status: v1::PodStatus,
    ) -> KubeletPodLookup {
        KubeletPodLookup::from_pods(vec![v1::Pod {
            metadata: rk_api_meta::ObjectMeta {
                namespace: namespace.to_owned(),
                name: name.to_owned(),
                uid: uid.to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            status,
            ..v1::Pod::default()
        }])
    }

    fn running_pod_status(cid: &str) -> v1::PodStatus {
        v1::PodStatus {
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                container_id: format!("{CONTAINER_ID_PREFIX}{cid}"),
                state: v1::ContainerState {
                    running: Some(Box::default()),
                    ..v1::ContainerState::default()
                },
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        }
    }

    /// R7 finding 4 (P1): an exited container whose output pipes are still draining
    /// (`logs_drained = false`) MUST keep its active `follow=true` stream open — even
    /// after a successor attempt has already started — and only finish after
    /// `logs_drained = true` delivers every trailing byte.
    #[tokio::test]
    async fn r7_f4_follower_waits_for_logs_drained_even_after_successor_attempt_starts() {
        use rk_kubelet::clock::SystemClock;
        use rk_kubelet::runtime::{ContainerConfig, SandboxConfig};
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let log_root = dir.path().join("logs");
        let uid = "22222222-2222-2222-2222-222222222222";
        let cdir = log_root.join(format!("default_drain_{uid}")).join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log0 = cdir.join("0.log");
        std::fs::write(&log0, b"2026-01-01T00:00:00Z stdout F before-exit\n").unwrap();

        let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid.to_owned(),
            name: "drain".to_owned(),
            namespace: "default".to_owned(),
            hostname: "drain".to_owned(),
            ..SandboxConfig::default()
        })
        .await
        .unwrap();
        let cid0 = rk_kubelet::runtime::container_id(uid, "app", 0);
        fake.create_container(&ContainerConfig {
            pod_uid: uid.to_owned(),
            pod_name: "drain".to_owned(),
            pod_namespace: "default".to_owned(),
            name: "app".to_owned(),
            attempt: 0,
            id: cid0.clone(),
            log_path: log0.display().to_string(),
            ..ContainerConfig::default()
        })
        .await
        .unwrap();
        fake.start_container(&cid0).await.unwrap();
        fake.hold_log_drain(&cid0);

        let pods = test_pod_lookup("default", "drain", uid, running_pod_status(&cid0));
        let backend: Arc<dyn StreamingBackend> = Arc::new(NodeStreamingBackend::with_pods(
            NodeRuntime::Fake(Arc::clone(&fake)),
            pods,
            log_root,
        ));
        let target = ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: "drain".to_owned(),
                uid: None,
            },
            container: "app".to_owned(),
        };
        let (_tx, shutdown) = tokio::sync::watch::channel(false);
        let mut rx = rk_kubelet_streaming::logs::stream_logs(
            backend,
            target,
            rk_kubelet_streaming::logs::LogOptions {
                follow: true,
                ..rk_kubelet_streaming::logs::LogOptions::default()
            },
            Duration::from_millis(20),
            shutdown,
            None,
        )
        .await
        .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.as_ref(), b"before-exit\n");

        fake.crash(&cid0, 1);
        let cid1 = rk_kubelet::runtime::container_id(uid, "app", 1);
        fake.create_container(&ContainerConfig {
            pod_uid: uid.to_owned(),
            pod_name: "drain".to_owned(),
            pod_namespace: "default".to_owned(),
            name: "app".to_owned(),
            attempt: 1,
            id: cid1.clone(),
            log_path: cdir.join("1.log").display().to_string(),
            ..ContainerConfig::default()
        })
        .await
        .unwrap();
        fake.start_container(&cid1).await.unwrap();

        tokio::time::sleep(
            rk_kubelet_streaming::logs::CONTAINER_STATE_CHECK_PERIOD + Duration::from_millis(250),
        )
        .await;
        assert!(
            matches!(
                rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "follower must remain open (Empty, not Disconnected) while attempt 0's output pipes are still draining"
        );

        std::fs::OpenOptions::new()
            .append(true)
            .open(&log0)
            .unwrap()
            .write_all(b"2026-01-01T00:00:01Z stdout F trailing-after-exit\n")
            .unwrap();
        fake.finish_log_drain(&cid0);

        let mut rest = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("follower must end once logs_drained becomes true")
        {
            rest.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(
            String::from_utf8(rest).unwrap(),
            "trailing-after-exit\n",
            "trailing bytes written between exit and pipe EOF must be delivered"
        );
    }

    /// R8 finding 7 (P1): `kubectl logs --previous -f` MUST honor the previous attempt's
    /// actual `logs_drained` state while a successor container is running, delivering a
    /// trailing write that arrives AFTER the `--previous -f` stream opens.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r8_f7_previous_follow_waits_for_logs_drained_while_successor_runs() {
        use rk_kubelet::clock::SystemClock;
        use rk_kubelet::runtime::{ContainerConfig, SandboxConfig};
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let log_root = dir.path().join("logs");
        let uid = "33333333-3333-3333-3333-333333333333";
        let cdir = log_root.join(format!("default_prevf_{uid}")).join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log0 = cdir.join("0.log");
        let log1 = cdir.join("1.log");
        std::fs::write(&log0, b"2026-01-01T00:00:00Z stdout F prev-before-open\n").unwrap();
        std::fs::write(&log1, b"2026-01-01T00:00:02Z stdout F successor-line\n").unwrap();

        let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid.to_owned(),
            name: "prevf".to_owned(),
            namespace: "default".to_owned(),
            hostname: "prevf".to_owned(),
            ..SandboxConfig::default()
        })
        .await
        .unwrap();
        let cid0 = rk_kubelet::runtime::container_id(uid, "app", 0);
        fake.create_container(&ContainerConfig {
            pod_uid: uid.to_owned(),
            pod_name: "prevf".to_owned(),
            pod_namespace: "default".to_owned(),
            name: "app".to_owned(),
            attempt: 0,
            id: cid0.clone(),
            log_path: log0.display().to_string(),
            ..ContainerConfig::default()
        })
        .await
        .unwrap();
        fake.start_container(&cid0).await.unwrap();
        fake.hold_log_drain(&cid0);
        fake.crash(&cid0, 1);

        let cid1 = rk_kubelet::runtime::container_id(uid, "app", 1);
        fake.create_container(&ContainerConfig {
            pod_uid: uid.to_owned(),
            pod_name: "prevf".to_owned(),
            pod_namespace: "default".to_owned(),
            name: "app".to_owned(),
            attempt: 1,
            id: cid1.clone(),
            log_path: log1.display().to_string(),
            ..ContainerConfig::default()
        })
        .await
        .unwrap();
        fake.start_container(&cid1).await.unwrap();

        let status = v1::PodStatus {
            phase: "Running".to_owned(),
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                container_id: format!("{CONTAINER_ID_PREFIX}{cid1}"),
                restart_count: 1,
                state: v1::ContainerState {
                    running: Some(Box::default()),
                    ..v1::ContainerState::default()
                },
                last_state: v1::ContainerState {
                    terminated: Some(Box::new(v1::ContainerStateTerminated {
                        container_id: format!("{CONTAINER_ID_PREFIX}{cid0}"),
                        exit_code: 1,
                        ..v1::ContainerStateTerminated::default()
                    })),
                    ..v1::ContainerState::default()
                },
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        };
        let pods = test_pod_lookup("default", "prevf", uid, status);
        let backend: Arc<dyn StreamingBackend> = Arc::new(NodeStreamingBackend::with_pods(
            NodeRuntime::Fake(Arc::clone(&fake)),
            pods,
            log_root,
        ));
        let target = ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: "prevf".to_owned(),
                uid: Some(uid.to_owned()),
            },
            container: "app".to_owned(),
        };
        let (_tx, shutdown) = tokio::sync::watch::channel(false);
        let mut rx = rk_kubelet_streaming::logs::stream_logs(
            backend,
            target,
            rk_kubelet_streaming::logs::LogOptions {
                previous: true,
                follow: true,
                ..rk_kubelet_streaming::logs::LogOptions::default()
            },
            Duration::from_millis(20),
            shutdown,
            None,
        )
        .await
        .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.as_ref(), b"prev-before-open\n");

        tokio::time::sleep(
            rk_kubelet_streaming::logs::CONTAINER_STATE_CHECK_PERIOD + Duration::from_millis(250),
        )
        .await;
        assert!(
            matches!(
                rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "--previous -f must stay open while previous attempt's pipes are still draining"
        );

        std::fs::OpenOptions::new()
            .append(true)
            .open(&log0)
            .unwrap()
            .write_all(b"2026-01-01T00:00:01Z stdout F prev-trailing-after-open\n")
            .unwrap();
        fake.finish_log_drain(&cid0);

        let mut rest = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("--previous -f must finish once previous attempt's logs_drained becomes true")
        {
            rest.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(
            String::from_utf8(rest).unwrap(),
            "prev-trailing-after-open\n",
            "--previous -f must deliver trailing writes before EOF"
        );
    }

    /// R9 P1-3: a protocol v1 runtime peer reports `logs_drained = None` (unknown) when a
    /// container exits. A v2 kubelet MUST NOT treat that exited v1 peer as immediately
    /// drained: while the v1 runtime still holds the log file open (even after a successor
    /// attempt starts!), `follow=true` must stay open, deliver a delayed final write, and
    /// end cleanly once the v1 writer closes the log file.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r9_p1_3_exited_v1_peer_delayed_final_write_never_truncated() {
        use rk_kubelet::clock::SystemClock;
        use rk_kubelet::runtime::{ContainerConfig, SandboxConfig, container_id};
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let log_root = dir.path().to_path_buf();
        let uid = "33333333-3333-3333-3333-333333333333";
        let cdir = log_root.join(format!("default_v1peer_{uid}")).join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log0 = cdir.join("0.log");
        let mut v1_writer = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log0)
            .unwrap();
        v1_writer
            .write_all(b"2026-01-01T00:00:00Z stdout F v1-before-exit\n")
            .unwrap();
        v1_writer.flush().unwrap();

        let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid.to_owned(),
            namespace: "default".to_owned(),
            name: "v1peer".to_owned(),
            hostname: "v1peer".to_owned(),
            ..SandboxConfig::default()
        })
        .await
        .unwrap();
        let cid0 = container_id(uid, "app", 0);
        fake.create_container(&ContainerConfig {
            id: cid0.clone(),
            pod_uid: uid.to_owned(),
            pod_name: "v1peer".to_owned(),
            pod_namespace: "default".to_owned(),
            name: "app".to_owned(),
            attempt: 0,
            log_path: log0.display().to_string(),
            ..ContainerConfig::default()
        })
        .await
        .unwrap();
        fake.start_container(&cid0).await.unwrap();
        fake.set_unknown_log_drain(&cid0);

        let status = v1::PodStatus {
            phase: "Running".to_owned(),
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                container_id: format!("{CONTAINER_ID_PREFIX}{cid0}"),
                state: v1::ContainerState {
                    running: Some(Box::default()),
                    ..v1::ContainerState::default()
                },
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        };
        let pods = test_pod_lookup("default", "v1peer", uid, status);
        let backend: Arc<dyn StreamingBackend> = Arc::new(NodeStreamingBackend::with_pods(
            NodeRuntime::Fake(Arc::clone(&fake)),
            pods,
            log_root,
        ));
        let target = ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: "v1peer".to_owned(),
                uid: Some(uid.to_owned()),
            },
            container: "app".to_owned(),
        };
        let (_tx, shutdown) = tokio::sync::watch::channel(false);
        let mut rx = rk_kubelet_streaming::logs::stream_logs(
            backend,
            target,
            rk_kubelet_streaming::logs::LogOptions {
                follow: true,
                ..rk_kubelet_streaming::logs::LogOptions::default()
            },
            Duration::from_millis(20),
            shutdown,
            None,
        )
        .await
        .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.as_ref(), b"v1-before-exit\n");

        fake.crash(&cid0, 1);
        let cid1 = container_id(uid, "app", 1);
        let log1 = cdir.join("1.log");
        fake.create_container(&ContainerConfig {
            id: cid1.clone(),
            pod_uid: uid.to_owned(),
            pod_name: "v1peer".to_owned(),
            pod_namespace: "default".to_owned(),
            name: "app".to_owned(),
            attempt: 1,
            log_path: log1.display().to_string(),
            ..ContainerConfig::default()
        })
        .await
        .unwrap();
        fake.start_container(&cid1).await.unwrap();

        tokio::time::sleep(
            rk_kubelet_streaming::logs::CONTAINER_STATE_CHECK_PERIOD + Duration::from_millis(250),
        )
        .await;
        assert!(
            matches!(
                rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "exited v1 peer with active log writer must keep follow stream open"
        );

        v1_writer
            .write_all(b"2026-01-01T00:00:01Z stdout F v1-delayed-final-line\n")
            .unwrap();
        v1_writer.flush().unwrap();
        drop(v1_writer);

        let mut rest = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("v1 follow stream must finish cleanly once log writer closes")
        {
            rest.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(
            String::from_utf8(rest).unwrap(),
            "v1-delayed-final-line\n",
            "exited v1 peer delayed final write must never be truncated"
        );
    }

    /// R7 finding 6 (P1): `validate_container_log_status` matches upstream
    /// `pkg/kubelet/kubelet_pods.go:1559-1619` across first & subsequent CrashLoopBackOff.
    #[test]
    fn r7_f6_validate_container_log_status_matches_upstream_crashloopbackoff() {
        let backoff = v1::PodStatus {
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                container_id: "rustkube://k1-0".to_owned(),
                state: v1::ContainerState {
                    waiting: Some(Box::new(v1::ContainerStateWaiting {
                        reason: "CrashLoopBackOff".to_owned(),
                        message: "back-off".to_owned(),
                    })),
                    ..v1::ContainerState::default()
                },
                last_state: v1::ContainerState {
                    terminated: Some(Box::new(v1::ContainerStateTerminated {
                        container_id: "rustkube://k1-0".to_owned(),
                        exit_code: 1,
                        ..v1::ContainerStateTerminated::default()
                    })),
                    ..v1::ContainerState::default()
                },
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        };
        assert_eq!(
            validate_container_log_status("p", &backoff, "app", true).unwrap(),
            "rustkube://k1-0"
        );
        assert_eq!(
            validate_container_log_status("p", &backoff, "app", false).unwrap(),
            "rustkube://k1-0"
        );

        let creating = v1::PodStatus {
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                state: v1::ContainerState {
                    waiting: Some(Box::new(v1::ContainerStateWaiting {
                        reason: "ContainerCreating".to_owned(),
                        ..v1::ContainerStateWaiting::default()
                    })),
                    ..v1::ContainerState::default()
                },
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        };
        assert_eq!(
            validate_container_log_status("p", &creating, "app", true)
                .unwrap_err()
                .kind(),
            ErrorKind::BadRequest
        );
        assert_eq!(
            validate_container_log_status("p", &creating, "app", false)
                .unwrap_err()
                .kind(),
            ErrorKind::BadRequest
        );
    }

    fn terminated_pod_status(
        phase: &str,
        cid: &str,
        exit_code: i32,
        prev_cid: Option<&str>,
    ) -> v1::PodStatus {
        v1::PodStatus {
            phase: phase.to_owned(),
            container_statuses: vec![v1::ContainerStatus {
                name: "app".to_owned(),
                container_id: format!("{CONTAINER_ID_PREFIX}{cid}"),
                restart_count: i32::from(prev_cid.is_some()),
                state: v1::ContainerState {
                    terminated: Some(Box::new(v1::ContainerStateTerminated {
                        container_id: format!("{CONTAINER_ID_PREFIX}{cid}"),
                        exit_code,
                        reason: if exit_code == 0 {
                            "Completed".to_owned()
                        } else {
                            "Error".to_owned()
                        },
                        ..v1::ContainerStateTerminated::default()
                    })),
                    ..v1::ContainerState::default()
                },
                last_state: prev_cid.map_or_else(v1::ContainerState::default, |prev| {
                    v1::ContainerState {
                        terminated: Some(Box::new(v1::ContainerStateTerminated {
                            container_id: format!("{CONTAINER_ID_PREFIX}{prev}"),
                            exit_code: 1,
                            reason: "Error".to_owned(),
                            ..v1::ContainerStateTerminated::default()
                        })),
                        ..v1::ContainerState::default()
                    }
                }),
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        }
    }

    async fn read_all_logs(
        backend: Arc<dyn StreamingBackend>,
        target: ContainerRef,
        previous: bool,
    ) -> Result<String, BackendError> {
        let (_tx, shutdown) = tokio::sync::watch::channel(false);
        let mut rx = rk_kubelet_streaming::logs::stream_logs(
            backend,
            target,
            rk_kubelet_streaming::logs::LogOptions {
                previous,
                ..rk_kubelet_streaming::logs::LogOptions::default()
            },
            Duration::from_millis(20),
            shutdown,
            None,
        )
        .await?;
        let mut out = Vec::new();
        while let Some(chunk) = rx.recv().await {
            out.extend_from_slice(&chunk.unwrap());
        }
        Ok(String::from_utf8(out).unwrap())
    }

    /// C.1: Completed (`Succeeded` and `Failed`) pods serve logs from retained
    /// stopped-sandbox/exited-container records AND via confined disk fallback
    /// after runtime record eviction, including `previous=true` (`<n-1>.log`),
    /// returning 404 only when neither runtime record nor disk log exists.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c1_completed_pod_logs_retained_record_and_disk_fallback() {
        use rk_kubelet::clock::SystemClock;
        use rk_kubelet::runtime::{ContainerConfig, SandboxConfig};

        let dir = tempfile::tempdir().unwrap();
        let log_root = dir.path().join("logs");
        let uid = "44444444-4444-4444-4444-444444444444";
        let cdir = log_root.join(format!("default_job_{uid}")).join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log0 = cdir.join("0.log");
        let log1 = cdir.join("1.log");
        std::fs::write(&log0, b"2026-01-01T00:00:00Z stdout F attempt-0-failed\n").unwrap();
        std::fs::write(
            &log1,
            b"2026-01-01T00:00:05Z stdout F attempt-1-succeeded\n",
        )
        .unwrap();

        let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid.to_owned(),
            name: "job".to_owned(),
            namespace: "default".to_owned(),
            hostname: "job".to_owned(),
            host_network: false,
            share_pid: false,
            ..SandboxConfig::default()
        })
        .await
        .unwrap();
        let cid0 = rk_kubelet::runtime::container_id(uid, "app", 0);
        let cid1 = rk_kubelet::runtime::container_id(uid, "app", 1);
        for (attempt, cid, path) in [(0u32, &cid0, &log0), (1u32, &cid1, &log1)] {
            fake.create_container(&ContainerConfig {
                pod_uid: uid.to_owned(),
                pod_name: "job".to_owned(),
                pod_namespace: "default".to_owned(),
                name: "app".to_owned(),
                attempt,
                id: cid.clone(),
                log_path: path.display().to_string(),
                ..ContainerConfig::default()
            })
            .await
            .unwrap();
            fake.start_container(cid).await.unwrap();
            fake.crash(cid, i32::from(attempt == 0));
        }
        // Stop sandbox (retaining stopped sandbox & exited container records).
        fake.stop_sandbox(uid, Duration::ZERO).await.unwrap();

        let target = ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: "job".to_owned(),
                uid: Some(uid.to_owned()),
            },
            container: "app".to_owned(),
        };

        // 1. Served from retained exited container record.
        let pods = test_pod_lookup(
            "default",
            "job",
            uid,
            terminated_pod_status("Succeeded", &cid1, 0, Some(&cid0)),
        );
        let backend: Arc<dyn StreamingBackend> = Arc::new(NodeStreamingBackend::with_pods(
            NodeRuntime::Fake(Arc::clone(&fake)),
            pods,
            log_root.clone(),
        ));
        assert_eq!(
            read_all_logs(Arc::clone(&backend), target.clone(), false)
                .await
                .unwrap(),
            "attempt-1-succeeded\n"
        );
        assert_eq!(
            read_all_logs(Arc::clone(&backend), target.clone(), true)
                .await
                .unwrap(),
            "attempt-0-failed\n"
        );

        // 2. Evict sandbox & container records (e.g. runtime restart): disk fallback serves both.
        fake.remove_sandbox(uid).await.unwrap();
        assert!(fake.sandbox_uids().is_empty());
        assert_eq!(
            read_all_logs(Arc::clone(&backend), target.clone(), false)
                .await
                .unwrap(),
            "attempt-1-succeeded\n"
        );
        assert_eq!(
            read_all_logs(Arc::clone(&backend), target.clone(), true)
                .await
                .unwrap(),
            "attempt-0-failed\n"
        );

        // 3. Even if `lastState.terminated` is absent, `previous=true` falls back to `<n-1>.log`.
        let pods_no_last = test_pod_lookup(
            "default",
            "job",
            uid,
            terminated_pod_status("Failed", &cid1, 1, None),
        );
        let backend_no_last: Arc<dyn StreamingBackend> = Arc::new(NodeStreamingBackend::with_pods(
            NodeRuntime::Fake(Arc::clone(&fake)),
            pods_no_last,
            log_root.clone(),
        ));
        assert_eq!(
            read_all_logs(Arc::clone(&backend_no_last), target.clone(), true)
                .await
                .unwrap(),
            "attempt-0-failed\n"
        );

        // 4. Delete log files on disk -> now returns 404 NotFound (neither record nor file exists).
        std::fs::remove_file(&log1).unwrap();
        let err = read_all_logs(Arc::clone(&backend), target.clone(), false)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound, "expected 404, got {err:?}");
    }

    /// C.1 security: disk log fallback MUST reject symlinks at pod_dir, container,
    /// leaf log file, and log_root (never leaking files outside `log_root`).
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c1_disk_log_fallback_rejects_symlink_escapes() {
        use rk_kubelet::clock::SystemClock;

        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("secret.log");
        std::fs::write(&outside, b"2026-01-01T00:00:00Z stdout F TOP-SECRET\n").unwrap();

        let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
        let uid = "55555555-5555-5555-5555-555555555555";
        let cid0 = rk_kubelet::runtime::container_id(uid, "app", 0);
        let target = ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: "sym".to_owned(),
                uid: Some(uid.to_owned()),
            },
            container: "app".to_owned(),
        };

        // Case A: leaf `0.log` is a symlink to outside secret.
        let root_a = dir.path().join("logs-a");
        let cdir_a = root_a.join(format!("default_sym_{uid}")).join("app");
        std::fs::create_dir_all(&cdir_a).unwrap();
        std::os::unix::fs::symlink(&outside, cdir_a.join("0.log")).unwrap();
        let backend_a: Arc<dyn StreamingBackend> = Arc::new(NodeStreamingBackend::with_pods(
            NodeRuntime::Fake(Arc::clone(&fake)),
            test_pod_lookup(
                "default",
                "sym",
                uid,
                terminated_pod_status("Succeeded", &cid0, 0, None),
            ),
            root_a,
        ));
        let err = read_all_logs(backend_a, target.clone(), false)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadRequest, "leaf symlink: {err:?}");

        // Case B: `<container>` dir is a symlink to outside dir.
        let root_b = dir.path().join("logs-b");
        let pdir_b = root_b.join(format!("default_sym_{uid}"));
        let outside_dir = dir.path().join("outside-dir");
        std::fs::create_dir_all(&pdir_b).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(
            outside_dir.join("0.log"),
            b"2026-01-01T00:00:00Z stdout F SECRET-DIR\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside_dir, pdir_b.join("app")).unwrap();
        let backend_b: Arc<dyn StreamingBackend> = Arc::new(NodeStreamingBackend::with_pods(
            NodeRuntime::Fake(Arc::clone(&fake)),
            test_pod_lookup(
                "default",
                "sym",
                uid,
                terminated_pod_status("Succeeded", &cid0, 0, None),
            ),
            root_b,
        ));
        let err = read_all_logs(backend_b, target.clone(), false)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadRequest, "dir symlink: {err:?}");

        // Case C: `<pod_dir>` is a symlink.
        let root_c = dir.path().join("logs-c");
        let outside_pod = dir.path().join("outside-pod");
        std::fs::create_dir_all(&root_c).unwrap();
        std::fs::create_dir_all(outside_pod.join("app")).unwrap();
        std::fs::write(
            outside_pod.join("app/0.log"),
            b"2026-01-01T00:00:00Z stdout F SECRET-POD\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside_pod, root_c.join(format!("default_sym_{uid}")))
            .unwrap();
        let backend_c: Arc<dyn StreamingBackend> = Arc::new(NodeStreamingBackend::with_pods(
            NodeRuntime::Fake(Arc::clone(&fake)),
            test_pod_lookup(
                "default",
                "sym",
                uid,
                terminated_pod_status("Succeeded", &cid0, 0, None),
            ),
            root_c,
        ));
        let err = read_all_logs(backend_c, target, false).await.unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::BadRequest,
            "pod_dir symlink: {err:?}"
        );
    }

    /// P1-1 & P1-7: `/portForward` pins both Pod UID and sandbox generation
    /// (`PodSandboxId`) at session start, rejects a replaced sandbox under the
    /// same Pod UID, and reports `Internal` (`500`) when a known pod has no
    /// ready sandbox yet.
    #[tokio::test]
    async fn port_forward_pins_sandbox_and_reports_500_when_missing() {
        use rk_api_meta::ObjectMeta;
        use rk_kubelet::clock::SystemClock;
        use rk_kubelet::runtime::SandboxConfig;

        let dir = tempfile::tempdir().unwrap();
        let fake = Arc::new(FakeRuntime::new(Arc::new(SystemClock)));
        let uid1 = "11111111-1111-1111-1111-111111111111";
        let uid2 = "22222222-2222-2222-2222-222222222222";
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid1.to_owned(),
            name: "web".to_owned(),
            namespace: "default".to_owned(),
            hostname: "web".to_owned(),
            ..SandboxConfig::default()
        })
        .await
        .unwrap();

        let mk_lookup = |uid: &str| {
            let pod = v1::Pod {
                metadata: ObjectMeta {
                    namespace: "default".to_owned(),
                    name: "web".to_owned(),
                    uid: uid.to_owned(),
                    ..ObjectMeta::default()
                },
                ..v1::Pod::default()
            };
            KubeletPodLookup::from_pods(vec![pod])
        };

        let backend = NodeStreamingBackend::with_pods(
            NodeRuntime::Fake(Arc::clone(&fake)),
            mk_lookup(uid1),
            dir.path().to_path_buf(),
        );

        let unpinned = PodRef {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            uid: None,
        };
        let pinned_target = backend
            .resolve_port_forward_target(&unpinned)
            .await
            .unwrap();
        assert_eq!(pinned_target.pod.uid.as_deref(), Some(uid1));
        assert!(pinned_target.sandbox_id.is_some());

        // Replacing the sandbox while keeping the same Pod UID must reject new
        // streams on the earlier pinned session.
        fake.remove_sandbox(uid1).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid1.to_owned(),
            name: "web".to_owned(),
            namespace: "default".to_owned(),
            hostname: "web".to_owned(),
            ..SandboxConfig::default()
        })
        .await
        .unwrap();
        let err = backend.dial_target(&pinned_target, 8080).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert!(err.message().contains("replaced"), "{}", err.message());

        // Known pod in kubelet view with NO ready sandbox returns Internal (500).
        fake.remove_sandbox(uid1).await.unwrap();
        let err = backend
            .resolve_port_forward_target(&unpinned)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert!(
            err.message().contains("failed to find sandboxID"),
            "{}",
            err.message()
        );

        // Recreated pod with uid2 rejects earlier pinned PodRef with NotFound.
        fake.create_sandbox(&SandboxConfig {
            pod_uid: uid2.to_owned(),
            name: "web".to_owned(),
            namespace: "default".to_owned(),
            hostname: "web".to_owned(),
            ..SandboxConfig::default()
        })
        .await
        .unwrap();
        let backend2 = NodeStreamingBackend::with_pods(
            NodeRuntime::Fake(Arc::clone(&fake)),
            mk_lookup(uid2),
            dir.path().to_path_buf(),
        );
        let err = backend2
            .dial_target(&pinned_target, 8080)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.message(), "pod not found");
    }
}
