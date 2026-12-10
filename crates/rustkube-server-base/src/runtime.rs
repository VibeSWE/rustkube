//! Runtime-selection config types of `rustkube server` (re-exported by
//! `rustkube_server_single::config`).

use std::path::PathBuf;

/// Container runtime backing the in-process kubelet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeMode {
    /// `rustkube-kubelet-rt::RtPodRuntime` talking to a `rustkube-rt`
    /// supervisor on `socket`, with the `rustkube-oci` image service, host
    /// volumes and `rk-cni` networking (production).
    Rt {
        /// `rustkube-rt` API socket.
        socket: PathBuf,
    },
    /// Deterministic in-memory `rk_kubelet::fake` runtime, images, volumes and
    /// network: the full API path (scheduling, binding, status) is real, no
    /// process is started and no privilege is needed (CI, sandboxes).
    Fake,
    /// Opt-in (`--features cri`, `--cri-endpoint`): `rustkube-cri-client`'s
    /// `CriPodRuntime` on an existing CRI v1 runtime (containerd, CRI-O) as
    /// the node's default runtime, with the `rustkube-oci` image service
    /// (the kubelet authorizes and pins the image digest; the runtime pulls
    /// that digest into its own store), host volumes, and pod networking
    /// owned by the runtime (sandbox IPs from `PodSandboxStatus`, node
    /// `NetworkReady` from CRI `Status`). Every volume that is not a
    /// kubelet-private path is staged beneath `staging_root` and handed over
    /// only after the runtime's own view proves the pinned inode.
    #[cfg(feature = "cri")]
    Cri {
        /// Canonical absolute path of the CRI runtime's Unix socket.
        socket: PathBuf,
        /// Kubelet-owned `0700` directory where non-private volumes are
        /// staged for the runtime (must be visible in its mount namespace).
        staging_root: PathBuf,
    },
}

/// Default `--rt-cgroup-parent` for a [`ManagedRuntime`] (`rustkube-rt`'s own default).
pub const DEFAULT_RT_CGROUP_PARENT: &str = "/sys/fs/cgroup/rustkube";

/// `--spawn-runtime`: the server launches its own `rustkube-anchor --
/// rustkube-rt` pair instead of connecting to an externally supervised one,
/// so one command brings up the whole node.
///
/// The runtime outlives the server process: a stop **detaches** from it
/// (pods keep running, the recovery record stays) and the next start
/// **adopts** it after verifying it is the very runtime this run dir
/// recorded (see `rustkube_server_single::managed_rt`), so a restart or a binary upgrade
/// never restarts workloads. [`Self::stop_on_exit`]
/// (`--stop-runtime-on-exit`) restores the full stop: every pod torn down
/// (CNI `DEL`, sandbox removal), then the anchor, rt and owned subtree.
///
/// The anchor is started with `--socket <name>` (abstract `AF_UNIX`) and
/// `rustkube-rt --anchor <name> --run-dir <socket dir> --launch
/// <bin_dir>/rustkube-launch --log-root <data-dir>/logs --cgroup-parent
/// <cgroup_parent>/rk-managed-<pid>-<nonce>` (an instance-owned subtree, the
/// only cgroup the server ever kills or removes); `rustkube-rt` serves
/// `<socket dir>/rt.sock`. See `rustkube_server_single::managed_rt`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedRuntime {
    /// Directory holding `rustkube-anchor`, `rustkube-rt` and
    /// `rustkube-launch` (default: the directory of the running executable).
    pub bin_dir: Option<PathBuf>,
    /// Shared cgroup v2 parent under which the server creates its own
    /// `rk-managed-<pid>-<nonce>` subtree for `rustkube-rt`'s pod leaves
    /// (its other children are never touched). The server enables
    /// `memory`, `pids` and `cpu` in its `cgroup.subtree_control`, and `cpu`
    /// in its PARENT's when the parent does not hand `cpu` down yet (the
    /// default parent is the cgroup root; see
    /// `rustkube_rt::cgroup::delegate_cpu`); startup fails with
    /// `env.cgroup-cpu-unavailable` when `cpu` cannot be enabled.
    pub cgroup_parent: PathBuf,
    /// `--stop-runtime-on-exit`: on shutdown, tear every pod down and stop
    /// the runtime (uninstall / maintenance) instead of detaching from it.
    pub stop_on_exit: bool,
}

impl Default for ManagedRuntime {
    fn default() -> Self {
        Self {
            bin_dir: None,
            cgroup_parent: PathBuf::from(DEFAULT_RT_CGROUP_PARENT),
            stop_on_exit: false,
        }
    }
}
