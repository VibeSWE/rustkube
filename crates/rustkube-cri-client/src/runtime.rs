//! [`CriPodRuntime`]: the `rk-kubelet` [`PodRuntime`] over a CRI v1 runtime.
//!
//! Identity mapping (no side database, survives kubelet restarts): every
//! sandbox / container this backend creates carries the upstream kubelet
//! labels (`io.kubernetes.pod.{uid,name,namespace}`,
//! `io.kubernetes.container.name`) plus [`LABEL_MANAGED`],
//! [`LABEL_RUNTIME_HANDLER`] (handler provenance: the `RuntimeClass` handler
//! this backend serves) and, on containers, [`LABEL_CONTAINER_ID`] holding
//! the kubelet-chosen id (`rk_kubelet::runtime::container_id`).
//!
//! Ownership (the handler boundary):
//! * A **sandbox** is this backend's when it carries [`LABEL_MANAGED`], its
//!   CRI-reported `runtime_handler` is exactly the remote handler this
//!   backend requests ([`CriEndpoint::remote_handler`]) and its
//!   [`LABEL_RUNTIME_HANDLER`] names this backend's handler — or, for a
//!   sandbox created before provenance labels existed (R1: managed + pod
//!   labels only), the label is absent and the CRI-reported handler alone
//!   decides. A sandbox with *another* explicit provenance label, or run by
//!   another remote handler, is never listed, reused, adopted, stopped or
//!   removed — so sandboxes of another client of the same runtime (e.g.
//!   K3s's own kubelet) or of another handler entry on the same socket
//!   (`#runc` vs `#kata`) stay untouched.
//! * A **container** is this backend's only when its parent sandbox
//!   (`pod_sandbox_id`) is (and its own provenance label, if any, names
//!   this backend): every lookup, listing, stop and removal goes through
//!   that check, so a handler reconfigured to another remote handler on the
//!   same socket never reaches the old handler's containers.
//!
//! Semantics:
//! * `create_sandbox` serves exactly [`CriPodRuntime::handler`] (plus the
//!   empty default handler after [`CriPodRuntime::serving_default`]); any
//!   other `SandboxConfig::runtime_handler` fails closed with
//!   [`ErrorKind::Config`] before the runtime is contacted. It is
//!   idempotent (a Ready sandbox this backend owns is reused — only when
//!   its proven user namespace is the requested one); a retry after a
//!   failed one uses the next `attempt` (numbered across every handler, so
//!   CRI sandbox names never collide). A live rustkube-managed sandbox of
//!   the same pod UID run by **another** handler on the same socket (e.g.
//!   before a handler reconfiguration) is a creation conflict
//!   ([`ErrorKind::Config`], no second live sandbox) and stays that
//!   handler's to tear down.
//! * The sandbox is `privileged` when any container of the pod is
//!   ([`SandboxConfig::privileged`]).
//! * User namespaces: `hostUsers: false`
//!   ([`SandboxConfig::user_namespace_required`]) is only served with a
//!   valid pod UID/GID mapping ([`UserNamespaceMapping::is_valid`]) on a
//!   handler whose `RuntimeService.Status` affirmatively reports
//!   `RuntimeHandlerFeatures.user_namespaces`; the mapping is sent as
//!   `NamespaceOption.userns_options` (`mode = POD`) to `RunPodSandbox` and
//!   every `CreateContainer`. A sandbox's user namespace is only trusted
//!   when **proven**: the handler supports user namespaces *and* the
//!   runtime's `PodSandboxStatus.linux.namespaces.options.userns_options`
//!   reports exactly the recorded mapping (the client's own annotation is
//!   never enough). Reuse of a Ready sandbox, `procMount: Unmasked` and
//!   [`SandboxInfo::user_namespace`] (what the kubelet's restart adoption
//!   checks) all require that proof; without it they fail closed.
//! * Images: every `ImageSpec` (status, pull, create) names the endpoint's
//!   remote handler (`ImageSpec.runtime_handler`). Containers are created
//!   from the image the kubelet authorized
//!   ([`ContainerConfig::image`]`.image_id`, digest-pinned): the runtime's
//!   image is looked up / pulled by that digest, verified against it
//!   ([`image_matches`]) and the container is created by the runtime's
//!   image id. Pulls present the pod's registry credential
//!   ([`ContainerConfig::pull_auth`] → `PullImageRequest.auth`, redacted in
//!   every `Debug` output); `imagePullPolicy: Never` never pulls and reports
//!   [`ErrorKind::ImageNeverPull`] for a missing *or* mismatched local
//!   image.
//! * `CONTAINER_UNKNOWN` is reported as
//!   [`ContainerRunState::Unknown`] (never a success).
//! * The runtime owns pod networking ([`PodRuntime::sandbox_ips`] reports
//!   `PodSandboxStatus.network`), so the kubelet never runs its own CNI for
//!   these pods.
//! * `NotFound` is success for every stop / remove.
//! * `exec_sync` keeps at most [`EXEC_OUTPUT_LIMIT`] bytes per stream and
//!   reports a runtime- or locally-detected deadline as `timed_out`.
//! * Readiness ([`PodRuntime::runtime_ready`]): `RuntimeService.Status`
//!   reports the `RuntimeReady` condition `true`.
//!
//! # Mount host-path invariant
//! The CRI `Mount` carries a host **path** that the runtime resolves
//! itself, after the kubelet verified it. Every `Mount.host_path` this
//! backend hands over therefore satisfies, when handed over and again right
//! before `StartContainer` (the runtime binds at start):
//! 1. it names the volume's **pinned** inode (`(st_dev, st_ino)` of the fd
//!    taken at volume setup, reached symlink-free from `/` —
//!    [`Mount::verify_host_path`]), and
//! 2. it lies strictly beneath a kubelet-owned `0700` directory and no
//!    directory on its walk can be replaced by anyone but the kubelet or
//!    root ([`rk_kubelet::runtime::check_private_path`]), so (1) still holds
//!    when the runtime resolves it.
//!
//! Only **kubelet-managed** volumes ([`Mount::kubelet_managed`]: emptyDir,
//! Secret / ConfigMap / downwardAPI / projected, the pod's `resolv.conf`,
//! all materialised by the kubelet inside its pod directories, never
//! exposed through a `hostPath`) without a `subPath` under
//! [`CriRuntimeConfig::private_root`] that satisfy (2) are handed over as is.
//! Every other volume — any `subPath` mount (first resolved and re-rooted via
//! [`Mount::pin_source`], never handed over by joined path), any `hostPath`
//! (even one beneath `private_root`, whose parents a workload may see through
//! another writable volume) and CSI — is **staged**: the pinned inode itself
//! (never a path lookup) is bind-mounted at
//! `<staging_root>/<owner>/<pod-uid>/<container-id>/<n>`
//! ([`Mount::stage_host_path`], `open_tree` + `move_mount`) for the
//! lifetime of the container, and that staged path is handed over instead.
//!
//! Exception — propagating `hostPath` (`mountPropagation: HostToContainer`
//! / `Bidirectional`, e.g. a CSI node plugin's `plugins` / `pods` dirs): a
//! staged clone is `rprivate`, so it can never be staged. It is handed over
//! directly by its host path when (1) holds, the CRI runtime itself
//! resolves that path to the pinned inode
//! ([`crate::visibility::verify_staged_entry`]), and both proofs hold again
//! right before `StartContainer` ([`reverify_handed_mount`]); (2) is not
//! claimed for it. Any other propagating mount (CSI, `emptyDir` outside the
//! private root) is refused.
//!
//! Staging hierarchy: `<owner>` is this backend's persistent identity
//! ([`CriPodRuntime::owner_key`], a hash of its endpoint, remote handler
//! and `RuntimeClass` handler), so one backend's cleanup can never detach
//! another backend's staged mounts. Every level is opened and created
//! through verified directory descriptors ([`PrivateDir`]: `O_NOFOLLOW`,
//! ancestors proven before any `mkdir` / `chmod`, `*at` operations only),
//! so a symlink or rename anywhere in the hierarchy can never redirect
//! setup or cleanup outside it.
//!
//! Visibility: a staged mount exists in the kubelet's mount namespace. It
//! is only handed over when [`crate::visibility::staging_visibility`]
//! proves the runtime (the socket's `SO_PEERCRED` peer) shares that
//! namespace or receives propagation from the staging root's mount at the
//! same filesystem location, and (in either case) each staged entry
//! affirmatively resolves to the pinned inode through the runtime's own
//! filesystem view ([`crate::visibility::verify_staged_entry`]).
//!
//! A mount that can be neither handed over nor (visibly) staged (e.g. no
//! `CAP_SYS_ADMIN` to stage) is rejected with [`ErrorKind::Volume`] before
//! `CreateContainer`. A path replaced before `StartContainer` leaves a
//! refused Created record for worker checkpointing and removal.
//! Staged mounts are detached when the container or its
//! sandbox is removed (a failed detach is retried by the next removal of
//! that container).
//!
//! # Known gaps (documented, fail closed)
//! * `subPath` combined with a propagating `mountPropagation`
//!   (`HostToContainer` / `Bidirectional`) is rejected
//!   ([`ErrorKind::Unsupported`]): a propagating clone cannot be staged
//!   (`rprivate`), and a direct path handover cannot preserve fd-pinned
//!   `subPath` verification.
//! * No CRI event stream (`GetContainerEvents`): the kubelet relies on its
//!   periodic pod resync.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use rk_kubelet::ErrorKind;
use rk_kubelet::router::RuntimeRouter;
use rk_kubelet::runtime::{
    AppArmorProfile, ContainerConfig, ContainerExit, ContainerInfo, ContainerRunState, ExecResult,
    HostPortMapping, IdMapping, Mount, PodNamespaceModes, PodRuntime, PortProtocol, PrivateDir,
    RegistryAuth, ResourceLimits, RuntimeEvent, SandboxConfig, SandboxInfo, SecurityConfig,
    UserNamespaceMapping, check_private_path, fnv1a64,
};
use tokio::sync::mpsc;

use crate::client::{CriClient, CriTimeouts};
use crate::endpoint::{CriEndpoint, EndpointError, HandlerSpec};
use crate::error::CriError;
use crate::proto::{
    AttachRequest, AuthConfig, Capability, CgroupDriver, Container, ContainerFilter,
    ContainerMetadata, ContainerState, ContainerStatus, CreateContainerRequest, ExecRequest,
    IdMapping as CriIdMapping, Image, ImageSpec, Int64Value, KeyValue, LinuxContainerConfig,
    LinuxContainerResources, LinuxContainerSecurityContext, LinuxPodSandboxConfig,
    LinuxSandboxSecurityContext, Mount as CriMount, MountPropagation, NamespaceMode,
    NamespaceOption, PodSandbox, PodSandboxConfig, PodSandboxFilter, PodSandboxMetadata,
    PodSandboxState, PodSandboxStatus, PortMapping, ProfileType, Protocol, RuntimeConfigResponse,
    SecurityProfile, UserNamespace,
};
use crate::visibility::{MountNamespaceProbe, ProcMountNamespaceProbe, StagingVisibility};

/// Marks sandboxes / containers created by this backend.
pub const LABEL_MANAGED: &str = "io.rustkube.managed";
/// Upstream kubelet pod UID label.
pub const LABEL_POD_UID: &str = "io.kubernetes.pod.uid";
/// Upstream kubelet pod name label.
pub const LABEL_POD_NAME: &str = "io.kubernetes.pod.name";
/// Upstream kubelet pod namespace label.
pub const LABEL_POD_NAMESPACE: &str = "io.kubernetes.pod.namespace";
/// Upstream kubelet container name label.
pub const LABEL_CONTAINER_NAME: &str = "io.kubernetes.container.name";
/// Kubelet-chosen container id (`rk_kubelet::runtime::container_id`).
pub const LABEL_CONTAINER_ID: &str = "io.rustkube.container-id";
/// Handler provenance: the `RuntimeClass` handler of the backend that
/// created the sandbox / container ([`CriPodRuntime::handler`]).
pub const LABEL_RUNTIME_HANDLER: &str = "io.rustkube.runtime-handler";
/// CRI `MountPropagation` of a kubelet mount (`PROPAGATION_PRIVATE` /
/// `_HOST_TO_CONTAINER` / `_BIDIRECTIONAL`); the CRI runtime then checks the
/// host source is shared (or a slave) itself, like containerd's
/// `ensureShared` / `ensureSharedOrSlave`. A propagating mount is never
/// staged (`Mount::stage_host_path` refuses it: a staged clone is
/// `rprivate`): it is handed over by its own kubelet-private path, or — a
/// `hostPath` — directly by its verified host path
/// ([`CriPodRuntime::handed_mounts`]); anything else fails closed instead of
/// silently running `rprivate`.
#[must_use]
pub fn cri_propagation(p: rk_kubelet::runtime::MountPropagation) -> MountPropagation {
    match p {
        rk_kubelet::runtime::MountPropagation::None => MountPropagation::PropagationPrivate,
        rk_kubelet::runtime::MountPropagation::HostToContainer => {
            MountPropagation::PropagationHostToContainer
        }
        rk_kubelet::runtime::MountPropagation::Bidirectional => {
            MountPropagation::PropagationBidirectional
        }
    }
}

/// Sandbox annotation: the sandbox is privileged ([`SandboxConfig::privileged`]).
pub const ANNOTATION_PRIVILEGED: &str = "io.rustkube.privileged";
/// Sandbox annotation: `spec.hostNetwork` (`"true"` / `"false"`).
pub const ANNOTATION_HOST_NETWORK: &str = "io.rustkube.host-network";
/// Sandbox annotation: `spec.shareProcessNamespace`.
pub const ANNOTATION_SHARE_PID: &str = "io.rustkube.share-pid";
/// Sandbox annotation: `spec.hostPID`.
pub const ANNOTATION_HOST_PID: &str = "io.rustkube.host-pid";
/// Sandbox annotation: `spec.hostIPC`.
pub const ANNOTATION_HOST_IPC: &str = "io.rustkube.host-ipc";
/// Sandbox annotation: the requested hostname.
pub const ANNOTATION_HOSTNAME: &str = "io.rustkube.hostname";
/// Sandbox annotation: the pod user-namespace mapping
/// ([`encode_user_namespace`]); absent = the host user namespace.
pub const ANNOTATION_USERNS: &str = "io.rustkube.userns";
/// Sandbox annotation: the sandbox's `hostPort` forwards
/// ([`encode_port_mappings`]), so `CreateContainer` carries the very
/// `PodSandboxConfig.port_mappings` the sandbox was created with.
pub const ANNOTATION_PORT_MAPPINGS: &str = "io.rustkube.port-mappings";

/// Default [`CriRuntimeConfig::private_root`]: the kubelet's default
/// `root_dir` (pod volume directories live beneath it).
pub const DEFAULT_PRIVATE_ROOT: &str = "/var/lib/rustkube/kubelet";
/// Default [`CriRuntimeConfig::staging_root`].
pub const DEFAULT_STAGING_ROOT: &str = "/run/rustkube/cri-staging";

pub use crate::linux_consts::{CAPABILITY_NAMES, DEFAULT_MASKED_PATHS, DEFAULT_READONLY_PATHS};

/// Largest CPU number considered for `thermal_throttle` masking.
const MAX_CPUS: u32 = 8192;

/// Bytes kept per exec output stream (upstream exec probes keep 10 KiB).
pub const EXEC_OUTPUT_LIMIT: usize = 10 * 1024;

/// Default kubelet pod log root.
pub const DEFAULT_LOG_ROOT: &str = "/var/log/pods";

/// `LinuxPodSandboxConfig.cgroup_parent` sent to a runtime whose CRI
/// `RuntimeConfig` reports the **systemd** cgroup driver when
/// [`CriRuntimeConfig::cgroup_parent`] is empty (upstream kubelet's
/// systemd-driver pod root).
///
/// containerd's CRI plugin (`getCgroupsPath`, `sandbox_run_linux.go` /
/// `container_create_linux.go`) maps a parent whose last path element ends
/// in `.slice` to the runc systemd form `<slice>:cri-containerd:<id>`
/// (here `kubepods.slice:cri-containerd:<id>`: runc asks systemd for a
/// transient `cri-containerd-<id>.scope` in `kubepods.slice`, which systemd
/// creates on demand). With an empty parent containerd keeps its default
/// cgroupfs path `/k8s.io/<id>`, which runc's systemd driver rejects
/// (`expected cgroupsPath to be of format "slice:prefix:name"`). One
/// shared slice (no per-pod `kubepods-pod<uid>.slice`) needs no unit-name
/// sanitisation of pod UIDs and leaves no empty per-pod slices behind.
pub const SYSTEMD_DEFAULT_CGROUP_PARENT: &str = "kubepods.slice";

/// Cgroup parent implied by a CRI `RuntimeConfig` answer when none is
/// configured (upstream kubelet `getCgroupDriverFromCRI`): `systemd` →
/// [`SYSTEMD_DEFAULT_CGROUP_PARENT`]; `cgroupfs`, or no `linux` section
/// (the runtime states no driver) → `""` (the runtime default).
///
/// # Errors
/// The raw value of an unknown cgroup driver (upstream fails closed too).
pub fn cgroup_parent_for_runtime_config(resp: RuntimeConfigResponse) -> Result<&'static str, i32> {
    let Some(linux) = resp.linux else {
        return Ok("");
    };
    match CgroupDriver::try_from(linux.cgroup_driver) {
        Ok(CgroupDriver::Systemd) => Ok(SYSTEMD_DEFAULT_CGROUP_PARENT),
        Ok(CgroupDriver::Cgroupfs) => Ok(""),
        Err(_unknown) => Err(linux.cgroup_driver),
    }
}

/// Node-side configuration of a [`CriPodRuntime`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CriRuntimeConfig {
    /// Kubelet pod log root: sandboxes log under
    /// `<log_root>/<namespace>_<name>_<uid>` (the directory the kubelet's
    /// `ContainerConfig::log_path` lives in).
    pub log_root: PathBuf,
    /// `LinuxPodSandboxConfig.cgroup_parent`, sent as is when non-empty.
    /// Empty = derived once from the runtime's CRI `RuntimeConfig` cgroup
    /// driver ([`cgroup_parent_for_runtime_config`]): systemd →
    /// [`SYSTEMD_DEFAULT_CGROUP_PARENT`], cgroupfs / unstated /
    /// `Unimplemented` → `""` (the runtime default).
    pub cgroup_parent: String,
    /// Call deadlines.
    pub timeouts: CriTimeouts,
    /// Kubelet-owned `0700` directory (the kubelet `root_dir`) whose
    /// volume paths are handed to the runtime as is (see the module docs,
    /// "Mount host-path invariant").
    pub private_root: PathBuf,
    /// Kubelet-owned directory (created `0700`) where every other volume's
    /// pinned inode is staged for the runtime.
    pub staging_root: PathBuf,
    /// Opt-in gate permitting Windows `HostProcess` pods/containers (default `false`).
    pub allow_windows_host_process: bool,
    /// Optional host-to-guest VirtioFS / 9p mount translator for macOS VM-backed
    /// Linux CRI runtimes (`--vm-shared-dir <HOST>:<VM>`).
    pub vm_mount_translator: Option<crate::vm_bridge::VmMountTranslator>,
}

impl Default for CriRuntimeConfig {
    fn default() -> Self {
        Self {
            log_root: PathBuf::from(DEFAULT_LOG_ROOT),
            cgroup_parent: String::new(),
            timeouts: CriTimeouts::default(),
            private_root: PathBuf::from(DEFAULT_PRIVATE_ROOT),
            staging_root: PathBuf::from(DEFAULT_STAGING_ROOT),
            allow_windows_host_process: false,
            vm_mount_translator: None,
        }
    }
}

type Result<T, E = rk_kubelet::Error> = core::result::Result<T, E>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cold]
#[inline(never)]
fn kerr(kind: ErrorKind, msg: impl Into<String>) -> rk_kubelet::Error {
    rk_kubelet::Error::new(kind, msg)
}

/// `NotFound` → `Ok(())`.
fn ok_if_gone(r: Result<(), CriError>) -> Result<()> {
    match r {
        Err(e) if e.is_not_found() => Ok(()),
        other => other.map_err(rk_kubelet::Error::from),
    }
}

fn ns_to_u64(ns: i64) -> u64 {
    u64::try_from(ns).unwrap_or(0)
}

fn flag(v: bool) -> String {
    if v { "true" } else { "false" }.to_owned()
}

/// Capability bitmask → CRI add-list (prefixed names, unknown bits dropped).
#[must_use]
pub fn capability_names(mask: u64) -> Vec<String> {
    CAPABILITY_NAMES
        .iter()
        .enumerate()
        .filter(|(bit, _)| u32::try_from(*bit).is_ok_and(|b| mask & (1u64 << b) != 0))
        .map(|(_, n)| (*n).to_owned())
        .collect()
}

/// CRI view of the cgroup limits (`0` = unlimited everywhere).
#[must_use]
pub fn linux_resources(r: &ResourceLimits) -> LinuxContainerResources {
    let mut unified = BTreeMap::new();
    if r.pids_max > 0 {
        unified.insert("pids.max".to_owned(), r.pids_max.to_string());
    }
    LinuxContainerResources {
        cpu_period: if r.cpu_quota_us > 0 {
            i64::from(r.cpu_period_us)
        } else {
            0
        },
        cpu_quota: i64::from(r.cpu_quota_us),
        cpu_shares: i64::try_from(r.cpu_shares).unwrap_or(i64::MAX),
        memory_limit_in_bytes: i64::try_from(r.memory_max).unwrap_or(i64::MAX),
        unified,
        ..LinuxContainerResources::default()
    }
}

/// CPU numbers of a sysfs CPU list (`0-3,8,10-11`); malformed entries and
/// CPUs above an internal bound are skipped (upstream `cpuset.Parse`).
#[must_use]
pub fn parse_cpu_list(list: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in list.trim().split(',').filter(|p| !p.is_empty()) {
        let (lo, hi) = part.split_once('-').unwrap_or((part, part));
        let (Ok(lo), Ok(hi)) = (lo.trim().parse::<u32>(), hi.trim().parse::<u32>()) else {
            continue;
        };
        out.extend(lo..=hi.min(MAX_CPUS));
    }
    out
}

/// Masked paths for `procMount: Default`: [`DEFAULT_MASKED_PATHS`] plus
/// every existing `/sys/devices/system/cpu/cpu<N>/thermal_throttle` of the
/// node's possible CPUs (upstream `defaultMaskedPaths`, computed once).
#[must_use]
pub fn default_masked_paths() -> &'static [String] {
    static PATHS: OnceLock<Vec<String>> = OnceLock::new();
    PATHS.get_or_init(|| {
        let mut v: Vec<String> = DEFAULT_MASKED_PATHS
            .iter()
            .map(|p| (*p).to_owned())
            .collect();
        let possible =
            std::fs::read_to_string("/sys/devices/system/cpu/possible").unwrap_or_default();
        for cpu in parse_cpu_list(&possible) {
            let p = format!("/sys/devices/system/cpu/cpu{cpu}/thermal_throttle");
            if Path::new(&p).exists() {
                v.push(p);
            }
        }
        v
    })
}

/// CRI security context of a container in a sandbox with `ns` namespaces.
///
/// `procMount: Default` sends upstream's masked / read-only path lists
/// ([`default_masked_paths`], [`DEFAULT_READONLY_PATHS`]); only `Unmasked`
/// sends empty lists (a runtime with proc-mount support applies the
/// client's lists verbatim, so omitting them would unmask `/proc`).
#[must_use]
pub fn security_context(s: &SecurityConfig, ns: NamespaceOption) -> LinuxContainerSecurityContext {
    let capabilities = (!s.privileged).then(|| Capability {
        add_capabilities: capability_names(s.capabilities),
        drop_capabilities: vec!["ALL".to_owned()],
    });
    let (masked_paths, readonly_paths) = if s.unmasked_proc_mount {
        (Vec::new(), Vec::new())
    } else {
        (
            default_masked_paths().to_vec(),
            DEFAULT_READONLY_PATHS
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
        )
    };
    LinuxContainerSecurityContext {
        capabilities,
        privileged: s.privileged,
        namespace_options: Some(ns),
        run_as_user: Some(Int64Value {
            value: i64::from(s.uid),
        }),
        run_as_group: Some(Int64Value {
            value: i64::from(s.gid),
        }),
        readonly_rootfs: s.readonly_rootfs,
        supplemental_groups: s.groups.iter().map(|g| i64::from(*g)).collect(),
        no_new_privs: s.no_new_privs,
        masked_paths,
        readonly_paths,
        seccomp: Some(cri_seccomp(&s.seccomp_profile)),
        apparmor_profile: cri_apparmor_deprecated(&s.apparmor_profile),
        apparmor: cri_apparmor(&s.apparmor_profile),
        supplemental_groups_policy: crate::proto::SupplementalGroupsPolicy::from(
            s.supplemental_groups_policy,
        ) as i32,
    }
}

fn cri_seccomp(p: &rk_kubelet::runtime::SeccompProfile) -> crate::proto::SecurityProfile {
    use crate::proto::{ProfileType, SecurityProfile};
    match p {
        rk_kubelet::runtime::SeccompProfile::Unconfined => SecurityProfile {
            profile_type: ProfileType::Unconfined as i32,
            localhost_ref: String::new(),
        },
        rk_kubelet::runtime::SeccompProfile::RuntimeDefault => SecurityProfile {
            profile_type: ProfileType::RuntimeDefault as i32,
            localhost_ref: String::new(),
        },
        rk_kubelet::runtime::SeccompProfile::Localhost(path) => SecurityProfile {
            profile_type: ProfileType::Localhost as i32,
            localhost_ref: path.clone(),
        },
    }
}

/// The deprecated CRI `apparmor_profile` string (field 9) upstream's
/// `getAppArmorProfile` still sends for runtimes that predate field 16:
/// without it such a runtime would apply its own default instead of the
/// requested profile.
#[must_use]
pub fn cri_apparmor_deprecated(p: &AppArmorProfile) -> String {
    match p {
        AppArmorProfile::Unset => String::new(),
        AppArmorProfile::Unconfined => "unconfined".to_owned(),
        AppArmorProfile::RuntimeDefault => "runtime/default".to_owned(),
        AppArmorProfile::Localhost(n) => format!("localhost/{n}"),
    }
}

/// CRI `AppArmor` profile of a resolved kubelet profile (upstream
/// `kuberuntime` `getAppArmorProfile`): unset sends none, so the runtime
/// applies its own default, as with the upstream kubelet.
#[must_use]
pub fn cri_apparmor(p: &AppArmorProfile) -> Option<SecurityProfile> {
    let (t, name) = match p {
        AppArmorProfile::Unset => return None,
        AppArmorProfile::Unconfined => (ProfileType::Unconfined, ""),
        AppArmorProfile::RuntimeDefault => (ProfileType::RuntimeDefault, ""),
        AppArmorProfile::Localhost(n) => (ProfileType::Localhost, n.as_str()),
    };
    Some(SecurityProfile {
        profile_type: t as i32,
        localhost_ref: name.to_owned(),
    })
}

/// Namespace modes of a pod (upstream `kuberuntime` mapping).
#[must_use]
pub fn namespace_options(host_network: bool, share_pid: bool) -> NamespaceOption {
    NamespaceOption {
        network: if host_network {
            NamespaceMode::Node
        } else {
            NamespaceMode::Pod
        } as i32,
        pid: if share_pid {
            NamespaceMode::Pod
        } else {
            NamespaceMode::Container
        } as i32,
        ipc: NamespaceMode::Pod as i32,
        target_id: String::new(),
        userns_options: None,
    }
}

/// CRI `UserNamespace` (`mode = POD`) of a pod user-namespace mapping.
#[must_use]
pub fn user_namespace(m: &UserNamespaceMapping) -> UserNamespace {
    let ids = |v: &[IdMapping]| {
        v.iter()
            .map(|m| CriIdMapping {
                host_id: m.host_id,
                container_id: m.container_id,
                length: m.length,
            })
            .collect()
    };
    UserNamespace {
        mode: NamespaceMode::Pod as i32,
        uids: ids(&m.uids),
        gids: ids(&m.gids),
    }
}

/// Namespace modes of a pod and its containers: [`namespace_options`]
/// plus its user namespace (`userns_options`) when it has a mapping, and
/// `NODE` pid / ipc for `hostPID` / `hostIPC` (upstream
/// `namespacesForPod`: `hostPID` wins over `shareProcessNamespace`, which
/// Pod validation forbids together anyway).
#[must_use]
pub fn pod_namespace_options(cfg: &SandboxConfig) -> NamespaceOption {
    let mut ns = NamespaceOption {
        userns_options: cfg.user_namespace.as_ref().map(user_namespace),
        ..namespace_options(cfg.host_network, cfg.share_pid)
    };
    if cfg.host_pid {
        ns.pid = NamespaceMode::Node as i32;
    }
    if cfg.host_ipc {
        ns.ipc = NamespaceMode::Node as i32;
    }
    ns
}

/// CRI `(network, pid, ipc)` modes a Pod requesting `m` must run in —
/// [`pod_namespace_options`] without the sandbox record.
#[must_use]
pub fn requested_namespace_options(m: PodNamespaceModes) -> (i32, i32, i32) {
    let ns = namespace_options(m.host_network, m.share_pid);
    let node = NamespaceMode::Node as i32;
    (
        ns.network,
        if m.host_pid { node } else { ns.pid },
        if m.host_ipc { node } else { ns.ipc },
    )
}

fn encode_ids(v: &[IdMapping]) -> String {
    v.iter()
        .map(|m| format!("{}:{}:{}", m.container_id, m.host_id, m.length))
        .collect::<Vec<_>>()
        .join(",")
}

fn decode_ids(s: &str) -> Option<Vec<IdMapping>> {
    s.split(',')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let mut it = p.splitn(3, ':').map(str::parse::<u32>);
            let (Some(Ok(container_id)), Some(Ok(host_id)), Some(Ok(length))) =
                (it.next(), it.next(), it.next())
            else {
                return None;
            };
            Some(IdMapping {
                host_id,
                container_id,
                length,
            })
        })
        .collect()
}

/// [`ANNOTATION_USERNS`] value of a mapping:
/// `uids=<ctr>:<host>:<len>,…;gids=<ctr>:<host>:<len>,…`.
#[must_use]
pub fn encode_user_namespace(m: &UserNamespaceMapping) -> String {
    format!("uids={};gids={}", encode_ids(&m.uids), encode_ids(&m.gids))
}

/// Parses [`encode_user_namespace`] output (`None` if malformed).
#[must_use]
pub fn decode_user_namespace(s: &str) -> Option<UserNamespaceMapping> {
    let (u, g) = s.split_once(';')?;
    Some(UserNamespaceMapping {
        uids: decode_ids(u.strip_prefix("uids=")?)?,
        gids: decode_ids(g.strip_prefix("gids=")?)?,
    })
}

/// CRI `PortMapping` of a kubelet-validated `hostPort` forward.
#[must_use]
pub fn cri_port_mapping(m: &HostPortMapping) -> PortMapping {
    let protocol = match m.protocol {
        PortProtocol::Tcp => Protocol::Tcp,
        PortProtocol::Udp => Protocol::Udp,
        PortProtocol::Sctp => Protocol::Sctp,
    };
    PortMapping {
        protocol: protocol as i32,
        container_port: i32::from(m.container_port),
        host_port: i32::from(m.host_port),
        host_ip: m.host_ip.clone(),
    }
}

/// [`ANNOTATION_PORT_MAPPINGS`] value:
/// `<proto>/<hostPort>/<containerPort>/<hostIP>` entries joined by `,`.
#[must_use]
pub fn encode_port_mappings(ms: &[HostPortMapping]) -> String {
    ms.iter()
        .map(|m| {
            format!(
                "{}/{}/{}/{}",
                m.protocol.as_cni_str(),
                m.host_port,
                m.container_port,
                m.host_ip
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Strict inverse of [`encode_port_mappings`] (`None` if any entry is
/// malformed: zero ports, an unknown protocol or a non-IP host address).
#[must_use]
pub fn decode_port_mappings(s: &str) -> Option<Vec<HostPortMapping>> {
    if s.is_empty() {
        return Some(Vec::new());
    }
    s.split(',')
        .map(|e| {
            let mut it = e.splitn(4, '/');
            let protocol = match it.next()? {
                "tcp" => PortProtocol::Tcp,
                "udp" => PortProtocol::Udp,
                "sctp" => PortProtocol::Sctp,
                _ => return None,
            };
            let host_port: u16 = it.next()?.parse().ok().filter(|p| *p != 0)?;
            let container_port: u16 = it.next()?.parse().ok().filter(|p| *p != 0)?;
            let host_ip = it.next()?;
            if !host_ip.is_empty() && host_ip.parse::<std::net::IpAddr>().is_err() {
                return None;
            }
            Some(HostPortMapping {
                host_port,
                container_port,
                protocol,
                host_ip: host_ip.to_owned(),
            })
        })
        .collect()
}

/// CRI `AuthConfig` of a kubelet-resolved registry credential.
#[must_use]
pub fn auth_config(a: &RegistryAuth) -> AuthConfig {
    AuthConfig {
        username: a.username.clone(),
        password: a.password.clone(),
        auth: a.auth.clone(),
        server_address: a.server_address.clone(),
        identity_token: a.identity_token.clone(),
        registry_token: a.registry_token.clone(),
    }
}

/// `true` for a valid single path component (staging directory names).
fn is_component(s: &str) -> bool {
    rk_kubelet::runtime::is_component(s)
}

/// The kubelet view of a CRI `UserNamespace`.
fn mapping_of(u: &UserNamespace) -> UserNamespaceMapping {
    let ids = |v: &[CriIdMapping]| {
        v.iter()
            .map(|m| IdMapping {
                host_id: m.host_id,
                container_id: m.container_id,
                length: m.length,
            })
            .collect()
    };
    UserNamespaceMapping {
        uids: ids(&u.uids),
        gids: ids(&u.gids),
    }
}

/// The pod user namespace a runtime reports for a sandbox
/// (`PodSandboxStatus.linux.namespaces.options.userns_options`, `mode =
/// POD`); `None` for the host user namespace or no report.
#[must_use]
pub fn reported_user_namespace(st: &PodSandboxStatus) -> Option<UserNamespaceMapping> {
    st.linux
        .as_ref()?
        .namespaces
        .as_ref()?
        .options
        .as_ref()?
        .userns_options
        .as_ref()
        .filter(|u| u.mode == NamespaceMode::Pod as i32)
        .map(mapping_of)
}

/// Observed namespace modes of a sandbox, from the runtime's own record
/// (`PodSandboxStatus.linux.namespaces.options`), never from creation-time
/// annotations (Astra R2 P1-2). `None` = unknown: options not reported, or
/// a mode (e.g. `TARGET`, an unknown enum value) that has no pod-level
/// meaning — the kubelet never treats it as private / `false`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReportedNamespaceModes {
    /// `pid == NODE`.
    pub host_pid: Option<bool>,
    /// `ipc == NODE`.
    pub host_ipc: Option<bool>,
    /// `pid == POD` (`shareProcessNamespace`).
    pub share_pid: Option<bool>,
    /// `network == NODE`.
    pub host_network: Option<bool>,
}

/// [`ReportedNamespaceModes`] of a `PodSandboxStatus`.
#[must_use]
pub fn reported_namespace_modes(st: &PodSandboxStatus) -> ReportedNamespaceModes {
    let Some(o) = st
        .linux
        .as_ref()
        .and_then(|l| l.namespaces.as_ref())
        .and_then(|n| n.options.as_ref())
    else {
        return ReportedNamespaceModes::default();
    };
    let mode = |v: i32| {
        [
            NamespaceMode::Pod,
            NamespaceMode::Container,
            NamespaceMode::Node,
            NamespaceMode::Target,
        ]
        .into_iter()
        .find(|m| *m as i32 == v)
    };
    let (host_pid, share_pid) = match mode(o.pid) {
        Some(NamespaceMode::Node) => (Some(true), Some(false)),
        Some(NamespaceMode::Pod) => (Some(false), Some(true)),
        Some(NamespaceMode::Container) => (Some(false), Some(false)),
        Some(NamespaceMode::Target) | None => (None, None),
    };
    let node_or_pod = |v: i32| match mode(v) {
        Some(NamespaceMode::Node) => Some(true),
        Some(NamespaceMode::Pod) => Some(false),
        Some(NamespaceMode::Container | NamespaceMode::Target) | None => None,
    };
    ReportedNamespaceModes {
        host_pid,
        host_ipc: node_or_pod(o.ipc),
        share_pid,
        host_network: node_or_pod(o.network),
    }
}

/// Persistent staging owner of a backend ([`CriPodRuntime::owner_key`]).
fn backend_owner_key(endpoint: &CriEndpoint, handler: &str) -> String {
    let ep = endpoint.to_string();
    let h = fnv1a64(&[
        ep.as_bytes(),
        b"\0",
        endpoint.remote_handler().as_bytes(),
        b"\0",
        handler.as_bytes(),
    ]);
    format!("b-{h:016x}")
}

#[cold]
#[inline(never)]
fn missing_dir(p: &Path) -> rk_kubelet::Error {
    kerr(
        ErrorKind::Volume,
        format!(
            "{}: staging directory vanished while it was created",
            p.display()
        ),
    )
}

/// `<log_root>/<namespace>_<name>_<uid>` (upstream `BuildPodLogsDirectory`).
#[must_use]
pub fn pod_log_directory(log_root: &Path, namespace: &str, name: &str, uid: &str) -> PathBuf {
    log_root.join(format!("{namespace}_{name}_{uid}"))
}

/// Upstream exit `reason` when the runtime reports none.
fn exit_reason(st: &ContainerStatus) -> String {
    if !st.reason.is_empty() {
        return st.reason.clone();
    }
    if st.state() == ContainerState::ContainerUnknown {
        return "ContainerStatusUnknown".to_owned();
    }
    if st.exit_code == 0 {
        "Completed"
    } else {
        "Error"
    }
    .to_owned()
}

/// Kubelet view of one CRI container (`None` without our id label).
#[must_use]
pub fn container_info(c: &Container, st: &ContainerStatus) -> Option<ContainerInfo> {
    let id = c.labels.get(LABEL_CONTAINER_ID)?;
    let pod_uid = c.labels.get(LABEL_POD_UID)?;
    let meta = st.metadata.as_ref().or(c.metadata.as_ref());
    // `CONTAINER_UNKNOWN` stays indeterminate: its protobuf `exit_code`
    // (default 0) is never reported as an exit, so it never "succeeds".
    let state = match st.state() {
        ContainerState::ContainerCreated => ContainerRunState::Created,
        ContainerState::ContainerRunning => ContainerRunState::Running,
        ContainerState::ContainerExited => ContainerRunState::Exited,
        ContainerState::ContainerUnknown => ContainerRunState::Unknown,
    };
    let exit = (state == ContainerRunState::Exited).then(|| {
        let signal = if (129..160).contains(&st.exit_code) {
            st.exit_code - 128
        } else {
            0
        };
        ContainerExit {
            code: st.exit_code,
            signal,
            reason: exit_reason(st),
            finished_ns: ns_to_u64(st.finished_at),
        }
    });
    Some(ContainerInfo {
        id: id.clone(),
        pod_uid: pod_uid.clone(),
        name: meta.map_or_else(String::new, |m| m.name.clone()),
        attempt: meta.map_or(0, |m| m.attempt),
        state,
        created_ns: ns_to_u64(st.created_at.max(c.created_at)),
        started_ns: ns_to_u64(st.started_at),
        exit,
        // CRI v1 does not expose an explicit pipe-drain completion flag.
        logs_drained: None,
    })
}

/// Bounded concatenation of exec output (each stream ≤ [`EXEC_OUTPUT_LIMIT`]).
#[must_use]
pub fn exec_output(stdout: &[u8], stderr: &[u8]) -> Vec<u8> {
    let out = stdout
        .get(..stdout.len().min(EXEC_OUTPUT_LIMIT))
        .unwrap_or_default();
    let err = stderr
        .get(..stderr.len().min(EXEC_OUTPUT_LIMIT))
        .unwrap_or_default();
    let mut v = Vec::with_capacity(out.len() + err.len());
    v.extend_from_slice(out);
    v.extend_from_slice(err);
    v
}

/// The digest of a digest-pinned reference (`repo@sha256:…` → `sha256:…`).
fn ref_digest(r: &str) -> Option<&str> {
    r.rsplit_once('@').map(|(_, d)| d).filter(|d| !d.is_empty())
}

/// `true` when the runtime's `img` is the image the kubelet authorized
/// (`authorized` = [`rk_kubelet::runtime::ImageRef::image_id`]): for a
/// digest-pinned `repo@sha256:…` one of `img.repo_digests` must carry that
/// digest; any other non-empty id must equal `img.id` or a repo digest.
/// An empty `authorized` id (nothing resolved) matches.
#[must_use]
pub fn image_matches(img: &Image, authorized: &str) -> bool {
    if authorized.is_empty() {
        return true;
    }
    match ref_digest(authorized) {
        Some(d) => img.repo_digests.iter().any(|r| ref_digest(r) == Some(d)),
        None => img.id == authorized || img.repo_digests.iter().any(|r| r == authorized),
    }
}

#[cold]
#[inline(never)]
fn never_pull(name: &str, authorized: &str, mismatch: Option<&Image>) -> rk_kubelet::Error {
    let detail = match mismatch {
        Some(img) => format!(
            "Container image {name:?} is not present with pull policy of Never: the runtime's copy (id {}, digests {:?}) is not the image the kubelet authorized ({authorized})",
            img.id, img.repo_digests
        ),
        None => format!("Container image {name:?} is not present with pull policy of Never"),
    };
    kerr(ErrorKind::ImageNeverPull, detail)
}

#[cold]
#[inline(never)]
fn digest_mismatch(cfg: &ContainerConfig, img: &Image) -> rk_kubelet::Error {
    kerr(
        ErrorKind::Image,
        format!(
            "image {:?} in the CRI runtime (id {}, digests {:?}) is not the image the kubelet authorized ({})",
            cfg.image.image, img.id, img.repo_digests, cfg.image.image_id
        ),
    )
}

/// A handed-over mount (its `host_path` the path the runtime receives) and
/// the kubelet-owned root that path is proven private against
/// (re-checked right before `StartContainer`, [`reverify_handed_mount`]).
/// An **empty** root marks a propagating `hostPath` handed over directly
/// by its host path (re-proven symlink-free and identity-pinned with
/// [`Mount::verify_host_path`]).
pub type HandedMount = (Mount, PathBuf);

/// Re-proves a [`HandedMount`] right before `StartContainer`: a private
/// kubelet path ([`Mount::verify_private_host_path`] against its root), or —
/// empty root — a directly handed propagating `hostPath`
/// ([`Mount::verify_host_path`]: still symlink-free from `/` and still the
/// pinned inode).
///
/// # Errors
/// [`ErrorKind::Volume`] when the proof fails.
pub fn reverify_handed_mount(m: &Mount, root: &Path) -> Result<()> {
    if root.as_os_str().is_empty() {
        m.verify_host_path()
    } else {
        m.verify_private_host_path(root)
    }
}

/// [`PodRuntime`] over one CRI v1 endpoint (see the module docs).
#[derive(Debug)]
pub struct CriPodRuntime {
    client: CriClient,
    cfg: CriRuntimeConfig,
    /// `RuntimeClass` handler this backend serves (provenance label value).
    handler: String,
    /// Also serves the empty (node default) handler ([`Self::serving_default`]).
    serves_default: bool,
    /// Persistent staging owner ([`Self::owner_key`]).
    owner_key: String,
    /// Mount-namespace facts for staged-mount visibility.
    probe: Arc<dyn MountNamespaceProbe>,
    /// Kubelet container id → (CRI container id, pod UID).
    ids: Mutex<HashMap<String, (String, String)>>,
    /// Kubelet container id → its handed-over mounts, re-verified right
    /// before `StartContainer`.
    pins: Mutex<HashMap<String, Vec<HandedMount>>>,
    /// Kubelet container id → pod UID of a removed container whose staged
    /// mounts could not be detached yet (a retried removal detaches them).
    unstage_pending: Mutex<HashMap<String, String>>,
    /// Cgroup parent derived from the runtime's `RuntimeConfig` (only when
    /// [`CriRuntimeConfig::cgroup_parent`] is empty); set once, on the first
    /// definitive answer ([`Self::resolve_cgroup_parent`]).
    detected_cgroup_parent: OnceLock<&'static str>,
}

impl CriPodRuntime {
    /// Wraps an existing client; the handler is the endpoint spec
    /// (`cri:<socket>[#remote]`, the bare handler form).
    #[must_use]
    pub fn new(client: CriClient, cfg: CriRuntimeConfig) -> Self {
        let handler = client.endpoint().to_string();
        Self::named(handler, client, cfg)
    }

    /// Wraps an existing client serving `RuntimeClass` handler `handler`.
    #[must_use]
    pub fn named(handler: impl Into<String>, client: CriClient, cfg: CriRuntimeConfig) -> Self {
        let handler = handler.into();
        Self {
            owner_key: backend_owner_key(client.endpoint(), &handler),
            client,
            cfg,
            handler,
            serves_default: false,
            probe: Arc::new(ProcMountNamespaceProbe),
            ids: Mutex::new(HashMap::new()),
            pins: Mutex::new(HashMap::new()),
            unstage_pending: Mutex::new(HashMap::new()),
            detected_cgroup_parent: OnceLock::new(),
        }
    }

    /// Uses `probe` for the mount-namespace facts that prove a staged
    /// mount visible to the runtime (tests inject one; the default reads
    /// `/proc`).
    #[must_use]
    pub fn with_mount_namespace_probe(mut self, probe: Arc<dyn MountNamespaceProbe>) -> Self {
        self.probe = probe;
        self
    }

    /// This backend's persistent staging owner: the directory beneath
    /// [`CriRuntimeConfig::staging_root`] holding (only) its staged mounts,
    /// derived from its endpoint, remote handler and `RuntimeClass`
    /// handler — stable across kubelet restarts, distinct per backend.
    #[must_use]
    pub fn owner_key(&self) -> &str {
        &self.owner_key
    }

    /// Also serves the empty `RuntimeClass` handler (pods without a
    /// `runtimeClassName`), for a CRI runtime used as the node's default
    /// runtime. Without it only [`Self::handler`] is served.
    #[must_use]
    pub fn serving_default(mut self) -> Self {
        self.serves_default = true;
        self
    }

    /// Verifies `endpoint` and connects (lazily) to it. Must run inside a
    /// Tokio runtime.
    ///
    /// # Errors
    /// [`EndpointError`] if the socket fails verification.
    pub fn connect(endpoint: CriEndpoint, cfg: CriRuntimeConfig) -> Result<Self, EndpointError> {
        let client = CriClient::connect(endpoint, cfg.timeouts)?;
        Ok(Self::new(client, cfg))
    }

    /// [`Self::connect`] serving `RuntimeClass` handler `handler`.
    ///
    /// # Errors
    /// [`EndpointError`] if the socket fails verification.
    pub fn connect_named(
        handler: impl Into<String>,
        endpoint: CriEndpoint,
        cfg: CriRuntimeConfig,
    ) -> Result<Self, EndpointError> {
        let client = CriClient::connect(endpoint, cfg.timeouts)?;
        Ok(Self::named(handler, client, cfg))
    }

    /// The CRI client (image / streaming calls not covered by [`PodRuntime`]).
    #[must_use]
    pub fn client(&self) -> &CriClient {
        &self.client
    }

    /// The `RuntimeClass` handler this backend serves ([`LABEL_RUNTIME_HANDLER`]).
    #[must_use]
    pub fn handler(&self) -> &str {
        &self.handler
    }

    /// `true` if this backend serves `RuntimeClass` handler `handler`.
    #[must_use]
    pub fn serves(&self, handler: &str) -> bool {
        handler == self.handler || (self.serves_default && handler.is_empty())
    }

    /// The `LinuxPodSandboxConfig.cgroup_parent` this backend sends: the
    /// configured [`CriRuntimeConfig::cgroup_parent`], else the one derived
    /// from the runtime's `RuntimeConfig` (`""` until derived).
    #[must_use]
    pub fn cgroup_parent(&self) -> &str {
        if self.cfg.cgroup_parent.is_empty() {
            self.detected_cgroup_parent.get().copied().unwrap_or("")
        } else {
            &self.cfg.cgroup_parent
        }
    }

    /// Derives [`Self::cgroup_parent`] from the runtime's CRI
    /// `RuntimeConfig` once, when none is configured. A runtime without the
    /// RPC (`Unimplemented`) keeps the runtime default `""`; any other
    /// failure is returned uncached, so the next sandbox / container
    /// creation asks again instead of sending a parent the runtime may
    /// reject.
    ///
    /// # Errors
    /// The failed `RuntimeConfig` call, or an unknown cgroup driver.
    pub async fn resolve_cgroup_parent(&self) -> Result<&str> {
        if self.cfg.cgroup_parent.is_empty() && self.detected_cgroup_parent.get().is_none() {
            let detected = match self.client.runtime_config().await {
                Ok(resp) => cgroup_parent_for_runtime_config(resp).map_err(|d| {
                    kerr(
                        ErrorKind::Runtime,
                        format!("the CRI runtime reported an unknown cgroup driver {d}"),
                    )
                })?,
                Err(e) if e.code() == tonic::Code::Unimplemented => "",
                Err(e) => return Err(e.into()),
            };
            // A concurrent resolution stored the same answer first.
            let _raced = self.detected_cgroup_parent.set(detected).is_err();
        }
        Ok(self.cgroup_parent())
    }

    /// Fails closed for a handler this backend does not serve.
    fn check_handler(&self, handler: &str) -> Result<()> {
        if self.serves(handler) {
            return Ok(());
        }
        Err(kerr(
            ErrorKind::Config,
            format!(
                "failed to get sandbox runtime: the CRI runtime backend {:?} does not serve runtime handler {handler:?}",
                self.handler
            ),
        ))
    }

    /// `hostUsers: false` needs a valid pod user-namespace mapping.
    fn check_user_namespace(cfg: &SandboxConfig) -> Result<()> {
        match &cfg.user_namespace {
            Some(m) if m.is_valid() => Ok(()),
            Some(_) => Err(kerr(
                ErrorKind::Config,
                format!(
                    "pod {}: invalid user-namespace mapping (empty, overflowing or mapping host root)",
                    cfg.pod_uid
                ),
            )),
            None if cfg.user_namespace_required => Err(kerr(
                ErrorKind::Config,
                format!(
                    "pod {}: hostUsers: false requires a pod user namespace, but no UID/GID mapping was allocated for it",
                    cfg.pod_uid
                ),
            )),
            None => Ok(()),
        }
    }

    /// CRI label selector of every sandbox / container any rustkube
    /// backend created (of `pod_uid` when given). Handler provenance is
    /// checked on the listed items ([`Self::owns_sandbox`]), so sandboxes
    /// labelled before provenance labels existed are still found.
    fn selector(pod_uid: Option<&str>) -> BTreeMap<String, String> {
        let mut s = BTreeMap::from([(LABEL_MANAGED.to_owned(), "true".to_owned())]);
        if let Some(uid) = pod_uid {
            s.insert(LABEL_POD_UID.to_owned(), uid.to_owned());
        }
        s
    }

    /// Labels of everything this backend creates for `pod_uid`.
    fn creation_labels(&self, pod_uid: &str) -> BTreeMap<String, String> {
        let mut s = Self::selector(Some(pod_uid));
        s.insert(LABEL_RUNTIME_HANDLER.to_owned(), self.handler.clone());
        s
    }

    /// Handler provenance of a listed sandbox (see the module docs): ours,
    /// the CRI-reported `runtime_handler` equal to the remote handler this
    /// backend requests, and our provenance label — or none at all (a
    /// sandbox created before provenance labels existed).
    fn owns_sandbox(&self, sb: &PodSandbox) -> bool {
        let label = |k: &str| sb.labels.get(k).map(String::as_str);
        label(LABEL_MANAGED) == Some("true")
            && sb.runtime_handler == self.client.endpoint().remote_handler()
            && label(LABEL_RUNTIME_HANDLER).is_none_or(|h| h == self.handler)
    }

    /// A listed container's own provenance label (if any) names us.
    fn container_label_ok(&self, c: &Container) -> bool {
        c.labels
            .get(LABEL_RUNTIME_HANDLER)
            .is_none_or(|h| *h == self.handler)
    }

    /// Every sandbox (of `pod_uid` when given) this backend owns (oldest
    /// first).
    async fn owned_sandboxes(&self, pod_uid: Option<&str>) -> Result<Vec<PodSandbox>> {
        let filter = PodSandboxFilter {
            label_selector: Self::selector(pod_uid),
            ..PodSandboxFilter::default()
        };
        let mut v: Vec<PodSandbox> = self
            .client
            .list_pod_sandbox(Some(filter))
            .await?
            .into_iter()
            .filter(|s| self.owns_sandbox(s))
            .collect();
        v.sort_by_key(|s| s.created_at);
        Ok(v)
    }

    /// `true` if sandbox `id` exists and this backend owns it.
    async fn owns_sandbox_id(&self, id: &str) -> Result<bool> {
        if id.is_empty() {
            return Ok(false);
        }
        let filter = PodSandboxFilter {
            id: id.to_owned(),
            ..PodSandboxFilter::default()
        };
        Ok(self
            .client
            .list_pod_sandbox(Some(filter))
            .await?
            .iter()
            .any(|s| s.id == id && self.owns_sandbox(s)))
    }

    /// Every container (of `pod_uid` when given) whose parent sandbox this
    /// backend owns — the only containers it ever lists, stops or removes.
    async fn owned_containers(&self, pod_uid: Option<&str>) -> Result<Vec<Container>> {
        let parents: HashSet<String> = self
            .owned_sandboxes(pod_uid)
            .await?
            .into_iter()
            .map(|s| s.id)
            .collect();
        if parents.is_empty() {
            return Ok(Vec::new());
        }
        let filter = ContainerFilter {
            label_selector: Self::selector(pod_uid),
            ..ContainerFilter::default()
        };
        Ok(self
            .client
            .list_containers(Some(filter))
            .await?
            .into_iter()
            .filter(|c| parents.contains(&c.pod_sandbox_id) && self.container_label_ok(c))
            .collect())
    }

    /// The next free sandbox `attempt` of `pod_uid` across every
    /// rustkube-managed handler on this runtime (CRI sandbox names embed the
    /// attempt and must stay unique per pod) — after proving no **other**
    /// handler on this socket still runs the pod: a managed sandbox of
    /// `pod_uid` this backend does not own that is Ready, or still has a
    /// running / unknown container, is a creation conflict (never a second
    /// live sandbox). It stays that handler's to tear down: this backend
    /// never stops or removes it.
    ///
    /// # Errors
    /// [`ErrorKind::Config`] for such a conflict, or the runtime's error.
    async fn creation_attempt(&self, pod_uid: &str) -> Result<u32> {
        let filter = PodSandboxFilter {
            label_selector: Self::selector(Some(pod_uid)),
            ..PodSandboxFilter::default()
        };
        let all = self.client.list_pod_sandbox(Some(filter)).await?;
        let foreign: Vec<&PodSandbox> = all.iter().filter(|s| !self.owns_sandbox(s)).collect();
        let mut live = foreign
            .iter()
            .find(|s| s.state() == PodSandboxState::SandboxReady)
            .map(|s| (*s).clone());
        if live.is_none() && !foreign.is_empty() {
            let filter = ContainerFilter {
                label_selector: Self::selector(Some(pod_uid)),
                ..ContainerFilter::default()
            };
            let running = self.client.list_containers(Some(filter)).await?;
            live = foreign
                .iter()
                .find(|s| {
                    running.iter().any(|c| {
                        c.pod_sandbox_id == s.id
                            && matches!(
                                c.state(),
                                ContainerState::ContainerRunning | ContainerState::ContainerUnknown
                            )
                    })
                })
                .map(|s| (*s).clone());
        }
        if let Some(sb) = live {
            return Err(self.foreign_conflict(pod_uid, &sb));
        }
        Ok(all
            .iter()
            .filter_map(|s| s.metadata.as_ref().map(|m| m.attempt))
            .max()
            .map_or(0, |a| a.saturating_add(1)))
    }

    #[cold]
    #[inline(never)]
    fn foreign_conflict(&self, pod_uid: &str, sb: &PodSandbox) -> rk_kubelet::Error {
        kerr(
            ErrorKind::Config,
            format!(
                "pod {pod_uid}: a live sandbox {} of another runtime handler (remote handler {:?}, provenance {:?}) still runs on {}; refusing to create a second live sandbox for the pod (backend {:?} never tears it down — its own handler must)",
                sb.id,
                sb.runtime_handler,
                sb.labels.get(LABEL_RUNTIME_HANDLER),
                self.client.endpoint(),
                self.handler
            ),
        )
    }

    /// `true` when `RuntimeService.Status` affirmatively reports
    /// `RuntimeHandlerFeatures.user_namespaces` for this backend's remote
    /// handler (an unlisted handler or missing features count as `false`).
    ///
    /// # Errors
    /// The runtime's error.
    async fn handler_supports_user_namespaces(&self) -> Result<bool> {
        let remote = self.client.endpoint().remote_handler();
        Ok(self
            .client
            .status(false)
            .await?
            .runtime_handlers
            .iter()
            .any(|h| h.name == remote && h.features.is_some_and(|f| f.user_namespaces)))
    }

    /// The pod user namespace sandbox `sb` is **proven** to run in: the
    /// mapping recorded at creation ([`ANNOTATION_USERNS`]) counts only
    /// when the handler supports user namespaces
    /// ([`Self::handler_supports_user_namespaces`]) and the runtime itself
    /// reports exactly that valid mapping ([`reported_user_namespace`]).
    /// `None` = the host user namespace, or nothing proven.
    ///
    /// # Errors
    /// The runtime's error.
    async fn sandbox_user_namespace(
        &self,
        sb: &PodSandbox,
    ) -> Result<Option<UserNamespaceMapping>> {
        let Some(claimed) = sb
            .annotations
            .get(ANNOTATION_USERNS)
            .map(String::as_str)
            .and_then(decode_user_namespace)
        else {
            return Ok(None);
        };
        if !claimed.is_valid() || !Box::pin(self.handler_supports_user_namespaces()).await? {
            return Ok(None);
        }
        let st = self.client.pod_sandbox_status(&sb.id).await?;
        Ok(st
            .status
            .as_ref()
            .and_then(reported_user_namespace)
            .filter(|m| *m == claimed))
    }

    fn sandbox_info(&self, pod_uid: String, sb: &PodSandbox) -> SandboxInfo {
        let meta = sb.metadata.clone().unwrap_or_default();
        SandboxInfo {
            pod_uid,
            name: meta.name,
            namespace: meta.namespace,
            ready: sb.state() == PodSandboxState::SandboxReady,
            created_ns: ns_to_u64(sb.created_at),
            // Preserve the observed provenance label as an `Option`: a legacy
            // sandbox without `LABEL_RUNTIME_HANDLER` reports `None` so named
            // RuntimeClass adoption requires recorded provenance.
            runtime_handler: sb.labels.get(LABEL_RUNTIME_HANDLER).cloned(),
            // Proven only on demand ([`Self::pod_sandbox_impl`]).
            user_namespace: None,
            user_ns: None,
            // Astra R2 P1-2: observed only from the runtime's
            // `PodSandboxStatus` ([`Self::pod_sandbox_impl`]), never from
            // creation annotations; unknown here (a listing).
            host_pid: None,
            host_ipc: None,
            share_pid: None,
            host_network: None,
        }
    }

    /// The newest Ready sandbox of `pod_uid` this backend owns.
    async fn ready_sandbox(&self, pod_uid: &str) -> Result<Option<PodSandbox>> {
        Ok(self
            .owned_sandboxes(Some(pod_uid))
            .await?
            .into_iter()
            .rev()
            .find(|s| s.state() == PodSandboxState::SandboxReady))
    }

    /// Builds the `PodSandboxConfig` for `cfg` / `attempt`.
    fn sandbox_config(&self, cfg: &SandboxConfig, attempt: u32) -> Result<PodSandboxConfig> {
        let mut labels = self.creation_labels(&cfg.pod_uid);
        labels.insert(LABEL_POD_NAME.to_owned(), cfg.name.clone());
        labels.insert(LABEL_POD_NAMESPACE.to_owned(), cfg.namespace.clone());
        let mut annotations = BTreeMap::from([
            (ANNOTATION_HOST_NETWORK.to_owned(), flag(cfg.host_network)),
            (ANNOTATION_SHARE_PID.to_owned(), flag(cfg.share_pid)),
            (ANNOTATION_HOST_PID.to_owned(), flag(cfg.host_pid)),
            (ANNOTATION_HOST_IPC.to_owned(), flag(cfg.host_ipc)),
            (ANNOTATION_HOSTNAME.to_owned(), cfg.hostname.clone()),
            (ANNOTATION_PRIVILEGED.to_owned(), flag(cfg.privileged)),
        ]);
        if let Some(m) = &cfg.user_namespace {
            annotations.insert(ANNOTATION_USERNS.to_owned(), encode_user_namespace(m));
        }
        if !cfg.port_mappings.is_empty() {
            annotations.insert(
                ANNOTATION_PORT_MAPPINGS.to_owned(),
                encode_port_mappings(&cfg.port_mappings),
            );
        }
        crate::windows::insert_windows_sandbox_annotations(&mut annotations, cfg.windows.as_ref());
        Ok(PodSandboxConfig {
            metadata: Some(PodSandboxMetadata {
                name: cfg.name.clone(),
                uid: cfg.pod_uid.clone(),
                namespace: cfg.namespace.clone(),
                attempt,
            }),
            // A hostNetwork pod keeps the node's hostname (upstream).
            hostname: if cfg.host_network {
                String::new()
            } else {
                cfg.hostname.clone()
            },
            log_directory: {
                let raw_dir =
                    pod_log_directory(&self.cfg.log_root, &cfg.namespace, &cfg.name, &cfg.pod_uid);
                crate::vm_bridge::translate_optional_host_path(
                    self.cfg.vm_mount_translator.as_ref(),
                    &raw_dir,
                )?
            },
            dns_config: crate::windows::build_cri_dns_config(cfg.dns_config.as_ref()),
            // The kubelet-validated `hostPort` forwards, exactly as admitted.
            port_mappings: cfg.port_mappings.iter().map(cri_port_mapping).collect(),
            labels,
            annotations,
            linux: (!self.client.endpoint().is_windows_pipe()).then(|| LinuxPodSandboxConfig {
                cgroup_parent: self.cgroup_parent().to_owned(),
                security_context: Some(LinuxSandboxSecurityContext {
                    namespace_options: Some(pod_namespace_options(cfg)),
                    privileged: cfg.privileged,
                }),
                sysctls: cfg.sysctls.iter().cloned().collect(),
            }),
            windows: self
                .client
                .endpoint()
                .is_windows_pipe()
                .then(|| crate::windows::build_windows_sandbox_config(cfg)),
        })
    }

    /// Reconstructs the creation-time [`SandboxConfig`] of a listed sandbox.
    fn sandbox_config_of(&self, sb: &PodSandbox) -> SandboxConfig {
        let meta = sb.metadata.clone().unwrap_or_default();
        let ann = |k: &str| sb.annotations.get(k).map(String::as_str);
        let user_namespace = ann(ANNOTATION_USERNS).and_then(decode_user_namespace);
        SandboxConfig {
            pod_uid: sb.labels.get(LABEL_POD_UID).cloned().unwrap_or(meta.uid),
            name: meta.name,
            namespace: meta.namespace,
            hostname: ann(ANNOTATION_HOSTNAME).unwrap_or_default().to_owned(),
            host_network: ann(ANNOTATION_HOST_NETWORK) == Some("true"),
            share_pid: ann(ANNOTATION_SHARE_PID) == Some("true"),
            host_pid: ann(ANNOTATION_HOST_PID) == Some("true"),
            host_ipc: ann(ANNOTATION_HOST_IPC) == Some("true"),
            runtime_handler: self.handler.clone(),
            privileged: ann(ANNOTATION_PRIVILEGED) == Some("true"),
            user_namespace_required: user_namespace.is_some(),
            user_ns: user_namespace
                .as_ref()
                .and_then(UserNamespaceMapping::to_user_ns),
            user_namespace,
            // Applied at creation; not recorded on the sandbox.
            sysctls: Vec::new(),
            // Recorded at creation; a malformed record is no forward at all.
            port_mappings: ann(ANNOTATION_PORT_MAPPINGS)
                .and_then(decode_port_mappings)
                .unwrap_or_default(),
            windows: crate::windows::decode_windows_sandbox_annotations(&sb.annotations),
            dns_config: None,
        }
    }

    /// CRI container id of kubelet container `id` (`None` if unknown or
    /// not this backend's): the newest labelled container whose parent
    /// sandbox this backend owns ([`Self::owns_sandbox`]).
    async fn cri_id(&self, id: &str) -> Result<Option<String>> {
        if let Some((c, _)) = lock(&self.ids).get(id).cloned() {
            return Ok(Some(c));
        }
        let mut selector = Self::selector(None);
        selector.insert(LABEL_CONTAINER_ID.to_owned(), id.to_owned());
        let filter = ContainerFilter {
            label_selector: selector,
            ..ContainerFilter::default()
        };
        let mut found: Vec<Container> = self
            .client
            .list_containers(Some(filter))
            .await?
            .into_iter()
            .filter(|c| self.container_label_ok(c))
            .collect();
        found.sort_by_key(|c| core::cmp::Reverse(c.created_at));
        for c in found {
            if self.owns_sandbox_id(&c.pod_sandbox_id).await? {
                let pod_uid = c.labels.get(LABEL_POD_UID).cloned().unwrap_or_default();
                lock(&self.ids).insert(id.to_owned(), (c.id.clone(), pod_uid));
                return Ok(Some(c.id));
            }
        }
        Ok(None)
    }

    async fn require_cri_id(&self, id: &str) -> Result<String> {
        self.cri_id(id)
            .await?
            .ok_or_else(|| kerr(ErrorKind::NotFound, format!("container {id} not found")))
    }

    /// Resolves the runtime's copy of the image the kubelet authorized
    /// ([`ContainerConfig::image`]) and returns its runtime image id (what
    /// the container is created from).
    ///
    /// Lookup / pull go by the digest-pinned `image_id` (the mutable tag
    /// only as a lookup fallback); every candidate must pass
    /// [`image_matches`]. `Always` skips the lookup, `Never` never pulls.
    /// Pulls present [`ContainerConfig::pull_auth`].
    ///
    /// # Errors
    /// [`ErrorKind::ImageNeverPull`] under `Never` without a matching local
    /// copy, [`ErrorKind::Image`] for a pulled digest mismatch, or the
    /// runtime's error.
    async fn ensure_image(
        &self,
        cfg: &ContainerConfig,
        sandbox: &PodSandboxConfig,
    ) -> Result<String> {
        let authorized = cfg.image.image_id.as_str();
        let name = cfg.image.image.as_str();
        let pinned = if ref_digest(authorized).is_some() {
            authorized
        } else {
            ""
        };
        let pull_ref = [pinned, name, authorized]
            .into_iter()
            .find(|r| !r.is_empty())
            .ok_or_else(|| {
                kerr(
                    ErrorKind::Config,
                    format!("container {:?} has no image", cfg.name),
                )
            })?;
        let policy = cfg.image_pull_policy.as_str();
        if policy != "Always" {
            let mut mismatch = None;
            for r in [pinned, name] {
                if r.is_empty() {
                    continue;
                }
                if let Some(img) = self.client.image_status(r).await? {
                    if image_matches(&img, authorized) {
                        return Ok(img.id);
                    }
                    mismatch.get_or_insert(img);
                }
            }
            if policy == "Never" {
                return Err(never_pull(name, authorized, mismatch.as_ref()));
            }
        }
        let auth = cfg.pull_auth.as_ref().map(auth_config);
        let image_ref = self
            .client
            .pull_image(pull_ref, auth, Some(sandbox.clone()))
            .await?;
        let Some(img) = self.client.image_status(&image_ref).await? else {
            return Err(kerr(
                ErrorKind::Image,
                format!("pulled image {pull_ref:?} ({image_ref}) is not present in the runtime"),
            ));
        };
        if !image_matches(&img, authorized) {
            return Err(digest_mismatch(cfg, &img));
        }
        // `PullImageResponse.image_ref` and `Image.id` name the same image.
        Ok(if img.id.is_empty() { image_ref } else { img.id })
    }

    /// Streaming URL for `kubectl exec` (`Exec`).
    ///
    /// # Errors
    /// `NotFound` for an unknown container, or the runtime's error.
    pub async fn exec_url(
        &self,
        id: &str,
        cmd: &[String],
        tty: bool,
        stdin: bool,
        stdout: bool,
        stderr: bool,
    ) -> Result<String> {
        let container_id = self.require_cri_id(id).await?;
        let req = ExecRequest {
            container_id,
            cmd: cmd.to_vec(),
            tty,
            stdin,
            stdout,
            stderr,
        };
        Ok(self.client.exec(req).await?)
    }

    /// Streaming URL for `kubectl attach` (`Attach`).
    ///
    /// # Errors
    /// `NotFound` for an unknown container, or the runtime's error.
    pub async fn attach_url(
        &self,
        id: &str,
        tty: bool,
        stdin: bool,
        stdout: bool,
        stderr: bool,
    ) -> Result<String> {
        let container_id = self.require_cri_id(id).await?;
        let req = AttachRequest {
            container_id,
            stdin,
            tty,
            stdout,
            stderr,
        };
        Ok(self.client.attach(req).await?)
    }

    /// Streaming URL for `kubectl port-forward` (`PortForward`).
    ///
    /// # Errors
    /// `NotFound` without a Ready sandbox, or the runtime's error.
    pub async fn port_forward_url(&self, pod_uid: &str, ports: &[i32]) -> Result<String> {
        let Some(sb) = self.ready_sandbox(pod_uid).await? else {
            return Err(kerr(
                ErrorKind::NotFound,
                format!("no ready sandbox for pod {pod_uid}"),
            ));
        };
        Ok(self.client.port_forward(&sb.id, ports).await?)
    }

    /// Kubelet-owned staging directory of `pod_uid` (and of its container
    /// `id`) for this backend:
    /// `<staging_root>/<owner_key>/<pod_uid>[/<id>]` ([`Self::owner_key`]).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if either is not a single path component.
    pub fn staging_dir(&self, pod_uid: &str, id: Option<&str>) -> Result<PathBuf> {
        if !is_component(pod_uid) || !id.is_none_or(is_component) {
            return Err(kerr(
                ErrorKind::Volume,
                format!("pod {pod_uid:?} / container {id:?}: not a valid staging directory name"),
            ));
        }
        let dir = self.cfg.staging_root.join(&self.owner_key).join(pod_uid);
        Ok(match id {
            Some(i) => dir.join(i),
            None => dir,
        })
    }

    /// Opens (creating each missing level `0700`) this backend's verified
    /// staging directory of container `id` of `pod_uid` — every level
    /// through the descriptor of its verified parent ([`PrivateDir`]).
    fn container_staging(&self, pod_uid: &str, id: &str) -> Result<PrivateDir> {
        let path = self.staging_dir(pod_uid, Some(id))?;
        let root = PrivateDir::open_root(&self.cfg.staging_root, true)?
            .ok_or_else(|| missing_dir(&self.cfg.staging_root))?;
        let owner = root
            .child(&self.owner_key, true)?
            .ok_or_else(|| missing_dir(&path))?;
        let pod = owner
            .child(pod_uid, true)?
            .ok_or_else(|| missing_dir(&path))?;
        pod.child(id, true)?.ok_or_else(|| missing_dir(&path))
    }

    /// `true` unless mount `m` may be handed to the runtime as is: only a
    /// kubelet-managed volume ([`Mount::kubelet_managed`]) without a
    /// `subPath` on a private path beneath [`CriRuntimeConfig::private_root`]
    /// may.
    fn needs_staging(&self, m: &Mount) -> bool {
        !m.sub_path.is_empty()
            || !m.kubelet_managed
            || check_private_path(&self.cfg.private_root, &m.host_path).is_err()
    }

    /// Stages mount `idx` of `cfg` (see the module docs) in the container's
    /// staging directory `dir` (opened on first use) and proves the staged
    /// path is itself a private path naming the pinned inode — refused up
    /// front when the staged mount is not proven visible to the runtime,
    /// and afterwards unless the runtime (same or other mount namespace)
    /// affirmatively resolves the staged path to the pinned inode
    /// ([`crate::visibility::verify_staged_entry`]).
    fn stage_mount(
        &self,
        cfg: &ContainerConfig,
        idx: usize,
        m: &Mount,
        visibility: &StagingVisibility,
        dir: &mut Option<PrivateDir>,
    ) -> Result<Mount> {
        let not_visible = |why: String| {
            kerr(
                ErrorKind::Volume,
                format!(
                    "a mount staged under {} would not be visible to the CRI runtime: {why}",
                    self.cfg.staging_root.display()
                ),
            )
        };
        let pid = match visibility {
            StagingVisibility::SameNamespace { pid }
            | StagingVisibility::Propagated { pid, .. } => *pid,
            StagingVisibility::Unproven(why) => return Err(not_visible(why.clone())),
        };
        if dir.is_none() {
            *dir = Some(self.container_staging(&cfg.pod_uid, &cfg.id)?);
        }
        let Some(d) = dir.as_ref() else {
            return Err(missing_dir(&self.cfg.staging_root));
        };
        let staged = Mount {
            host_path: m.stage_host_path(d, &idx.to_string())?,
            ..m.clone()
        };
        staged.verify_private_host_path(&self.cfg.staging_root)?;
        // Astra R4/R5 P1: in the same namespace (whose root may differ) as
        // in a propagated one (nested mounts), the runtime itself must
        // affirmatively resolve the staged pathname to the pinned inode.
        let pinned = staged
            .pinned_id()
            .ok_or_else(|| not_visible("the pinned volume root cannot be identified".to_owned()))?;
        crate::visibility::verify_staged_entry(self.probe.as_ref(), pid, &staged.host_path, pinned)
            .map_err(not_visible)?;
        Ok(staged)
    }

    /// Whether mounts staged now would be visible to the CRI runtime
    /// ([`crate::visibility::staging_visibility`] for the socket's
    /// `SO_PEERCRED` peer).
    async fn staging_visibility(&self) -> StagingVisibility {
        if self.cfg.vm_mount_translator.is_some() {
            return StagingVisibility::Unproven(
                "VM mount translation is active; host bind mounts are not shared into the guest"
                    .to_owned(),
            );
        }
        match self.client.peer_pid().await {
            Ok(pid) => crate::visibility::staging_visibility(
                self.probe.as_ref(),
                pid,
                &self.cfg.staging_root,
            ),
            Err(e) => {
                StagingVisibility::Unproven(format!("cannot identify the CRI runtime process: {e}"))
            }
        }
    }

    /// The CRI mounts of `cfg`, each satisfying the module's mount
    /// host-path invariant: a private kubelet-managed path (without `subPath`)
    /// handed over as is, or the pinned inode staged under
    /// [`CriRuntimeConfig::staging_root`] (only when `visibility` proves the
    /// runtime sees staged mounts). Any non-empty `subPath` is resolved once
    /// via [`Mount::pin_source`] and **always** staged from its pinned inode
    /// (never handed over by joined path).
    ///
    /// `mountPropagation` is re-authorized with the policy every layer
    /// shares ([`rk_kubelet::runtime::MountPropagation::authorize`]:
    /// `Bidirectional` only for a privileged container; any propagating mode
    /// only on a writable mount of a sandbox without a user namespace —
    /// `user_namespaced` is the sandbox's recorded `hostUsers: false`). A
    /// propagating mount is never staged (a staged clone is `rprivate`): a
    /// propagating `hostPath` (without `subPath`) that is not a kubelet-private
    /// path is handed over **directly** by its host path, confined as tightly
    /// as a path can be — [`Mount::verify_host_path`] (symlink-free from `/`,
    /// the pinned inode), the CRI runtime itself resolving that path to the
    /// pinned inode ([`crate::visibility::verify_staged_entry`]), and the same
    /// proofs again right before `StartContainer` ([`reverify_handed_mount`]).
    ///
    /// # Errors
    /// [`ErrorKind::Unsupported`] for `subPath` combined with a propagating
    /// `mountPropagation`,
    /// [`ErrorKind::Config`] for a relative host path, an unauthorized
    /// `mountPropagation`, or an escaping / missing `subPath`,
    /// [`ErrorKind::Volume`] for a host path that no longer names its
    /// pinned root ([`Mount::verify_host_path`]: unpinned, symlinked,
    /// replaced) or that must be staged and cannot be (visibly).
    pub fn handed_mounts(
        &self,
        cfg: &ContainerConfig,
        visibility: &StagingVisibility,
        user_namespaced: bool,
    ) -> Result<(Vec<CriMount>, Vec<HandedMount>)> {
        // First pass: validate static invariants (and staging visibility for
        // `subPath` mounts, which can never be handed over directly) BEFORE
        // `pin_source()` can create a missing writable `subPath` on the host.
        for m in &cfg.mounts {
            if !m.host_path.is_absolute() {
                return Err(kerr(
                    ErrorKind::Config,
                    format!("volume host path {:?} is not absolute", m.host_path),
                ));
            }
            // Defense-in-depth re-check of the kubelet's gate
            // (`validate_mount_propagation`), with the sandbox's own
            // `hostUsers: false`.
            if let Err(why) =
                m.propagation
                    .authorize(cfg.security.privileged, m.read_only, user_namespaced)
            {
                return Err(kerr(
                    ErrorKind::Config,
                    format!(
                        "mountPropagation {} for {:?} {why}",
                        m.propagation.as_str(),
                        m.container_path
                    ),
                ));
            }
            if !m.sub_path.is_empty() {
                if m.propagation != rk_kubelet::runtime::MountPropagation::None {
                    return Err(kerr(
                        ErrorKind::Unsupported,
                        format!(
                            "subPath {:?} with mountPropagation {} for {:?} is not supported by the CRI runtime backend (a propagating clone cannot be staged, and a path handover cannot be fd-verified)",
                            m.sub_path,
                            m.propagation.as_str(),
                            m.container_path
                        ),
                    ));
                }
                if let StagingVisibility::Unproven(why) = visibility {
                    return Err(kerr(
                        ErrorKind::Volume,
                        format!(
                            "subPath {:?} for {:?} cannot be handed over directly by path; its pinned target cannot be staged under {} because staged mounts would not be visible to the CRI runtime: {why}",
                            m.sub_path,
                            m.container_path,
                            self.cfg.staging_root.display()
                        ),
                    ));
                }
            }
        }
        let mut mounts = Vec::with_capacity(cfg.mounts.len());
        let mut pins = Vec::with_capacity(cfg.mounts.len());
        let mut dir = None;
        for (idx, m) in cfg.mounts.iter().enumerate() {
            let has_sub_path = !m.sub_path.is_empty();
            let pinned_sub_path;
            let resolved = if has_sub_path {
                // Verify the volume root itself before `pin_source()` can
                // create a missing writable `subPath`, then re-root on the
                // resolved `O_PATH` fd.
                m.verify_host_path()?;
                pinned_sub_path = m.pin_source()?;
                &pinned_sub_path
            } else {
                m
            };
            if !resolved.host_path.is_absolute() {
                return Err(kerr(
                    ErrorKind::Config,
                    format!("volume host path {:?} is not absolute", resolved.host_path),
                ));
            }
            // The path names the pinned target right now, symlink-free.
            resolved.verify_host_path()?;
            let direct = if has_sub_path {
                Err(kerr(
                    ErrorKind::Volume,
                    format!(
                        "subPath {:?} for {:?} cannot be handed over directly by path",
                        m.sub_path, m.container_path
                    ),
                ))
            } else if resolved.kubelet_managed {
                check_private_path(&self.cfg.private_root, &resolved.host_path)
            } else {
                Err(kerr(
                    ErrorKind::Volume,
                    format!(
                        "{:?} is not a kubelet-managed volume (hostPath / CSI: its parents may be exposed to workloads)",
                        resolved.host_path
                    ),
                ))
            };
            let propagating = resolved.propagation != rk_kubelet::runtime::MountPropagation::None;
            let pin = match direct {
                Ok(()) => (resolved.clone(), self.cfg.private_root.clone()),
                // A propagating `hostPath` cannot be staged (`rprivate`
                // clone): handed over directly, proven above and in the
                // runtime's own view here (empty root: see `HandedMount`).
                Err(_) if propagating && resolved.is_host_path => {
                    self.verify_direct_host_path(resolved, visibility)?;
                    (resolved.clone(), PathBuf::new())
                }
                // Never handed over by path: the pinned inode, staged.
                Err(why) => {
                    let staged = self
                        .stage_mount(cfg, idx, resolved, visibility, &mut dir)
                        .map_err(|e| {
                            kerr(
                                ErrorKind::Volume,
                                format!(
                                    "{}; its pinned volume root cannot be staged at a kubelet-private path either, so the mount is refused: {}",
                                    why.detail(),
                                    e.detail()
                                ),
                            )
                        })?;
                    (staged, self.cfg.staging_root.clone())
                }
            };
            mounts.push(crate::vm_bridge::build_cri_mount(
                self.client.endpoint().is_windows_pipe(),
                self.cfg.vm_mount_translator.as_ref(),
                resolved,
                &pin.0.host_path,
                cri_propagation(resolved.propagation) as i32,
            )?);
            pins.push(pin);
        }
        Ok((mounts, pins))
    }

    /// The CRI runtime (the socket's `SO_PEERCRED` peer, from `visibility`)
    /// must itself resolve the propagating `hostPath` `m`'s host path to
    /// the pinned inode ([`crate::visibility::verify_staged_entry`]);
    /// unproven fails closed.
    fn verify_direct_host_path(&self, m: &Mount, visibility: &StagingVisibility) -> Result<()> {
        let refuse = |why: String| {
            kerr(
                ErrorKind::Volume,
                format!(
                    "mountPropagation {} hostPath {:?} cannot be handed to the CRI runtime: {why}",
                    m.propagation.as_str(),
                    m.host_path
                ),
            )
        };
        let pid = match visibility {
            StagingVisibility::SameNamespace { pid }
            | StagingVisibility::Propagated { pid, .. } => *pid,
            StagingVisibility::Unproven(why) => return Err(refuse(why.clone())),
        };
        let pinned = m
            .pinned_id()
            .ok_or_else(|| refuse("the pinned volume root cannot be identified".to_owned()))?;
        crate::visibility::verify_staged_entry(self.probe.as_ref(), pid, &m.host_path, pinned)
            .map_err(refuse)
    }

    /// Detaches this backend's staged mounts of `pod_uid` (of its
    /// container `id` only, when given) — never another backend's
    /// ([`Self::owner_key`]). Every level is opened through its verified
    /// parent's descriptor without creating or tightening anything; a
    /// symlinked or non-private level fails closed. An invalid name never
    /// staged anything.
    fn unstage(&self, pod_uid: &str, id: Option<&str>) -> Result<()> {
        if !is_component(pod_uid) || !id.is_none_or(is_component) {
            return Ok(());
        }
        let Some(root) = PrivateDir::open_root(&self.cfg.staging_root, false)? else {
            return Ok(());
        };
        let Some(owner) = root.child(&self.owner_key, false)? else {
            return Ok(());
        };
        if let Some(id) = id {
            return match owner.child(pod_uid, false)? {
                Some(pod) => pod.remove_staging_child(id),
                None => Ok(()),
            };
        }
        if let Some(pod) = owner.child(pod_uid, false)? {
            for name in pod.entries()? {
                let Ok(name) = name.to_str() else {
                    continue;
                };
                if pod.child(name, false).is_ok() {
                    pod.remove_staging_child(name)?;
                }
            }
        }
        owner.remove_staging_child(pod_uid)
    }

    /// Detaches every host-visible staging directory owned by this CRI backend
    /// (`<staging_root>/<owner_key>/*`) using filesystem inspection only —
    /// never contacts the CRI gRPC endpoint.
    fn unstage_all_owned(staging_root: &Path, owner_key: &str) -> Result<()> {
        let Some(root) = PrivateDir::open_root(staging_root, false)? else {
            return Ok(());
        };
        let Some(owner) = root.child(owner_key, false)? else {
            return Ok(());
        };
        let mut first_err = None;
        for entry in owner.entries()? {
            let Ok(pod_uid) = entry.to_str() else {
                continue;
            };
            if !is_component(pod_uid) {
                continue;
            }
            let res = (|| -> Result<()> {
                if let Some(pod) = owner.child(pod_uid, false)? {
                    for name in pod.entries()? {
                        let Ok(name) = name.to_str() else {
                            continue;
                        };
                        if pod.child(name, false).is_ok() {
                            pod.remove_staging_child(name)?;
                        }
                    }
                }
                owner.remove_staging_child(pod_uid)
            })();
            if let Err(e) = res {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// [`Self::unstage`] of container `id` of `pod_uid`; a failure keeps it
    /// pending so a retried removal of the container still detaches it.
    fn unstage_tracked(&self, pod_uid: &str, id: &str) -> Result<()> {
        match self.unstage(pod_uid, Some(id)) {
            Ok(()) => {
                lock(&self.unstage_pending).remove(id);
                Ok(())
            }
            Err(e) => {
                lock(&self.unstage_pending).insert(id.to_owned(), pod_uid.to_owned());
                Err(e)
            }
        }
    }

    /// Astra R3 P1-2 / R4 P1-1: the container namespace options for
    /// sandbox `sb` (the one selected for the container's pod, whose status
    /// is fetched now by its id), taken from the runtime's own record of it
    /// (`PodSandboxStatus.linux.namespaces.options`). Its network / PID /
    /// IPC modes must equal the ones the **Pod** requests (`requested`,
    /// [`ContainerConfig::pod_namespaces`]) — never the ones reconstructed
    /// from the sandbox's own creation annotations, which a stale or forged
    /// sandbox could carry consistently with a wrong status. Unknown
    /// requested modes, unreported options, `TARGET` or any discrepancy
    /// fail closed. The user namespace is the sandbox's (proven separately
    /// by [`Self::check_container_user_namespace`]).
    ///
    /// # Errors
    /// CRI failure, unknown requested modes, or unreported / mismatching
    /// namespace options.
    async fn verified_namespace_options(
        &self,
        sb: &PodSandbox,
        requested: Option<PodNamespaceModes>,
        sandbox_cfg: &SandboxConfig,
    ) -> Result<NamespaceOption> {
        if self.client.endpoint().is_windows_pipe() {
            return crate::windows::verify_windows_namespace_modes(requested, sandbox_cfg);
        }
        let Some(requested) = requested else {
            return Err(kerr(
                ErrorKind::Runtime,
                format!(
                    "the container for sandbox {} does not carry its Pod's requested namespace \
                     modes; refusing to create it",
                    sb.id
                ),
            ));
        };
        let want = requested_namespace_options(requested);
        let st = self.client.pod_sandbox_status(&sb.id).await?;
        let reported = st
            .status
            .as_ref()
            .and_then(|s| s.linux.as_ref())
            .and_then(|l| l.namespaces.as_ref())
            .and_then(|n| n.options.as_ref());
        let Some(o) = reported else {
            return Err(kerr(
                ErrorKind::Runtime,
                format!(
                    "sandbox {} does not report its namespace options (PodSandboxStatus \
                     linux.namespaces.options); refusing to create a container in it",
                    sb.id
                ),
            ));
        };
        if (o.network, o.pid, o.ipc) != want {
            return Err(kerr(
                ErrorKind::Runtime,
                format!(
                    "sandbox {} reports namespace modes (network, pid, ipc) = ({}, {}, {}) \
                     but its Pod requests {want:?}; refusing to create a container in it",
                    sb.id, o.network, o.pid, o.ipc
                ),
            ));
        }
        Ok(NamespaceOption {
            network: o.network,
            pid: o.pid,
            ipc: o.ipc,
            target_id: String::new(),
            userns_options: sandbox_cfg.user_namespace.as_ref().map(user_namespace),
        })
    }

    /// Builds the CRI `CreateContainerRequest` for `cfg` in sandbox `sb`,
    /// creating it from runtime image id `image_ref` with the handed-over
    /// `mounts` ([`Self::handed_mounts`]) and the sandbox's verified
    /// `namespaces` ([`Self::verified_namespace_options`]).
    ///
    /// # Errors
    /// [`ErrorKind::Config`] for a log path outside the sandbox log
    /// directory.
    pub fn container_request(
        &self,
        cfg: &ContainerConfig,
        sb: &PodSandbox,
        image_ref: &str,
        mounts: Vec<CriMount>,
        namespaces: NamespaceOption,
    ) -> Result<CreateContainerRequest> {
        let sandbox_cfg = self.sandbox_config_of(sb);
        let attempt = sb.metadata.as_ref().map_or(0, |m| m.attempt);
        let mut sandbox_config = self.sandbox_config(&sandbox_cfg, attempt)?;
        // Astra R5 P2-1: the request's sandbox namespace options are the
        // same VERIFIED ones the container gets (checked against the Pod's
        // requested modes), never rebuilt from the creation annotations.
        if let Some(sc) = sandbox_config
            .linux
            .as_mut()
            .and_then(|l| l.security_context.as_mut())
        {
            sc.namespace_options = Some(namespaces.clone());
        }
        let log_path = if cfg.log_path.is_empty() {
            String::new()
        } else {
            let dir = pod_log_directory(
                &self.cfg.log_root,
                &sandbox_cfg.namespace,
                &sandbox_cfg.name,
                &sandbox_cfg.pod_uid,
            );
            Path::new(&cfg.log_path)
                .strip_prefix(&dir)
                .map_err(|_outside| {
                    kerr(
                        ErrorKind::Config,
                        format!(
                            "container log path {:?} is outside the sandbox log directory {}",
                            cfg.log_path,
                            dir.display()
                        ),
                    )
                })?
                .to_string_lossy()
                .into_owned()
        };
        let mut labels = self.creation_labels(&cfg.pod_uid);
        labels.insert(LABEL_POD_NAME.to_owned(), cfg.pod_name.clone());
        labels.insert(LABEL_POD_NAMESPACE.to_owned(), cfg.pod_namespace.clone());
        labels.insert(LABEL_CONTAINER_NAME.to_owned(), cfg.name.clone());
        labels.insert(LABEL_CONTAINER_ID.to_owned(), cfg.id.clone());
        let mut ctr_ns = namespaces;
        if let Some(target_id) = &cfg.pid_target {
            ctr_ns.pid = crate::proto::NamespaceMode::Target as i32;
            ctr_ns.target_id.clone_from(target_id);
        }
        let devices = cfg
            .devices
            .iter()
            .map(|d| crate::proto::Device {
                container_path: d.container_path.clone(),
                host_path: d.host_path.clone(),
                permissions: d.permissions.clone(),
            })
            .collect();
        let config = crate::proto::ContainerConfig {
            metadata: Some(ContainerMetadata {
                name: cfg.name.clone(),
                attempt: cfg.attempt,
            }),
            // Created from the verified runtime image id; the user's
            // (mutable) reference is informational only.
            image: Some(ImageSpec {
                image: image_ref.to_owned(),
                user_specified_image: cfg.image.image.clone(),
                runtime_handler: self.client.endpoint().remote_handler().to_owned(),
                ..ImageSpec::default()
            }),
            // The kubelet already resolved entrypoint/cmd + command/args.
            command: cfg.argv.clone(),
            args: Vec::new(),
            working_dir: cfg.working_dir.clone(),
            envs: cfg
                .env
                .iter()
                .map(|(key, value)| KeyValue {
                    key: key.clone(),
                    value: value.clone(),
                })
                .collect(),
            mounts,
            devices,
            labels,
            log_path,
            stdin: cfg.stdin,
            stdin_once: cfg.stdin_once,
            tty: cfg.tty,
            linux: (!self.client.endpoint().is_windows_pipe()).then(|| LinuxContainerConfig {
                resources: Some(LinuxContainerResources {
                    oom_score_adj: i64::from(cfg.oom_score_adj.unwrap_or(0)),
                    ..linux_resources(&cfg.resources)
                }),
                security_context: Some(security_context(&cfg.security, ctr_ns)),
            }),
            windows: self
                .client
                .endpoint()
                .is_windows_pipe()
                .then(|| crate::windows::build_windows_container_config(cfg)),
            ..crate::proto::ContainerConfig::default()
        };
        Ok(CreateContainerRequest {
            pod_sandbox_id: sb.id.clone(),
            config: Some(config),
            sandbox_config: Some(sandbox_config),
        })
    }

    async fn create_sandbox_impl(&self, cfg: &SandboxConfig) -> Result<()> {
        crate::windows::validate_sandbox_for_endpoint(
            self.client.endpoint().is_windows_pipe(),
            cfg,
            self.cfg.allow_windows_host_process,
        )?;
        self.check_handler(&cfg.runtime_handler)?;
        Self::check_user_namespace(cfg)?;
        // A mapping needs a handler that affirmatively supports it.
        if cfg.user_namespace.is_some()
            && !Box::pin(self.handler_supports_user_namespaces()).await?
        {
            return Err(kerr(
                ErrorKind::Config,
                format!(
                    "pod {}: hostUsers: false: runtime handler {:?} of {} does not report user-namespace support (RuntimeHandlerFeatures.user_namespaces)",
                    cfg.pod_uid,
                    self.client.endpoint().remote_handler(),
                    self.client.endpoint()
                ),
            ));
        }
        // Only a Ready sandbox this backend owns is reused — and only when
        // recorded handler provenance (for named handlers) and any required
        // user namespace are proven, not assumed from a legacy unlabelled
        // sandbox.
        if let Some(sb) = self.ready_sandbox(&cfg.pod_uid).await? {
            if !cfg.runtime_handler.is_empty() && !sb.labels.contains_key(LABEL_RUNTIME_HANDLER) {
                return Err(kerr(
                    ErrorKind::Config,
                    format!(
                        "pod {}: the Ready legacy sandbox {} has no recorded runtime handler label; refusing to reuse it for named handler {:?}",
                        cfg.pod_uid, sb.id, cfg.runtime_handler
                    ),
                ));
            }
            if let Some(want) = &cfg.user_namespace {
                let have = Box::pin(self.sandbox_user_namespace(&sb)).await?;
                if have.as_ref() != Some(want) {
                    return Err(kerr(
                        ErrorKind::Config,
                        format!(
                            "pod {}: the Ready sandbox {} is not proven to run in the requested pod user namespace; it is not reused",
                            cfg.pod_uid, sb.id
                        ),
                    ));
                }
            }
            return Ok(());
        }
        let attempt = Box::pin(self.creation_attempt(&cfg.pod_uid)).await?;
        Box::pin(self.resolve_cgroup_parent()).await?;
        let config = self.sandbox_config(cfg, attempt)?;
        let remote = self.client.endpoint().remote_handler().to_owned();
        self.client.run_pod_sandbox(config, &remote).await?;
        Ok(())
    }

    async fn stop_sandbox_impl(&self, pod_uid: &str, grace: Duration) -> Result<()> {
        for c in self.owned_containers(Some(pod_uid)).await? {
            // An unknown container may still run: stop it too.
            if matches!(
                c.state(),
                ContainerState::ContainerRunning | ContainerState::ContainerUnknown
            ) {
                ok_if_gone(self.client.stop_container(&c.id, grace).await)?;
            }
        }
        for sb in self.owned_sandboxes(Some(pod_uid)).await? {
            ok_if_gone(self.client.stop_pod_sandbox(&sb.id).await)?;
        }
        Ok(())
    }

    async fn remove_sandbox_impl(&self, pod_uid: &str) -> Result<()> {
        let ours: HashSet<String> = self
            .owned_containers(Some(pod_uid))
            .await?
            .into_iter()
            .map(|c| c.id)
            .collect();
        for sb in self.owned_sandboxes(Some(pod_uid)).await? {
            // `RemovePodSandbox` forcibly removes the sandbox's containers.
            ok_if_gone(self.client.remove_pod_sandbox(&sb.id).await)?;
        }
        if !ours.is_empty() {
            let filter = ContainerFilter {
                label_selector: Self::selector(Some(pod_uid)),
                ..ContainerFilter::default()
            };
            // Our containers the runtime kept after its sandbox went away.
            for c in self.client.list_containers(Some(filter)).await? {
                if ours.contains(&c.id) {
                    ok_if_gone(self.client.remove_container(&c.id).await)?;
                }
            }
        }
        let mut ids = lock(&self.ids);
        let gone: Vec<String> = ids
            .iter()
            .filter(|(_, (_, uid))| uid == pod_uid)
            .map(|(k, _)| k.clone())
            .collect();
        ids.retain(|_, (_, uid)| uid != pod_uid);
        drop(ids);
        let mut pins = lock(&self.pins);
        for k in &gone {
            pins.remove(k);
        }
        drop(pins);
        self.unstage(pod_uid, None)?;
        lock(&self.unstage_pending).retain(|_, uid| uid != pod_uid);
        Ok(())
    }

    async fn list_sandboxes_impl(&self) -> Result<Vec<SandboxInfo>> {
        let mut by_uid: BTreeMap<String, PodSandbox> = BTreeMap::new();
        for sb in self.owned_sandboxes(None).await? {
            let Some(uid) = sb.labels.get(LABEL_POD_UID).cloned() else {
                continue;
            };
            // One entry per pod: a Ready sandbox wins, then the newest.
            let replace = by_uid.get(&uid).is_none_or(|cur| {
                let ready = |s: &PodSandbox| s.state() == PodSandboxState::SandboxReady;
                (ready(&sb), sb.created_at) > (ready(cur), cur.created_at)
            });
            if replace {
                by_uid.insert(uid, sb);
            }
        }
        Ok(by_uid
            .into_iter()
            .map(|(pod_uid, sb)| self.sandbox_info(pod_uid, &sb))
            .collect())
    }

    /// This backend's sandbox of `pod_uid` (a Ready one wins), with its
    /// **proven** user namespace ([`Self::sandbox_user_namespace`]) — what
    /// the kubelet's restart adoption checks for `hostUsers: false` pods.
    async fn pod_sandbox_impl(&self, pod_uid: &str) -> Result<Option<SandboxInfo>> {
        let ready = |s: &PodSandbox| s.state() == PodSandboxState::SandboxReady;
        let Some(sb) = self
            .owned_sandboxes(Some(pod_uid))
            .await?
            .into_iter()
            .max_by_key(|s| (ready(s), s.created_at))
        else {
            return Ok(None);
        };
        let mut info = self.sandbox_info(pod_uid.to_owned(), &sb);
        if self.client.endpoint().is_windows_pipe() {
            crate::windows::apply_windows_sandbox_modes(&sb, &mut info);
        } else {
            let status = self.client.pod_sandbox_status(&sb.id).await?;
            let modes = status
                .status
                .as_ref()
                .map(reported_namespace_modes)
                .unwrap_or_default();
            info.host_pid = modes.host_pid;
            info.host_ipc = modes.host_ipc;
            info.share_pid = modes.share_pid;
            info.host_network = modes.host_network;
        }
        info.user_namespace = Box::pin(self.sandbox_user_namespace(&sb)).await?;
        info.user_ns = info
            .user_namespace
            .as_ref()
            .and_then(UserNamespaceMapping::to_user_ns);
        Ok(Some(info))
    }

    /// The user-namespace gates of creating `cfg` in sandbox `sb` (whose
    /// creation-time config is `sandbox_cfg`): a sandbox recorded with a
    /// pod user namespace must still be proven to run in exactly it, and
    /// `procMount: Unmasked` needs a proven, valid one.
    async fn check_container_user_namespace(
        &self,
        cfg: &ContainerConfig,
        sb: &PodSandbox,
        sandbox_cfg: &SandboxConfig,
    ) -> Result<()> {
        let claimed = sandbox_cfg.user_namespace.as_ref();
        if claimed.is_none() && !cfg.security.unmasked_proc_mount {
            return Ok(());
        }
        let proven = match claimed {
            Some(_) => Box::pin(self.sandbox_user_namespace(sb)).await?,
            None => None,
        };
        if claimed.is_some() && proven.as_ref() != claimed {
            return Err(kerr(
                ErrorKind::Config,
                format!(
                    "container {:?}: sandbox {} records a pod user namespace that the runtime / handler does not prove (RuntimeHandlerFeatures.user_namespaces, PodSandboxStatus userns_options)",
                    cfg.name, sb.id
                ),
            ));
        }
        if cfg.security.unmasked_proc_mount
            && !proven.as_ref().is_some_and(UserNamespaceMapping::is_valid)
        {
            return Err(kerr(
                ErrorKind::Config,
                format!(
                    "container {:?}: procMount: Unmasked requires a pod user namespace (hostUsers: false) with a valid UID/GID mapping on a handler supporting user namespaces, and its sandbox has none",
                    cfg.name
                ),
            ));
        }
        Ok(())
    }

    async fn create_container_impl(&self, cfg: &ContainerConfig) -> Result<()> {
        let Some(sb) = self.ready_sandbox(&cfg.pod_uid).await? else {
            return Err(kerr(
                ErrorKind::NotFound,
                format!("no ready sandbox for pod {}", cfg.pod_uid),
            ));
        };
        let sandbox_cfg = self.sandbox_config_of(&sb);
        crate::windows::validate_container_for_endpoint(
            self.client.endpoint().is_windows_pipe(),
            cfg,
            sandbox_cfg.host_network,
            sandbox_cfg.windows.as_ref().is_some_and(|w| w.host_process),
            self.cfg.allow_windows_host_process,
        )?;
        Box::pin(self.check_container_user_namespace(cfg, &sb, &sandbox_cfg)).await?;
        let namespaces =
            Box::pin(self.verified_namespace_options(&sb, cfg.pod_namespaces, &sandbox_cfg))
                .await?;
        // containerd derives the container's cgroup from the sandbox
        // config's parent: it must match the one the sandbox ran with.
        Box::pin(self.resolve_cgroup_parent()).await?;
        let attempt = sb.metadata.as_ref().map_or(0, |m| m.attempt);
        let sandbox_config = self.sandbox_config(&sandbox_cfg, attempt)?;
        let image_id = Box::pin(self.ensure_image(cfg, &sandbox_config)).await?;
        // Leftovers of an earlier failed attempt with the same id.
        self.unstage_tracked(&cfg.pod_uid, &cfg.id)?;
        // Only consulted for a mount that must be staged.
        let visibility = if cfg.mounts.iter().any(|m| self.needs_staging(m)) {
            Box::pin(self.staging_visibility()).await
        } else {
            StagingVisibility::Unproven("no staged mount was expected".to_owned())
        };
        let created = async {
            let user_namespaced =
                sandbox_cfg.user_namespace.is_some() || sandbox_cfg.user_namespace_required;
            let (mounts, pins) = self.handed_mounts(cfg, &visibility, user_namespaced)?;
            let req = self.container_request(cfg, &sb, &image_id, mounts, namespaces)?;
            let cri = Box::pin(self.client.create_container(req)).await?;
            Ok::<_, rk_kubelet::Error>((cri, pins))
        };
        match Box::pin(created).await {
            Ok((cri, pins)) => {
                let entry = (cfg.id.clone(), (cri, cfg.pod_uid.clone()));
                lock(&self.ids).insert(entry.0, entry.1);
                lock(&self.pins).insert(cfg.id.clone(), pins);
                Ok(())
            }
            Err(e) => {
                let _kept = self.unstage_tracked(&cfg.pod_uid, &cfg.id).is_err();
                Err(e)
            }
        }
    }

    /// Re-proves every handed-over mount of `id` right before the runtime
    /// binds it (`StartContainer`) — a directly handed propagating
    /// `hostPath` also in the runtime's own view
    /// ([`Self::verify_direct_host_path`]). A refused container remains
    /// Created until the worker checkpoints nonexecution and removes it.
    /// Without a record (kubelet restart between create and start) a
    /// container with mounts is refused: it must be recreated.
    async fn start_container_impl(&self, id: &str) -> Result<()> {
        let cri = self.require_cri_id(id).await?;
        let pinned = lock(&self.pins).get(id).cloned();
        match pinned {
            Some(pins) => {
                let direct = |root: &PathBuf| root.as_os_str().is_empty();
                let mut failed = pins
                    .iter()
                    .find_map(|(m, root)| reverify_handed_mount(m, root).err());
                // A directly handed propagating `hostPath` is bound by its
                // path: the runtime's own view (asked afresh: it may have
                // restarted) must still resolve it to the pinned inode.
                if failed.is_none() && pins.iter().any(|(_, root)| direct(root)) {
                    let visibility = Box::pin(self.staging_visibility()).await;
                    failed = pins
                        .iter()
                        .filter(|(_, root)| direct(root))
                        .find_map(|(m, _)| self.verify_direct_host_path(m, &visibility).err());
                }
                if let Some(e) = failed {
                    // Preserve the runtime evidence and all pins. Even a
                    // repeated call must re-prove them. remove_container_impl
                    // owns removal and staged mount cleanup.
                    return Err(e);
                }
            }
            None => {
                let st = self.client.container_status(&cri).await?;
                if !st.mounts.is_empty() {
                    return Err(kerr(
                        ErrorKind::Volume,
                        format!(
                            "container {id}: the pinned volume identity of its mounts was lost (kubelet restart before start); it must be recreated"
                        ),
                    ));
                }
            }
        }
        self.client.start_container(&cri).await?;
        // Bound now: the staged mounts stay until the container is removed.
        lock(&self.pins).remove(id);
        Ok(())
    }

    async fn stop_container_impl(&self, id: &str, grace: Duration) -> Result<()> {
        let Some(cri) = self.cri_id(id).await? else {
            return Ok(());
        };
        ok_if_gone(self.client.stop_container(&cri, grace).await)
    }

    /// Removes container `id` and detaches its staged mounts. A detach
    /// that failed before is retried even once the container itself is
    /// gone (its pod UID stays recorded until the detach succeeds).
    async fn remove_container_impl(&self, id: &str) -> Result<()> {
        if let Some(cri) = self.cri_id(id).await? {
            ok_if_gone(self.client.remove_container(&cri).await)?;
        }
        let pod = lock(&self.ids).remove(id).map(|(_, uid)| uid);
        lock(&self.pins).remove(id);
        let pod = pod.or_else(|| lock(&self.unstage_pending).get(id).cloned());
        match pod {
            Some(uid) => self.unstage_tracked(&uid, id),
            None => Ok(()),
        }
    }

    async fn list_containers_impl(&self, pod_uid: Option<&str>) -> Result<Vec<ContainerInfo>> {
        let listed = self.owned_containers(pod_uid).await?;
        let mut out = Vec::with_capacity(listed.len());
        for c in &listed {
            let st = match self.client.container_status(&c.id).await {
                Ok(st) => st,
                // Removed between the listing and the status call.
                Err(e) if e.is_not_found() => continue,
                Err(e) => return Err(e.into()),
            };
            if let Some(info) = container_info(c, &st) {
                out.push(info);
            }
        }
        let fresh: Vec<(String, (String, String))> = listed
            .iter()
            .filter_map(|c| {
                let k = c.labels.get(LABEL_CONTAINER_ID)?;
                let uid = c.labels.get(LABEL_POD_UID)?;
                Some((k.clone(), (c.id.clone(), uid.clone())))
            })
            .collect();
        lock(&self.ids).extend(fresh);
        Ok(out)
    }

    async fn exec_sync_impl(
        &self,
        id: &str,
        cmd: &[String],
        timeout: Duration,
    ) -> Result<ExecResult> {
        let cri = self.require_cri_id(id).await?;
        match self.client.exec_sync(&cri, cmd, timeout).await {
            Ok(r) => Ok(ExecResult {
                exit_code: r.exit_code,
                output: exec_output(&r.stdout, &r.stderr),
                timed_out: false,
            }),
            Err(e) if e.code() == tonic::Code::DeadlineExceeded => Ok(ExecResult {
                exit_code: -1,
                output: Vec::new(),
                timed_out: true,
            }),
            Err(e) => Err(e.into()),
        }
    }

    async fn sandbox_ips_impl(&self, pod_uid: &str) -> Result<Option<Vec<String>>> {
        let Some(sb) = self.ready_sandbox(pod_uid).await? else {
            return Err(kerr(
                ErrorKind::NotFound,
                format!("no ready sandbox for pod {pod_uid}"),
            ));
        };
        let st = self.client.pod_sandbox_status(&sb.id).await?;
        let net = st.status.and_then(|s| s.network).unwrap_or_default();
        let ips = core::iter::once(net.ip)
            .chain(net.additional_ips.into_iter().map(|p| p.ip))
            .filter(|ip| !ip.is_empty())
            .collect();
        Ok(Some(ips))
    }

    /// `RuntimeService.Status` reports `RuntimeReady: true`.
    async fn runtime_ready_impl(&self) -> bool {
        self.client
            .status(false)
            .await
            .ok()
            .and_then(|r| r.status)
            .is_some_and(|s| {
                s.conditions
                    .iter()
                    .any(|c| c.r#type == "RuntimeReady" && c.status)
            })
    }
}

impl PodRuntime for CriPodRuntime {
    /// F-286: the CRI runtime receives every profile
    /// (`LinuxContainerSecurityContext.apparmor`) and enforces it.
    fn supports_apparmor_profile(&self, profile: &AppArmorProfile) -> bool {
        !self.client.endpoint().is_windows_pipe()
            || matches!(
                profile,
                AppArmorProfile::Unset | AppArmorProfile::Unconfined
            )
    }

    fn supports_seccomp_profile(&self, profile: &rk_kubelet::runtime::SeccompProfile) -> bool {
        !self.client.endpoint().is_windows_pipe()
            || matches!(profile, rk_kubelet::runtime::SeccompProfile::Unconfined)
    }

    fn supports_resource_update(&self) -> bool {
        !self.client.endpoint().is_windows_pipe()
    }

    fn update_container_resources(
        &self,
        id: &str,
        limits: &ResourceLimits,
    ) -> impl core::future::Future<Output = Result<()>> + Send {
        let id = id.to_owned();
        let linux = linux_resources(limits);
        let is_win = self.client.endpoint().is_windows_pipe();
        Box::pin(async move {
            if is_win {
                return Err(kerr(
                    ErrorKind::Unsupported,
                    "in-place container resource resize is not supported on Windows CRI endpoints",
                ));
            }
            let cri_id = self
                .cri_id(&id)
                .await?
                .ok_or_else(|| kerr(ErrorKind::NotFound, format!("container {id} not found")))?;
            self.client
                .update_container_resources(&cri_id, linux)
                .await
                .map_err(|e| {
                    kerr(
                        ErrorKind::Runtime,
                        format!("update_container_resources: {e}"),
                    )
                })
        })
    }

    fn supports_pid_target(&self) -> bool {
        !self.client.endpoint().is_windows_pipe()
    }

    async fn device_mappings_support(&self) -> Option<bool> {
        Some(!self.client.endpoint().is_windows_pipe())
    }

    async fn supplemental_groups_policy_support(&self) -> Option<bool> {
        self.client
            .status(false)
            .await
            .ok()
            .and_then(|r| r.features)
            .map(|f| f.supplemental_groups_policy)
    }

    fn create_sandbox(
        &self,
        cfg: &SandboxConfig,
    ) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.create_sandbox_impl(cfg))
    }

    fn check_sandbox(&self, cfg: &SandboxConfig) -> Result<()> {
        crate::windows::validate_sandbox_for_endpoint(
            self.client.endpoint().is_windows_pipe(),
            cfg,
            self.cfg.allow_windows_host_process,
        )?;
        self.check_handler(&cfg.runtime_handler)?;
        if let Some(m) = &cfg.user_namespace {
            if !m.is_valid() {
                return Err(kerr(
                    ErrorKind::Config,
                    format!(
                        "pod {}: invalid user-namespace mapping (empty, overflowing or mapping host root)",
                        cfg.pod_uid
                    ),
                ));
            }
        }
        Ok(())
    }

    fn stop_sandbox(
        &self,
        pod_uid: &str,
        grace: Duration,
    ) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.stop_sandbox_impl(pod_uid, grace))
    }

    fn remove_sandbox(
        &self,
        pod_uid: &str,
    ) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.remove_sandbox_impl(pod_uid))
    }

    fn unstage_all_staging_mounts(&self) -> impl core::future::Future<Output = Result<()>> + Send {
        let staging_root = self.cfg.staging_root.clone();
        let owner_key = self.owner_key.clone();
        Box::pin(async move {
            let res = tokio::task::spawn_blocking(move || {
                Self::unstage_all_owned(&staging_root, &owner_key)
            })
            .await
            .map_err(|e| kerr(ErrorKind::Volume, format!("cri unstage all: {e}")))?;
            if res.is_ok() {
                lock(&self.unstage_pending).clear();
            }
            res
        })
    }

    fn list_sandboxes(
        &self,
    ) -> impl core::future::Future<Output = Result<Vec<SandboxInfo>>> + Send {
        Box::pin(self.list_sandboxes_impl())
    }

    /// This backend's own sandbox of `pod_uid` (handler provenance checked).
    fn pod_sandbox(
        &self,
        pod_uid: &str,
        _runtime_handler: &str,
    ) -> impl core::future::Future<Output = Result<Option<SandboxInfo>>> + Send {
        Box::pin(self.pod_sandbox_impl(pod_uid))
    }

    /// Both handlers are ones this backend serves.
    fn runtime_handler_matches(&self, recorded: &str, requested: &str) -> bool {
        recorded == requested || (self.serves(recorded) && self.serves(requested))
    }

    fn supports_runtime_handler(&self, runtime_handler: &str) -> bool {
        self.serves(runtime_handler)
    }

    /// `RuntimeService.Status` reports `RuntimeReady: true` (listing
    /// sandboxes alone does not prove the runtime can run pods).
    fn runtime_ready(&self) -> impl core::future::Future<Output = bool> + Send {
        Box::pin(self.runtime_ready_impl())
    }

    fn create_container(
        &self,
        cfg: &ContainerConfig,
    ) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.create_container_impl(cfg))
    }

    fn start_container(&self, id: &str) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.start_container_impl(id))
    }

    fn stop_container(
        &self,
        id: &str,
        grace: Duration,
    ) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.stop_container_impl(id, grace))
    }

    fn remove_container(&self, id: &str) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.remove_container_impl(id))
    }

    fn list_containers(
        &self,
        pod_uid: Option<&str>,
    ) -> impl core::future::Future<Output = Result<Vec<ContainerInfo>>> + Send {
        Box::pin(self.list_containers_impl(pod_uid))
    }

    fn exec_sync(
        &self,
        id: &str,
        cmd: &[String],
        timeout: Duration,
    ) -> impl core::future::Future<Output = Result<ExecResult>> + Send {
        Box::pin(self.exec_sync_impl(id, cmd, timeout))
    }

    fn sandbox_ips(
        &self,
        pod_uid: &str,
    ) -> impl core::future::Future<Output = Result<Option<Vec<String>>>> + Send {
        Box::pin(self.sandbox_ips_impl(pod_uid))
    }

    /// No CRI event stream: the kubelet relies on its periodic resync.
    fn take_events(&self) -> Option<mpsc::Receiver<RuntimeEvent>> {
        None
    }
}

/// Connects one [`CriPodRuntime`] per `cri:` handler entry
/// ([`HandlerSpec::parse`]) and registers them on a [`RuntimeRouter`] over
/// `default` (which also serves every `default_aliases` handler). Any other
/// handler fails closed. Must run inside a Tokio runtime.
///
/// # Errors
/// [`ErrorKind::Config`] for an invalid entry or a socket failing
/// verification, [`ErrorKind::Invalid`] for a duplicate handler.
pub fn cri_router<D: PodRuntime>(
    default: Arc<D>,
    default_aliases: &[&str],
    entries: &[&str],
    cfg: &CriRuntimeConfig,
) -> Result<RuntimeRouter<D, CriPodRuntime>> {
    let mut router = RuntimeRouter::new(default);
    for alias in default_aliases {
        router = router.with_default_handler(alias)?;
    }
    for entry in entries {
        let spec = HandlerSpec::parse(entry).map_err(|e| kerr(ErrorKind::Config, e.to_string()))?;
        let rt = CriPodRuntime::connect_named(spec.handler.clone(), spec.endpoint, cfg.clone())
            .map_err(|e| kerr(ErrorKind::Config, e.to_string()))?;
        router = router.with_handler(&spec.handler, Arc::new(rt))?;
    }
    Ok(router)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Astra R4 P1-1: the modes a Pod's container is verified against are
    /// exactly the ones its sandbox was requested with, for every
    /// combination of `hostNetwork` / `hostPID` / `hostIPC` /
    /// `shareProcessNamespace`.
    #[test]
    fn requested_namespace_options_match_the_sandbox_request() {
        for bits in 0u8..16 {
            let m = PodNamespaceModes {
                host_network: bits & 1 != 0,
                host_pid: bits & 2 != 0,
                host_ipc: bits & 4 != 0,
                share_pid: bits & 8 != 0,
            };
            let sb = pod_namespace_options(&SandboxConfig {
                host_network: m.host_network,
                host_pid: m.host_pid,
                host_ipc: m.host_ipc,
                share_pid: m.share_pid,
                ..SandboxConfig::default()
            });
            assert_eq!(
                requested_namespace_options(m),
                (sb.network, sb.pid, sb.ipc),
                "{m:?}"
            );
        }
    }

    #[test]
    fn capability_bits_map_to_names() {
        assert_eq!(capability_names(0), Vec::<String>::new());
        assert_eq!(
            capability_names(1 | (1 << 21)),
            ["CAP_CHOWN", "CAP_SYS_ADMIN"]
        );
        assert_eq!(capability_names(1 << 40), ["CAP_CHECKPOINT_RESTORE"]);
        assert!(capability_names(1 << 63).is_empty(), "unknown bits dropped");
    }

    #[test]
    fn resources_and_namespaces() {
        let r = linux_resources(&ResourceLimits {
            memory_max: 64 << 20,
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            pids_max: 128,
            ..ResourceLimits::default()
        });
        assert_eq!(r.memory_limit_in_bytes, 64 << 20);
        assert_eq!((r.cpu_quota, r.cpu_period), (50_000, 100_000));
        assert_eq!(r.unified.get("pids.max").map(String::as_str), Some("128"));
        let unlimited = linux_resources(&ResourceLimits::default());
        assert_eq!((unlimited.cpu_quota, unlimited.cpu_period), (0, 0));
        assert!(unlimited.unified.is_empty());

        let host = namespace_options(true, true);
        assert_eq!(host.network, NamespaceMode::Node as i32);
        assert_eq!(host.pid, NamespaceMode::Pod as i32);
        let pod = namespace_options(false, false);
        assert_eq!(pod.network, NamespaceMode::Pod as i32);
        assert_eq!(pod.pid, NamespaceMode::Container as i32);

        // `hostPID` / `hostIPC` map to `NODE`; unset they keep the defaults.
        let node = pod_namespace_options(&SandboxConfig {
            host_pid: true,
            host_ipc: true,
            ..SandboxConfig::default()
        });
        assert_eq!(node.pid, NamespaceMode::Node as i32);
        assert_eq!(node.ipc, NamespaceMode::Node as i32);
        assert_eq!(node.network, NamespaceMode::Pod as i32);
        let plain = pod_namespace_options(&SandboxConfig::default());
        assert_eq!(plain.pid, NamespaceMode::Container as i32);
        assert_eq!(plain.ipc, NamespaceMode::Pod as i32);
    }

    /// Astra R2 P1-2: status namespace options map to observed modes;
    /// absent options and `TARGET` / unknown values stay unknown.
    #[test]
    fn reported_namespace_modes_preserve_unknown() {
        use crate::proto::{LinuxPodSandboxStatus, Namespace};
        let status = |o: Option<NamespaceOption>| PodSandboxStatus {
            linux: Some(LinuxPodSandboxStatus {
                namespaces: Some(Namespace { options: o }),
            }),
            ..PodSandboxStatus::default()
        };
        let opts = |network: NamespaceMode, pid: i32, ipc: i32| NamespaceOption {
            network: network as i32,
            pid,
            ipc,
            ..NamespaceOption::default()
        };
        let (t, f) = (Some(true), Some(false));
        let m = reported_namespace_modes(&status(Some(opts(
            NamespaceMode::Node,
            NamespaceMode::Node as i32,
            NamespaceMode::Node as i32,
        ))));
        assert_eq!(
            (m.host_pid, m.host_ipc, m.share_pid, m.host_network),
            (t, t, f, t)
        );
        let m = reported_namespace_modes(&status(Some(opts(
            NamespaceMode::Pod,
            NamespaceMode::Pod as i32,
            NamespaceMode::Pod as i32,
        ))));
        assert_eq!(
            (m.host_pid, m.host_ipc, m.share_pid, m.host_network),
            (f, f, t, f)
        );
        let m = reported_namespace_modes(&status(Some(opts(
            NamespaceMode::Pod,
            NamespaceMode::Container as i32,
            NamespaceMode::Pod as i32,
        ))));
        assert_eq!(
            (m.host_pid, m.host_ipc, m.share_pid, m.host_network),
            (f, f, f, f)
        );
        // TARGET PID / CONTAINER IPC / out-of-range values: unknown.
        let m = reported_namespace_modes(&status(Some(opts(
            NamespaceMode::Container,
            NamespaceMode::Target as i32,
            99,
        ))));
        assert_eq!(m, ReportedNamespaceModes::default());
        assert_eq!(
            reported_namespace_modes(&status(None)),
            ReportedNamespaceModes::default()
        );
        assert_eq!(
            reported_namespace_modes(&PodSandboxStatus::default()),
            ReportedNamespaceModes::default()
        );
    }

    #[test]
    fn proc_mount_default_masks_and_unmasked_clears() {
        let ns = namespace_options(false, false);
        let sc = security_context(&SecurityConfig::default(), ns.clone());
        assert!(
            sc.masked_paths.starts_with(
                &DEFAULT_MASKED_PATHS
                    .iter()
                    .map(|p| (*p).to_owned())
                    .collect::<Vec<_>>()
            )
        );
        for p in [
            "/proc/kcore",
            "/proc/keys",
            "/sys/firmware",
            "/proc/interrupts",
        ] {
            assert!(sc.masked_paths.iter().any(|m| m == p), "{p} masked");
        }
        assert_eq!(sc.readonly_paths, DEFAULT_READONLY_PATHS);
        assert!(sc.readonly_paths.iter().any(|r| r == "/proc/sys"));
        let unmasked = security_context(
            &SecurityConfig {
                unmasked_proc_mount: true,
                ..SecurityConfig::default()
            },
            ns.clone(),
        );
        assert!(unmasked.masked_paths.is_empty() && unmasked.readonly_paths.is_empty());
        // F-286: the resolved AppArmor profile reaches the CRI field 16
        // (unset = absent, the runtime's default, as upstream).
        assert_eq!(unmasked.apparmor, None);
        assert_eq!(unmasked.apparmor_profile, "");
        for (p, deprecated) in [
            (AppArmorProfile::Unconfined, "unconfined"),
            (AppArmorProfile::RuntimeDefault, "runtime/default"),
            (
                AppArmorProfile::Localhost("deny-write".into()),
                "localhost/deny-write",
            ),
        ] {
            let sc = security_context(
                &SecurityConfig {
                    apparmor_profile: p,
                    ..SecurityConfig::default()
                },
                ns.clone(),
            );
            assert_eq!(sc.apparmor_profile, deprecated);
        }
        for (p, want) in [
            (AppArmorProfile::Unconfined, (ProfileType::Unconfined, "")),
            (
                AppArmorProfile::RuntimeDefault,
                (ProfileType::RuntimeDefault, ""),
            ),
            (
                AppArmorProfile::Localhost("deny-write".into()),
                (ProfileType::Localhost, "deny-write"),
            ),
        ] {
            let sc = security_context(
                &SecurityConfig {
                    apparmor_profile: p,
                    ..SecurityConfig::default()
                },
                ns.clone(),
            );
            let got = sc.apparmor.unwrap();
            assert_eq!(
                (got.profile_type, got.localhost_ref.as_str()),
                (want.0 as i32, want.1)
            );
        }
        assert_eq!(parse_cpu_list("0-2,5,x,7-6\n"), [0, 1, 2, 5]);
        assert!(parse_cpu_list("").is_empty());
    }

    #[test]
    fn unknown_container_state_is_never_a_success() {
        let c = Container {
            id: "c1".to_owned(),
            labels: BTreeMap::from([
                (LABEL_CONTAINER_ID.to_owned(), "k1-0".to_owned()),
                (LABEL_POD_UID.to_owned(), "u".to_owned()),
            ]),
            ..Container::default()
        };
        let st = ContainerStatus {
            state: ContainerState::ContainerUnknown as i32,
            exit_code: 0,
            ..ContainerStatus::default()
        };
        let info = container_info(&c, &st).expect("ours");
        assert_eq!(info.state, ContainerRunState::Unknown);
        assert!(info.exit.is_none());
        assert!(!info.succeeded() && !info.is_running() && info.may_be_running());
        let exited = ContainerStatus {
            state: ContainerState::ContainerExited as i32,
            ..st
        };
        assert!(container_info(&c, &exited).expect("ours").succeeded());
    }

    #[test]
    fn image_identity_is_digest_pinned() {
        let img = Image {
            id: "sha256:cfg".to_owned(),
            repo_digests: vec!["docker.io/library/busybox@sha256:aaa".to_owned()],
            ..Image::default()
        };
        assert!(image_matches(&img, "docker.io/library/busybox@sha256:aaa"));
        assert!(image_matches(&img, "busybox@sha256:aaa"), "digest identity");
        assert!(!image_matches(&img, "docker.io/library/busybox@sha256:bbb"));
        assert!(image_matches(&img, "sha256:cfg"));
        assert!(!image_matches(&img, "sha256:other"));
        assert!(image_matches(&img, ""));
    }

    #[test]
    fn user_namespace_round_trips_and_reaches_namespace_options() {
        let m = UserNamespaceMapping {
            uids: vec![IdMapping {
                host_id: 65_536,
                container_id: 0,
                length: 65_536,
            }],
            gids: vec![IdMapping {
                host_id: 131_072,
                container_id: 0,
                length: 65_536,
            }],
        };
        let enc = encode_user_namespace(&m);
        assert_eq!(enc, "uids=0:65536:65536;gids=0:131072:65536");
        assert_eq!(decode_user_namespace(&enc), Some(m.clone()));
        for bad in [
            "",
            "uids=0:1:1",
            "uids=x:1:1;gids=0:1:1",
            "gids=0:1:1;uids=0:1:1",
        ] {
            assert_eq!(decode_user_namespace(bad), None, "{bad:?}");
        }
        let cfg = SandboxConfig {
            user_namespace: Some(m),
            ..SandboxConfig::default()
        };
        let ns = pod_namespace_options(&cfg).userns_options.expect("userns");
        assert_eq!(ns.mode, NamespaceMode::Pod as i32);
        assert_eq!(
            (
                ns.uids.first().map(|u| u.host_id),
                ns.gids.first().map(|g| g.host_id)
            ),
            (Some(65_536), Some(131_072))
        );
        assert!(
            pod_namespace_options(&SandboxConfig::default())
                .userns_options
                .is_none()
        );
    }

    /// `hostPort` forwards map 1:1 onto CRI `PortMapping`s and survive the
    /// sandbox annotation round trip exactly; anything malformed decodes to
    /// nothing (never a widened or guessed forward).
    #[test]
    fn port_mappings_map_to_cri_and_round_trip() {
        let ms = vec![
            HostPortMapping {
                host_port: 54323,
                container_port: 8080,
                protocol: PortProtocol::Tcp,
                host_ip: "127.0.0.1".to_owned(),
            },
            HostPortMapping {
                host_port: 54323,
                container_port: 8080,
                protocol: PortProtocol::Udp,
                host_ip: "fd00::4".to_owned(),
            },
            HostPortMapping {
                host_port: 9000,
                container_port: 9001,
                protocol: PortProtocol::Sctp,
                host_ip: String::new(),
            },
        ];
        let enc = encode_port_mappings(&ms);
        assert_eq!(
            enc,
            "tcp/54323/8080/127.0.0.1,udp/54323/8080/fd00::4,sctp/9000/9001/"
        );
        assert_eq!(decode_port_mappings(&enc), Some(ms.clone()));
        assert_eq!(decode_port_mappings(""), Some(Vec::new()));
        for bad in [
            "tcp/0/80/",
            "tcp/80/0/",
            "TCP/80/80/",
            "tcp/80/80/not-an-ip",
            "tcp/70000/80/",
            "tcp/80/80",
            "tcp/80/80/,",
        ] {
            assert_eq!(decode_port_mappings(bad), None, "{bad:?}");
        }
        let cri = cri_port_mapping(&ms[1]);
        assert_eq!(
            (
                cri.protocol,
                cri.host_port,
                cri.container_port,
                cri.host_ip.as_str()
            ),
            (Protocol::Udp as i32, 54323, 8080, "fd00::4")
        );
    }

    #[test]
    fn exec_output_is_bounded_per_stream() {
        let big = vec![b'o'; EXEC_OUTPUT_LIMIT + 5];
        let out = exec_output(&big, b"err");
        assert_eq!(out.len(), EXEC_OUTPUT_LIMIT + 3);
        assert!(out.ends_with(b"err"));
    }

    /// CRI v1 wire format (upstream `api.proto`): `RuntimeConfigRequest {}`,
    /// `RuntimeConfigResponse { LinuxRuntimeConfiguration linux = 1; }`,
    /// `LinuxRuntimeConfiguration { CgroupDriver cgroup_driver = 1; }`,
    /// `enum CgroupDriver { SYSTEMD = 0; CGROUPFS = 1; }`.
    #[test]
    fn runtime_config_wire_format_round_trips() {
        use crate::proto::{LinuxRuntimeConfiguration, RuntimeConfigRequest};
        use prost::Message;

        assert_eq!(CgroupDriver::Systemd as i32, 0);
        assert_eq!(CgroupDriver::Cgroupfs as i32, 1);
        assert!(RuntimeConfigRequest {}.encode_to_vec().is_empty());

        let resp = |d: Option<i32>| RuntimeConfigResponse {
            linux: d.map(|cgroup_driver| LinuxRuntimeConfiguration { cgroup_driver }),
        };
        let cases: [(Option<i32>, &[u8]); 3] = [
            // Field 1 (LEN) holding field 1 (VARINT) = 1.
            (
                Some(CgroupDriver::Cgroupfs as i32),
                &[0x0a, 0x02, 0x08, 0x01],
            ),
            // SYSTEMD is the proto3 default: an empty but present `linux`.
            (Some(CgroupDriver::Systemd as i32), &[0x0a, 0x00]),
            // No `linux` section at all.
            (None, &[]),
        ];
        for (driver, wire) in cases {
            let msg = resp(driver);
            assert_eq!(msg.encode_to_vec(), wire, "{driver:?}");
            assert_eq!(
                RuntimeConfigResponse::decode(wire).expect("decode"),
                msg,
                "{driver:?}"
            );
        }
        // Unknown fields (a newer runtime) are skipped.
        let newer = [0x0a, 0x04, 0x08, 0x01, 0x10, 0x05, 0x12, 0x00];
        assert_eq!(
            RuntimeConfigResponse::decode(newer.as_slice()).expect("decode newer"),
            resp(Some(CgroupDriver::Cgroupfs as i32))
        );
    }

    #[test]
    fn cgroup_parent_follows_the_runtime_cgroup_driver() {
        use crate::proto::LinuxRuntimeConfiguration;

        let resp = |d: Option<i32>| RuntimeConfigResponse {
            linux: d.map(|cgroup_driver| LinuxRuntimeConfiguration { cgroup_driver }),
        };
        assert_eq!(
            cgroup_parent_for_runtime_config(resp(Some(0))),
            Ok("kubepods.slice")
        );
        assert_eq!(cgroup_parent_for_runtime_config(resp(Some(1))), Ok(""));
        assert_eq!(cgroup_parent_for_runtime_config(resp(None)), Ok(""));
        assert_eq!(cgroup_parent_for_runtime_config(resp(Some(9))), Err(9));
        // containerd `getCgroupsPath`: a parent whose base ends in `.slice`
        // becomes `<base>:cri-containerd:<id>` (runc's systemd form).
        assert!(
            std::path::Path::new(SYSTEMD_DEFAULT_CGROUP_PARENT)
                .file_name()
                .and_then(|b| b.to_str())
                .is_some_and(|b| b.ends_with(".slice") && !b.contains('/'))
        );
    }
}
