//! Opt-in CRI runtime wiring (`--features cri`, [`RuntimeMode::Cri`]): the
//! in-process kubelet runs pods on an existing CRI v1 runtime through
//! `rustkube-cri-client`'s [`CriPodRuntime`] (serving the node's default,
//! empty `RuntimeClass` handler), so every pod of the shipped server passes
//! that backend's staging gate: a volume that is not a kubelet-private path
//! is staged beneath [`RuntimeMode::Cri`]'s `staging_root` and handed to the
//! runtime only once the runtime's **own** filesystem view (its
//! `SO_PEERCRED` peer's root, resolved with `openat2(RESOLVE_IN_ROOT)`)
//! proves the pinned inode; anything else is refused before
//! `CreateContainer`.
//!
//! The runtime owns pod networking (it runs CNI itself): sandbox IPs come
//! from `PodSandboxStatus` ([`rk_kubelet::runtime::PodRuntime::sandbox_ips`])
//! and the node's `NetworkReady` from the CRI `Status` condition
//! ([`CriRuntimeNetwork`]).
//!
//! [`RuntimeMode::Cri`]: crate::config::RuntimeMode::Cri

use core::future::Future;
use std::path::Path;
use std::sync::Arc;

use rk_kubelet::KubeletConfig;
use rk_kubelet::runtime::{NetworkAttachment, PodIps, PodNetwork};
use rk_kubelet::{Error, ErrorKind, Result};
use rustkube_cri_client::{CriEndpoint, CriPodRuntime, CriRuntimeConfig, CriTimeouts};

use crate::error::{ServerError, err_kubelet};

/// `CRI` `Status` condition reporting the runtime's pod network is ready.
const NETWORK_READY: &str = "NetworkReady";

/// [`PodNetwork`] of a node whose CRI runtime owns pod networking: the
/// kubelet never attaches a sandbox itself (the runtime reports its IPs),
/// and the node is `NetworkReady` while the runtime's CRI `Status` says so.
#[derive(Debug)]
pub struct CriRuntimeNetwork {
    runtime: Arc<CriPodRuntime>,
}

impl CriRuntimeNetwork {
    /// The network owned by `runtime`.
    #[must_use]
    pub fn new(runtime: Arc<CriPodRuntime>) -> Self {
        Self { runtime }
    }
}

impl PodNetwork for CriRuntimeNetwork {
    /// Never reached: [`CriPodRuntime`] reports the sandbox IPs, and the
    /// kubelet only attaches a sandbox itself when the runtime does not.
    fn setup(&self, att: &NetworkAttachment) -> impl Future<Output = Result<PodIps>> + Send {
        core::future::ready(Err(Error::new(
            ErrorKind::Unsupported,
            format!(
                "pod {}: the CRI runtime owns pod networking; the kubelet never attaches a sandbox itself",
                att.pod_uid
            ),
        )))
    }

    /// Nothing to detach: the runtime tears its network down with the sandbox.
    fn teardown(&self, _att: &NetworkAttachment) -> impl Future<Output = Result<()>> + Send {
        core::future::ready(Ok(()))
    }

    /// The kubelet holds no attachment of its own.
    fn status(&self, _pod_uid: &str) -> impl Future<Output = Result<Option<PodIps>>> + Send {
        core::future::ready(Ok(None))
    }

    /// The runtime's CRI `Status` reports `NetworkReady: true` (fails
    /// closed on any error).
    fn ready(&self) -> impl Future<Output = bool> + Send {
        let runtime = Arc::clone(&self.runtime);
        async move {
            Box::pin(runtime.client().status(false))
                .await
                .ok()
                .and_then(|r| r.status)
                .is_some_and(|s| {
                    s.conditions
                        .iter()
                        .any(|c| c.r#type == NETWORK_READY && c.status)
                })
        }
    }
}

/// The node's default runtime for [`crate::config::RuntimeMode::Cri`]:
/// [`CriPodRuntime`] on the verified CRI socket `socket`, serving the empty
/// (default) `RuntimeClass` handler, logging under the kubelet's log root,
/// handing over kubelet-private volume paths beneath the kubelet root as is
/// and staging every other volume beneath `staging_root`. Must run inside a
/// Tokio runtime.
///
/// # Errors
/// A socket path that is not valid UTF-8 or fails endpoint verification
/// (canonical absolute path to a real Unix socket).
pub fn connect_runtime(
    socket: &Path,
    staging_root: &Path,
    kcfg: &KubeletConfig,
) -> Result<CriPodRuntime, ServerError> {
    let shown = socket.display();
    let path = socket
        .to_str()
        .ok_or_else(|| err_kubelet(format!("CRI socket {shown} is not valid UTF-8")))?;
    let endpoint = CriEndpoint::parse(&format!("cri:{path}"))
        .map_err(|e| err_kubelet(format!("CRI socket {shown}: {e}")))?;
    let cfg = CriRuntimeConfig {
        log_root: kcfg.log_root.clone(),
        cgroup_parent: String::new(),
        timeouts: CriTimeouts::default(),
        private_root: kcfg.root_dir.clone(),
        staging_root: staging_root.to_path_buf(),
        allow_windows_host_process: false,
        vm_mount_translator: None,
    };
    CriPodRuntime::connect(endpoint, cfg)
        .map(CriPodRuntime::serving_default)
        .map_err(|e| err_kubelet(format!("connect the CRI runtime at {shown}: {e}")))
}
