//! CRI v1 streaming URL resolution (`Exec`, `Attach`, `PortForward`) for
//! [`crate::NodeStreamingBackend`] when backed by [`crate::NodeRuntime::Cri`].

use rk_kubelet_streaming::{BackendError, StreamProxyKind};

use crate::{NodeRuntime, NodeStreamingBackend};
#[cfg(feature = "cri")]
use crate::runtime_error;

/// Resolves an optional loopback CRI streaming URL for `kind` (`None` for
/// `NodeRuntime::Fake` and `NodeRuntime::Rt`, which use local `ProcessIo` /
/// `NetnsDialer` paths).
pub(crate) async fn resolve_cri_stream_url(
    backend: &NodeStreamingBackend,
    kind: StreamProxyKind<'_>,
) -> Result<Option<String>, BackendError> {
    match &backend.runtime {
        NodeRuntime::Fake(_) | NodeRuntime::Rt(_) => {
            let _ = kind;
            Ok(None)
        }
        #[cfg(feature = "cri")]
        NodeRuntime::Cri(cri) => match kind {
            StreamProxyKind::Exec { target, req } => {
                let (_, c) = match backend.running(target).await {
                    Ok(found) => found,
                    Err(e) => return Err(backend.apparmor_not_running(target, e).await),
                };
                backend.apparmor_exec_gate(target, &c).await?;
                let url = cri
                    .exec_url(
                        &c.id,
                        &req.command,
                        req.tty,
                        req.stdin,
                        req.stdout,
                        req.stderr,
                    )
                    .await
                    .map_err(|e| runtime_error(&e))?;
                Ok(Some(url))
            }
            StreamProxyKind::Attach { target, req } => {
                let (_, c) = backend.running(target).await?;
                let url = cri
                    .attach_url(&c.id, req.tty, req.stdin, req.stdout, req.stderr)
                    .await
                    .map_err(|e| runtime_error(&e))?;
                Ok(Some(url))
            }
            StreamProxyKind::PortForward { pod, ports } => {
                let (uid, _, _) = backend.resolve_port_forward_sandbox(pod, None).await?;
                let url = cri
                    .port_forward_url(&uid, ports)
                    .await
                    .map_err(|e| runtime_error(&e))?;
                Ok(Some(url))
            }
        },
    }
}
