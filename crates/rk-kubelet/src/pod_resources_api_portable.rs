//! Non-Linux stub for kubelet `PodResourcesLister` UDS gRPC endpoint.

use std::sync::Arc;

use tokio::task::JoinHandle;

use crate::context::{KubeletEnv, Shared};

/// No-op on non-Linux hosts (`PodResourcesLister` UDS server is Linux-only).
pub(crate) fn spawn_node_daemons<E: KubeletEnv>(
    _sh: &Arc<Shared<E>>,
    _tasks: &mut Vec<JoinHandle<()>>,
) {
}
