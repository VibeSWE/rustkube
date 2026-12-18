//! Out-of-crate instantiation of `rk_controller_manager::ControllerManager` over
//! [`rustkube_server_single::NodeClient`].
//!
//! Splitting this single call out of `rustkube-server-single` keeps ~7,161
//! monomorphized controller functions (~1.94 MiB) in a separate `rustc` process
//! during release builds without changing runtime behavior (whole-program LTO
//! merges it back into the final `rustkube` executable).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

use rk_controller_manager::{ControllerManager, ControllerManagerConfig, ManagerHandle};
use rustkube_server_single::NodeClient;

/// Start `rk-controller-manager` for [`rustkube_server_single::register_controller_starter`].
///
/// # Errors
/// Returns the formatted controller-manager startup error.
pub fn start(client: NodeClient, cfg: ControllerManagerConfig) -> Result<ManagerHandle, String> {
    ControllerManager::new(client, cfg)
        .start()
        .map_err(|e| e.to_string())
}
