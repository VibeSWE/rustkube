//! Compact boxed error type (`<= 24 B`) for `rustkube-server-single`; it lives
//! in `rustkube-server-base` so split-out subsystem crates share it.

pub use rustkube_server_base::error::{ErrorCode, ErrorKind, ServerError};
pub(crate) use rustkube_server_base::error::{
    err_auth, err_bootstrap, err_cancelled, err_config, err_io, err_kubelet, err_pki,
    err_scheduler, err_server, err_storage,
};
