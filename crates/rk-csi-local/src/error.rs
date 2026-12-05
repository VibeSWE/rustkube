//! Cold, boxed error constructors.
//!
//! Every fallible driver operation returns `rk_csi_node::Status` (a single
//! boxed pointer, see the `const` size guard in `lib.rs`), so the CSI wire
//! code is decided exactly once, where the failure is understood. The
//! constructors are `#[cold] #[inline(never)]` so the formatting stays off
//! the hot success paths.

#![forbid(unsafe_code)]

use std::fmt::Display;
use std::io;

use rk_csi_node::{Code, Status};

/// `Status` with `code`.
#[cold]
#[inline(never)]
pub(crate) fn status(code: Code, msg: impl Into<String>) -> Status {
    Status::new(code, msg)
}

/// `INVALID_ARGUMENT`.
#[cold]
#[inline(never)]
pub(crate) fn invalid(msg: impl Into<String>) -> Status {
    Status::new(Code::InvalidArgument, msg)
}

/// `NOT_FOUND`.
#[cold]
#[inline(never)]
pub(crate) fn not_found(msg: impl Into<String>) -> Status {
    Status::new(Code::NotFound, msg)
}

/// `INTERNAL` with the failing operation and cause.
#[cold]
#[inline(never)]
pub(crate) fn internal(op: &str, cause: impl Display) -> Status {
    Status::new(Code::Internal, format!("{op}: {cause}"))
}

/// Maps an I/O error from `op` onto the closest CSI code.
#[cold]
#[inline(never)]
pub(crate) fn io(op: &str, e: &io::Error) -> Status {
    let code = match e.raw_os_error() {
        Some(ENOSPC | EDQUOT) => Code::ResourceExhausted,
        Some(EXDEV) => Code::PermissionDenied,
        _ => match e.kind() {
            io::ErrorKind::NotFound => Code::NotFound,
            io::ErrorKind::PermissionDenied => Code::PermissionDenied,
            io::ErrorKind::AlreadyExists => Code::AlreadyExists,
            _ => Code::Internal,
        },
    };
    Status::new(code, format!("{op}: {e}"))
}

/// `rk_mount` failure from `op` (escapes become `PERMISSION_DENIED`).
#[cold]
#[inline(never)]
pub(crate) fn mount(op: &str, e: &rk_mount::Error) -> Status {
    let code = if e.is_escape() {
        Code::PermissionDenied
    } else {
        match e.errno() {
            Some(rk_mount::Errno::NOENT) => Code::NotFound,
            Some(rk_mount::Errno::PERM | rk_mount::Errno::ACCESS) => Code::PermissionDenied,
            Some(rk_mount::Errno::NOTDIR | rk_mount::Errno::LOOP) => Code::FailedPrecondition,
            _ => Code::Internal,
        }
    };
    Status::new(code, format!("{op}: {e}"))
}

pub(crate) const ENOSPC: i32 = 28;
pub(crate) const EDQUOT: i32 = 122;
pub(crate) const EXDEV: i32 = 18;
