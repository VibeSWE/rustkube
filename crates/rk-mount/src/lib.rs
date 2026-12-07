//! # `rk-mount` — fd-only Linux mount boundary (Track 09 §2.3, ADR-009)
//!
//! **Zero string paths under container-writable directories ever reach a
//! kernel mount or `chown` syscall.** Every operation starts from a pinned
//! directory fd and walks with kernel-enforced resolution:
//!
//! | Need | Primitive |
//! | :--- | :--- |
//! | User `subPath` | [`resolve_subpath_beneath`]: `openat2(RESOLVE_BENEATH \| RESOLVE_NO_MAGICLINKS)` — escapes fail with `EXDEV` |
//! | Kubelet-internal walks | [`resolve_internal_in_root`]: `openat2(RESOLVE_IN_ROOT \| RESOLVE_NO_MAGICLINKS)` — escapes are clamped |
//! | Bind publication | [`clone_tree`] (`open_tree(OPEN_TREE_CLONE)`) + [`DetachedTree::attach`] (`move_mount`) + per-mount flags & `rprivate`/`rslave`/`rshared` |
//! | `emptyDir{Memory}` / Secret / token backing | [`mount_tmpfs`]: `fsopen`/`fsmount` with `MOUNT_ATTR_*`, size cap and `noswap` |
//! | `fsGroup` | [`apply_fs_group`]: `fchownat(AT_SYMLINK_NOFOLLOW)` on `O_PATH \| O_NOFOLLOW` pinned inodes, `OnRootMismatch` aware |
//! | Teardown / orphan sweep | [`remove_tree_at`]: `unlinkat` + `O_NOFOLLOW` directory fds |
//!
//! Built on [`rustix`]: every module is `#![forbid(unsafe_code)]` except the
//! single audited kernel adapter `mkdir.rs`, whose one `unshare(CLONE_FS)`
//! call (a thread-private umask for exact-mode directory creation) may
//! `#[allow(unsafe_code)]` (`unsafe_code = "deny"` at package level). Every
//! failure is fail-closed: there is no fallback to string-path syscalls.

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

mod acl;
mod error;
mod fsgroup;
mod mkdir;
mod mount;
mod resolve;
mod tree;

pub use error::{Errno, Error, Result};
pub use fsgroup::{
    DEFAULT_MAX_DEPTH, FsGroupChangePolicy, FsGroupOptions, FsGroupReport, apply_fs_group,
    requires_permission_change,
};
pub use mount::{
    AttachedMount, DetachedTree, MountAttrs, NoSwap, Propagation, ST_NOSYMFOLLOW, TMPFS_MAGIC,
    TmpfsMount, TmpfsOptions, bind_subpath, clone_tree, inherited_mount_flags, is_mount_root,
    is_mount_shared, make_private_mount, mount_flags_from_statvfs, mount_has_descendants, mount_id,
    mount_id_any, mount_id_unique, mount_tmpfs,
};
pub use resolve::{
    MAX_COMPONENT_LEN, MAX_PATH_LEN, Resolved, ensure_dir_beneath, ensure_dir_beneath_strict,
    open_beneath, open_beneath_no_symlinks, open_beneath_no_xdev, open_in_root,
    resolve_internal_in_root, resolve_subpath_beneath, resolve_subpath_beneath_strict,
    validate_relative_path,
};
pub use tree::{remove_dir_contents, remove_tree_at};

/// Re-export of the `rustix` crate so callers name the exact fd/flag types
/// used in this API.
pub use rustix;
