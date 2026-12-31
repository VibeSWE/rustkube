//! Canonical etcd v3 `rpctypes` gRPC status errors and [`StoreError`] mapping.
//!
//! Upstream `go.etcd.io/etcd/api/v3/v3rpc/rpctypes` identifies errors by exact
//! status message string, so every error message here matches upstream etcd v3.

use rk_store_api::StoreError;
use tonic::{Code, Status};

/// Boxed `tonic::Status` result alias keeping future and stack frames compact.
pub type ShimResult<T> = Result<T, Box<Status>>;

/// Exact etcd `rpctypes.ErrGRPCCompacted` message.
pub const MSG_COMPACTED: &str = "etcdserver: mvcc: required revision has been compacted";
/// Exact etcd `rpctypes.ErrGRPCFutureRev` message.
pub const MSG_FUTURE_REV: &str = "etcdserver: mvcc: required revision is a future revision";
/// Exact etcd `rpctypes.ErrGRPCEmptyKey` message.
pub const MSG_EMPTY_KEY: &str = "etcdserver: key is not provided";
/// Exact etcd `rpctypes.ErrGRPCKeyNotFound` message.
pub const MSG_KEY_NOT_FOUND: &str = "etcdserver: key not found";
/// Exact etcd `rpctypes.ErrGRPCValueProvided` message.
pub const MSG_VALUE_PROVIDED: &str = "etcdserver: value is provided";
/// Exact etcd `rpctypes.ErrGRPCLeaseProvided` message.
pub const MSG_LEASE_PROVIDED: &str = "etcdserver: lease is provided";
/// Exact etcd `rpctypes.ErrGRPCDuplicateKey` message.
pub const MSG_DUPLICATE_KEY: &str = "etcdserver: duplicate key given in txn request";
/// Exact etcd `rpctypes.ErrGRPCInvalidSortOption` message.
pub const MSG_INVALID_SORT_OPTION: &str = "etcdserver: invalid sort option";
/// Exact etcd `rpctypes.ErrGRPCLeaseNotFound` message.
pub const MSG_LEASE_NOT_FOUND: &str = "etcdserver: requested lease not found";
/// Exact etcd `rpctypes.ErrGRPCLeaseExist` message.
pub const MSG_LEASE_EXIST: &str = "etcdserver: lease already exists";
/// Exact etcd `rpctypes.ErrGRPCLeaseTTLTooLarge` message.
pub const MSG_LEASE_TTL_TOO_LARGE: &str = "etcdserver: too large lease TTL";
/// Exact etcd `rpctypes.ErrGRPCDuplicateWatchID` message.
pub const MSG_DUPLICATE_WATCH_ID: &str = "etcdserver: duplicate watch id provided";
/// Exact etcd `rpctypes.ErrGRPCTooManyOps` message.
pub const MSG_TOO_MANY_OPS: &str = "etcdserver: too many operations in txn request";
/// Exact etcd `rpctypes.ErrGRPCRequestTooLarge` message.
pub const MSG_REQUEST_TOO_LARGE: &str = "etcdserver: request is too large";
/// Exact etcd `mvcc.ErrEmptyWatcherRange` cancel reason string.
pub const MSG_EMPTY_WATCHER_RANGE: &str = "mvcc: watcher range is empty";

/// Requested revision has been compacted.
pub fn compacted() -> Box<Status> {
    Box::new(Status::new(Code::OutOfRange, MSG_COMPACTED))
}

/// Requested revision is greater than the current store revision.
pub fn future_rev() -> Box<Status> {
    Box::new(Status::new(Code::OutOfRange, MSG_FUTURE_REV))
}

/// Empty key passed to a KV operation.
pub fn empty_key() -> Box<Status> {
    Box::new(Status::new(Code::InvalidArgument, MSG_EMPTY_KEY))
}

/// Key does not exist (`ignore_value` / `ignore_lease` on missing key).
pub fn key_not_found() -> Box<Status> {
    Box::new(Status::new(Code::InvalidArgument, MSG_KEY_NOT_FOUND))
}

/// Value provided alongside `ignore_value = true`.
pub fn value_provided() -> Box<Status> {
    Box::new(Status::new(Code::InvalidArgument, MSG_VALUE_PROVIDED))
}

/// Lease provided alongside `ignore_lease = true`.
pub fn lease_provided() -> Box<Status> {
    Box::new(Status::new(Code::InvalidArgument, MSG_LEASE_PROVIDED))
}

/// Duplicate key mutated within a single transaction branch.
pub fn duplicate_key() -> Box<Status> {
    Box::new(Status::new(Code::InvalidArgument, MSG_DUPLICATE_KEY))
}

/// Unsupported sort order or target.
pub fn invalid_sort_option() -> Box<Status> {
    Box::new(Status::new(Code::InvalidArgument, MSG_INVALID_SORT_OPTION))
}

/// Lease does not exist.
pub fn lease_not_found() -> Box<Status> {
    Box::new(Status::new(Code::NotFound, MSG_LEASE_NOT_FOUND))
}

/// Lease ID already exists.
pub fn lease_exist() -> Box<Status> {
    Box::new(Status::new(Code::FailedPrecondition, MSG_LEASE_EXIST))
}

/// Lease TTL exceeds `MAX_LEASE_TTL`.
pub fn lease_ttl_too_large() -> Box<Status> {
    Box::new(Status::new(Code::OutOfRange, MSG_LEASE_TTL_TOO_LARGE))
}

/// Too many operations in a transaction request (`maxTxnOps`).
pub fn too_many_ops() -> Box<Status> {
    Box::new(Status::new(Code::InvalidArgument, MSG_TOO_MANY_OPS))
}

/// Request exceeds configured `max_request_bytes`.
pub fn request_too_large() -> Box<Status> {
    Box::new(Status::new(Code::InvalidArgument, MSG_REQUEST_TOO_LARGE))
}

/// Empty or reversed watch key range (`key >= range_end`).
pub fn empty_watcher_range() -> Box<Status> {
    Box::new(Status::new(Code::InvalidArgument, MSG_EMPTY_WATCHER_RANGE))
}

/// Map a [`StoreError`] into the closest canonical etcd gRPC [`Status`].
#[allow(clippy::needless_pass_by_value)]
pub fn map_store_error(err: StoreError) -> Box<Status> {
    match err {
        StoreError::Compacted { .. } => compacted(),
        StoreError::NotFound => key_not_found(),
        StoreError::Conflict { .. } => Box::new(Status::new(
            Code::FailedPrecondition,
            "etcdserver: conflict",
        )),
        StoreError::Transient(msg) if msg.contains("future") => future_rev(),
        StoreError::Transient(msg) => Box::new(Status::new(Code::Unavailable, msg)),
        // Match rpctypes.ErrGRPCTimeout. The v3 Go client retries DeadlineExceeded
        // while its caller's context is live, even for a mutation that may already
        // have committed. Unavailable with this message preserves at-most-once RPCs.
        StoreError::UncertainWrite => {
            Box::new(Status::unavailable("etcdserver: request timed out"))
        }
        StoreError::EntityTooLarge => request_too_large(),
    }
}
