//! Boxed, cold-path API errors carrying the exact upstream `metav1.Status`.
//!
//! Every constructor mirrors one `k8s.io/apimachinery/pkg/api/errors`
//! helper (or a `genericregistry.Store` / handler message) so the HTTP layer
//! writes the same `status` / `code` / `reason` / `details` / `message`
//! as `kube-apiserver` v1.37.3.

use core::fmt;

use rk_api_meta::validation::ErrorList;
use rk_api_meta::{GroupResource, Status, StatusCause, StatusDetails};
use rk_store_api::StoreError;
use rk_wire::WireError;

/// Pipeline error: an 8-byte pointer to the upstream [`Status`] (plus an
/// internal, never-serialized storage-race marker).
pub struct ApiError(Box<Inner>);

struct Inner {
    status: Status,
    /// The target object's storage state changed under a pinned write
    /// (CAS revision mismatch, deleted, or created concurrently): see
    /// [`ApiError::is_storage_race`].
    race: bool,
}

const _: () = assert!(core::mem::size_of::<ApiError>() <= 24);

/// Reason text of [`ApiError::admission_changed_exact_write`].
pub const ADMISSION_CHANGED_EXACT_WRITE: &str = "mutating admission changed an internal write \
     that allows no other change; the write was abandoned";

/// etcd's `rpctypes.ErrRequestTooLarge` text: the `413` message of a write whose object is
/// over [`rk_store_api::MAX_OBJECT_BYTES`] ([`StoreError::EntityTooLarge`]).
pub const ETCD_TOO_LARGE: &str = "etcdserver: request is too large";

#[cold]
#[inline(never)]
fn boxed(status: Status) -> ApiError {
    ApiError(Box::new(Inner {
        status,
        race: false,
    }))
}

/// `schema.GroupResource` for a registered resource.
#[must_use]
pub const fn gr<'a>(group: &'a str, resource: &'a str) -> GroupResource<'a> {
    GroupResource::new(group, resource)
}

impl ApiError {
    /// Wraps an arbitrary [`Status`].
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn from_status(status: Status) -> Self {
        boxed(status)
    }

    /// The HTTP status code.
    #[must_use]
    pub fn code(&self) -> u16 {
        u16::try_from(self.0.status.code).unwrap_or(500)
    }

    /// The `metav1.StatusReason`.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.0.status.reason
    }

    /// The human-readable message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.status.message
    }

    /// Borrows the wire [`Status`].
    #[must_use]
    pub fn status(&self) -> &Status {
        &self.0.status
    }

    /// Consumes into the wire [`Status`].
    #[must_use]
    pub fn into_status(self) -> Status {
        self.0.status
    }

    /// Marks a storage race on the target object itself: a CAS write
    /// pinned to a revision that is no longer current (`409`), the object
    /// deleted since (`404`), or created since by a create-on-write
    /// (`409 AlreadyExists`). Only such errors may be retried by
    /// re-reading (server-side apply); admission / validation errors with
    /// the same codes (e.g. `NamespaceLifecycle`'s `404`) never are.
    #[must_use]
    pub(crate) fn storage_race(mut self) -> Self {
        self.0.race = true;
        self
    }

    /// `true` for an error marked by [`Self::storage_race`].
    #[must_use]
    pub fn is_storage_race(&self) -> bool {
        self.0.race
    }

    /// `errors.NewNotFound`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn not_found(qr: GroupResource<'_>, name: &str) -> Self {
        boxed(Status::not_found(qr, name))
    }

    /// `errors.NewAlreadyExists`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn already_exists(qr: GroupResource<'_>, name: &str) -> Self {
        boxed(Status::already_exists(qr, name))
    }

    /// `errors.NewConflict(qr, name, storage.ErrConflict-style message)` for a
    /// stale `metadata.resourceVersion` on PUT.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn conflict_modified(qr: GroupResource<'_>, name: &str) -> Self {
        boxed(Status::conflict(
            qr,
            name,
            "the object has been modified; please apply your changes to the latest version and try again",
        ))
    }

    /// `storeerr.InterpretDeleteError` / `InterpretUpdateError` for
    /// `storage.NewInvalidObjError(key, detail)` (`ErrCodeInvalidObj == 4`,
    /// upstream `staging/src/k8s.io/apiserver/pkg/storage/errors.go:93-99,123-126`
    /// and `staging/src/k8s.io/apiserver/pkg/storage/errors/storage.go:80-81,103-104`).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn storage_invalid_obj_conflict(
        qr: GroupResource<'_>,
        name: &str,
        key: &str,
        detail: &str,
    ) -> Self {
        boxed(Status::conflict(
            qr,
            name,
            &format!(
                "StorageError: invalid object, Code: 4, Key: {key}, ResourceVersion: 0, AdditionalErrorMsg: {detail}"
            ),
        ))
    }

    /// `errors.NewConflict(qr, name, err)` with an explicit message.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn conflict(qr: GroupResource<'_>, name: &str, err: &str) -> Self {
        boxed(Status::conflict(qr, name, err))
    }

    /// Failed DELETE `preconditions.resourceVersion` (`storage.NewInvalidObjError`
    /// surfaced by `genericregistry.Store`): the details carry the **Kind**.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn precondition_rv(group: &str, kind: &str, name: &str, want: &str, have: &str) -> Self {
        boxed(Status::conflict(
            GroupResource::new(group, kind),
            name,
            &format!(
                "the ResourceVersion in the precondition ({want}) does not match the ResourceVersion in record ({have}). The object might have been modified"
            ),
        ))
    }

    /// Storage-level failed UID precondition (`storage.Preconditions.Check`,
    /// `staging/src/k8s.io/apiserver/pkg/storage/interfaces.go:159`, used by
    /// `pods/binding` at `pkg/registry/core/pod/storage/storage.go:234`).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn precondition_uid(group: &str, kind: &str, name: &str, want: &str, have: &str) -> Self {
        boxed(Status::conflict(
            GroupResource::new(group, kind),
            name,
            &format!(
                "Precondition failed: UID in precondition: {want}, UID in object meta: {have}"
            ),
        ))
    }

    /// A PUT whose body `metadata.uid` names another object: the storage UID
    /// precondition (`rest.defaultUpdatedObjectInfo.Preconditions`,
    /// `registry/rest/update.go:201-202`) fails in `storage.Preconditions.Check`
    /// (`storage/interfaces.go:145`) with `ErrCodeInvalidObj` (`4`), which
    /// `storeerr.InterpretUpdateError` reports as `errors.NewConflict` on the
    /// resource. `key` is the object's etcd/storage key; `have` is empty when the
    /// object does not exist (create-on-update).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn update_precondition_uid(
        qr: GroupResource<'_>,
        name: &str,
        key: &str,
        want: &str,
        have: &str,
    ) -> Self {
        boxed(Status::conflict(
            qr,
            name,
            &format!(
                "StorageError: invalid object, Code: 4, Key: {key}, ResourceVersion: 0, AdditionalErrorMsg: Precondition failed: UID in precondition: {want}, UID in object meta: {have}"
            ),
        ))
    }

    /// Failed DELETE `preconditions.uid` (`rest.BeforeDelete`,
    /// `staging/src/k8s.io/apiserver/pkg/registry/rest/delete.go:86`): the
    /// details carry the **Kind**.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn delete_precondition_uid(
        group: &str,
        kind: &str,
        name: &str,
        want: &str,
        have: &str,
    ) -> Self {
        boxed(Status::conflict(
            GroupResource::new(group, kind),
            name,
            &format!(
                "the UID in the precondition ({want}) does not match the UID in record ({have}). The object might have been deleted and then recreated"
            ),
        ))
    }

    /// `errors.NewBadRequest`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn bad_request(msg: impl AsRef<str>) -> Self {
        boxed(Status::bad_request(msg.as_ref()))
    }

    /// `errors.NewInvalid(gk, name, errs)` (422).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid(group: &str, kind: &str, name: &str, errs: &ErrorList) -> Self {
        boxed(errs.to_status(GroupResource::new(group, kind), name))
    }

    /// `errors.NewResourceExpired` (410 `Expired`).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn expired(msg: impl AsRef<str>) -> Self {
        boxed(Status::expired(msg.as_ref()))
    }

    /// `errors.NewResourceExpired` (410 `Expired`) carrying a resumable
    /// inconsistent `continue` token (`rv = -1`) in `Status.metadata.continue`
    /// (`staging/src/k8s.io/apiserver/pkg/storage/etcd3/errors.go:77-89`).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn expired_with_continue(msg: impl AsRef<str>, continue_token: String) -> Self {
        let mut s = Status::expired(msg.as_ref());
        s.metadata.continue_ = continue_token;
        boxed(s)
    }

    /// `errors.NewGone` (410 `Gone`).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn gone(msg: impl AsRef<str>) -> Self {
        boxed(Status::gone(msg.as_ref()))
    }

    /// `errors.NewMethodNotSupported` (405).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn method_not_supported(qr: GroupResource<'_>, action: &str) -> Self {
        boxed(Status::method_not_allowed(qr, action))
    }

    /// Route-level `405 MethodNotAllowed` matching upstream
    /// `serviceErrorHandler` -> `errors.NewGenericServerResponse`
    /// (`staging/src/k8s.io/apiserver/pkg/server/handler.go:176-184`,
    /// `staging/src/k8s.io/apimachinery/pkg/api/errors/errors.go:473-475,511-524`):
    /// `"the server does not allow this method on the requested resource"`
    /// with `details: {}`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn method_not_allowed() -> Self {
        let mut s = Status::failure(
            405,
            "MethodNotAllowed",
            "the server does not allow this method on the requested resource",
        );
        s.details = Some(Box::new(StatusDetails::default()));
        boxed(s)
    }

    /// The generic `404 the server could not find the requested resource`.
    /// Includes an empty `details: {}` object (upstream `errors.NewGenericServerResponse` /
    /// `K2-404-details`) so clients such as `kubectl debug` never nil-deref `Status.Details`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn route_not_found() -> Self {
        let mut s = Status::failure(
            404,
            "NotFound",
            "the server could not find the requested resource",
        );
        s.details = Some(Box::new(StatusDetails::default()));
        boxed(s)
    }

    /// The end of upstream's handler delegation chain: nothing serves the
    /// path. Since v1.38 a `Status` instead of plain text
    /// (`staging/src/k8s.io/apiserver/pkg/util/notfoundhandler/not_found_handler.go:56-66`).
    /// An unknown resource of a built-in group-version never gets there:
    /// go-restful answers it with [`Self::route_not_found`].
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn page_not_found() -> Self {
        boxed(Status::failure(404, "NotFound", "404 page not found"))
    }

    /// `errors.NewForbidden`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn forbidden(qr: GroupResource<'_>, name: &str, why: &str) -> Self {
        boxed(Status::forbidden(qr, name, why))
    }

    /// `errors.NewUnauthorized`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn unauthorized(msg: &str) -> Self {
        boxed(Status::unauthorized(msg))
    }

    /// F-251: mutating admission changed an [`crate::pipeline::WriteOpts::exact`]
    /// internal write, which is abandoned uncommitted (`409`, message
    /// [`ADMISSION_CHANGED_EXACT_WRITE`]).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn admission_changed_exact_write(qr: GroupResource<'_>, name: &str) -> Self {
        boxed(Status::conflict(qr, name, ADMISSION_CHANGED_EXACT_WRITE))
    }

    /// `true` for [`Self::admission_changed_exact_write`].
    #[must_use]
    pub fn is_admission_changed_exact_write(&self) -> bool {
        self.code() == 409 && self.message().ends_with(ADMISSION_CHANGED_EXACT_WRITE)
    }

    /// `errors.NewInternalError`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn internal(msg: impl AsRef<str>) -> Self {
        boxed(Status::internal_error(msg.as_ref()))
    }

    /// `responsewriters.ErrorToAPIStatus`
    /// (`apiserver/pkg/endpoints/handlers/responsewriters/status.go:60-81` at
    /// v1.37.3): HTTP `500` with `reason: ""` (`StatusReasonUnknown`) and raw
    /// error text when an unwrapped non-`StatusError` (such as SMP / SSA
    /// version conversion or `strconv.ParseUint` from
    /// `APIObjectVersioner.ObjectResourceVersion` during `Store.Update`)
    /// escapes a REST handler.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn unknown_internal(msg: impl Into<String>) -> Self {
        boxed(Status::failure(500, "", msg))
    }

    /// Upstream `responsewriters.ErrorToAPIStatus` default branch
    /// (`staging/src/k8s.io/apiserver/pkg/endpoints/handlers/responsewriters/status.go:72-81`)
    /// for a raw Go `error` returned by REST storage (not wrapped in
    /// `errors.NewInternalError`): HTTP `500`, bare message, empty `reason`
    /// (`StatusReasonUnknown`), and no `details`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn raw_internal(msg: impl Into<String>) -> Self {
        boxed(Status::failure(500, "", msg))
    }

    /// Upstream `content.IsPathSegmentName` + `NamespaceKeyFunc` /
    /// `NoNamespaceKeyFunc` (`store.go:290-292,303-305`): rejects `"."`, `".."`,
    /// `'/'`, and `'%'` object names with `400 BadRequest: Name parameter invalid`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid_name_param(name: &str) -> Option<Self> {
        if name == "." {
            return Some(Self::bad_request(format!(
                "Name parameter invalid: {name:?}: may not be '.'"
            )));
        }
        if name == ".." {
            return Some(Self::bad_request(format!(
                "Name parameter invalid: {name:?}: may not be '..'"
            )));
        }
        let has_slash = name.contains('/');
        let has_pct = name.contains('%');
        if !has_slash && !has_pct {
            return None;
        }
        let msg = match (has_slash, has_pct) {
            (true, true) => "may not contain '/';may not contain '%'",
            (true, false) => "may not contain '/'",
            (false, true) => "may not contain '%'",
            (false, false) => return None,
        };
        Some(Self::bad_request(format!(
            "Name parameter invalid: {name:?}: {msg}"
        )))
    }

    /// Fast zero-allocation pre-check for [`Self::validate_storage_key`]: true
    /// when a single path segment (namespace or name) is `.` or `..` or
    /// contains `/` (so only malformed segments allocate the full key string).
    #[inline]
    #[must_use]
    pub fn has_dot_segment(segment: &str) -> bool {
        segment == "." || segment == ".." || segment.contains('/')
    }

    /// Upstream `storage.PrepareKey` (`pkg/storage/interfaces.go:420-432`):
    /// rejects storage keys containing `.` or `..` path segments (such as a
    /// namespace of `..`) with a raw `500` `invalid key: "<key>"` Status.
    pub fn validate_storage_key(key: &str) -> ApiResult<()> {
        if key == ".."
            || key.starts_with("../")
            || key.ends_with("/..")
            || key.contains("/../")
            || key == "."
            || key.starts_with("./")
            || key.ends_with("/.")
            || key.contains("/./")
        {
            // Upstream `storage.PrepareKey` (`staging/src/k8s.io/apiserver/pkg/storage/interfaces.go:420-432`)
            // validates the relative key *before* prepending `/registry`, so
            // the error message is `invalid key: "/configmaps/../c"` without `/registry`.
            let display = key.strip_prefix("/registry").unwrap_or(key);
            return Err(Self::raw_internal(format!("invalid key: {display:?}")));
        }
        Ok(())
    }
    /// `errors.NewServiceUnavailable`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn unavailable(msg: impl AsRef<str>) -> Self {
        boxed(Status::service_unavailable(msg.as_ref()))
    }

    /// Generic `422` (`StatusReasonInvalid`) without field causes (patch
    /// application failures).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn unprocessable(msg: impl AsRef<str>) -> Self {
        boxed(Status::failure(422, "Invalid", msg.as_ref()))
    }

    /// `415 UnsupportedMediaType`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn unsupported_patch(msg: impl AsRef<str>) -> Self {
        boxed(Status::failure(415, "UnsupportedMediaType", msg.as_ref()))
    }

    /// `406 NotAcceptable` (upstream `endpoints/handlers/response.go:418,438`).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn not_acceptable(msg: impl AsRef<str>) -> Self {
        boxed(Status::failure(406, "NotAcceptable", msg.as_ref()))
    }

    /// `errors.NewTimeoutError` (504) with an optional `ResourceVersionTooLarge` cause.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn too_large_resource_version(requested: u64, current: u64) -> Self {
        let mut s = Status::failure(
            504,
            "Timeout",
            format!("Timeout: Too large resource version: {requested}, current: {current}"),
        );
        s.details = Some(Box::new(StatusDetails {
            causes: vec![StatusCause {
                reason: "ResourceVersionTooLarge".to_owned(),
                message: "Too large resource version".to_owned(),
                ..StatusCause::default()
            }],
            retry_after_seconds: 1,
            ..StatusDetails::default()
        }));
        boxed(s)
    }

    /// `errors.NewTimeoutError("request did not complete within requested
    /// timeout - context deadline exceeded", 0)` (504, upstream
    /// `endpoints/handlers/finisher/finisher.go:146`): a create, update,
    /// patch or delete past its request deadline (or a PATCH / PUT whose
    /// re-read backstop ran out).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub(crate) fn patch_retry_timeout() -> Self {
        let mut s = Status::failure(
            504,
            "Timeout",
            "Timeout: request did not complete within requested timeout - context deadline exceeded",
        );
        // `NewTimeoutError` always sets `Details{RetryAfterSeconds: 0}` (`"details": {}`).
        s.details = Some(Box::new(StatusDetails::default()));
        boxed(s)
    }

    /// `errors.NewTimeoutError("request did not complete within the allotted
    /// timeout", 0)` (504, upstream `server/filters/timeout.go:59`): a request
    /// without a finisher (GET, LIST) past its request deadline.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub(crate) fn allotted_timeout() -> Self {
        let mut s = Status::failure(
            504,
            "Timeout",
            "Timeout: request did not complete within the allotted timeout",
        );
        s.details = Some(Box::new(StatusDetails::default()));
        boxed(s)
    }

    /// Eviction blocked by a `PodDisruptionBudget` (429 `TooManyRequests`, one
    /// `DisruptionBudget` cause).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn disruption_budget(cause: &str) -> Self {
        let mut s = Status::failure(
            429,
            "TooManyRequests",
            "Cannot evict pod as it would violate the pod's disruption budget.",
        );
        s.details = Some(Box::new(StatusDetails {
            causes: vec![StatusCause {
                reason: "DisruptionBudget".to_owned(),
                message: cause.to_owned(),
                ..StatusCause::default()
            }],
            ..StatusDetails::default()
        }));
        boxed(s)
    }

    /// Maps a [`WireError`] (400 / 406 / 413 / 415 / 422 / 500).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn wire(e: &WireError) -> Self {
        boxed(e.to_status())
    }

    /// Maps a [`StoreError`] for `(resource, name)`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn store(qr: GroupResource<'_>, name: &str, e: &StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::not_found(qr, name),
            StoreError::Conflict { .. } => Self::conflict_modified(qr, name),
            StoreError::Compacted {
                requested,
                compacted,
            } => Self::expired(format!(
                "too old resource version: {} ({})",
                requested.get(),
                compacted.get()
            )),
            StoreError::Transient(why) => {
                let mut s = Status::service_unavailable(why);
                s.details = Some(Box::new(StatusDetails {
                    retry_after_seconds: 1,
                    ..StatusDetails::default()
                }));
                boxed(s)
            }
            StoreError::UncertainWrite => boxed(Status::failure(
                504,
                "Timeout",
                "Timeout: request did not complete within the allowed duration",
            )),
            // etcd `ErrRequestTooLarge` (object over the 1.5 MiB storage limit): a
            // deterministic client error, never a retryable `503`.
            StoreError::EntityTooLarge => boxed(Status::request_entity_too_large(ETCD_TOO_LARGE)),
        }
    }
}

impl Clone for ApiError {
    fn clone(&self) -> Self {
        Self(Box::new(Inner {
            status: self.0.status.clone(),
            race: self.0.race,
        }))
    }
}

impl fmt::Debug for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiError")
            .field("code", &self.0.status.code)
            .field("reason", &self.0.status.reason)
            .field("message", &self.0.status.message)
            .finish()
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = &self.0.status;
        write!(f, "{} ({}): {}", s.code, s.reason, s.message)
    }
}

impl std::error::Error for ApiError {}

/// Pipeline result alias.
pub type ApiResult<T> = Result<T, ApiError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_entity_too_large_is_413_never_503() {
        let e = ApiError::store(gr("", "secrets"), "big", &StoreError::EntityTooLarge);
        assert_eq!(e.code(), 413);
        let s = e.status();
        assert_eq!(s.code, 413);
        assert_eq!(s.reason, "RequestEntityTooLarge");
        assert_eq!(s.status, "Failure");
        assert!(s.message.contains(ETCD_TOO_LARGE), "{}", s.message);
        // The retryable store error stays a 503.
        let t = ApiError::store(gr("", "secrets"), "big", &StoreError::Transient("x"));
        assert_eq!(t.code(), 503);
    }
}
