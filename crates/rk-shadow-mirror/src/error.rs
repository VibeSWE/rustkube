//! Compact cold-path error type for `rk-shadow-mirror`.

use core::fmt;

use rk_client_api::ClientError;

/// Coarse failure classification for [`MirrorError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum MirrorErrorKind {
    /// Invalid configuration, kubeconfig, or CLI flag.
    Config,
    /// Defense-in-depth read-only source guard rejected a non-GET operation.
    SourceReadOnlyViolation,
    /// Discovery endpoint fetch or decode failed.
    Discovery,
    /// Source cluster read (`GET` / `LIST` / `WATCH`) failed.
    SourceApi,
    /// Target cluster read or replay write failed.
    TargetApi,
    /// JSON / wire payload decoding or normalization failed.
    Codec,
    /// Mirrored CRD did not reach `Established=True` within the timeout.
    CrdNotEstablished,
    /// Source and target diverged during equality verification.
    VerifyDrift,
    /// Observability `/healthz` + `/metrics` server bind or serve error.
    StatusServer,
    /// Operation was cancelled via shutdown signal.
    Cancelled,
    /// Source and target resolve to the same cluster (identical endpoint or
    /// identical `kube-system` / `default` / `kube-public` Namespace UID).
    SameCluster,
    /// Read-only identity probes could not PROVE source and target are
    /// distinct clusters (no anchor Namespace present on both sides with
    /// non-empty, different UIDs); startup is refused fail-closed.
    ClusterIdentityUnknown,
    /// One-shot sync finished with failed discovery groups, GVRs missing on
    /// target, or CR watchers that could not be established.
    Incomplete,
    /// A target CRD incarnation must be torn down (instances drained
    /// through the engine's pinned CRD teardown) before the source CRD can
    /// be applied (R4 P1-2); [`MirrorError::replacement_target_uid`] names
    /// the exact observed target CRD `uid`.
    ReplacementRequired,
    /// A provenance-pinned target write observed a DIFFERENT target
    /// incarnation than the one its provenance check verified (another
    /// `uid`, or a `409 AlreadyExists` where none was expected) — R5 P1-1;
    /// the caller must restart its provenance validation from the top.
    TargetChanged,
    /// The single target-write gate refused a mutation of an EXCLUDED GVR
    /// (R16 P0-2): nothing was sent to the target.
    ExcludedWrite,
    /// Deleting (or terminating) an object would reach target objects of
    /// an excluded collection by cascade — a CRD or Namespace that may hold
    /// them, or an owner one of them depends on (R16 P0-2, R18 P0-4 /
    /// P0-5): the object stays and the conflict is reported pending until
    /// the operator resolves it.
    ExclusionConflict,
    /// One object cannot be (fully) mirrored until the operator or the
    /// target provides a prerequisite — a missing Namespace whose GVR is
    /// excluded, a target that does not serve `pods/ephemeralcontainers`
    /// (R16 P0-2 / P1-6), a Service address outside the target's range, or
    /// an admission plugin waiting for an object that is mirrored later
    /// (R18 P1-9 / P1-13). The object is recorded pending (`/readyz` `503`,
    /// `--once` `Incomplete`); the pass continues with the other objects.
    Blocked,
    /// The target's allocator refused a Service because ANOTHER target
    /// object holds its ClusterIP or NodePort (R18 P1-7). A full pass
    /// replays the object again after pruning orphans; if the holder is not
    /// an orphan the object is held like [`Self::Blocked`].
    AllocationConflict,
    /// A read-only startup preflight proved the selected target cannot
    /// converge (R16 P1-4 / P1-5): its Service ClusterIP range rejects the
    /// source's addresses, or an active node agent keeps re-creating keys
    /// the mirror prunes. Refused before any target write.
    IncompatibleTarget,
    /// The live source re-check a target `POST` runs UNDER the target
    /// dispatch fence, immediately before dispatch (R27 P1-1 / P1-2), found
    /// the mirrored source object gone or replaced by another incarnation:
    /// nothing was sent and the replay is stale.
    SourceChanged,
    /// ONE target object kept changing under every bounded, provenance-pinned
    /// attempt to write it (live target-side writers — a Node heartbeat or
    /// node-lifecycle taint, a status controller — racing the replay): every
    /// attempt was refused by the provenance / retry rule BEFORE anything
    /// landed on a changed incarnation. The object is deferred like
    /// [`Self::Blocked`] (`/readyz` `503`, re-tried by the held-object relist
    /// and its own watch events, `--once` `Incomplete`) instead of aborting
    /// the whole pass.
    Contended,
}

impl fmt::Display for MirrorErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Config => "config",
            Self::SourceReadOnlyViolation => "source read-only violation",
            Self::Discovery => "discovery",
            Self::SourceApi => "source api",
            Self::TargetApi => "target api",
            Self::Codec => "codec",
            Self::CrdNotEstablished => "crd not established",
            Self::VerifyDrift => "verify drift",
            Self::StatusServer => "status server",
            Self::Cancelled => "cancelled",
            Self::SameCluster => "same cluster",
            Self::ClusterIdentityUnknown => "cluster identity unknown",
            Self::Incomplete => "incomplete",
            Self::ReplacementRequired => "replacement required",
            Self::TargetChanged => "target changed",
            Self::ExcludedWrite => "excluded write refused",
            Self::ExclusionConflict => "exclusion conflict",
            Self::Blocked => "blocked",
            Self::AllocationConflict => "allocation conflict",
            Self::IncompatibleTarget => "incompatible target",
            Self::SourceChanged => "source changed",
            Self::Contended => "contended",
        };
        f.write_str(label)
    }
}

#[derive(Clone, Debug)]
struct MirrorErrorInner {
    kind: MirrorErrorKind,
    message: String,
    source_client: Option<ClientError>,
    /// Observed target `uid` of a [`MirrorErrorKind::ReplacementRequired`].
    replacement_uid: Option<String>,
}

/// Compact boxed error (`<= 24 B`) for all shadow-mirror operations.
#[derive(Clone, Debug)]
pub struct MirrorError(Box<MirrorErrorInner>);

const _: () = assert!(core::mem::size_of::<MirrorError>() <= 24);
const _: () = assert!(core::mem::size_of::<MirrorErrorKind>() == 1);

impl MirrorError {
    #[cold]
    #[inline(never)]
    fn new(kind: MirrorErrorKind, message: String, source_client: Option<ClientError>) -> Self {
        Self(Box::new(MirrorErrorInner {
            kind,
            message,
            source_client,
            replacement_uid: None,
        }))
    }

    /// Invalid configuration or CLI usage error.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn config(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::Config, message.into(), None)
    }

    /// Defense-in-depth read-only guard rejection.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn source_read_only_violation(message: impl Into<String>) -> Self {
        Self::new(
            MirrorErrorKind::SourceReadOnlyViolation,
            message.into(),
            None,
        )
    }

    /// Discovery fetch/parse failure.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn discovery(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::Discovery, message.into(), None)
    }

    /// Source cluster API failure.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn source_api(context: &str, err: ClientError) -> Self {
        let message = format!("{context}: {err}");
        Self::new(MirrorErrorKind::SourceApi, message, Some(err))
    }

    /// Target cluster API failure.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn target_api(context: &str, err: ClientError) -> Self {
        let message = format!("{context}: {err}");
        Self::new(MirrorErrorKind::TargetApi, message, Some(err))
    }

    /// JSON or payload codec failure.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn codec(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::Codec, message.into(), None)
    }

    /// CRD did not become `Established=True` in time.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn crd_not_established(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::CrdNotEstablished, message.into(), None)
    }

    /// Drift detected during equality verification.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn verify_drift(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::VerifyDrift, message.into(), None)
    }

    /// Status HTTP server failure.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn status_server(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::StatusServer, message.into(), None)
    }

    /// Shutdown / cancellation error.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::Cancelled, message.into(), None)
    }

    /// Source and target are the same cluster (refused before any write).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn same_cluster(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::SameCluster, message.into(), None)
    }

    /// Source/target cluster identity could not be distinguished (fail closed).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn cluster_identity_unknown(message: impl Into<String>) -> Self {
        Self::new(
            MirrorErrorKind::ClusterIdentityUnknown,
            message.into(),
            None,
        )
    }

    /// One-shot sync could not mirror every non-excluded GVR.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn incomplete(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::Incomplete, message.into(), None)
    }

    /// The target CRD incarnation `target_uid` must be torn down by the
    /// engine (instances drained, uid-pinned) before the replacement is
    /// created (R4 P1-2).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn replacement_required(message: impl Into<String>, target_uid: &str) -> Self {
        let mut err = Self::new(MirrorErrorKind::ReplacementRequired, message.into(), None);
        err.0.replacement_uid = Some(target_uid.to_owned());
        err
    }

    /// A provenance-pinned target write found a different target
    /// incarnation than the verified one (R5 P1-1).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn target_changed(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::TargetChanged, message.into(), None)
    }

    /// The target-write gate refused a mutation of an excluded GVR.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn excluded_write(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::ExcludedWrite, message.into(), None)
    }

    /// A container delete would destroy objects of an excluded collection.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn exclusion_conflict(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::ExclusionConflict, message.into(), None)
    }

    /// One object is pending on a prerequisite outside the mirror.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn blocked(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::Blocked, message.into(), None)
    }

    /// Another target object holds the address this one needs.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn allocation_conflict(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::AllocationConflict, message.into(), None)
    }

    /// A startup preflight proved the target cannot converge.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn incompatible_target(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::IncompatibleTarget, message.into(), None)
    }

    /// The fenced pre-`POST` source re-check found the mirrored source
    /// object gone or replaced (R27 P1-1 / P1-2).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn source_changed(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::SourceChanged, message.into(), None)
    }

    /// ONE target object kept changing across every bounded,
    /// provenance-pinned write attempt: deferred (held), never aborting the
    /// pass, never written past the provenance rule.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn contended(message: impl Into<String>) -> Self {
        Self::new(MirrorErrorKind::Contended, message.into(), None)
    }

    /// `true` for the per-object conditions the engine records as PENDING
    /// and continues past ([`MirrorErrorKind::Blocked`],
    /// [`MirrorErrorKind::ExclusionConflict`],
    /// [`MirrorErrorKind::ExcludedWrite`],
    /// [`MirrorErrorKind::AllocationConflict`],
    /// [`MirrorErrorKind::Contended`]): the object was not (fully) written
    /// and stays that way until its prerequisite appears or a later replay
    /// converges it.
    #[inline]
    #[must_use]
    pub fn holds_object(&self) -> bool {
        matches!(
            self.0.kind,
            MirrorErrorKind::Blocked
                | MirrorErrorKind::ExclusionConflict
                | MirrorErrorKind::ExcludedWrite
                | MirrorErrorKind::AllocationConflict
                | MirrorErrorKind::Contended
        )
    }

    /// Observed target `uid` carried by a
    /// [`MirrorErrorKind::ReplacementRequired`] error.
    #[inline]
    #[must_use]
    pub fn replacement_target_uid(&self) -> Option<&str> {
        self.0.replacement_uid.as_deref()
    }

    /// `true` when this error (or its wrapped [`ClientError`]) indicates a
    /// response that was too large to buffer: HTTP `413`, a server message
    /// mentioning "too large", or the client-side `max_response_bytes` cap
    /// ("response body exceeded limit").
    #[must_use]
    pub fn is_response_too_large(&self) -> bool {
        fn mentions_too_large(msg: &str) -> bool {
            let lower = msg.to_ascii_lowercase();
            lower.contains("exceeded limit")
                || lower.contains("too large")
                || lower.contains("entity too large")
        }
        if let Some(ce) = self.client_error() {
            if ce.status_code() == Some(413) || ce.reason() == Some("RequestEntityTooLarge") {
                return true;
            }
            return mentions_too_large(ce.message());
        }
        mentions_too_large(&self.0.message)
    }

    /// Error category.
    #[inline]
    #[must_use]
    pub fn kind(&self) -> MirrorErrorKind {
        self.0.kind
    }

    /// Human-readable error message.
    #[inline]
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }

    /// Underlying [`ClientError`] when this error originated from an API call.
    #[inline]
    #[must_use]
    pub fn client_error(&self) -> Option<&ClientError> {
        self.0.source_client.as_ref()
    }
}

impl fmt::Display for MirrorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.message)
    }
}

impl std::error::Error for MirrorError {}
