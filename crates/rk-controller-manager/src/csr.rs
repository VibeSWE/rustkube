//! `certificates.k8s.io/v1` CSR **approver + signer** for kubelet TLS
//! bootstrap and client-certificate rotation (upstream
//! `pkg/controller/certificates/{approver,signer}` with the kubeadm
//! `node-autoapprove-*` policy built in).
//!
//! # Approval ([`approval_decision`])
//!
//! Only `kubernetes.io/kube-apiserver-client-kubelet` requests that pass
//! upstream `IsKubeletClientCSR` (`O=[system:nodes]`,
//! `CN=system:node:<name>`, no SANs, client-auth usages, a verified
//! self-signature) are auto-approved, and only when the **requester** (the
//! `spec.username` / `spec.groups` the API server stamped from the
//! authenticated caller, never from the request body) is either
//!
//! * the node itself — `spec.username == CN` and in `system:nodes`
//!   (`selfnodeclient`, certificate rotation), or
//! * a bootstrap-token identity in `system:bootstrappers` (`nodeclient`,
//!   TLS bootstrap; disabled with [`CsrControllerConfig::approve_bootstrap`])
//!   — but ONLY for a node name nobody holds yet. The request is **Denied**
//!   (`NodeIdentityAlreadyClaimed`) when the name is reserved
//!   ([`CsrControllerConfig::reserved_node_names`], e.g. the control
//!   plane's own node, even before its `Node` registers), a `Node` of that
//!   name exists, another CSR already obtained a certificate for
//!   `system:node:<name>`, or a **durable node-identity claim** of another
//!   CSR is still live (see below). A stolen or second bootstrap token can
//!   therefore never mint credentials for (hijack) a node. Existing nodes
//!   renew strictly as themselves (`selfnodeclient`), which needs no
//!   bootstrap token at all.
//!
//! # Node-bound bootstrap tokens: adopting an existing `Node` (F-326)
//!
//! An operator may bind a bootstrap token to exactly ONE node name
//! (`<id>.<secret> node=<name>` in `--bootstrap-token-file`,
//! [`rk_authn::BootstrapToken::parse_spec`]). The API server's bootstrap
//! authenticator alone stamps that name into the requester's
//! `extra[`[`rk_authn::EXTRA_BOOTSTRAP_NODE_NAME`]`]` (copied onto
//! `spec.extra` from authentication, never from the request body;
//! impersonating the key is refused). Such a request
//! ([`bootstrap_token_binding`]) may claim ONLY its bound name, and for that
//! name the "a `Node` of that name exists" rule is waived: this is how a
//! worker re-joins under a `Node` kept by `rustkube migrate import` (its
//! `spec.podCIDR`, labels, taints, PV node affinity and bound Pods all key
//! on the name). Every other rule still applies (reserved names, another
//! CSR's issued certificate, a live claim of another key), the approval is
//! recorded as [`REASON_NODE_BOUND_ADOPTION`] naming the token, and a
//! [`EVENT_REASON_NODE_ADOPTED`] Event is recorded on the `Node`. An
//! unbound token keeps the denial; a token bound to another name is denied
//! for every name but its own. Upstream (kubeadm's `nodeclient` approver)
//! auto-approves ANY bootstrap token for any existing node name; RustKube
//! keeps its stricter anti-hijack default and only relaxes it per node,
//! by explicit operator binding.
//!
//! **Restart vs. replacement.** The adoption is not repeatable with a NEW
//! key: once its request is issued, another request's certificate (until
//! CSR garbage collection, [`CsrControllerConfig::completed_ttl`], 1 h) and
//! then the adoption's durable claim deny every other key — bound token or
//! not. A RESTARTED agent keeps its key: its enrollment (request + key) is
//! persisted under its `--data-dir` before submission, so an interrupted
//! join resumes the same request and gets that exact certificate back
//! ([`recoverable_certificate`]). A REPLACED agent (data dir wiped, e.g.
//! `rustkube uninstall` without `--keep-data`) waits out the claim.
//!
//! *Claim expiry vs. certificate validity.* For a DEFAULT FIRST
//! enrollment the claim's `expiresAt` is set at approval to approval time
//! plus the issued validity (the server's `--kubelet-cert-ttl-secs`,
//! default 24 h, or a shorter `expirationSeconds` the request asked for)
//! plus [`CLAIM_SLACK`] (5 min), so it ends about 5 min after that
//! certificate does. It is only ever raised: every later issued kubelet client
//! certificate for the Node (the agent renews as the Node at 70 % of the
//! lifetime) raises it to max(previous expiry, that certificate's
//! `notAfter`), without the 5 min again. While ANY issued kubelet client
//! CSR for the Node still exists (the bootstrap request or a renewal) a
//! missing claim is backfilled from it (see [`ClaimIssuer::Backfill`]).
//! The certificate itself is never revoked: it stays valid until its
//! `notAfter`, whatever happens to the claim. The current expiry is the
//! claim's [`CLAIM_KEY_EXPIRES_AT`] value: `kubectl -n kube-system get
//! configmap rk-node-claim-<node> -o jsonpath='{.data.expiresAt}'`.
//!
//! *Manual lost-key recovery* (coordinated, operator only): first make
//! sure the old key is destroyed (the old host's agent stopped and its
//! data dir wiped, or the host retired), because the old certificate keeps
//! authenticating as `system:node:<name>` until it expires; then delete
//! EVERY remaining issued kubelet client CSR for that node: the `Approved`
//! bootstrap request from `system:bootstrap:<token-id>` (e.g. with reason
//! [`REASON_NODE_BOUND_ADOPTION`]) AND each renewal the node requested as
//! `system:node:<name>` (`kubectl get csr` shows the requestor; cleanup
//! may already have collected some, or all, of them, which is fine), THEN
//! the claim `kubectl -n kube-system delete configmap
//! rk-node-claim-<node>` (in that order: any live issued CSR backfills a
//! deleted claim; if the claim comes back, a CSR was missed), and re-join
//! with the bound token. No automatic replacement exists by design.
//!
//! Every HA voter must carry the same token lines (the voter that serves
//! the agent's CSR `create` stamps the binding). Token files are read only
//! at start: restart EACH voter after editing its file.
//!
//! # Node-identity claims ([`acquire_claim`])
//!
//! BEFORE a bootstrap request is approved, the controller atomically
//! `create`s a claim `ConfigMap` `kube-system/rk-node-claim-<node>`
//! ([`claim_name`], collision-free: node names are DNS subdomains) holding
//! the exact `nodeName`, the claiming CSR's `metadata.uid` and `expiresAt`.
//! `AlreadyExists` means someone else got there first: a claim of the SAME
//! CSR uid is an idempotent retry (e.g. issuance was interrupted after
//! approval); a claim of another CSR denies this request until it expires.
//! An approved bootstrap request re-checks its claim before it is signed
//! (a lost claim fails it), and the claim's `expiresAt` is raised to the
//! issued certificate's `notAfter` BEFORE the certificate is published, so
//! the claim outlives the 1 h CSR garbage collection for the full
//! credential validity. Only an expired claim (with no `Node` of that name)
//! is taken over, with a `resourceVersion` precondition.
//!
//! Every claim records its **ownership period**: `claimedAt` (when the
//! current owner first claimed the name or took over an expired claim) and
//! `ownerGeneration` (`+1` per takeover), plus the owner's public key. A
//! self-renewal never moves them. A later request for the SAME verified
//! key is the same owner (an agent re-submitting its persisted pending
//! enrollment after its CSR was garbage-collected).
//!
//! Every claim also records the certificates issued in its CURRENT
//! ownership generation (`certFingerprints`: SHA-256 of each issued DER,
//! reset whenever `ownerGeneration` advances). A self-renewal is approved
//! and issued only when the client certificate that AUTHENTICATED its
//! creation — stamped server-side by X.509 authentication into the
//! requester's `extra[`[`rk_authn::EXTRA_CLIENT_CERT_SHA256`]`]` and copied
//! onto `spec.extra` — is one of them ([`presented_cert_sha256`]); a
//! request authenticated with an earlier owner's certificate is stale
//! however late it was created. A claim written before fingerprints were
//! tracked (no [`CLAIM_KEY_FINGERPRINTS_TRACKED`] marker) is
//! [`CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING`] until its live owner
//! migrates: the first self-renewal authenticated by a certificate whose
//! server-stamped key digest
//! (`extra[`[`rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256`]`]`) matches the
//! claim's `ownerPublicKey` pins that certificate's server-stamped
//! fingerprint into the CURRENT generation under a `resourceVersion`
//! precondition ([`NodeClaim::is_legacy`]). The pending flag survives
//! unrelated (operator / backfill) issuances and is cleared only by that
//! migration, an `ownerGeneration` advance or an operator pin (below); a
//! claim persisted without the flag is pending even when it is tracked. A
//! certificate of any other key pair (e.g. an earlier owner's) never
//! migrates automatically.
//!
//! A legacy node whose ROTATED key no longer matches `ownerPublicKey` (an
//! R4 self-renewal generated a fresh key and its CSR was garbage-collected)
//! is recovered by an operator ([`pin_installed_certificate`]): the
//! certificate installed on the node (PEM / DER, subject
//! `system:node:<node>` in `system:nodes`, client auth, currently valid,
//! optionally chain-verified against the cluster CA) is pinned into the
//! claim of its CURRENT owner under a compare-and-swap on BOTH the
//! `ownerGeneration` and the `resourceVersion` the operator read, ending
//! the pending migration.
//!
//! Every issuance also persists a recovery record keyed by the SHA-256 of
//! its PKCS#10 request (exact certificate PEM + `notAfter`,
//! [`CLAIM_KEY_ISSUED_RECOVERIES`], at most [`MAX_CLAIM_RECOVERIES`]
//! unexpired ones, cleared with the generation) before publication
//! ([`recoverable_certificate`]): a bootstrap request re-submitting one of
//! those EXACT requests (an agent recovering a renewal that was issued
//! while it was down, even if an operator issued another certificate for
//! the node since) gets that same certificate back.
//!
//! **Every** issued `kube-apiserver-client-kubelet` certificate —
//! bootstrap, self-renewal or operator-approved manual request — is
//! covered by the claim of the node named in the ISSUED certificate before
//! `status.certificate` is published ([`extend_claim`], [`ClaimIssuer`]),
//! with the claim's current owner re-verified under a `resourceVersion`
//! precondition: a self-renewal created BEFORE the claim's `claimedAt`
//! (queued while the old claim expired and another worker took the name
//! over) is `Denied` (or `Failed` once approved), never issued to its old
//! requester. Already issued requests (also R2 ones issued without a claim)
//! get their claim backfilled while `now < notAfter + CLAIM_SLACK`
//! ([`backfill_issued_claim`]), and garbage collection deletes an issued
//! request only after a WELL-FORMED claim covering it is confirmed
//! persisted (a malformed claim never covers anything), with the inspected
//! snapshot's `uid` + `resourceVersion` as delete preconditions
//! ([`collect_csr_at`]).
//!
//! A node asking for **another** node's name is never approved (and is
//! already refused by `NodeRestriction` admission at create time).
//!
//! # Garbage collection ([`gc_due`])
//!
//! Upstream `csrcleaner`: approved / issued, denied and failed requests are
//! deleted [`CsrControllerConfig::completed_ttl`] (1 h) after creation,
//! still-pending ones after [`CsrControllerConfig::pending_ttl`] (24 h), so
//! rotations never accumulate requests without bound.
//! Serving (`kubelet-serving`) and third-party requests are left pending.
//!
//! # Signing ([`sign_request`])
//!
//! Every approved, un-failed, not-yet-issued request for
//! `kube-apiserver-client-kubelet`, `kubelet-serving` or
//! `kube-apiserver-client` is re-validated and signed by the cluster CA for
//! `min(spec.expirationSeconds, max)` with a time-ordered serial
//! ([`rk_authn::ClusterCa::sign_public_key`]); an invalid approved request
//! gets a `Failed` condition (`SignerValidationFailure`) instead.
//!
//! `kubernetes.io/kube-apiserver-client` follows upstream v1.37.3
//! `pkg/controller/certificates/signer` (`isKubeAPIServerClient`,
//! `validAPIServerClientUsages`, `PermissiveSigningPolicy`); see
//! [`kube_apiserver_client_spec`]. Its lifetime cap is
//! [`CsrControllerConfig::client_max_duration`] (upstream
//! `--cluster-signing-duration`), never the agent-kubelet cap. A signing
//! error (e.g. the CA not valid at the controller's clock) is retried
//! ([`SignOutcome::Retry`], upstream's requeue) with upstream's per-request
//! exponential backoff ([`CsrRetryQueue`]), and so is a stored request that
//! does not parse (upstream `signer.go:168-171`): it is never signed. Only
//! a parsed request the signer refuses gets `Failed`. It is never auto-approved: an operator
//! with `approve` on `signers/kubernetes.io/kube-apiserver-client` approves
//! it, and `CertificateSubjectRestriction` admission has already refused
//! `system:masters` subjects at create.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rk_api_authorization::{ResourceAttributes, SubjectAccessReview, SubjectAccessReviewSpec};
use rk_api_certificates::{CertificateSigningRequest, CertificateSigningRequestCondition};
use rk_api_core::{ConfigMap, Node};
use rk_api_meta::Time;
use rk_authn::csr::{NODE_CN_PREFIX, NODES_GROUP};
use rk_authn::{
    ClusterCa, LeafCertSpec, LeafKeyUsage, ParsedCsr, SIGNER_KUBE_APISERVER_CLIENT,
    SIGNER_KUBE_APISERVER_CLIENT_KUBELET, SIGNER_KUBELET_SERVING, SystemClock,
};
use rk_client_api::{
    CreateOptions, DeleteOptions, GetOptions, Identity, ListOptions, NamespaceScope, ObjectRef,
    Preconditions, RequestContext, RkClient, Subresource, USER_AGENT_KUBE_CONTROLLER_MANAGER,
    UpdateOptions,
};
use rk_informer::{
    InformerConfig, InformerEvent, OverflowPolicy, SharedInformerFactory, ShutdownSignal,
    SubscriptionConfig,
};

use crate::resource::Kube;

/// Identity of the in-process approver / signer.
pub const CSR_CONTROLLER_USER: &str = "system:controller:certificate-controller";
/// Bootstrap-token group allowed to request node client certificates.
pub const GROUP_BOOTSTRAPPERS: &str = "system:bootstrappers";
/// Upstream maximum signing duration default (`--cluster-signing-duration`, 1y).
pub const DEFAULT_MAX_DURATION: Duration = Duration::from_secs(365 * 24 * 3600);
/// Minimum `expirationSeconds` the API accepts (10 minutes).
pub const MIN_DURATION: Duration = Duration::from_secs(600);

/// Typed client wrapper of a CSR.
pub type CsrObj = Kube<CertificateSigningRequest>;

/// Upstream `csrcleaner` `approvedExpiration` / `deniedExpiration`.
pub const DEFAULT_COMPLETED_TTL: Duration = Duration::from_secs(3600);
/// Upstream `csrcleaner` `pendingExpiration`.
pub const DEFAULT_PENDING_TTL: Duration = Duration::from_secs(24 * 3600);
/// Upstream `csrcleaner` polling interval.
pub const DEFAULT_GC_INTERVAL: Duration = Duration::from_secs(60);
/// `Denied` reason for a bootstrap request naming an already-claimed node.
pub const REASON_NODE_IDENTITY_CLAIMED: &str = "NodeIdentityAlreadyClaimed";
/// Namespace of the durable node-identity claims.
pub const CLAIM_NAMESPACE: &str = "kube-system";
/// Name prefix of a node-identity claim `ConfigMap` ([`claim_name`]).
pub const CLAIM_NAME_PREFIX: &str = "rk-node-claim-";
/// Label marking a node-identity claim `ConfigMap`.
pub const CLAIM_LABEL: &str = "rustkube.io/node-identity-claim";
/// Claim data key: the exact claimed node name.
pub const CLAIM_KEY_NODE: &str = "nodeName";
/// Claim data key: `metadata.uid` of the claiming CSR.
pub const CLAIM_KEY_CSR_UID: &str = "csrUid";
/// Claim data key: unix seconds after which the claim may be taken over
/// (raised to the issued certificate's `notAfter`).
pub const CLAIM_KEY_EXPIRES_AT: &str = "expiresAt";
/// Claim data key: unix seconds at which the current ownership period
/// began (moved only by a new bootstrap / operator owner or a takeover of
/// an expired claim, never by a self-renewal).
pub const CLAIM_KEY_CLAIMED_AT: &str = "claimedAt";
/// Claim data key: ownership epoch (`1` for the first owner, `+1` per
/// takeover).
pub const CLAIM_KEY_OWNER_GENERATION: &str = "ownerGeneration";
/// Claim data key: hex public key of the owning request.
pub const CLAIM_KEY_OWNER_PUBLIC_KEY: &str = "ownerPublicKey";
/// Claim data key: the client certificates issued in the CURRENT ownership
/// generation, as comma-separated `<sha256-hex>:<notAfter>` entries (reset
/// whenever `ownerGeneration` advances; appended on every issuance).
pub const CLAIM_KEY_CERT_FINGERPRINTS: &str = "certFingerprints";
/// Claim data key (`"true"`): the claim tracks [`CLAIM_KEY_CERT_FINGERPRINTS`]
/// for its CURRENT ownership generation. Written for every new generation
/// (fresh claim, takeover) and whenever a fingerprint is recorded; a claim
/// without it predates fingerprint tracking (its legacy owner migration is
/// governed by [`CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING`], see
/// [`NodeClaim::is_legacy`]).
pub const CLAIM_KEY_FINGERPRINTS_TRACKED: &str = "certFingerprintsTracked";
/// Claim data key (`"true"` / `"false"`): the claim's legacy owner (its
/// `ownerPublicKey`) has NOT yet migrated its pre-tracking certificate into
/// the current generation ([`NodeClaim::legacy_owner_migration_pending`]).
/// Absent on a claim written before it existed: then PENDING, whatever
/// [`CLAIM_KEY_FINGERPRINTS_TRACKED`] says (a tracked claim of that era may
/// have recorded only unrelated operator / backfill certificates, never the
/// owner's). Only an explicit `"false"` — written by fresh claims,
/// takeovers, a completed migration or [`pin_installed_certificate`] —
/// marks it complete. Written explicitly on every claim write, so recording
/// an unrelated certificate (which sets the tracking marker) never ends a
/// pending migration.
pub const CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING: &str = "legacyOwnerMigrationPending";
/// Claim data key: recovery records of the CURRENT ownership generation, a
/// JSON object `{"<request sha256>": {"certPem": "...", "notAfter": <unix>}}`
/// keyed by [`request_sha256`] (persisted BEFORE the certificate is
/// published on `status.certificate`; see [`RecoveryEntry`]).
pub const CLAIM_KEY_ISSUED_RECOVERIES: &str = "issuedRecoveries";
/// Legacy (R4) claim data key: the exact PEM of the most recently issued
/// certificate. Read (migrated into [`CLAIM_KEY_ISSUED_RECOVERIES`]), never
/// written.
pub const CLAIM_KEY_ISSUED_CERT_PEM: &str = "issuedCertPem";
/// Legacy (R4) claim data key: SHA-256 (hex) of the PKCS#10 DER of the
/// request the [`CLAIM_KEY_ISSUED_CERT_PEM`] certificate was issued for.
pub const CLAIM_KEY_ISSUED_REQUEST_SHA256: &str = "issuedRequestSha256";
/// Most certificate fingerprints a claim keeps (expired ones are pruned
/// first; beyond this the earliest-expiring are dropped).
pub const MAX_CLAIM_FINGERPRINTS: usize = 64;
/// Most recovery records a claim keeps (expired ones are pruned first;
/// beyond this the earliest-expiring are dropped).
pub const MAX_CLAIM_RECOVERIES: usize = 16;
/// `Approved` reason written by SAR auto-approval (`nodeclient` /
/// `selfnodeclient`).
pub const REASON_AUTO_APPROVED: &str = "AutoApproved";
/// `Approved` message written when auto-approved via `selfnodeclient`.
const MSG_AUTO_APPROVE_SELF_NODE: &str =
    "Auto approving self kubelet client certificate after SubjectAccessReview.";
/// `Approved` message written when auto-approved via `nodeclient`.
const MSG_AUTO_APPROVE_NODE_CLIENT: &str =
    "Auto approving kubelet client certificate after SubjectAccessReview.";
/// `Approved` reason of a bootstrap request whose NODE-BOUND token
/// ([`bootstrap_token_binding`]) adopted an EXISTING `Node` of its bound
/// name (F-326).
pub const REASON_NODE_BOUND_ADOPTION: &str = "AutoApprovedNodeBoundAdoption";
/// `Event` reason recorded on a `Node` adopted by a node-bound bootstrap
/// token (F-326).
pub const EVENT_REASON_NODE_ADOPTED: &str = "NodeIdentityAdopted";
/// `Approved` reason of a bootstrap request that re-publishes the
/// still-valid certificate already issued for its exact PKCS#10 request.
pub const REASON_RECOVERED: &str = "AutoApprovedRecoveredCertificate";
/// Extra lifetime of a fresh claim beyond the requested certificate
/// validity (covers signing latency until `expiresAt` is set to the exact
/// `notAfter`).
pub const CLAIM_SLACK: Duration = Duration::from_secs(300);

/// Approver / signer configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsrControllerConfig {
    /// Upper bound of the lifetime of certificates issued by the kubelet
    /// signers (`kube-apiserver-client-kubelet`, `kubelet-serving`).
    pub max_duration: Duration,
    /// Upper bound of the lifetime of `kubernetes.io/kube-apiserver-client`
    /// certificates (upstream `--cluster-signing-duration`, default
    /// [`DEFAULT_MAX_DURATION`]); independent of [`Self::max_duration`],
    /// which agent join lowers for kubelets only.
    pub client_max_duration: Duration,
    /// Auto-approve `system:bootstrappers` node client requests.
    pub approve_bootstrap: bool,
    /// Delete approved / issued / denied / failed requests this long after
    /// creation.
    pub completed_ttl: Duration,
    /// Delete still-pending requests this long after creation.
    pub pending_ttl: Duration,
    /// Garbage-collection sweep interval.
    pub gc_interval: Duration,
    /// Node names a bootstrap token may NEVER claim (e.g. the control
    /// plane's own node), whether or not their `Node` exists yet.
    pub reserved_node_names: Vec<String>,
}

impl Default for CsrControllerConfig {
    fn default() -> Self {
        Self {
            max_duration: DEFAULT_MAX_DURATION,
            client_max_duration: DEFAULT_MAX_DURATION,
            approve_bootstrap: true,
            completed_ttl: DEFAULT_COMPLETED_TTL,
            pending_ttl: DEFAULT_PENDING_TTL,
            gc_interval: DEFAULT_GC_INTERVAL,
            reserved_node_names: Vec::new(),
        }
    }
}

fn is_older_than(t: Time, now: i64, ttl: Duration) -> bool {
    if t.is_zero() {
        return false;
    }
    let ts = t.unix_seconds();
    if ts == 0 {
        return false;
    }
    let ttl_secs = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
    now.saturating_sub(ts) >= ttl_secs
}

fn is_issued(csr: &CertificateSigningRequest) -> bool {
    csr.status
        .certificate
        .as_ref()
        .is_some_and(|c| !c.is_empty())
}

fn is_cert_expired(csr: &CertificateSigningRequest, now: i64) -> bool {
    let Some(pem_bytes) = csr.status.certificate.as_deref().filter(|c| !c.is_empty()) else {
        return false;
    };
    let Ok(pem_text) = core::str::from_utf8(pem_bytes) else {
        return false;
    };
    let Ok(blocks) = rk_authn::decode_pem_all(pem_text, "CERTIFICATE") else {
        return false;
    };
    let Some(first) = blocks.first() else {
        return false;
    };
    let Ok(cert) = rk_authn::parse_certificate(first) else {
        return false;
    };
    now > cert.not_after_unix
}

/// `true` when `csr` is due for garbage collection at unix `now`, porting all
/// six upstream `pkg/controller/certificates/cleaner/cleaner.go` predicates:
/// * issued + `Approved` condition older than `completed_ttl` (1h);
/// * `Denied` condition older than `completed_ttl` (1h);
/// * `Failed` condition older than `completed_ttl` (1h);
/// * pending (no conditions) + `creationTimestamp` older than `pending_ttl` (24h);
/// * issued + `Approved` + certificate `notAfter` has passed (`now > notAfter`);
/// * approved but unissued + `Approved` condition older than `pending_ttl` (24h).
#[must_use]
pub fn gc_due(csr: &CertificateSigningRequest, now: i64, cfg: &CsrControllerConfig) -> bool {
    let issued = is_issued(csr);
    let issued_past_deadline = issued
        && csr.status.conditions.iter().any(|c| {
            c.type_ == "Approved" && is_older_than(c.last_update_time, now, cfg.completed_ttl)
        });
    let denied_past_deadline =
        csr.status.conditions.iter().any(|c| {
            c.type_ == "Denied" && is_older_than(c.last_update_time, now, cfg.completed_ttl)
        });
    let failed_past_deadline =
        csr.status.conditions.iter().any(|c| {
            c.type_ == "Failed" && is_older_than(c.last_update_time, now, cfg.completed_ttl)
        });
    let pending_past_deadline = csr.status.conditions.is_empty()
        && is_older_than(csr.metadata.creation_timestamp, now, cfg.pending_ttl);
    let issued_expired = issued
        && csr.status.conditions.iter().any(|c| c.type_ == "Approved")
        && is_cert_expired(csr, now);
    let approved_unissued_past_deadline = !issued
        && csr.status.conditions.iter().any(|c| {
            c.type_ == "Approved" && is_older_than(c.last_update_time, now, cfg.pending_ttl)
        });
    issued_past_deadline
        || denied_past_deadline
        || failed_past_deadline
        || pending_past_deadline
        || issued_expired
        || approved_unissued_past_deadline
}

/// Which auto-approval policy a request matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalPath {
    /// `selfnodeclient`: the node renews its own identity.
    SelfNode,
    /// `nodeclient`: a bootstrap token requests a (new) node identity.
    Bootstrap,
}

fn has_condition(csr: &CertificateSigningRequest, type_: &str) -> bool {
    csr.status
        .conditions
        .iter()
        .any(|c| c.type_ == type_ && c.status == "True")
}

/// `true` once approved (and not denied).
#[must_use]
pub fn is_approved(csr: &CertificateSigningRequest) -> bool {
    has_condition(csr, "Approved") && !has_condition(csr, "Denied")
}

/// `true` when the request needs no further work (denied, failed, or issued).
#[must_use]
pub fn is_finished(csr: &CertificateSigningRequest) -> bool {
    has_condition(csr, "Denied")
        || has_condition(csr, "Failed")
        || csr
            .status
            .certificate
            .as_ref()
            .is_some_and(|c| !c.is_empty())
}

/// The requester class of a valid kubelet client request (regardless of
/// its approval state or [`CsrControllerConfig::approve_bootstrap`]) and
/// the node name it requests.
#[must_use]
pub fn requester_path(csr: &CertificateSigningRequest) -> Option<(ApprovalPath, String)> {
    if csr.spec.signer_name != SIGNER_KUBE_APISERVER_CLIENT_KUBELET {
        return None;
    }
    let parsed = rk_authn::parse_csr_pem_first(csr.spec.request.as_deref()?).ok()?;
    let node = rk_authn::validate_kubelet_client_csr(&parsed, &csr.spec.usages).ok()?;
    let in_group = |g: &str| csr.spec.groups.iter().any(|x| x == g);
    let self_request = csr
        .spec
        .username
        .strip_prefix(NODE_CN_PREFIX)
        .is_some_and(|n| n == node)
        && in_group(NODES_GROUP);
    if self_request {
        return Some((ApprovalPath::SelfNode, node.to_owned()));
    }
    if in_group(GROUP_BOOTSTRAPPERS) {
        return Some((ApprovalPath::Bootstrap, node.to_owned()));
    }
    None
}

/// Re-derives the [`ApprovalPath`] recorded on an already-auto-approved kubelet
/// client CSR's `Approved` condition, if any.
fn approved_condition_path(csr: &CertificateSigningRequest, node: &str) -> Option<ApprovalPath> {
    let mut saw_generic_auto = false;
    for c in &csr.status.conditions {
        if c.type_ != "Approved" || c.status != "True" {
            continue;
        }
        if c.reason == "SelfNodeClientAutoApprove"
            || (c.reason == REASON_AUTO_APPROVED && c.message == MSG_AUTO_APPROVE_SELF_NODE)
        {
            return Some(ApprovalPath::SelfNode);
        }
        if c.reason == "NodeClientAutoApprove"
            || c.reason == REASON_RECOVERED
            || c.reason == REASON_NODE_BOUND_ADOPTION
            || (c.reason == REASON_AUTO_APPROVED && c.message == MSG_AUTO_APPROVE_NODE_CLIENT)
        {
            return Some(ApprovalPath::Bootstrap);
        }
        if c.reason == REASON_AUTO_APPROVED || c.reason.starts_with(REASON_AUTO_APPROVED) {
            saw_generic_auto = true;
        }
    }
    if saw_generic_auto {
        // Never fall back to `ClaimIssuer::Operator` for an auto-approved CSR
        // whose requester is outside `system:nodes` / `system:bootstrappers`.
        if csr
            .spec
            .username
            .strip_prefix(NODE_CN_PREFIX)
            .is_some_and(|n| n == node)
        {
            return Some(ApprovalPath::SelfNode);
        }
        return Some(ApprovalPath::Bootstrap);
    }
    None
}

/// Effective [`ApprovalPath`] for signing and claim verification of `csr`.
///
/// For an already-approved kubelet-client CSR whose `Approved` condition
/// records auto-approval, returns the recorded auto-approval path so retries
/// for SAR-approved requesters outside `system:nodes` / `system:bootstrappers`
/// never fall back to [`ClaimIssuer::Operator`]. Otherwise delegates to
/// [`requester_path`].
#[must_use]
pub fn effective_requester_path(csr: &CertificateSigningRequest) -> Option<(ApprovalPath, String)> {
    if csr.spec.signer_name != SIGNER_KUBE_APISERVER_CLIENT_KUBELET {
        return None;
    }
    let parsed = rk_authn::parse_csr_pem(csr.spec.request.as_deref()?).ok()?;
    let node = rk_authn::validate_kubelet_client_csr(&parsed, &csr.spec.usages).ok()?;
    if is_approved(csr) {
        if let Some(path) = approved_condition_path(csr, node) {
            return Some((path, node.to_owned()));
        }
    }
    requester_path(csr)
}

/// The auto-approval policy `csr` matches and the node name it requests
/// (`None`: leave it pending). A [`ApprovalPath::Bootstrap`] match must
/// still pass the node-identity checks (reserved names, existing `Node`,
/// [`acquire_claim`]) before it is approved.
#[must_use]
pub fn approval_path(
    csr: &CertificateSigningRequest,
    cfg: &CsrControllerConfig,
) -> Option<(ApprovalPath, String)> {
    if is_finished(csr) || is_approved(csr) {
        return None;
    }
    match requester_path(csr)? {
        (ApprovalPath::Bootstrap, _) if !cfg.approve_bootstrap => None,
        found => Some(found),
    }
}

/// The claim `ConfigMap` name of `node` (`None` when `node` is not a DNS
/// subdomain or the name would exceed 253 bytes: such a name is never
/// claimable). Injective, hence collision-free.
#[must_use]
pub fn claim_name(node: &str) -> Option<String> {
    if node.is_empty() || !rk_api_meta::validation::is_dns1123_subdomain(node).is_empty() {
        return None;
    }
    let name = format!("{CLAIM_NAME_PREFIX}{node}");
    (name.len() <= 253).then_some(name)
}

/// A parsed durable node-identity claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeClaim {
    /// Exact claimed node name.
    pub node: String,
    /// `metadata.uid` of the claiming CSR.
    pub csr_uid: String,
    /// Unix seconds after which the claim may be taken over.
    pub expires_at: i64,
    /// Unix seconds at which the CURRENT ownership period began: set when a
    /// bootstrap / operator owner first claims the name or takes over an
    /// expired claim, never moved by a self-renewal (`0`: an R2 claim
    /// recorded before epochs existed).
    pub claimed_at: i64,
    /// Ownership epoch: `1` for the first owner, `+1` on every takeover
    /// (`0`: an R2 claim recorded before epochs existed).
    pub owner_generation: u64,
    /// Lowercase hex of the owning request's uncompressed public key (empty
    /// when unknown). A later request proving possession of the SAME key (a
    /// verified PKCS#10 self-signature) is the same owner, e.g. an agent
    /// re-submitting its persisted pending enrollment after the original
    /// CSR was garbage-collected.
    pub owner_public_key: String,
    /// Client certificates issued in the CURRENT ownership generation
    /// (empty after every generation change). A self-renewal is only
    /// approved / issued when the certificate that authenticated its
    /// creation (server-stamped `spec.extra`
    /// [`rk_authn::EXTRA_CLIENT_CERT_SHA256`]) is one of them.
    pub cert_fingerprints: Vec<CertFingerprint>,
    /// [`CLAIM_KEY_FINGERPRINTS_TRACKED`]: this claim tracks the
    /// fingerprints of its current generation (`false`: written before
    /// fingerprints existed).
    pub fingerprints_tracked: bool,
    /// [`CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING`]: the owner of a claim
    /// written before fingerprints were tracked has not yet pinned its
    /// certificate into the current generation (see [`Self::is_legacy`]).
    /// Preserved across unrelated (operator / backfill) issuances; cleared
    /// ONLY by that owner's verified migration or an `ownerGeneration`
    /// advance (fresh claim, takeover).
    pub legacy_owner_migration_pending: bool,
    /// Recovery records of the CURRENT ownership generation keyed by the
    /// [`request_sha256`] of the request each certificate was issued for
    /// (cleared whenever `ownerGeneration` advances).
    pub issued_recoveries: BTreeMap<String, RecoveryEntry>,
}

/// One recovery record of a claim ([`CLAIM_KEY_ISSUED_RECOVERIES`]): the
/// exact certificate issued for one PKCS#10 request.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoveryEntry {
    /// Exact issued certificate PEM.
    pub cert_pem: String,
    /// The certificate's `notAfter` (unix seconds).
    pub not_after: i64,
}

/// One certificate issued in a claim's ownership generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertFingerprint {
    /// Lowercase hex SHA-256 of the certificate DER.
    pub sha256: String,
    /// The certificate's `notAfter` (unix seconds).
    pub not_after: i64,
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parses [`CLAIM_KEY_CERT_FINGERPRINTS`] (`None`: malformed).
fn parse_fingerprints(v: &str) -> Option<Vec<CertFingerprint>> {
    v.split(',')
        .filter(|e| !e.is_empty())
        .map(|e| {
            let (sha256, not_after) = e.split_once(':')?;
            if !is_sha256_hex(sha256) {
                return None;
            }
            Some(CertFingerprint {
                sha256: sha256.to_owned(),
                not_after: not_after.parse().ok()?,
            })
        })
        .collect()
}

/// A certificate being issued (or already issued) under a claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedRecord {
    /// Fingerprint + `notAfter` of the certificate.
    pub fingerprint: CertFingerprint,
    /// `Some((pem, request_sha256))`: also record a recovery entry for
    /// `request_sha256` (a fresh issuance; never set by a backfill).
    pub issued: Option<(String, String)>,
}

impl IssuedRecord {
    /// The record of a fresh issuance of `pem` for `csr` (`None` when the
    /// PEM or request is unparseable).
    #[must_use]
    pub fn issuance(csr: &CertificateSigningRequest, pem: &str) -> Option<Self> {
        let mut rec = Self::backfill(pem)?;
        rec.issued = Some((pem.to_owned(), request_sha256(csr)?));
        Some(rec)
    }

    /// The record of an already issued certificate `pem` (fingerprint only).
    #[must_use]
    pub fn backfill(pem: &str) -> Option<Self> {
        let der = rk_authn::decode_pem_all(pem, "CERTIFICATE").ok()?;
        let der = der.first()?;
        let cert = rk_authn::parse_certificate(der).ok()?;
        Some(Self {
            fingerprint: CertFingerprint {
                sha256: rk_authn::sha256_hex(der),
                not_after: cert.not_after_unix,
            },
            issued: None,
        })
    }
}

/// SHA-256 (hex) of the PKCS#10 DER of `csr.spec.request` (independent of
/// PEM line wrapping / trailing whitespace).
#[must_use]
pub fn request_sha256(csr: &CertificateSigningRequest) -> Option<String> {
    let text = core::str::from_utf8(csr.spec.request.as_deref()?).ok()?;
    let der = rk_authn::decode_pem_all(text, rk_authn::csr::CSR_PEM_LABEL).ok()?;
    Some(rk_authn::sha256_hex(der.first()?))
}

/// The server-stamped [`rk_authn::public_key_sha256_hex`] of the key of the
/// client certificate that authenticated `csr`'s creation (`spec.extra`
/// [`rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256`], exactly one value), if any.
#[must_use]
pub fn presented_cert_pubkey_sha256(csr: &CertificateSigningRequest) -> Option<&str> {
    match csr
        .spec
        .extra
        .as_ref()?
        .get(rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256)?
        .as_deref()?
    {
        [one] if is_sha256_hex(one) => Some(one.as_str()),
        _ => None,
    }
}

/// The server-stamped fingerprint of the client certificate that
/// authenticated `csr`'s creation (`spec.extra`
/// [`rk_authn::EXTRA_CLIENT_CERT_SHA256`], exactly one value), if any.
#[must_use]
pub fn presented_cert_sha256(csr: &CertificateSigningRequest) -> Option<&str> {
    match csr
        .spec
        .extra
        .as_ref()?
        .get(rk_authn::EXTRA_CLIENT_CERT_SHA256)?
        .as_deref()?
    {
        [one] if is_sha256_hex(one) => Some(one.as_str()),
        _ => None,
    }
}

/// The node binding of a bootstrap request's token (F-326), read from the
/// server-stamped `spec.extra[`[`rk_authn::EXTRA_BOOTSTRAP_NODE_NAME`]`]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenBinding<'a> {
    /// No binding: the token may claim only names nobody holds.
    Unbound,
    /// Bound to exactly this node name.
    Bound(&'a str),
    /// The key is present but not exactly one non-empty name stamped for a
    /// `system:bootstrap:<id>` requester in `system:bootstrappers`: fails
    /// closed (every name is denied).
    Malformed,
}

/// [`TokenBinding`] of `csr` (see the module docs): only a
/// `system:bootstrap:<id>` requester in `system:bootstrappers` can carry a
/// binding, and only as exactly one non-empty value.
#[must_use]
pub fn bootstrap_token_binding(csr: &CertificateSigningRequest) -> TokenBinding<'_> {
    let Some(values) = csr
        .spec
        .extra
        .as_ref()
        .and_then(|e| e.get(rk_authn::EXTRA_BOOTSTRAP_NODE_NAME))
    else {
        return TokenBinding::Unbound;
    };
    let bootstrapper = csr
        .spec
        .username
        .strip_prefix(rk_authn::BOOTSTRAP_USER_PREFIX)
        .is_some_and(|id| !id.is_empty())
        && csr.spec.groups.iter().any(|g| g == GROUP_BOOTSTRAPPERS);
    match values.as_deref() {
        Some([one]) if bootstrapper && !one.is_empty() => TokenBinding::Bound(one),
        _ => TokenBinding::Malformed,
    }
}

impl NodeClaim {
    /// Parses a claim `ConfigMap` (`None`: not a well-formed claim). The
    /// epoch keys are optional (R2 claims predate them); a legacy (R4)
    /// `issuedCertPem` + `issuedRequestSha256` pair is read as one recovery
    /// record.
    #[must_use]
    pub fn from_config_map(cm: &ConfigMap) -> Option<Self> {
        let data = cm.data.as_ref()?;
        let optional = |key: &str| data.get(key).map(String::as_str);
        let mut issued_recoveries: BTreeMap<String, RecoveryEntry> =
            match optional(CLAIM_KEY_ISSUED_RECOVERIES) {
                Some(v) => serde_json::from_str(v).ok()?,
                None => BTreeMap::new(),
            };
        if !issued_recoveries.keys().all(|k| is_sha256_hex(k)) {
            return None;
        }
        if let (Some(pem), Some(request)) = (
            optional(CLAIM_KEY_ISSUED_CERT_PEM),
            optional(CLAIM_KEY_ISSUED_REQUEST_SHA256),
        ) {
            if let Some(rec) = IssuedRecord::backfill(pem).filter(|_| is_sha256_hex(request)) {
                issued_recoveries
                    .entry(request.to_owned())
                    .or_insert_with(|| RecoveryEntry {
                        cert_pem: pem.to_owned(),
                        not_after: rec.fingerprint.not_after,
                    });
            }
        }
        let fingerprints_tracked = match optional(CLAIM_KEY_FINGERPRINTS_TRACKED) {
            Some("true") => true,
            Some(_) => return None,
            None => false,
        };
        Some(Self {
            node: data.get(CLAIM_KEY_NODE)?.clone(),
            csr_uid: data.get(CLAIM_KEY_CSR_UID)?.clone(),
            expires_at: data.get(CLAIM_KEY_EXPIRES_AT)?.parse().ok()?,
            claimed_at: match optional(CLAIM_KEY_CLAIMED_AT) {
                Some(v) => v.parse().ok()?,
                None => 0,
            },
            owner_generation: match optional(CLAIM_KEY_OWNER_GENERATION) {
                Some(v) => v.parse().ok()?,
                None => 0,
            },
            owner_public_key: optional(CLAIM_KEY_OWNER_PUBLIC_KEY)
                .unwrap_or_default()
                .to_owned(),
            cert_fingerprints: parse_fingerprints(
                optional(CLAIM_KEY_CERT_FINGERPRINTS).unwrap_or_default(),
            )?,
            fingerprints_tracked,
            legacy_owner_migration_pending: match optional(CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING)
            {
                // Absent: written before the flag existed (R2-R6), so
                // pending. Even a tracked R6 claim may only have recorded
                // UNRELATED (operator / backfill) certificates, never its
                // owner's; only an explicit `"false"` ends the one-time
                // migration.
                Some("true") | None => true,
                Some("false") => false,
                Some(_) => return None,
            },
            issued_recoveries,
        })
    }

    /// `true` while the legacy owner migration is pending
    /// ([`Self::legacy_owner_migration_pending`]): the claim was persisted
    /// before fingerprints were tracked, so its live owner's certificate was
    /// never recorded. The first self-renewal of `system:node:<node>`
    /// (created at/after `claimedAt`, claim unexpired) authenticated by a
    /// certificate whose server-stamped KEY digest matches `ownerPublicKey`
    /// ([`Self::owner_key_matches`]) pins that certificate's fingerprint
    /// into the current generation ([`ClaimIssuer::SelfRenewal`]) and
    /// clears the flag. Unrelated issuances recorded meanwhile (operator,
    /// backfill) never clear it; a fresh claim or takeover starts a
    /// generation that is not pending, and a certificate of any other key
    /// pair (an earlier owner's) never migrates.
    #[must_use]
    pub const fn is_legacy(&self) -> bool {
        self.legacy_owner_migration_pending
    }

    /// `true` when `presented_key` (a server-stamped
    /// [`rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256`]) is the digest of this
    /// claim's `ownerPublicKey` bytes (never for an empty / malformed
    /// `ownerPublicKey`).
    #[must_use]
    pub fn owner_key_matches(&self, presented_key: &str) -> bool {
        is_sha256_hex(presented_key)
            && unhex(&self.owner_public_key)
                .filter(|k| !k.is_empty())
                .is_some_and(|k| rk_authn::public_key_sha256_hex(&k) == presented_key)
    }

    fn write_into(&self, cm: &mut ConfigMap) {
        cm.metadata
            .labels
            .get_or_insert_with(BTreeMap::new)
            .insert(CLAIM_LABEL.to_owned(), "true".to_owned());
        let mut data = BTreeMap::from([
            (CLAIM_KEY_NODE.to_owned(), self.node.clone()),
            (CLAIM_KEY_CSR_UID.to_owned(), self.csr_uid.clone()),
            (CLAIM_KEY_EXPIRES_AT.to_owned(), self.expires_at.to_string()),
            (CLAIM_KEY_CLAIMED_AT.to_owned(), self.claimed_at.to_string()),
            (
                CLAIM_KEY_OWNER_GENERATION.to_owned(),
                self.owner_generation.to_string(),
            ),
        ]);
        if !self.owner_public_key.is_empty() {
            data.insert(
                CLAIM_KEY_OWNER_PUBLIC_KEY.to_owned(),
                self.owner_public_key.clone(),
            );
        }
        if !self.cert_fingerprints.is_empty() {
            let encoded = self
                .cert_fingerprints
                .iter()
                .map(|f| format!("{}:{}", f.sha256, f.not_after))
                .collect::<Vec<_>>()
                .join(",");
            data.insert(CLAIM_KEY_CERT_FINGERPRINTS.to_owned(), encoded);
        }
        if self.fingerprints_tracked {
            data.insert(CLAIM_KEY_FINGERPRINTS_TRACKED.to_owned(), "true".to_owned());
        }
        data.insert(
            CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING.to_owned(),
            self.legacy_owner_migration_pending.to_string(),
        );
        if !self.issued_recoveries.is_empty() {
            if let Ok(json) = serde_json::to_string(&self.issued_recoveries) {
                data.insert(CLAIM_KEY_ISSUED_RECOVERIES.to_owned(), json);
            }
        }
        cm.data = Some(data);
    }

    /// `true` when a certificate with fingerprint `sha256` was issued in
    /// this claim's CURRENT ownership generation.
    #[must_use]
    pub fn has_fingerprint(&self, sha256: &str) -> bool {
        !sha256.is_empty() && self.cert_fingerprints.iter().any(|f| f.sha256 == sha256)
    }

    /// Records `rec` in the current generation: prunes fingerprints expired
    /// at `now`, appends `rec`'s (once, unless already expired), bounds the list to
    /// [`MAX_CLAIM_FINGERPRINTS`] (earliest-expiring OTHER entry dropped
    /// first: `rec`'s is always kept) and, for a fresh issuance, adds a
    /// recovery record for its request digest (expired records pruned, at
    /// most [`MAX_CLAIM_RECOVERIES`] kept, earliest-expiring other record
    /// dropped first).
    fn record(&mut self, rec: &IssuedRecord, now: i64) {
        self.record_with(rec, now, &[], true);
    }

    /// Records `rec` according to `issuer`'s eviction policy: backfill never
    /// evicts live fingerprints (only inserts when a slot is free after
    /// pruning expired entries, or updates an existing entry's expiry in
    /// place), and a self-renewal protects BOTH its authenticating `presented`
    /// fingerprint and the replacement `rec` from eviction.
    fn record_for(&mut self, issuer: &ClaimIssuer<'_>, rec: &IssuedRecord, now: i64) {
        let allow_evict = issuer.may_evict_fingerprints();
        match issuer.protected_fingerprint() {
            Some(fp) => self.record_with(rec, now, &[fp], allow_evict),
            None => self.record_with(rec, now, &[], allow_evict),
        }
    }

    fn record_with(&mut self, rec: &IssuedRecord, now: i64, protected: &[&str], allow_evict: bool) {
        let kept = rec.fingerprint.sha256.as_str();
        self.cert_fingerprints.retain(|f| f.not_after >= now);
        if rec.fingerprint.not_after >= now {
            if let Some(existing) = self.cert_fingerprints.iter_mut().find(|f| f.sha256 == kept) {
                existing.not_after = existing.not_after.max(rec.fingerprint.not_after);
            } else if allow_evict || self.cert_fingerprints.len() < MAX_CLAIM_FINGERPRINTS {
                self.cert_fingerprints.push(rec.fingerprint.clone());
            }
        }
        // Never evict `rec` itself (it may expire first) or any caller-
        // protected fingerprint (e.g. a self-renewal's authenticating
        // `presented` certificate): both stay usable across restarts.
        if allow_evict {
            while self.cert_fingerprints.len() > MAX_CLAIM_FINGERPRINTS {
                let Some(oldest) = self
                    .cert_fingerprints
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| f.sha256 != kept && !protected.contains(&f.sha256.as_str()))
                    .min_by_key(|(_, f)| f.not_after)
                    .map(|(i, _)| i)
                else {
                    break;
                };
                self.cert_fingerprints.remove(oldest);
            }
        }
        if !self.cert_fingerprints.is_empty() {
            self.fingerprints_tracked = true;
        }
        if let Some((pem, request)) = &rec.issued {
            self.issued_recoveries.insert(
                request.clone(),
                RecoveryEntry {
                    cert_pem: pem.clone(),
                    not_after: rec.fingerprint.not_after,
                },
            );
        }
        self.issued_recoveries.retain(|_, r| r.not_after > now);
        let fresh = rec.issued.as_ref().map(|(_, request)| request);
        while self.issued_recoveries.len() > MAX_CLAIM_RECOVERIES {
            let Some(oldest) = self
                .issued_recoveries
                .iter()
                .filter(|(k, _)| Some(*k) != fresh)
                .min_by_key(|(_, r)| r.not_after)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.issued_recoveries.remove(&oldest);
        }
    }

    /// The claim `ConfigMap` `kube-system/<name>`.
    #[must_use]
    pub fn to_config_map(&self, name: &str) -> ConfigMap {
        let mut cm = ConfigMap {
            metadata: rk_api_meta::ObjectMeta {
                name: name.to_owned(),
                namespace: CLAIM_NAMESPACE.to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            ..ConfigMap::default()
        };
        self.write_into(&mut cm);
        cm
    }

    /// `true` when the request `csr_uid` (with public key `key_hex`, empty
    /// when unknown) is this claim's owner.
    fn owned_by(&self, csr_uid: &str, key_hex: &str) -> bool {
        (!csr_uid.is_empty() && self.csr_uid == csr_uid)
            || (!key_hex.is_empty() && self.owner_public_key == key_hex)
    }
}

/// Lowercase hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ok = write!(s, "{b:02x}");
            s
        })
}

/// Bytes of lowercase hex `s` (`None`: odd length or a non-hex digit).
fn unhex(s: &str) -> Option<Vec<u8>> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    bytes
        .chunks_exact(2)
        .map(|p| match *p {
            [hi, lo] => Some((digit(hi)? << 4) | digit(lo)?),
            _ => None,
        })
        .collect()
}

/// Hex of the (self-signature verified) public key of `csr`'s PKCS#10
/// request (empty when unparseable).
#[must_use]
pub fn request_public_key_hex(csr: &CertificateSigningRequest) -> String {
    csr.spec
        .request
        .as_deref()
        .and_then(|r| rk_authn::parse_csr_pem_first(r).ok())
        .map_or_else(String::new, |p| hex(&p.public_key))
}

/// Result of [`acquire_claim`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimOutcome {
    /// The claim is held by the requesting CSR (freshly created, an
    /// idempotent retry, or an expired claim taken over).
    Ours,
    /// A live claim of another CSR (or a malformed claim) holds the name.
    Theirs(NodeClaim),
}

fn claim_scope() -> NamespaceScope {
    NamespaceScope::Namespaced(CLAIM_NAMESPACE.to_owned())
}

/// Atomically claims `node` for the CSR `csr_uid` until at least
/// `expires_at` (see the module docs): `create` first; on `AlreadyExists`
/// the existing claim decides (same uid: extend if needed, `Ours`; another
/// uid: `Theirs` until it expires at/after `now`, then taken over with a
/// `resourceVersion` precondition). `None` on a transient API error.
pub async fn acquire_claim<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node: &str,
    csr_uid: &str,
    expires_at: i64,
    now: i64,
) -> Option<ClaimOutcome> {
    acquire_claim_with_key(client, ctx, node, csr_uid, "", expires_at, now).await
}

/// [`acquire_claim`] for a request whose public key is `key_hex` (see
/// [`request_public_key_hex`]): a claim recorded for the SAME key is the
/// same owner (its `csrUid` moves to `csr_uid`, keeping `claimedAt` and
/// `ownerGeneration`). A fresh claim starts ownership period
/// `ownerGeneration = 1` at `claimedAt = now`; a takeover of an expired
/// claim starts the next period (`ownerGeneration + 1`, `claimedAt = now`).
pub async fn acquire_claim_with_key<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node: &str,
    csr_uid: &str,
    key_hex: &str,
    expires_at: i64,
    now: i64,
) -> Option<ClaimOutcome> {
    let name = claim_name(node)?;
    let fresh = NodeClaim {
        node: node.to_owned(),
        csr_uid: csr_uid.to_owned(),
        expires_at,
        claimed_at: now,
        owner_generation: 1,
        owner_public_key: key_hex.to_owned(),
        cert_fingerprints: Vec::new(),
        fingerprints_tracked: true,
        legacy_owner_migration_pending: false,
        issued_recoveries: BTreeMap::new(),
    };
    for _ in 0..8 {
        match client
            .create_typed(
                ctx,
                &Kube::new(fresh.to_config_map(&name)),
                &CreateOptions::default(),
            )
            .await
        {
            Ok(_) => return Some(ClaimOutcome::Ours),
            Err(e) if e.is_already_exists() => {}
            Err(_) => return None,
        }
        let mut cm = match client
            .get_typed::<Kube<ConfigMap>>(ctx, claim_scope(), &name, &GetOptions::default())
            .await
        {
            Ok(cm) => cm,
            Err(e) if e.is_not_found() => continue,
            Err(_) => return None,
        };
        let next = match NodeClaim::from_config_map(&cm.0) {
            // Idempotent retry of the same owner (same request, or the
            // same key re-submitted under a new request).
            Some(c) if c.node == node && c.owned_by(csr_uid, key_hex) => {
                if c.expires_at >= expires_at && c.csr_uid == csr_uid {
                    return Some(ClaimOutcome::Ours);
                }
                NodeClaim {
                    csr_uid: csr_uid.to_owned(),
                    expires_at: c.expires_at.max(expires_at),
                    owner_public_key: if key_hex.is_empty() {
                        c.owner_public_key.clone()
                    } else {
                        key_hex.to_owned()
                    },
                    ..c
                }
            }
            Some(c) if c.expires_at >= now || c.node != node => {
                return Some(ClaimOutcome::Theirs(c));
            }
            // Malformed: fail closed (an operator must repair or delete it).
            None => {
                return Some(ClaimOutcome::Theirs(NodeClaim {
                    node: node.to_owned(),
                    csr_uid: String::new(),
                    expires_at: i64::MAX,
                    claimed_at: 0,
                    owner_generation: 0,
                    owner_public_key: String::new(),
                    cert_fingerprints: Vec::new(),
                    fingerprints_tracked: true,
                    legacy_owner_migration_pending: false,
                    issued_recoveries: BTreeMap::new(),
                }));
            }
            // Expired claim of another request: take it over, starting a
            // NEW (tracked) ownership period (no certificate of the old
            // period may renew in it: `fresh` carries no fingerprints and no
            // recovery records).
            Some(old) => NodeClaim {
                owner_generation: old.owner_generation.saturating_add(1),
                ..fresh.clone()
            },
        };
        next.write_into(&mut cm.0);
        // `update_typed` carries the GET's resourceVersion (precondition).
        match client
            .update_typed(ctx, &cm, &UpdateOptions::default())
            .await
        {
            Ok(_) => return Some(ClaimOutcome::Ours),
            Err(e) if e.is_conflict() || e.is_not_found() => {}
            Err(_) => return None,
        }
    }
    None
}

/// Who publishes a kubelet client certificate under a node-identity claim
/// ([`extend_claim`]): decides whether the CURRENT claim owner may still
/// receive it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimIssuer<'a> {
    /// A bootstrap request: it must own the claim (same CSR uid or the same
    /// verified public key).
    Bootstrap {
        /// CSR `metadata.uid`.
        csr_uid: &'a str,
        /// [`request_public_key_hex`] of the request.
        key_hex: &'a str,
    },
    /// A self-renewal (`selfnodeclient`) created at unix `created` by a
    /// caller authenticated with the client certificate of fingerprint
    /// `presented` ([`presented_cert_sha256`], server-stamped; empty when
    /// absent). It is only issued while that certificate was issued in the
    /// claim's CURRENT ownership generation (and that generation began at
    /// or before `created`): a request authenticated with a certificate of
    /// an earlier owner is stale however late it was created. Against an
    /// unexpired LEGACY claim ([`NodeClaim::is_legacy`]) the presented
    /// fingerprint is migrated into the current generation instead — ONLY
    /// when `presented_key` matches the claim's `ownerPublicKey`.
    SelfRenewal {
        /// CSR `metadata.uid`.
        csr_uid: &'a str,
        /// [`request_public_key_hex`] of the request.
        key_hex: &'a str,
        /// CSR `creationTimestamp` (unix seconds).
        created: i64,
        /// Fingerprint of the authenticating client certificate.
        presented: &'a str,
        /// Key digest of the authenticating client certificate
        /// ([`presented_cert_pubkey_sha256`], server-stamped; empty when
        /// absent).
        presented_key: &'a str,
    },
    /// An operator-approved (manual) request: an absent or expired claim
    /// becomes this request's (new ownership period at `now`); a live claim
    /// of another owner keeps its owner and is only extended (the operator
    /// vouched for the certificate, and the name stays blocked for new
    /// bootstrap requests until every issued credential expired).
    Operator {
        /// CSR `metadata.uid`.
        csr_uid: &'a str,
        /// [`request_public_key_hex`] of the request.
        key_hex: &'a str,
    },
    /// Backfill for an ALREADY issued certificate (R2 CSRs issued before
    /// claims covered every issuance) created at unix `created`: only ever
    /// raises `expiresAt` of an existing claim OF THE SAME `nodeName` (a
    /// claim naming another node is stale, never rewritten), or creates one
    /// whose period began at `created`.
    Backfill {
        /// CSR `metadata.uid`.
        csr_uid: &'a str,
        /// [`request_public_key_hex`] of the request.
        key_hex: &'a str,
        /// CSR `creationTimestamp` (unix seconds).
        created: i64,
    },
}

impl ClaimIssuer<'_> {
    const fn owner(&self) -> (&str, &str) {
        match *self {
            Self::Bootstrap { csr_uid, key_hex }
            | Self::SelfRenewal {
                csr_uid, key_hex, ..
            }
            | Self::Operator { csr_uid, key_hex }
            | Self::Backfill {
                csr_uid, key_hex, ..
            } => (csr_uid, key_hex),
        }
    }

    /// The claim this issuer creates when none exists (`Err`: this issuer
    /// may never create one — a self-renewal must prove a certificate of
    /// an EXISTING ownership generation).
    fn fresh(&self, node: &str, not_after: i64, now: i64) -> Result<NodeClaim, String> {
        let (csr_uid, key_hex) = self.owner();
        let claimed_at = match *self {
            Self::SelfRenewal { .. } => {
                return Err(format!(
                    "self-renewal for {node:?} has no node-identity claim recording the \
                     certificate that authenticated it"
                ));
            }
            // The issued certificate's lineage began no later than its request.
            Self::Backfill { created, .. } => created.min(now),
            Self::Bootstrap { .. } | Self::Operator { .. } => now,
        };
        Ok(NodeClaim {
            node: node.to_owned(),
            csr_uid: csr_uid.to_owned(),
            expires_at: not_after,
            claimed_at,
            owner_generation: 1,
            owner_public_key: key_hex.to_owned(),
            cert_fingerprints: Vec::new(),
            fingerprints_tracked: true,
            legacy_owner_migration_pending: false,
            issued_recoveries: BTreeMap::new(),
        })
    }

    /// `true` when a certificate issued for this issuer belongs to `held`'s
    /// CURRENT ownership generation (its fingerprint is recorded there). A
    /// backfill only records certificates requested within that period.
    fn records_into(&self, held: &NodeClaim) -> bool {
        match *self {
            Self::Backfill { created, .. } => created >= held.claimed_at,
            Self::Bootstrap { .. } | Self::SelfRenewal { .. } | Self::Operator { .. } => true,
        }
    }

    /// Extra fingerprint that recording under this issuer must never evict:
    /// a self-renewal keeps its authenticating `presented` certificate
    /// alongside the replacement so a restart before CSR status publication
    /// still passes re-verification.
    const fn protected_fingerprint(&self) -> Option<&str> {
        match *self {
            Self::SelfRenewal { presented, .. } if !presented.is_empty() => Some(presented),
            Self::Bootstrap { .. }
            | Self::SelfRenewal { .. }
            | Self::Operator { .. }
            | Self::Backfill { .. } => None,
        }
    }

    /// `true` when recording under this issuer may evict an existing live
    /// fingerprint at [`MAX_CLAIM_FINGERPRINTS`]. Backfill never evicts live
    /// fingerprints (e.g. a shorter-lived pinned certificate).
    const fn may_evict_fingerprints(&self) -> bool {
        !matches!(self, Self::Backfill { .. })
    }

    /// The claim to write over `held` (`Err`: this issuer's request is
    /// stale and must not be issued; `Ok(None)`: `held` already covers it).
    fn next(
        &self,
        held: Option<NodeClaim>,
        node: &str,
        not_after: i64,
        now: i64,
    ) -> Result<Option<NodeClaim>, String> {
        let (csr_uid, key_hex) = self.owner();
        // A malformed claim covers nothing (also not for a backfill: GC
        // must keep the issued request until a well-formed claim covers it).
        let Some(held) = held else {
            return Err(format!(
                "the node-identity claim of {node:?} is malformed; an operator must repair or \
                 delete it"
            ));
        };
        let extend = |c: NodeClaim| {
            (c.expires_at < not_after || c.node != node).then(|| NodeClaim {
                node: node.to_owned(),
                expires_at: c.expires_at.max(not_after),
                ..c
            })
        };
        match *self {
            Self::Bootstrap { .. } => {
                if held.node == node && held.owned_by(csr_uid, key_hex) {
                    Ok(extend(held))
                } else {
                    Err(format!(
                        "node identity {node:?} is now claimed by another request (csr uid {:?}, \
                         ownership generation {})",
                        held.csr_uid, held.owner_generation
                    ))
                }
            }
            Self::SelfRenewal {
                created,
                presented,
                presented_key,
                ..
            } => {
                // Legacy migration: a claim persisted before fingerprints
                // were tracked never recorded its live owner's certificate;
                // the first authenticated self-renewal of that owner — its
                // certificate's server-stamped KEY digest matches
                // `ownerPublicKey`, so no other key pair (e.g. an earlier
                // owner's, after an interrupted takeover) can pin itself —
                // pins the server-stamped fingerprint into the CURRENT
                // generation (written under the read's resourceVersion).
                let migrate = held.node == node
                    && held.is_legacy()
                    && is_sha256_hex(presented)
                    && held.owner_key_matches(presented_key)
                    && held.expires_at >= now
                    && held.claimed_at <= created;
                if held.node != node || !(held.has_fingerprint(presented) || migrate) {
                    Err(format!(
                        "stale self-renewal: node identity {node:?} is in ownership generation {} \
                         (csr uid {:?}), and the client certificate that created this request \
                         (sha256 {presented:?}) was not issued in that generation",
                        held.owner_generation, held.csr_uid
                    ))
                } else if held.claimed_at > created {
                    Err(format!(
                        "stale self-renewal: node identity {node:?} was claimed by a new owner at \
                         unix {} (ownership generation {}, csr uid {:?}) after this request was \
                         created at unix {created}",
                        held.claimed_at, held.owner_generation, held.csr_uid
                    ))
                } else if migrate {
                    let mut pinned = held;
                    pinned.fingerprints_tracked = true;
                    pinned.legacy_owner_migration_pending = false;
                    if !pinned.has_fingerprint(presented) {
                        pinned.cert_fingerprints.push(CertFingerprint {
                            sha256: presented.to_owned(),
                            not_after: pinned.expires_at,
                        });
                    }
                    Ok(Some(extend(pinned.clone()).unwrap_or(pinned)))
                } else {
                    Ok(extend(held))
                }
            }
            Self::Operator { .. } => {
                if held.expires_at < now && !held.owned_by(csr_uid, key_hex) {
                    Ok(Some(NodeClaim {
                        owner_generation: held.owner_generation.saturating_add(1),
                        ..self.fresh(node, not_after, now)?
                    }))
                } else {
                    Ok(extend(held))
                }
            }
            // A claim naming ANOTHER node never covers this certificate
            // (and is never rewritten to name this one): GC keeps the
            // issued request.
            Self::Backfill { .. } if held.node != node => Err(format!(
                "the node-identity claim of {node:?} names another node {:?}; an operator must \
                 repair or delete it",
                held.node
            )),
            Self::Backfill { .. } => Ok(extend(held)),
        }
    }
}

/// Result of [`extend_claim`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtendOutcome {
    /// The claim now covers the certificate (or already did), verified
    /// against the claim's CURRENT owner / ownership period.
    Covered,
    /// The certificate must NOT be published: the claim belongs to another
    /// owner (or ownership period) than the request.
    Stale(String),
    /// A transient API error (the caller retries).
    Transient,
}

/// Makes the claim of `node` cover a certificate valid until `not_after`
/// for `issuer`, BEFORE that certificate is published: the claim is read,
/// its CURRENT owner / ownership period is verified for `issuer` (see
/// [`ClaimIssuer`]), `record` (the certificate's fingerprint, and for a
/// fresh issuance its exact PEM + request digest) is recorded in the
/// current ownership generation, and any change is written with the read's
/// `resourceVersion` as precondition, so an owner change between the check
/// and the write is re-verified rather than overwritten. A claim that
/// already covers `not_after` and records `record` needs no write.
pub async fn extend_claim<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node: &str,
    issuer: ClaimIssuer<'_>,
    record: Option<&IssuedRecord>,
    not_after: i64,
    now: i64,
) -> ExtendOutcome {
    let Some(name) = claim_name(node) else {
        return ExtendOutcome::Stale(format!(
            "node name {node:?} is not a claimable DNS subdomain"
        ));
    };
    for _ in 0..8 {
        let mut cm = match client
            .get_typed::<Kube<ConfigMap>>(ctx, claim_scope(), &name, &GetOptions::default())
            .await
        {
            Ok(cm) => cm,
            Err(e) if e.is_not_found() => {
                let mut fresh = match issuer.fresh(node, not_after, now) {
                    Ok(fresh) => fresh,
                    Err(why) => return ExtendOutcome::Stale(why),
                };
                if let Some(rec) = record.filter(|_| issuer.records_into(&fresh)) {
                    fresh.record_for(&issuer, rec, now);
                }
                match client
                    .create_typed(
                        ctx,
                        &Kube::new(fresh.to_config_map(&name)),
                        &CreateOptions::default(),
                    )
                    .await
                {
                    Ok(_) => return ExtendOutcome::Covered,
                    Err(e) if e.is_already_exists() => continue,
                    Err(_) => return ExtendOutcome::Transient,
                }
            }
            Err(_) => return ExtendOutcome::Transient,
        };
        let held = NodeClaim::from_config_map(&cm.0);
        let next = match issuer.next(held.clone(), node, not_after, now) {
            Err(why) => return ExtendOutcome::Stale(why),
            Ok(next) => next,
        };
        let Some(held) = held else {
            return ExtendOutcome::Stale(format!(
                "the node-identity claim of {node:?} is malformed"
            ));
        };
        let mut next = next.unwrap_or_else(|| held.clone());
        if let Some(rec) = record.filter(|_| issuer.records_into(&next)) {
            next.record_for(&issuer, rec, now);
        }
        if next == held {
            return ExtendOutcome::Covered;
        }
        next.write_into(&mut cm.0);
        // `update_typed` carries the GET's resourceVersion (precondition).
        match client
            .update_typed(ctx, &cm, &UpdateOptions::default())
            .await
        {
            Ok(_) => return ExtendOutcome::Covered,
            Err(e) if e.is_conflict() || e.is_not_found() => {}
            Err(_) => return ExtendOutcome::Transient,
        }
    }
    ExtendOutcome::Transient
}

/// Why [`pin_installed_certificate`] refused to pin (nothing was written).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinError {
    /// The input is not an X.509 certificate (PEM or DER), or not a
    /// kubelet CLIENT leaf (a CA, or no `clientAuth` extended key usage).
    MalformedCertificate(String),
    /// The certificate's subject is not `CN=system:node:<node>` in
    /// `O=system:nodes`.
    WrongSubject {
        /// The required subject CN.
        expected: String,
        /// The certificate's subject CN (empty when absent).
        found: String,
    },
    /// The certificate is expired (or not yet valid) at `now`.
    NotValid {
        /// The certificate's `notBefore` (unix seconds).
        not_before: i64,
        /// The certificate's `notAfter` (unix seconds).
        not_after: i64,
        /// The instant it was checked at (unix seconds).
        now: i64,
    },
    /// The certificate does not chain to the supplied cluster CA.
    Untrusted(String),
    /// The node has no node-identity claim.
    ClaimNotFound,
    /// The claim is malformed or names another node.
    ClaimMalformed(String),
    /// The claim's `ownerGeneration` is not the expected one (a takeover
    /// happened since the operator inspected it).
    StaleOwnerGeneration {
        /// The generation the operator pinned against.
        expected: u64,
        /// The claim's current generation.
        actual: u64,
    },
    /// The claim's `resourceVersion` is not the expected one (it was
    /// modified since the operator read it), or none was given.
    Conflict {
        /// The `resourceVersion` the operator pinned against.
        expected: String,
    },
    /// Any other API error (retry after re-reading the claim).
    Api(String),
}

impl core::fmt::Display for PinError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MalformedCertificate(why) => write!(f, "malformed certificate: {why}"),
            Self::WrongSubject { expected, found } => write!(
                f,
                "certificate subject CN {found:?} is not {expected:?} in O={NODES_GROUP}"
            ),
            Self::NotValid {
                not_before,
                not_after,
                now,
            } => write!(
                f,
                "certificate is not valid at unix {now} (notBefore {not_before}, notAfter \
                 {not_after})"
            ),
            Self::Untrusted(why) => write!(f, "certificate is not issued by the cluster CA: {why}"),
            Self::ClaimNotFound => f.write_str("the node has no node-identity claim"),
            Self::ClaimMalformed(why) => write!(f, "the node-identity claim is malformed: {why}"),
            Self::StaleOwnerGeneration { expected, actual } => write!(
                f,
                "stale ownerGeneration: expected {expected}, the claim is in generation {actual}"
            ),
            Self::Conflict { expected } => write!(
                f,
                "the node-identity claim changed since resourceVersion {expected:?} was read \
                 (or none was given); re-read it and retry"
            ),
            Self::Api(why) => write!(f, "API error: {why}"),
        }
    }
}

impl std::error::Error for PinError {}

/// Verifies `cert` — the client certificate INSTALLED on node `node` (a
/// PEM file, e.g. the kubelet client cert + key file, whose first
/// `CERTIFICATE` block is the leaf and the rest intermediates; or one DER
/// certificate) — and returns its fingerprint + `notAfter`. Requires
/// subject `CN=system:node:<node>` in `O=system:nodes`, a non-CA
/// `clientAuth` leaf, validity at `now`, and — when `cluster_ca_pem` is
/// given — a verified chain to that CA (exactly the API server's X.509
/// client authentication).
pub fn verify_installed_certificate(
    cert: &[u8],
    node: &str,
    cluster_ca_pem: Option<&str>,
    now: i64,
) -> Result<CertFingerprint, PinError> {
    let malformed = |e: &dyn core::fmt::Display| PinError::MalformedCertificate(e.to_string());
    let ders = match core::str::from_utf8(cert) {
        Ok(text) if text.contains("-----BEGIN") => {
            rk_authn::decode_pem_all(text, "CERTIFICATE").map_err(|e| malformed(&e))?
        }
        _ => vec![cert.to_vec()],
    };
    let Some((leaf, intermediates)) = ders.split_first() else {
        return Err(malformed(&"no CERTIFICATE block"));
    };
    let parsed = rk_authn::parse_certificate(leaf).map_err(|e| malformed(&e))?;
    if parsed.is_ca() || !parsed.has_eku_extension() || !parsed.has_client_auth_eku() {
        return Err(malformed(&"not a client-auth leaf certificate"));
    }
    let expected = format!("{NODE_CN_PREFIX}{node}");
    let found = parsed.subject_cn.clone().unwrap_or_default();
    if found != expected || !parsed.subject_orgs.iter().any(|o| o == NODES_GROUP) {
        return Err(PinError::WrongSubject { expected, found });
    }
    if now < parsed.not_before_unix || now >= parsed.not_after_unix {
        return Err(PinError::NotValid {
            not_before: parsed.not_before_unix,
            not_after: parsed.not_after_unix,
            now,
        });
    }
    if let Some(ca) = cluster_ca_pem {
        let bundle =
            rk_authn::CaBundle::from_pem(ca).map_err(|e| PinError::Untrusted(e.to_string()))?;
        let inter: Vec<&[u8]> = intermediates.iter().map(Vec::as_slice).collect();
        rk_authn::X509Authenticator::new(bundle)
            .authenticate_der(leaf, &inter, &rk_authn::FixedClock::new(now))
            .map_err(|e| PinError::Untrusted(e.to_string()))?;
    }
    Ok(CertFingerprint {
        sha256: rk_authn::sha256_hex(leaf),
        not_after: parsed.not_after_unix,
    })
}

impl NodeClaim {
    /// This claim with the verified installed certificate `installed`
    /// ([`verify_installed_certificate`]) pinned into its CURRENT ownership
    /// generation, which must be `expected_owner_generation`: fingerprint
    /// recorded (expired ones pruned at `now`), tracked, legacy owner
    /// migration ended, `expiresAt` raised to cover the certificate. Owner,
    /// `claimedAt`, `ownerPublicKey` and generation are kept.
    pub fn pin_installed(
        &self,
        node: &str,
        installed: &CertFingerprint,
        expected_owner_generation: u64,
        now: i64,
    ) -> Result<Self, PinError> {
        if self.node != node {
            return Err(PinError::ClaimMalformed(format!(
                "the claim of {node:?} names another node {:?}",
                self.node
            )));
        }
        if self.owner_generation != expected_owner_generation {
            return Err(PinError::StaleOwnerGeneration {
                expected: expected_owner_generation,
                actual: self.owner_generation,
            });
        }
        let mut pinned = self.clone();
        pinned.record(
            &IssuedRecord {
                fingerprint: installed.clone(),
                issued: None,
            },
            now,
        );
        pinned.fingerprints_tracked = true;
        pinned.legacy_owner_migration_pending = false;
        pinned.expires_at = pinned.expires_at.max(installed.not_after);
        Ok(pinned)
    }
}

/// What [`pin_installed_certificate`] pins, and the compare-and-swap it is
/// guarded by.
#[derive(Clone, Copy, Debug)]
pub struct PinRequest<'a> {
    /// The node whose claim is pinned.
    pub node: &'a str,
    /// The certificate installed on the node (see
    /// [`verify_installed_certificate`]).
    pub certificate: &'a [u8],
    /// The cluster CA PEM to verify the certificate's chain against.
    pub cluster_ca_pem: Option<&'a str>,
    /// The claim's `ownerGeneration` as the operator inspected it.
    pub expected_owner_generation: u64,
    /// The claim's `metadata.resourceVersion` as the operator read it
    /// (required: never an unconditional write).
    pub expected_resource_version: &'a str,
}

/// Result of a successful [`pin_installed_certificate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinOutcome {
    /// The claim as persisted.
    pub claim: NodeClaim,
    /// The pinned certificate.
    pub fingerprint: CertFingerprint,
    /// The claim's new `resourceVersion`.
    pub resource_version: String,
}

/// Operator / upgrade path for a legacy node whose key ROTATED (an R4
/// self-renewal generated a fresh key while the claim kept the bootstrap
/// `ownerPublicKey`, and the renewal CSR was since garbage-collected): the
/// automatic legacy migration rightly refuses its certificate (key
/// mismatch), so an operator pins the certificate installed on the node
/// into its claim ([`NodeClaim::pin_installed`]) after verifying it
/// ([`verify_installed_certificate`]). The write is a compare-and-swap on
/// BOTH `expected_owner_generation` and `expected_resource_version` (sent
/// as the update's `resourceVersion` precondition): a takeover or any other
/// modification since the operator read the claim fails with
/// [`PinError::StaleOwnerGeneration`] / [`PinError::Conflict`] instead of
/// being overwritten. Afterwards the node renews as itself.
pub async fn pin_installed_certificate<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    req: &PinRequest<'_>,
    now: i64,
) -> Result<PinOutcome, PinError> {
    let fingerprint =
        verify_installed_certificate(req.certificate, req.node, req.cluster_ca_pem, now)?;
    if req.expected_resource_version.is_empty() {
        return Err(PinError::Conflict {
            expected: String::new(),
        });
    }
    let Some(name) = claim_name(req.node) else {
        return Err(PinError::ClaimNotFound);
    };
    let mut cm = match client
        .get_typed::<Kube<ConfigMap>>(ctx, claim_scope(), &name, &GetOptions::default())
        .await
    {
        Ok(cm) => cm,
        Err(e) if e.is_not_found() => return Err(PinError::ClaimNotFound),
        Err(e) => return Err(PinError::Api(e.to_string())),
    };
    let Some(held) = NodeClaim::from_config_map(&cm.0) else {
        return Err(PinError::ClaimMalformed(
            "an operator must repair or delete it".to_owned(),
        ));
    };
    // The generation is checked against THIS snapshot, so it must be the
    // exact revision the operator inspected; the write then keeps the
    // fetched resourceVersion as its precondition.
    if cm.0.metadata.resource_version != req.expected_resource_version {
        return Err(PinError::Conflict {
            expected: req.expected_resource_version.to_owned(),
        });
    }
    let pinned = held.pin_installed(req.node, &fingerprint, req.expected_owner_generation, now)?;
    pinned.write_into(&mut cm.0);
    match client
        .update_typed(ctx, &cm, &UpdateOptions::default())
        .await
    {
        Ok(updated) => Ok(PinOutcome {
            claim: pinned,
            fingerprint,
            resource_version: updated.0.metadata.resource_version,
        }),
        Err(e) if e.is_conflict() => Err(PinError::Conflict {
            expected: req.expected_resource_version.to_owned(),
        }),
        Err(e) if e.is_not_found() => Err(PinError::ClaimNotFound),
        Err(e) => Err(PinError::Api(e.to_string())),
    }
}

/// The node name (`system:node:<name>` subject) and `notAfter` (unix
/// seconds) of an issued kubelet client certificate PEM (its first block).
#[must_use]
pub fn issued_node_identity(pem: &[u8]) -> Option<(String, i64)> {
    let text = core::str::from_utf8(pem).ok()?;
    let ders = rk_authn::decode_pem_all(text, "CERTIFICATE").ok()?;
    let cert = rk_authn::parse_certificate(ders.first()?).ok()?;
    let node = cert.subject_cn.as_deref()?.strip_prefix(NODE_CN_PREFIX)?;
    (!node.is_empty()).then(|| (node.to_owned(), cert.not_after_unix))
}

/// Ensures an ALREADY issued kubelet client certificate of `csr` is
/// covered by a durable, WELL-FORMED claim while it may still be valid
/// (`now < notAfter + CLAIM_SLACK`, see [`ClaimIssuer::Backfill`]): R2
/// requests issued before every issuance was claimed get their claim
/// backfilled before CSR garbage collection may delete them.
/// [`ExtendOutcome::Covered`] when covered (or nothing to cover);
/// [`ExtendOutcome::Stale`] when no well-formed claim covers it (e.g. a
/// malformed claim `ConfigMap`, which is never treated as covering);
/// [`ExtendOutcome::Transient`] on a transient API error.
pub async fn backfill_issued_claim<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    csr: &CertificateSigningRequest,
    now: i64,
) -> ExtendOutcome {
    if csr.spec.signer_name != SIGNER_KUBE_APISERVER_CLIENT_KUBELET {
        return ExtendOutcome::Covered;
    }
    let Some(pem) = csr.status.certificate.as_deref().filter(|c| !c.is_empty()) else {
        return ExtendOutcome::Covered;
    };
    let Some((node, not_after)) = issued_node_identity(pem) else {
        return ExtendOutcome::Covered;
    };
    let slack = i64::try_from(CLAIM_SLACK.as_secs()).unwrap_or(i64::MAX);
    if now >= not_after.saturating_add(slack) || claim_name(&node).is_none() {
        return ExtendOutcome::Covered;
    }
    let key_hex = request_public_key_hex(csr);
    let issuer = ClaimIssuer::Backfill {
        csr_uid: &csr.metadata.uid,
        key_hex: &key_hex,
        created: csr.metadata.creation_timestamp.unix_seconds(),
    };
    let record = core::str::from_utf8(pem)
        .ok()
        .and_then(IssuedRecord::backfill);
    extend_claim(client, ctx, &node, issuer, record.as_ref(), not_after, now).await
}

/// The `DeleteOptions` of a GC delete of `csr`: `uid` + `resourceVersion`
/// preconditions taken from the inspected snapshot (`None` when the
/// snapshot lacks either, which is never deleted).
#[must_use]
pub fn gc_delete_options(csr: &CertificateSigningRequest) -> Option<DeleteOptions> {
    let (uid, rv) = (&csr.metadata.uid, &csr.metadata.resource_version);
    (!uid.is_empty() && !rv.is_empty()).then(|| DeleteOptions {
        preconditions: Some(Box::new(Preconditions {
            uid: Some(uid.clone()),
            resource_version: Some(rv.clone()),
        })),
        ..DeleteOptions::default()
    })
}

/// CSR garbage collection of one request ([`gc_due`] at unix `now`): an
/// issued kubelet client request is deleted only AFTER a well-formed
/// claim covering its certificate is confirmed persisted
/// ([`backfill_issued_claim`] is [`ExtendOutcome::Covered`]), so deleting
/// it never makes a still-valid identity claimable. The delete carries the
/// inspected snapshot's `uid` + `resourceVersion` as preconditions
/// ([`gc_delete_options`]): a request modified or re-created since is left
/// alone (`409 Conflict`) and re-evaluated on the next sweep. `true` when
/// deleted.
pub async fn collect_csr_at<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &CsrControllerConfig,
    csr: &CertificateSigningRequest,
    now: i64,
) -> bool {
    if !gc_due(csr, now, cfg) {
        return false;
    }
    let Some(opts) = gc_delete_options(csr) else {
        return false;
    };
    if backfill_issued_claim(client, ctx, csr, now).await != ExtendOutcome::Covered {
        return false;
    }
    // A conflict (or any error) skips the delete: re-evaluated next sweep.
    client
        .delete_typed::<CsrObj>(ctx, NamespaceScope::Cluster, &csr.metadata.name, &opts)
        .await
        .is_ok()
}

/// The auto-approval verdict for `csr` ignoring node-identity claims:
/// `Some((reason, message))` to approve, `None` to leave it pending.
#[must_use]
pub fn approval_decision(
    csr: &CertificateSigningRequest,
    cfg: &CsrControllerConfig,
) -> Option<(&'static str, &'static str)> {
    approval_path(csr, cfg).map(|(path, _)| approval_message(path))
}

/// `true` when `other` (a CSR other than `name`) carries an issued kubelet
/// client certificate for `system:node:<node>`.
fn issued_for_node(other: &CertificateSigningRequest, name: &str, node: &str) -> bool {
    other.metadata.name != name
        && other.spec.signer_name == SIGNER_KUBE_APISERVER_CLIENT_KUBELET
        && other
            .status
            .certificate
            .as_ref()
            .is_some_and(|c| !c.is_empty())
        && other
            .spec
            .request
            .as_deref()
            .and_then(|r| rk_authn::parse_csr_pem_first(r).ok())
            .and_then(|p| p.subject_cn)
            .is_some_and(|cn| cn.strip_prefix(NODE_CN_PREFIX) == Some(node))
}

/// `Some(true)` when the identity `system:node:<node>` is already held: a
/// `Node` named `node` exists, or another CSR (not `name`) was already
/// issued a kubelet client certificate for it. `None` when the Node or CSR
/// read fails for any reason other than "not found" (the caller retries).
pub async fn node_identity_claimed<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node: &str,
    name: &str,
) -> Option<bool> {
    let held = node_identity_holders(client, ctx, node, name).await?;
    Some(held.node_uid.is_some() || held.issued_elsewhere)
}

/// Who already holds the identity `system:node:<node>`
/// ([`node_identity_holders`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeIdentityHolders {
    /// `metadata.uid` of the existing `Node` named `node`, if any.
    pub node_uid: Option<String>,
    /// Another CSR (not the requesting one) was issued a kubelet client
    /// certificate for `node`.
    pub issued_elsewhere: bool,
}

/// [`NodeIdentityHolders`] of `node` for the request `name`; `None` on a
/// read error other than "not found" (the caller retries).
pub async fn node_identity_holders<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node: &str,
    name: &str,
) -> Option<NodeIdentityHolders> {
    let node_uid = match client
        .get_typed::<Kube<Node>>(ctx, NamespaceScope::Cluster, node, &GetOptions::default())
        .await
    {
        Ok(n) => Some(n.0.metadata.uid),
        Err(e) if e.is_not_found() => None,
        Err(_) => return None,
    };
    let csrs = client
        .list_typed::<CsrObj>(ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .ok()?;
    Some(NodeIdentityHolders {
        node_uid,
        issued_elsewhere: csrs.items.iter().any(|c| issued_for_node(&c.0, name, node)),
    })
}

/// Validates and signs an approved `csr`: the issued certificate, a
/// reason the request is invalid for its signer (the caller records a
/// `Failed` condition), or [`SignOutcome::NotOurs`] for foreign signers.
#[derive(Debug, PartialEq, Eq)]
pub enum SignOutcome {
    /// PEM certificate to store in `status.certificate`.
    Issued {
        /// PEM certificate.
        pem: String,
        /// Certificate `notAfter` (unix seconds).
        not_after_unix: i64,
    },
    /// The approved request is invalid for its signer.
    Failed(String),
    /// Signing failed for a reason other than the request (e.g. the CA is
    /// not valid at the controller's clock): leave the request untouched
    /// and retry it later (upstream returns the error to its work queue).
    Retry(String),
    /// Not a signer this controller serves.
    NotOurs,
}

/// The lifetime a certificate issued for `csr` gets:
/// `min(spec.expirationSeconds, max)` clamped to at least [`MIN_DURATION`],
/// where `max` is [`CsrControllerConfig::client_max_duration`] for
/// `kubernetes.io/kube-apiserver-client` and
/// [`CsrControllerConfig::max_duration`] for the kubelet signers (`max`
/// also when `expirationSeconds` is unset).
#[must_use]
pub fn issued_validity(csr: &CertificateSigningRequest, cfg: &CsrControllerConfig) -> Duration {
    let max = if csr.spec.signer_name == SIGNER_KUBE_APISERVER_CLIENT {
        cfg.client_max_duration
    } else {
        cfg.max_duration
    };
    let requested = csr
        .spec
        .expiration_seconds
        .and_then(|s| u64::try_from(s).ok())
        .map_or(max, Duration::from_secs);
    requested.clamp(MIN_DURATION, max.max(MIN_DURATION))
}

/// Upstream `PermissiveSigningPolicy.Short`: a certificate living at least
/// this long has its `notAfter` backdated by the `notBefore` skew.
pub const SHORT_LIVED: Duration = Duration::from_secs(8 * 3600);

/// Upstream `validAPIServerClientUsages`: every usage is `digital
/// signature`, `key encipherment` or `client auth`, and `client auth` is
/// present.
///
/// # Errors
/// Upstream's message for the first offending usage, or for the missing
/// `client auth`.
pub fn validate_kube_apiserver_client_usages(usages: &[String]) -> Result<(), String> {
    use rk_authn::csr::usages::{CLIENT_AUTH, DIGITAL_SIGNATURE, KEY_ENCIPHERMENT};
    let mut has_client_auth = false;
    for u in usages {
        match u.as_str() {
            DIGITAL_SIGNATURE | KEY_ENCIPHERMENT => {}
            CLIENT_AUTH => has_client_auth = true,
            other => return Err(format!("invalid usage for client certificate: {other}")),
        }
    }
    if has_client_auth {
        Ok(())
    } else {
        Err(format!(
            "missing required usage for client certificate: {CLIENT_AUTH}"
        ))
    }
}

/// The certificate the `kubernetes.io/kube-apiserver-client` signer issues
/// for an approved, signature-verified `parsed` request (upstream v1.37.3
/// `isKubeAPIServerClient` + `authority.Sign` with
/// `PermissiveSigningPolicy{Backdate: 5m, Short: 8h}`):
///
/// * the usages must pass [`validate_kube_apiserver_client_usages`] (the
///   only check: like upstream, the subject is not validated, so a request
///   without a `CN` is signed too);
/// * the subject is the request's as Go `pkix.Name` re-encodes it
///   ([`LeafCertSpec::from_request`]): `CN`, every `O`, `OU`, `C`, `ST`,
///   `L`, `street`, `postalCode` and `serialNumber`;
/// * the request's DNS, e-mail, IP and URI SANs are carried over;
/// * the certificate is never a CA (`BasicConstraints cA = FALSE`, also when
///   the request asks for `cA = TRUE`: upstream discards every requested
///   extension), with extended key usage `clientAuth` and the `KeyUsage`
///   bits of the requested usages;
/// * lifetime `validity` ([`issued_validity`]: `spec.expirationSeconds`
///   clamped to `[10 min, client_max_duration]`, the maximum when unset),
///   `notBefore` backdated 5 min, and `notAfter = now + validity - 5 min`
///   when `validity` is at least [`SHORT_LIVED`], otherwise
///   `now + validity`; never past the CA's own `notAfter`.
///
/// Like upstream, subject attributes outside `pkix.Name`'s standard set
/// (e.g. the Kubernetes user `UID`, an `emailAddress` attribute) are not
/// carried.
///
/// # Errors
/// The `Failed` condition message.
pub fn kube_apiserver_client_spec(
    parsed: &ParsedCsr,
    usages: &[String],
    validity: Duration,
) -> Result<LeafCertSpec, String> {
    validate_kube_apiserver_client_usages(usages)?;
    let skew = rk_authn::DEFAULT_NOT_BEFORE_SKEW_SECS;
    let secs = if validity >= SHORT_LIVED {
        validity.as_secs().saturating_sub(skew)
    } else {
        validity.as_secs()
    };
    Ok(LeafCertSpec::from_request(parsed)
        .with_usages(LeafKeyUsage::ClientAuth)
        .with_validity_secs(secs)
        .with_not_before_skew_secs(skew))
}

/// Signs `csr` with `ca` (see the module docs).
#[must_use]
pub fn sign_request(
    ca: &ClusterCa,
    csr: &CertificateSigningRequest,
    cfg: &CsrControllerConfig,
) -> SignOutcome {
    sign_request_at(ca, csr, cfg, &SystemClock)
}

/// [`sign_request`] at `clock`'s time.
#[must_use]
pub fn sign_request_at(
    ca: &ClusterCa,
    csr: &CertificateSigningRequest,
    cfg: &CsrControllerConfig,
    clock: &dyn rk_authn::Clock,
) -> SignOutcome {
    let signer = csr.spec.signer_name.as_str();
    if signer != SIGNER_KUBE_APISERVER_CLIENT_KUBELET
        && signer != SIGNER_KUBELET_SERVING
        && signer != SIGNER_KUBE_APISERVER_CLIENT
    {
        return SignOutcome::NotOurs;
    }
    let Some(request) = csr.spec.request.as_deref() else {
        return SignOutcome::Failed("spec.request is empty".to_owned());
    };
    let parsed = match rk_authn::parse_csr_pem_first(request) {
        Ok(p) => p,
        // Upstream `signer.go:168-171` returns the parse error to its work
        // queue: a stored request Go cannot parse (a request subject value
        // Go refuses, accepted by a release before rc17) stays readable,
        // is retried with backoff, and is never signed nor marked Failed.
        Err(e) => {
            return SignOutcome::Retry(format!("unable to parse csr {:?}: {e}", csr.metadata.name));
        }
    };
    let validity = issued_validity(csr, cfg);
    let spec = if signer == SIGNER_KUBE_APISERVER_CLIENT {
        match kube_apiserver_client_spec(&parsed, &csr.spec.usages, validity) {
            Ok(spec) => spec,
            Err(e) => return SignOutcome::Failed(e),
        }
    } else if signer == SIGNER_KUBE_APISERVER_CLIENT_KUBELET {
        match rk_authn::validate_kubelet_client_csr(&parsed, &csr.spec.usages) {
            Ok(node) => LeafCertSpec::client(
                format!("{NODE_CN_PREFIX}{node}"),
                vec![NODES_GROUP.to_owned()],
            )
            .with_validity_secs(validity.as_secs()),
            Err(e) => return SignOutcome::Failed(e),
        }
    } else {
        match rk_authn::validate_kubelet_serving_csr(&parsed, &csr.spec.usages) {
            Ok(node) => {
                let mut spec = LeafCertSpec::server(
                    format!("{NODE_CN_PREFIX}{node}"),
                    parsed.dns_names.clone(),
                    parsed.ip_addresses.clone(),
                );
                spec.organizations = vec![NODES_GROUP.to_owned()];
                spec.with_usages(LeafKeyUsage::ServerAuth)
                    .with_validity_secs(validity.as_secs())
            }
            Err(e) => return SignOutcome::Failed(e),
        }
    }
    .with_csr_usages(&csr.spec.usages);
    let signed = if signer == SIGNER_KUBE_APISERVER_CLIENT {
        // Upstream `PermissiveSigningPolicy.apply`: `!now.Before(signerNotAfter)`
        // is a signing error (retried), judged on the same clock sample the
        // certificate is then issued at, so a leaf clipped to an expiring CA
        // is never issued.
        let now = clock.now_unix_secs();
        if now >= ca.not_after_unix() {
            return SignOutcome::Retry(format!(
                "signing failed: the signer has expired: notAfter={}",
                ca.not_after_unix()
            ));
        }
        ca.sign_spki(&spec, &parsed.spki_der, &rk_authn::FixedClock::new(now))
    } else {
        ca.sign_spki(&spec, &parsed.spki_der, clock)
    };
    match signed {
        Ok(issued) => SignOutcome::Issued {
            pem: issued.cert_pem,
            not_after_unix: issued.not_after_unix,
        },
        // Upstream `signer.handle` returns a signing error for a retry
        // (`Failed` is only for `isRequestForSignerFn` refusals).
        Err(e) if signer == SIGNER_KUBE_APISERVER_CLIENT => {
            SignOutcome::Retry(format!("signing failed: {e}"))
        }
        Err(e) => SignOutcome::Failed(format!("signing failed: {e}")),
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn condition(type_: &str, reason: &str, message: &str) -> CertificateSigningRequestCondition {
    let now = Time::from_unix_seconds(unix_now());
    CertificateSigningRequestCondition {
        type_: type_.to_owned(),
        status: "True".to_owned(),
        reason: reason.to_owned(),
        message: message.to_owned(),
        last_update_time: now,
        last_transition_time: now,
    }
}

/// The controller's request identity.
#[must_use]
pub fn csr_controller_identity() -> Identity {
    let mut id = Identity::new(CSR_CONTROLLER_USER);
    id.groups = vec!["system:authenticated".to_owned()];
    id
}

/// A positive node-identity verdict ([`identity_verdict`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityGrant {
    /// A fresh bootstrap identity or a valid self-renewal.
    Granted,
    /// A node-bound bootstrap token adopts the EXISTING `Node` of its bound
    /// name (F-326): the `Node`'s `metadata.uid`.
    Adopted {
        /// `metadata.uid` of the adopted `Node`.
        node_uid: String,
    },
}

/// Bootstrap verdict for `node`: `Ok(_)` when the requesting CSR holds
/// (or just acquired) the node-identity claim, `Err(message)` to deny /
/// fail it. `None` on a transient API error (the caller retries). A
/// node-bound token ([`bootstrap_token_binding`]) may only ever claim its
/// bound name, and for it an existing `Node` is adopted
/// ([`IdentityGrant::Adopted`]) instead of denied.
async fn bootstrap_identity_verdict<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &CsrControllerConfig,
    csr: &CertificateSigningRequest,
    node: &str,
    now: i64,
) -> Option<Result<IdentityGrant, String>> {
    let binding = bootstrap_token_binding(csr);
    match binding {
        TokenBinding::Unbound => {}
        TokenBinding::Bound(bound) if bound == node => {}
        TokenBinding::Bound(bound) => {
            return Some(Err(format!(
                "the bootstrap token of {:?} is bound to node {bound:?} and may not request \
                 the identity of node {node:?}",
                csr.spec.username
            )));
        }
        TokenBinding::Malformed => {
            return Some(Err(format!(
                "the bootstrap token node binding of {:?} is malformed",
                csr.spec.username
            )));
        }
    }
    if cfg.reserved_node_names.iter().any(|r| r == node) {
        return Some(Err(format!(
            "node name {node:?} is reserved (the control plane's own node) and can never \
             be claimed with a bootstrap token"
        )));
    }
    if claim_name(node).is_none() {
        return Some(Err(format!(
            "node name {node:?} is not a claimable DNS subdomain"
        )));
    }
    let held = node_identity_holders(client, ctx, node, &csr.metadata.name).await?;
    if held.issued_elsewhere {
        return Some(Err(format!(
            "node identity {node:?} was already issued a client certificate to another \
             request; the node must renew with its own client certificate"
        )));
    }
    let grant = match (held.node_uid, binding) {
        (None, _) => IdentityGrant::Granted,
        (Some(node_uid), TokenBinding::Bound(_)) => IdentityGrant::Adopted { node_uid },
        (Some(_), _) => {
            return Some(Err(
                "a bootstrap token may not request the identity of an existing node; \
                 the node must renew with its own client certificate (or re-join with a \
                 bootstrap token bound to this node name: `<id>.<secret> node=<name>`)"
                    .to_owned(),
            ));
        }
    };
    let validity =
        i64::try_from((issued_validity(csr, cfg) + CLAIM_SLACK).as_secs()).unwrap_or(i64::MAX);
    let expires_at = now.saturating_add(validity);
    let key_hex = request_public_key_hex(csr);
    match acquire_claim_with_key(
        client,
        ctx,
        node,
        &csr.metadata.uid,
        &key_hex,
        expires_at,
        now,
    )
    .await?
    {
        ClaimOutcome::Ours => Some(Ok(grant)),
        ClaimOutcome::Theirs(c) => Some(Err(format!(
            "node identity {node:?} is claimed by another request (csr uid {:?}) until \
             unix {}",
            c.csr_uid, c.expires_at
        ))),
    }
}

/// Self-renewal (`selfnodeclient`) verdict for `node`: `Err(message)`
/// unless the client certificate that authenticated `csr`'s creation
/// (server-stamped [`presented_cert_sha256`]) was issued in the claim's
/// CURRENT ownership generation (and that generation began no later than
/// the request), so a renewal by an earlier owner — however late it was
/// created — is never approved / issued. No claim, or a malformed one,
/// fails closed. A LEGACY claim ([`NodeClaim::is_legacy`]) is migrated
/// first: the presented fingerprint is pinned into its current generation
/// with the read's `resourceVersion` as precondition (a conflict is
/// transient and re-evaluated). `None` on a transient API error.
async fn self_renewal_verdict<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    csr: &CertificateSigningRequest,
    node: &str,
    now: i64,
) -> Option<Result<IdentityGrant, String>> {
    if csr
        .spec
        .username
        .strip_prefix(NODE_CN_PREFIX)
        .is_none_or(|n| n != node)
    {
        return Some(Err(format!(
            "self-renewal requester {:?} does not match node identity {node:?}",
            csr.spec.username
        )));
    }
    let Some(name) = claim_name(node) else {
        return Some(Err(format!(
            "node name {node:?} is not a claimable DNS subdomain"
        )));
    };
    let mut cm = match client
        .get_typed::<Kube<ConfigMap>>(ctx, claim_scope(), &name, &GetOptions::default())
        .await
    {
        Ok(cm) => cm,
        Err(e) if e.is_not_found() => {
            return Some(Err(format!(
                "self-renewal for {node:?} has no node-identity claim recording the certificate \
                 that authenticated it"
            )));
        }
        Err(_) => return None,
    };
    let key_hex = request_public_key_hex(csr);
    let issuer = ClaimIssuer::SelfRenewal {
        csr_uid: &csr.metadata.uid,
        key_hex: &key_hex,
        created: csr.metadata.creation_timestamp.unix_seconds(),
        presented: presented_cert_sha256(csr).unwrap_or_default(),
        presented_key: presented_cert_pubkey_sha256(csr).unwrap_or_default(),
    };
    // `not_after = i64::MIN`: only the owner / epoch check matters here; a
    // returned claim is a legacy migration to persist.
    match issuer.next(NodeClaim::from_config_map(&cm.0), node, i64::MIN, now) {
        Err(why) => Some(Err(why)),
        Ok(None) => Some(Ok(IdentityGrant::Granted)),
        Ok(Some(pinned)) => {
            pinned.write_into(&mut cm.0);
            // `update_typed` carries the GET's resourceVersion (precondition).
            client
                .update_typed(ctx, &cm, &UpdateOptions::default())
                .await
                .ok()
                .map(|_| Ok(IdentityGrant::Granted))
        }
    }
}

/// The node-identity verdict of an auto-approvable request on `path`
/// ([`bootstrap_identity_verdict`] / [`self_renewal_verdict`]).
async fn identity_verdict<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &CsrControllerConfig,
    csr: &CertificateSigningRequest,
    path: ApprovalPath,
    node: &str,
    now: i64,
) -> Option<Result<IdentityGrant, String>> {
    match path {
        ApprovalPath::Bootstrap => {
            bootstrap_identity_verdict(client, ctx, cfg, csr, node, now).await
        }
        ApprovalPath::SelfNode => self_renewal_verdict(client, ctx, csr, node, now).await,
    }
}

/// Covers the freshly signed kubelet client certificate `pem` of `csr`
/// with the claim of the node its subject names ([`extend_claim`], owner
/// verified for the requester class) and records it there (fingerprint in
/// the current ownership generation, exact PEM + request digest) BEFORE it
/// is published: `Some(None)` when covered (or not a kubelet client
/// certificate), `Some(Some(why))` when the certificate must not be
/// published, `None` on a transient API error.
async fn claim_for_issuance<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    csr: &CertificateSigningRequest,
    requester: Option<&(ApprovalPath, String)>,
    pem: &str,
    now: i64,
) -> Option<Option<String>> {
    if csr.spec.signer_name != SIGNER_KUBE_APISERVER_CLIENT_KUBELET {
        return Some(None);
    }
    let Some((node, not_after)) = issued_node_identity(pem.as_bytes()) else {
        return Some(Some(
            "issued certificate has no system:node subject".to_owned(),
        ));
    };
    let Some(record) = IssuedRecord::issuance(csr, pem) else {
        return Some(Some(
            "issued certificate or request is unparseable".to_owned(),
        ));
    };
    let key_hex = request_public_key_hex(csr);
    let (csr_uid, created) = (
        csr.metadata.uid.as_str(),
        csr.metadata.creation_timestamp.unix_seconds(),
    );
    let resolved = requester
        .map(|(p, _)| *p)
        .or_else(|| effective_requester_path(csr).map(|(p, _)| p));
    let issuer = match resolved {
        Some(ApprovalPath::Bootstrap) => ClaimIssuer::Bootstrap {
            csr_uid,
            key_hex: &key_hex,
        },
        Some(ApprovalPath::SelfNode) => ClaimIssuer::SelfRenewal {
            csr_uid,
            key_hex: &key_hex,
            created,
            presented: presented_cert_sha256(csr).unwrap_or_default(),
            presented_key: presented_cert_pubkey_sha256(csr).unwrap_or_default(),
        },
        None => ClaimIssuer::Operator {
            csr_uid,
            key_hex: &key_hex,
        },
    };
    match extend_claim(client, ctx, &node, issuer, Some(&record), not_after, now).await {
        ExtendOutcome::Covered => Some(None),
        ExtendOutcome::Stale(why) => Some(Some(why)),
        ExtendOutcome::Transient => None,
    }
}

/// The certificate ALREADY issued for `csr`'s exact PKCS#10 request, when
/// the current claim of `node` holds a recovery record for that request's
/// digest ([`CLAIM_KEY_ISSUED_RECOVERIES`], any of them — a later
/// operator-approved issuance for the node never displaces it) and it is
/// still valid at `now`: an
/// agent that crashed after its (renewal or bootstrap) request was issued,
/// whose request was then garbage-collected and whose old certificate
/// expired, re-creates the exact pending request with its bootstrap
/// credentials and gets back that EXACT certificate (never a fresh one,
/// never a longer validity; the certificate is useless without the
/// request's private key). `Some(None)`: nothing to recover; `None`: a
/// transient API error.
pub async fn recoverable_certificate<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    csr: &CertificateSigningRequest,
    node: &str,
    now: i64,
) -> Option<Option<String>> {
    let Some(name) = claim_name(node) else {
        return Some(None);
    };
    let cm = match client
        .get_typed::<Kube<ConfigMap>>(ctx, claim_scope(), &name, &GetOptions::default())
        .await
    {
        Ok(cm) => cm,
        Err(e) if e.is_not_found() => return Some(None),
        Err(_) => return None,
    };
    let Some(claim) = NodeClaim::from_config_map(&cm.0) else {
        return Some(None);
    };
    let Some(request) = request_sha256(csr) else {
        return Some(None);
    };
    let Some(entry) = claim.issued_recoveries.get(&request) else {
        return Some(None);
    };
    if claim.node != node {
        return Some(None);
    }
    let pem = entry.cert_pem.as_str();
    let still_valid = (|| {
        let der = rk_authn::decode_pem_all(pem, "CERTIFICATE").ok()?;
        let der = der.first()?;
        let cert = rk_authn::parse_certificate(der).ok()?;
        let parsed = rk_authn::parse_csr_pem_first(csr.spec.request.as_deref()?).ok()?;
        let subject_ok = cert.subject_cn.as_deref()?.strip_prefix(NODE_CN_PREFIX) == Some(node);
        Some(
            subject_ok
                && cert.subject_public_key == parsed.public_key
                && now < cert.not_after_unix
                && entry.not_after == cert.not_after_unix
                && claim.expires_at >= cert.not_after_unix
                && claim.has_fingerprint(&rk_authn::sha256_hex(der)),
        )
    })()
    .unwrap_or(false);
    Some(still_valid.then(|| pem.to_owned()))
}

/// Outcome of one [`reconcile_csr_at`] step.
enum Step {
    /// Return this result.
    Return(bool),
    /// Conflict: re-read the request and retry.
    Retry,
    /// Continue with approval / signing.
    Proceed,
}

/// Upstream `sarApprover.recognizers`: returns the candidate `(ApprovalPath,
/// subresource, node)` checks to evaluate via `SubjectAccessReview` in order
/// (`selfnodeclient` first when `spec.username == CN`, then `nodeclient`).
fn csr_sar_candidates(
    csr: &CertificateSigningRequest,
    cfg: &CsrControllerConfig,
) -> Vec<(ApprovalPath, &'static str, String)> {
    if is_finished(csr) || is_approved(csr) {
        return Vec::new();
    }
    if csr.spec.signer_name != SIGNER_KUBE_APISERVER_CLIENT_KUBELET {
        return Vec::new();
    }
    let Some(req) = csr.spec.request.as_deref() else {
        return Vec::new();
    };
    let Ok(parsed) = rk_authn::parse_csr_pem(req) else {
        return Vec::new();
    };
    let Ok(node) = rk_authn::validate_kubelet_client_csr(&parsed, &csr.spec.usages) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(2);
    if csr
        .spec
        .username
        .strip_prefix(NODE_CN_PREFIX)
        .is_some_and(|n| n == node)
    {
        out.push((ApprovalPath::SelfNode, "selfnodeclient", node.to_owned()));
    }
    let is_bootstrapper = csr.spec.groups.iter().any(|g| g == GROUP_BOOTSTRAPPERS);
    if cfg.approve_bootstrap || !is_bootstrapper {
        out.push((ApprovalPath::Bootstrap, "nodeclient", node.to_owned()));
    }
    out
}

/// Evaluates `create certificates.k8s.io/certificatesigningrequests/<subresource>`
/// for `csr`'s recorded requester via `SubjectAccessReview` (upstream
/// `pkg/controller/certificates/approver/sarapprove.go:120`).
async fn authorize_csr_subresource<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    csr: &CertificateSigningRequest,
    subresource: &str,
) -> Result<bool, rk_client_api::ClientError> {
    let sar = Kube::new(SubjectAccessReview {
        spec: SubjectAccessReviewSpec {
            user: csr.spec.username.clone(),
            uid: csr.spec.uid.clone(),
            groups: csr.spec.groups.clone(),
            extra: csr.spec.extra.clone(),
            resource_attributes: Some(Box::new(ResourceAttributes {
                group: "certificates.k8s.io".to_owned(),
                version: "*".to_owned(),
                resource: "certificatesigningrequests".to_owned(),
                subresource: subresource.to_owned(),
                verb: "create".to_owned(),
                ..ResourceAttributes::default()
            })),
            ..SubjectAccessReviewSpec::default()
        },
        ..SubjectAccessReview::default()
    });
    let reply = client
        .create_typed(ctx, &sar, &CreateOptions::default())
        .await?;
    Ok(reply.0.status.allowed)
}

fn approval_message(path: ApprovalPath) -> (&'static str, &'static str) {
    match path {
        ApprovalPath::SelfNode => (REASON_AUTO_APPROVED, MSG_AUTO_APPROVE_SELF_NODE),
        ApprovalPath::Bootstrap => (REASON_AUTO_APPROVED, MSG_AUTO_APPROVE_NODE_CLIENT),
    }
}

/// A bootstrap request (pending or approved), or an already-approved
/// self-renewal, for the EXACT request whose certificate was already
/// issued (recorded on the current claim, [`recoverable_certificate`])
/// gets that certificate back — approved (if not yet) and published —
/// even when the `Node` exists or the self-renewal's authenticating
/// certificate has since expired and been pruned from the claim.
async fn recover_step<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &CsrControllerConfig,
    target: &ObjectRef,
    csr: &mut CsrObj,
    requester: Option<&(ApprovalPath, String)>,
    now: i64,
) -> Step {
    let approved = is_approved(&csr.0);
    let candidate = if approved {
        requester.cloned()
    } else {
        approval_path(&csr.0, cfg)
    };
    let node = match candidate {
        Some((ApprovalPath::Bootstrap, node)) if !cfg.reserved_node_names.contains(&node) => node,
        Some((ApprovalPath::SelfNode, node)) if approved => node,
        _ => return Step::Proceed,
    };
    let Some(recovered) = recoverable_certificate(client, ctx, &csr.0, &node, now).await else {
        return Step::Return(false);
    };
    let Some(pem) = recovered else {
        return Step::Proceed;
    };
    if !approved {
        match authorize_csr_subresource(client, ctx, &csr.0, "nodeclient").await {
            Ok(true) => {}
            Ok(false) => return Step::Proceed,
            Err(_) => return Step::Return(false),
        }
        csr.0.status.conditions.push(condition(
            "Approved",
            REASON_RECOVERED,
            "Auto approving kubelet client certificate: re-publishing the still-valid \
             certificate already issued for this exact request.",
        ));
        match client
            .update_subresource_typed(
                ctx,
                target,
                &Subresource::Custom("approval".to_owned()),
                &*csr,
                &UpdateOptions::default(),
            )
            .await
        {
            Ok(updated) => *csr = updated,
            Err(e) if e.is_conflict() => return Step::Retry,
            Err(_) => return Step::Return(false),
        }
    }
    csr.0.status.certificate = Some(pem.into_bytes());
    match client
        .update_status(ctx, &*csr, &UpdateOptions::default())
        .await
    {
        Ok(_) => Step::Return(true),
        Err(e) if e.is_conflict() => Step::Retry,
        Err(_) => Step::Return(false),
    }
}

/// One reconcile pass over `name`: approve (if policy allows), then sign.
/// Returns `false` on a transient API error (the caller retries on the
/// next event / resync).
pub async fn reconcile_csr<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    ca: &ClusterCa,
    cfg: &CsrControllerConfig,
    name: &str,
) -> bool {
    reconcile_csr_at(client, ctx, ca, cfg, name, unix_now()).await
}

/// How a reconcile pass over one request ended, for [`CsrRetryQueue`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconcileOutcome {
    /// Nothing left to do (written, finished, gone or not ours).
    Done,
    /// A transient API error or an unfinished claim step: retried after
    /// [`CSR_RETRY_INTERVAL`].
    Retry,
    /// Signing failed transiently ([`SignOutcome::Retry`]): retried with
    /// exponential backoff, as upstream requeues a `handle` error.
    SigningRetry,
}

/// [`reconcile_csr_at`] telling a signing error apart from other retries.
pub async fn reconcile_csr_outcome_at<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    ca: &ClusterCa,
    cfg: &CsrControllerConfig,
    name: &str,
    now: i64,
) -> ReconcileOutcome {
    let mut signing_retry = false;
    if reconcile_csr_inner(client, ctx, ca, cfg, name, now, &mut signing_retry).await {
        ReconcileOutcome::Done
    } else if signing_retry {
        ReconcileOutcome::SigningRetry
    } else {
        ReconcileOutcome::Retry
    }
}

/// Fixed delay before a [`ReconcileOutcome::Retry`] is retried.
pub const CSR_RETRY_INTERVAL: Duration = Duration::from_secs(1);
/// First delay after a signing error (upstream
/// `ItemExponentialFailureRateLimiter` base, 200 ms).
pub const CSR_SIGNING_BACKOFF_BASE: Duration = Duration::from_millis(200);
/// Cap of the signing-error backoff (upstream 1000 s).
pub const CSR_SIGNING_BACKOFF_MAX: Duration = Duration::from_secs(1000);

/// Per-request retry schedule of [`run_csr_controller`]. A request whose
/// signing keeps failing is retried after 200 ms, 400 ms, ... up to 1000 s
/// (upstream signer workqueue's per-item exponential backoff), other
/// retries after [`CSR_RETRY_INTERVAL`]; [`ReconcileOutcome::Done`] forgets
/// the request and its failure count.
#[derive(Debug, Default)]
pub struct CsrRetryQueue {
    /// name -> (next attempt, consecutive signing failures).
    entries: BTreeMap<String, (tokio::time::Instant, u32)>,
}

impl CsrRetryQueue {
    /// Records how a pass over `name` ended at `now`.
    pub fn record(&mut self, name: &str, outcome: ReconcileOutcome, now: tokio::time::Instant) {
        let failures = self.entries.get(name).map_or(0, |e| e.1);
        let (delay, failures) = match outcome {
            ReconcileOutcome::Done => {
                self.entries.remove(name);
                return;
            }
            ReconcileOutcome::Retry => (CSR_RETRY_INTERVAL, failures),
            ReconcileOutcome::SigningRetry => {
                let factor = 1u32.checked_shl(failures).unwrap_or(u32::MAX);
                let delay = CSR_SIGNING_BACKOFF_BASE
                    .checked_mul(factor)
                    .map_or(CSR_SIGNING_BACKOFF_MAX, |d| d.min(CSR_SIGNING_BACKOFF_MAX));
                (delay, failures.saturating_add(1))
            }
        };
        self.entries
            .insert(name.to_owned(), (now + delay, failures));
    }

    /// Forgets `name` and its failure count (the request was deleted, so a
    /// new request reusing the name starts afresh).
    pub fn forget(&mut self, name: &str) {
        self.entries.remove(name);
    }

    /// When the earliest retry is due, if any.
    #[must_use]
    pub fn next_due(&self) -> Option<tokio::time::Instant> {
        self.entries.values().map(|e| e.0).min()
    }

    /// The requests due at `now` (each stays queued until [`Self::record`]).
    #[must_use]
    pub fn due(&self, now: tokio::time::Instant) -> Vec<String> {
        self.entries
            .iter()
            .filter(|(_, e)| e.0 <= now)
            .map(|(n, _)| n.clone())
            .collect()
    }
}

/// Sleeps until `deadline`, or forever without one.
async fn sleep_until_due(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => core::future::pending().await,
    }
}

/// Evaluates `SubjectAccessReview` across the candidate auto-approval
/// subresources for an unapproved CSR, creates/verifies the node identity
/// claim, and writes the `Approved`/`Denied` condition to `/approval`.
async fn approve_pending_step<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &CsrControllerConfig,
    target: &ObjectRef,
    csr: &mut CsrObj,
    now: i64,
) -> Result<(ApprovalPath, String), Step> {
    let mut authorized = None;
    for (path, subresource, node) in csr_sar_candidates(&csr.0, cfg) {
        match authorize_csr_subresource(client, ctx, &csr.0, subresource).await {
            Ok(true) => {
                authorized = Some((path, node));
                break;
            }
            Ok(false) => continue,
            Err(_) => return Err(Step::Return(false)),
        }
    }
    let Some((path, node)) = authorized else {
        return Err(Step::Return(true));
    };
    // The claim is durably created BEFORE the approval is written.
    let Some(verdict) = identity_verdict(client, ctx, cfg, &csr.0, path, &node, now).await else {
        return Err(Step::Return(false));
    };
    let denied = verdict.is_err();
    if denied
        && path == ApprovalPath::Bootstrap
        && csr
            .0
            .spec
            .groups
            .iter()
            .any(|g| g == rk_client_api::GROUP_SYSTEM_MASTERS)
    {
        // A cluster-admin (`system:masters`) submitting a kubelet-client CSR
        // for an already-claimed node must not be auto-denied as a bootstrap
        // hijacker; leave it pending for explicit operator `/approval`.
        return Err(Step::Return(true));
    }
    let adopted = match &verdict {
        Ok(IdentityGrant::Adopted { node_uid }) => Some(node_uid.clone()),
        _ => None,
    };
    csr.0.status.conditions.push(match verdict {
        Err(message) => condition("Denied", REASON_NODE_IDENTITY_CLAIMED, &message),
        Ok(IdentityGrant::Adopted { .. }) => condition(
            "Approved",
            REASON_NODE_BOUND_ADOPTION,
            &adoption_message(&csr.0.spec.username, &node),
        ),
        Ok(IdentityGrant::Granted) => {
            let (reason, message) = approval_message(path);
            condition("Approved", reason, message)
        }
    });
    match client
        .update_subresource_typed(
            ctx,
            target,
            &Subresource::Custom("approval".to_owned()),
            csr,
            &UpdateOptions::default(),
        )
        .await
    {
        Ok(updated) => *csr = updated,
        Err(e) if e.is_conflict() => return Err(Step::Retry),
        Err(_) => return Err(Step::Return(false)),
    }
    if denied {
        return Err(Step::Return(true));
    }
    if let Some(node_uid) = adopted {
        record_adoption_event(client, ctx, &csr.0, &node, &node_uid).await;
    }
    Ok((path, node))
}

/// The `Approved` message of a node-bound adoption (F-326).
fn adoption_message(requester: &str, node: &str) -> String {
    format!(
        "Auto approving kubelet client certificate: node-bound bootstrap token {requester:?} \
         adopts the existing Node {node:?} (its labels, taints, podCIDR and pods are kept)"
    )
}

/// Records a best-effort `NodeIdentityAdopted` `Event` on the adopted
/// `Node` (namespace `default`, as upstream records cluster-scoped
/// objects' events). The durable record is the CSR's
/// [`REASON_NODE_BOUND_ADOPTION`] condition (and the audit log entry of its
/// approval write); a failed Event write never blocks the approval.
async fn record_adoption_event<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    csr: &CertificateSigningRequest,
    node: &str,
    node_uid: &str,
) {
    let now = Time::from_unix_seconds(unix_now());
    let mut ev = rk_api_core::Event::default();
    ev.metadata.name = format!("node-adopted.{}", csr.metadata.uid);
    ev.metadata.namespace = "default".to_owned();
    ev.involved_object = rk_api_core::ObjectReference {
        kind: "Node".to_owned(),
        name: node.to_owned(),
        uid: node_uid.to_owned(),
        api_version: "v1".to_owned(),
        ..rk_api_core::ObjectReference::default()
    };
    ev.reason = EVENT_REASON_NODE_ADOPTED.to_owned();
    ev.message = format!(
        "{} (CertificateSigningRequest {:?})",
        adoption_message(&csr.spec.username, node),
        csr.metadata.name
    );
    ev.type_ = "Normal".to_owned();
    ev.source = rk_api_core::EventSource {
        component: "certificate-controller".to_owned(),
        host: String::new(),
    };
    ev.reporting_component = "certificate-controller".to_owned();
    ev.first_timestamp = now;
    ev.last_timestamp = now;
    ev.count = 1;
    let _ignored = client
        .create_typed(ctx, &Kube::new(ev), &CreateOptions::default())
        .await;
}

/// [`reconcile_csr`] with an explicit unix `now` for claim expiry.
pub async fn reconcile_csr_at<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    ca: &ClusterCa,
    cfg: &CsrControllerConfig,
    name: &str,
    now: i64,
) -> bool {
    let mut signing_retry = false;
    reconcile_csr_inner(client, ctx, ca, cfg, name, now, &mut signing_retry).await
}

/// [`reconcile_csr_at`]; sets `signing_retry` when it returns `false`
/// because signing failed transiently.
#[allow(clippy::too_many_arguments)]
async fn reconcile_csr_inner<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    ca: &ClusterCa,
    cfg: &CsrControllerConfig,
    name: &str,
    now: i64,
    signing_retry: &mut bool,
) -> bool {
    for _ in 0..5 {
        let mut csr = match client
            .get_typed::<CsrObj>(ctx, NamespaceScope::Cluster, name, &GetOptions::default())
            .await
        {
            Ok(c) => c,
            Err(e) if e.is_not_found() => return true,
            Err(_) => return false,
        };
        if is_finished(&csr.0) {
            // An issued kubelet client certificate (also one issued before
            // every issuance was claimed) keeps a durable claim while valid
            // (a claim that cannot cover it is retried by GC, not here).
            return backfill_issued_claim(client, ctx, &csr.0, now).await
                != ExtendOutcome::Transient;
        }
        let target = ObjectRef::new(
            <CsrObj as rk_client_api::ResourceObject>::gvr(),
            NamespaceScope::Cluster,
            name,
        );
        let requester = effective_requester_path(&csr.0);
        match recover_step(client, ctx, cfg, &target, &mut csr, requester.as_ref(), now).await {
            Step::Return(done) => return done,
            Step::Retry => continue,
            Step::Proceed => {}
        }
        let mut effective_requester = requester;
        if !is_approved(&csr.0) {
            match approve_pending_step(client, ctx, cfg, &target, &mut csr, now).await {
                Ok(pair) => effective_requester = Some(pair),
                Err(Step::Return(done)) => return done,
                Err(Step::Retry) => continue,
                Err(Step::Proceed) => {}
            }
        } else if let Some((path, node)) = &effective_requester {
            // An approved bootstrap request (e.g. a retry after interrupted
            // issuance) must STILL hold its claim before it is signed; an
            // approved self-renewal must still belong to the CURRENT
            // ownership period.
            match identity_verdict(client, ctx, cfg, &csr.0, *path, node, now).await {
                Some(Ok(_)) => {}
                Some(Err(why)) => {
                    csr.0.status.conditions.push(condition(
                        "Failed",
                        REASON_NODE_IDENTITY_CLAIMED,
                        &why,
                    ));
                    match client
                        .update_status(ctx, &csr, &UpdateOptions::default())
                        .await
                    {
                        Ok(_) => return true,
                        Err(e) if e.is_conflict() => continue,
                        Err(_) => return false,
                    }
                }
                None => return false,
            }
        }
        match sign_request(ca, &csr.0, cfg) {
            SignOutcome::NotOurs => return true,
            // Nothing is written; the retry queue backs the request off.
            SignOutcome::Retry(_) => {
                *signing_retry = true;
                return false;
            }
            SignOutcome::Issued { pem, .. } => {
                // EVERY kubelet client certificate (bootstrap, self-renewal
                // or operator-approved) is covered by the claim of the node
                // named in the ISSUED certificate for its full validity,
                // verified against the claim's CURRENT owner, BEFORE the
                // certificate becomes visible (independent of CSR GC).
                let Some(stale) = claim_for_issuance(
                    client,
                    ctx,
                    &csr.0,
                    effective_requester.as_ref(),
                    &pem,
                    now,
                )
                .await
                else {
                    return false;
                };
                match stale {
                    Some(why) => csr.0.status.conditions.push(condition(
                        "Failed",
                        REASON_NODE_IDENTITY_CLAIMED,
                        &why,
                    )),
                    None => csr.0.status.certificate = Some(pem.into_bytes()),
                }
            }
            SignOutcome::Failed(why) => {
                csr.0
                    .status
                    .conditions
                    .push(condition("Failed", "SignerValidationFailure", &why));
            }
        }
        match client
            .update_status(ctx, &csr, &UpdateOptions::default())
            .await
        {
            Ok(_) => return true,
            Err(e) if e.is_conflict() => {}
            Err(_) => return false,
        }
    }
    false
}

/// Runs the approver + signer over a CSR informer until `shutdown`.
/// `ready_tx` is signalled once the informer cache has synced.
pub async fn run_csr_controller<C>(
    client: C,
    ca: Arc<ClusterCa>,
    cfg: CsrControllerConfig,
    ready_tx: Option<tokio::sync::oneshot::Sender<bool>>,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(csr_controller_identity())
        .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER);
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new().with_request_context(ctx.clone()),
    );
    let sub = SubscriptionConfig::new(256)
        .with_overflow_policy(OverflowPolicy::Wait)
        .with_initial_snapshot(true);
    let started = factory.informer::<CsrObj>().ok().and_then(|inf| {
        let s = inf.subscribe(sub).ok()?;
        factory.start().ok().map(|h| (inf, s, h))
    });
    let Some((informer, mut events, handle)) = started else {
        if let Some(tx) = ready_tx {
            let _sent = tx.send(false);
        }
        return;
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => false,
        res = handle.wait_for_cache_sync() => res.is_ok(),
    };
    if let Some(tx) = ready_tx {
        let _sent = tx.send(synced);
    }
    if !synced {
        handle.shutdown_and_join().await;
        return;
    }
    let mut gc = tokio::time::interval(cfg.gc_interval.max(Duration::from_millis(10)));
    let mut queue = CsrRetryQueue::default();
    loop {
        let name = tokio::select! {
            () = shutdown.cancelled() => break,
            _ = gc.tick() => {
                let now = unix_now();
                for c in informer.lister().snapshot().list_all() {
                    // An issued kubelet client request is deleted only once
                    // its claim is confirmed persisted (retried next sweep).
                    let _gone = collect_csr_at(&client, &ctx, &cfg, &c.0, now).await;
                }
                None
            }
            ev = events.recv() => match ev {
                Some(InformerEvent::Added(c) | InformerEvent::Resync(c)) => Some(c.0.metadata.name.clone()),
                Some(InformerEvent::Modified { new, .. }) => Some(new.0.metadata.name.clone()),
                Some(InformerEvent::Deleted(c)) => {
                    queue.forget(&c.0.metadata.name);
                    None
                }
                None => break,
            },
            () = sleep_until_due(queue.next_due()) => {
                for n in queue.due(tokio::time::Instant::now()) {
                    let outcome = reconcile_csr_outcome_at(&client, &ctx, &ca, &cfg, &n, unix_now()).await;
                    queue.record(&n, outcome, tokio::time::Instant::now());
                }
                None
            }
        };
        if let Some(name) = name {
            let outcome =
                reconcile_csr_outcome_at(&client, &ctx, &ca, &cfg, &name, unix_now()).await;
            queue.record(&name, outcome, tokio::time::Instant::now());
        }
    }
    handle.shutdown_and_join().await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rk_api_certificates::CertificateSigningRequestSpec;
    use rk_authn::{CaBootstrapConfig, csr::usages};

    use super::*;

    fn csr(cn_node: &str, user: &str, groups: &[&str], signer: &str) -> CertificateSigningRequest {
        let g = rk_authn::generate_node_client_csr(cn_node).unwrap();
        CertificateSigningRequest {
            spec: CertificateSigningRequestSpec {
                request: Some(g.csr_pem.into_bytes()),
                signer_name: signer.to_owned(),
                usages: vec![
                    usages::DIGITAL_SIGNATURE.to_owned(),
                    usages::CLIENT_AUTH.to_owned(),
                ],
                username: user.to_owned(),
                groups: groups.iter().map(|g| (*g).to_owned()).collect(),
                expiration_seconds: Some(3600),
                ..CertificateSigningRequestSpec::default()
            },
            ..CertificateSigningRequest::default()
        }
    }

    #[test]
    fn approval_policy() {
        let cfg = CsrControllerConfig::default();
        let client = SIGNER_KUBE_APISERVER_CLIENT_KUBELET;
        // Self rotation.
        let c = csr("a", "system:node:a", &[NODES_GROUP], client);
        assert!(approval_decision(&c, &cfg).is_some());
        // Bootstrap token.
        let c = csr(
            "a",
            "system:bootstrap:abcdef",
            &[GROUP_BOOTSTRAPPERS],
            client,
        );
        assert!(approval_decision(&c, &cfg).is_some());
        let no_bootstrap = CsrControllerConfig {
            approve_bootstrap: false,
            ..cfg.clone()
        };
        assert!(approval_decision(&c, &no_bootstrap).is_none());
        // Node B asking for node A's identity: never approved.
        let c = csr("a", "system:node:b", &[NODES_GROUP], client);
        assert!(approval_decision(&c, &cfg).is_none());
        // Arbitrary user.
        let c = csr("a", "alice", &["devs"], client);
        assert!(approval_decision(&c, &cfg).is_none());
        // Serving and foreign signers are not auto-approved.
        let c = csr("a", "system:node:a", &[NODES_GROUP], SIGNER_KUBELET_SERVING);
        assert!(approval_decision(&c, &cfg).is_none());
    }

    /// F-326: the node binding is read only from the server-stamped
    /// `spec.extra` of a `system:bootstrap:<id>` requester in
    /// `system:bootstrappers`, as exactly one non-empty value; anything
    /// else carrying the key fails closed.
    #[test]
    fn bootstrap_token_binding_is_strict() {
        let signer = SIGNER_KUBE_APISERVER_CLIENT_KUBELET;
        let with_extra = |user: &str, groups: &[&str], v: Option<Vec<&str>>| {
            let mut c = csr("n1", user, groups, signer);
            c.spec.extra = Some(BTreeMap::from([(
                rk_authn::EXTRA_BOOTSTRAP_NODE_NAME.to_owned(),
                v.map(|v| v.into_iter().map(str::to_owned).collect()),
            )]));
            c
        };
        let boot = "system:bootstrap:abcdef";
        let plain = csr("n1", boot, &[GROUP_BOOTSTRAPPERS], signer);
        assert_eq!(bootstrap_token_binding(&plain), TokenBinding::Unbound);
        let c = with_extra(boot, &[GROUP_BOOTSTRAPPERS], Some(vec!["n1"]));
        assert_eq!(bootstrap_token_binding(&c), TokenBinding::Bound("n1"));
        for bad in [
            with_extra(boot, &[GROUP_BOOTSTRAPPERS], Some(vec![])),
            with_extra(boot, &[GROUP_BOOTSTRAPPERS], Some(vec![""])),
            with_extra(boot, &[GROUP_BOOTSTRAPPERS], Some(vec!["n1", "n2"])),
            with_extra(boot, &[GROUP_BOOTSTRAPPERS], None),
            with_extra(boot, &["system:authenticated"], Some(vec!["n1"])),
            with_extra("system:node:n1", &[NODES_GROUP], Some(vec!["n1"])),
            with_extra(
                "system:bootstrap:",
                &[GROUP_BOOTSTRAPPERS],
                Some(vec!["n1"]),
            ),
        ] {
            assert_eq!(bootstrap_token_binding(&bad), TokenBinding::Malformed);
        }
        // The adoption reason is recognized as a bootstrap approval.
        let mut approved = c.clone();
        approved.status.conditions.push(condition(
            "Approved",
            REASON_NODE_BOUND_ADOPTION,
            &adoption_message(boot, "n1"),
        ));
        assert_eq!(
            approved_condition_path(&approved, "n1"),
            Some(ApprovalPath::Bootstrap)
        );
    }

    #[test]
    fn approval_paths_and_gc_deadlines() {
        let cfg = CsrControllerConfig::default();
        let client = SIGNER_KUBE_APISERVER_CLIENT_KUBELET;
        let c = csr("a", "system:node:a", &[NODES_GROUP], client);
        assert_eq!(
            approval_path(&c, &cfg),
            Some((ApprovalPath::SelfNode, "a".to_owned()))
        );
        let mut b = csr(
            "a",
            "system:bootstrap:abcdef",
            &[GROUP_BOOTSTRAPPERS],
            client,
        );
        assert_eq!(
            approval_path(&b, &cfg),
            Some((ApprovalPath::Bootstrap, "a".to_owned()))
        );
        // An issued CSR for node `a` claims the identity for any OTHER CSR.
        let mut issued = c.clone();
        issued.metadata.name = "first".to_owned();
        issued.status.certificate = Some(b"pem".to_vec());
        b.metadata.name = "second".to_owned();
        assert!(issued_for_node(&issued, "second", "a"));
        assert!(!issued_for_node(&issued, "first", "a"));
        assert!(!issued_for_node(&issued, "second", "b"));
        // GC: pending 24h after creation, issued 1h after Approved condition timestamp.
        b.metadata.creation_timestamp = Time::from_unix_seconds(1_000);
        assert!(!gc_due(&b, 1_000 + 3_600, &cfg));
        assert!(gc_due(&b, 1_000 + 24 * 3_600, &cfg));
        issued.metadata.creation_timestamp = Time::from_unix_seconds(1_000);
        issued
            .status
            .conditions
            .push(CertificateSigningRequestCondition {
                type_: "Approved".to_owned(),
                status: "True".to_owned(),
                last_update_time: Time::from_unix_seconds(1_000),
                last_transition_time: Time::from_unix_seconds(1_000),
                ..CertificateSigningRequestCondition::default()
            });
        assert!(!gc_due(&issued, 1_000 + 3_599, &cfg));
        assert!(gc_due(&issued, 1_000 + 3_600, &cfg));
    }

    fn claim(uid: &str, expires_at: i64, claimed_at: i64, generation: u64) -> NodeClaim {
        NodeClaim {
            node: "n".to_owned(),
            csr_uid: uid.to_owned(),
            expires_at,
            claimed_at,
            owner_generation: generation,
            owner_public_key: format!("key-{uid}"),
            cert_fingerprints: vec![CertFingerprint {
                sha256: FP_CURRENT.to_owned(),
                not_after: expires_at,
            }],
            fingerprints_tracked: true,
            legacy_owner_migration_pending: false,
            issued_recoveries: BTreeMap::new(),
        }
    }

    /// A fingerprint issued in the claim's current generation.
    const FP_CURRENT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    /// A fingerprint of an earlier owner's certificate.
    const FP_OLD: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    /// `ownerPublicKey` (hex key bytes) of legacy owner A.
    const KEY_A: &str = "04aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    /// `ownerPublicKey` (hex key bytes) of a later owner B.
    const KEY_B: &str = "04bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// The server-stamped key digest of a certificate for `key_hex`.
    fn key_digest(key_hex: &str) -> String {
        rk_authn::public_key_sha256_hex(&unhex(key_hex).unwrap())
    }

    /// R8 P1-2: at capacity, recording a certificate that expires BEFORE
    /// every held entry evicts the earliest-expiring EXISTING fingerprint /
    /// recovery record, never the one just recorded.
    #[test]
    fn record_at_capacity_keeps_the_new_entry() {
        let mut c = claim("u1", 10_000, 100, 1);
        c.cert_fingerprints = (0..MAX_CLAIM_FINGERPRINTS)
            .map(|i| CertFingerprint {
                sha256: format!("{i:064x}"),
                not_after: 5_000 + i64::try_from(i).unwrap(),
            })
            .collect();
        c.issued_recoveries = (0..MAX_CLAIM_RECOVERIES)
            .map(|i| {
                let not_after = 5_000 + i64::try_from(i).unwrap();
                (
                    format!("req-{i}"),
                    RecoveryEntry {
                        cert_pem: String::new(),
                        not_after,
                    },
                )
            })
            .collect();
        let fresh = CertFingerprint {
            sha256: FP_CURRENT.to_owned(),
            not_after: 4_000,
        };
        c.record(
            &IssuedRecord {
                fingerprint: fresh.clone(),
                issued: Some(("pem".to_owned(), "req-new".to_owned())),
            },
            1_000,
        );
        assert!(c.has_fingerprint(FP_CURRENT));
        assert_eq!(c.cert_fingerprints.len(), MAX_CLAIM_FINGERPRINTS);
        assert!(!c.has_fingerprint(&format!("{:064x}", 0)));
        assert!(c.issued_recoveries.contains_key("req-new"));
        assert_eq!(c.issued_recoveries.len(), MAX_CLAIM_RECOVERIES);
        assert!(!c.issued_recoveries.contains_key("req-0"));
        // Pinning the installed certificate goes through the same bound.
        let mut p = c.clone();
        p.cert_fingerprints.retain(|f| f.sha256 != FP_CURRENT);
        p.cert_fingerprints.push(CertFingerprint {
            sha256: FP_OLD.to_owned(),
            not_after: 9_000,
        });
        let pinned = p.pin_installed("n", &fresh, 1, 1_000).unwrap();
        assert!(pinned.has_fingerprint(FP_CURRENT));
        assert_eq!(pinned.cert_fingerprints.len(), MAX_CLAIM_FINGERPRINTS);
    }

    /// R3 P1-2: the ownership epoch round-trips, R2 claims (no epoch keys)
    /// still parse, and every issuer is verified against the CURRENT owner.
    #[test]
    fn claim_epochs_gate_every_issuer() {
        let c = claim("u1", 2_000, 100, 3);
        let cm = c.to_config_map(&claim_name("n").unwrap());
        assert_eq!(NodeClaim::from_config_map(&cm), Some(c.clone()));
        let mut legacy = cm.clone();
        for k in [
            CLAIM_KEY_CLAIMED_AT,
            CLAIM_KEY_OWNER_GENERATION,
            CLAIM_KEY_OWNER_PUBLIC_KEY,
        ] {
            legacy.data.as_mut().unwrap().remove(k);
        }
        let parsed = NodeClaim::from_config_map(&legacy).unwrap();
        assert_eq!((parsed.claimed_at, parsed.owner_generation), (0, 0));
        assert!(parsed.owner_public_key.is_empty());

        // Self-renewal requested at 50, BEFORE the current owner claimed the
        // name at 100: stale. Requested at/after 100: extended, epoch kept.
        let renew = |created| ClaimIssuer::SelfRenewal {
            csr_uid: "r",
            key_hex: "key-r",
            created,
            presented: FP_CURRENT,
            presented_key: "",
        };
        assert!(renew(50).next(Some(c.clone()), "n", 3_000, 60).is_err());
        let next = renew(100)
            .next(Some(c.clone()), "n", 3_000, 150)
            .unwrap()
            .unwrap();
        assert_eq!(
            (
                next.csr_uid.as_str(),
                next.claimed_at,
                next.owner_generation
            ),
            ("u1", 100, 3)
        );
        assert_eq!(next.expires_at, 3_000);
        assert_eq!(renew(100).next(Some(c.clone()), "n", 1_000, 150), Ok(None));

        // Bootstrap: only the owner (uid or same key) may be issued.
        let boot = |csr_uid, key_hex| ClaimIssuer::Bootstrap { csr_uid, key_hex };
        assert!(
            boot("u2", "key-u2")
                .next(Some(c.clone()), "n", 3_000, 150)
                .is_err()
        );
        assert!(
            boot("u1", "")
                .next(Some(c.clone()), "n", 3_000, 150)
                .is_ok()
        );
        assert!(
            boot("u9", "key-u1")
                .next(Some(c.clone()), "n", 3_000, 150)
                .is_ok()
        );

        // Operator: a live foreign claim keeps its owner; an expired one is
        // taken over as a NEW ownership period.
        let op = ClaimIssuer::Operator {
            csr_uid: "m",
            key_hex: "key-m",
        };
        let live = op.next(Some(c.clone()), "n", 3_000, 150).unwrap().unwrap();
        assert_eq!((live.csr_uid.as_str(), live.owner_generation), ("u1", 3));
        let taken = op
            .next(Some(c.clone()), "n", 9_000, 5_000)
            .unwrap()
            .unwrap();
        assert_eq!(
            (
                taken.csr_uid.as_str(),
                taken.claimed_at,
                taken.owner_generation
            ),
            ("m", 5_000, 4)
        );

        // Backfill only ever raises expiresAt; a malformed claim already
        // blocks bootstraps, every other issuer fails closed on it.
        let back = ClaimIssuer::Backfill {
            csr_uid: "old",
            key_hex: "",
            created: 10,
        };
        let raised = back
            .next(Some(c.clone()), "n", 9_000, 5_000)
            .unwrap()
            .unwrap();
        assert_eq!((raised.csr_uid.as_str(), raised.expires_at), ("u1", 9_000));
        // R4 P1-5: a malformed claim never covers a backfill either.
        assert!(back.next(None, "n", 9_000, 5_000).is_err());
        assert!(op.next(None, "n", 9_000, 5_000).is_err());
        assert_eq!(back.fresh("n", 9_000, 5_000).unwrap().claimed_at, 10);
    }

    /// R4 P1-1: a self-renewal is only issued when the certificate that
    /// authenticated it was issued in the claim's CURRENT generation —
    /// independent of how late the request was created.
    #[test]
    fn self_renewal_requires_a_current_generation_fingerprint() {
        let c = claim("u1", 2_000, 100, 3);
        let renew = |presented| ClaimIssuer::SelfRenewal {
            csr_uid: "r",
            key_hex: "key-r",
            created: 500,
            presented,
            presented_key: "",
        };
        assert!(
            renew(FP_CURRENT)
                .next(Some(c.clone()), "n", 3_000, 600)
                .is_ok()
        );
        for stale in [FP_OLD, ""] {
            let why = renew(stale)
                .next(Some(c.clone()), "n", 3_000, 600)
                .unwrap_err();
            assert!(why.contains("stale self-renewal"), "{why}");
        }
        // No claim: a self-renewal can never mint one.
        assert!(renew(FP_CURRENT).fresh("n", 3_000, 600).is_err());
        // A takeover starts an empty generation.
        let op = ClaimIssuer::Operator {
            csr_uid: "m",
            key_hex: "key-m",
        };
        let taken = op.next(Some(c), "n", 9_000, 5_000).unwrap().unwrap();
        assert!(taken.cert_fingerprints.is_empty());
        assert!(!taken.has_fingerprint(FP_CURRENT));
    }

    /// R4 P1-1 / P1-2: fingerprints round-trip, expired ones are pruned on
    /// record, the list is bounded, and a fresh issuance stores a recovery
    /// record for its request digest; malformed fingerprint data makes the
    /// whole claim malformed.
    #[test]
    fn claim_records_round_trip_and_prune() {
        let mut c = claim("u1", 2_000, 100, 3);
        c.record(
            &IssuedRecord {
                fingerprint: CertFingerprint {
                    sha256: FP_OLD.to_owned(),
                    not_after: 5_000,
                },
                issued: Some(("PEM".to_owned(), "abc".to_owned())),
            },
            2_500,
        );
        assert_eq!(c.cert_fingerprints.len(), 1, "expired FP_CURRENT pruned");
        assert!(c.has_fingerprint(FP_OLD) && !c.has_fingerprint(FP_CURRENT));
        assert_eq!(
            c.issued_recoveries.get("abc"),
            Some(&RecoveryEntry {
                cert_pem: "PEM".to_owned(),
                not_after: 5_000,
            })
        );
        // (Only well-formed sha256 keys survive a parse.)
        c.issued_recoveries.clear();
        let cm = c.to_config_map(&claim_name("n").unwrap());
        assert_eq!(NodeClaim::from_config_map(&cm), Some(c.clone()));
        for i in 0..(MAX_CLAIM_FINGERPRINTS + 5) {
            c.record(
                &IssuedRecord {
                    fingerprint: CertFingerprint {
                        sha256: format!("{i:064x}"),
                        not_after: 10_000 + i64::try_from(i).unwrap(),
                    },
                    issued: None,
                },
                2_500,
            );
        }
        assert_eq!(c.cert_fingerprints.len(), MAX_CLAIM_FINGERPRINTS);
        assert!(
            !c.has_fingerprint(FP_OLD),
            "earliest-expiring dropped first"
        );
        let mut bad = cm;
        bad.data
            .as_mut()
            .unwrap()
            .insert(CLAIM_KEY_CERT_FINGERPRINTS.to_owned(), "zz:1".to_owned());
        assert_eq!(NodeClaim::from_config_map(&bad), None);
    }

    /// R4 P1-4: GC deletes carry the snapshot's uid + resourceVersion.
    #[test]
    fn gc_deletes_are_preconditioned() {
        let mut c = csr(
            "a",
            "system:node:a",
            &[NODES_GROUP],
            SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
        );
        assert_eq!(gc_delete_options(&c), None, "no uid/rv: never deleted");
        c.metadata.uid = "uid-1".to_owned();
        c.metadata.resource_version = "42".to_owned();
        let p = gc_delete_options(&c).unwrap().preconditions.unwrap();
        assert_eq!(
            (p.uid.as_deref(), p.resource_version.as_deref()),
            (Some("uid-1"), Some("42"))
        );
    }

    #[test]
    fn signing_bounds_lifetime_and_rejects_invalid() {
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let cfg = CsrControllerConfig {
            max_duration: Duration::from_secs(1800),
            ..CsrControllerConfig::default()
        };
        let c = csr(
            "a",
            "system:node:a",
            &[NODES_GROUP],
            SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
        );
        let (pem, not_after) = match sign_request(&ca, &c, &cfg) {
            SignOutcome::Issued {
                pem,
                not_after_unix,
            } => Some((pem, not_after_unix)),
            _ => None,
        }
        .unwrap();
        let der = rk_authn::decode_pem_all(&pem, "CERTIFICATE")
            .unwrap()
            .remove(0);
        let cert = rk_authn::parse_certificate(&der).unwrap();
        assert_eq!(cert.subject_cn.as_deref(), Some("system:node:a"));
        assert_eq!(cert.subject_orgs, vec![NODES_GROUP.to_owned()]);
        // Requested 3600 s, capped at 1800 s (+300 s backdate).
        assert!(cert.not_after_unix - cert.not_before_unix <= 1800 + 300);
        assert_eq!(cert.not_after_unix, not_after);
        let mut bad = c.clone();
        bad.spec.usages = vec![usages::SERVER_AUTH.to_owned()];
        assert!(matches!(
            sign_request(&ca, &bad, &cfg),
            SignOutcome::Failed(_)
        ));
        let mut other = c;
        other.spec.signer_name = "example.com/x".to_owned();
        assert_eq!(sign_request(&ca, &other, &cfg), SignOutcome::NotOurs);
    }

    /// Lifetime (`notAfter - notBefore`, seconds) of an issued certificate.
    fn issued_lifetime(out: &SignOutcome) -> Option<i64> {
        let SignOutcome::Issued { pem, .. } = out else {
            return None;
        };
        let der = rk_authn::decode_pem_all(pem, "CERTIFICATE")
            .ok()?
            .into_iter()
            .next()?;
        let cert = rk_authn::parse_certificate(&der).ok()?;
        Some(cert.not_after_unix - cert.not_before_unix)
    }

    fn client_request(subject_der: &[u8], extensions: &[Vec<u8>]) -> CertificateSigningRequest {
        let g = rk_authn::generate_csr_with_subject_der(subject_der, extensions).unwrap();
        let mut c = csr("a", "admin", &[], SIGNER_KUBE_APISERVER_CLIENT);
        c.spec.request = Some(g.csr_pem.into_bytes());
        c
    }

    /// RC16FB-01-A: the client signer's cap is the cluster signing duration
    /// (upstream `--cluster-signing-duration`, 1 y), whatever cap agent join
    /// gives kubelets (24 h by default, or `--kubelet-cert-ttl-secs`); the
    /// kubelet signer keeps its own cap.
    #[test]
    fn rc17_fb01a_client_lifetime_ignores_the_kubelet_cap() {
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let subject = rk_authn::encode_subject_name(
            "alice",
            &["dev".to_owned()],
            &rk_authn::SubjectAttributes::default(),
        );
        let mut c = client_request(&subject, &[]);
        let year = i64::try_from(DEFAULT_MAX_DURATION.as_secs()).unwrap();
        for kubelet_cap in [
            DEFAULT_MAX_DURATION,
            Duration::from_secs(24 * 3600),
            Duration::from_secs(7200),
        ] {
            let cfg = CsrControllerConfig {
                max_duration: kubelet_cap,
                ..CsrControllerConfig::default()
            };
            // (expirationSeconds, lifetime): unset = the maximum; >= 8 h
            // has notAfter backdated by the 5 min notBefore skew.
            for (requested, want) in [
                (None, year),
                (Some(172_800), 172_800),
                (Some(28_800), 28_800),
                (Some(28_799), 28_799 + 300),
                (Some(600), 600 + 300),
            ] {
                c.spec.expiration_seconds = requested;
                assert_eq!(
                    issued_lifetime(&sign_request(&ca, &c, &cfg)),
                    Some(want),
                    "kubelet cap {kubelet_cap:?}, expirationSeconds {requested:?}"
                );
            }
            let mut k = csr(
                "w1",
                "system:node:w1",
                &[NODES_GROUP],
                SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
            );
            k.spec.expiration_seconds = None;
            assert_eq!(
                issued_lifetime(&sign_request(&ca, &k, &cfg)),
                Some(i64::try_from(kubelet_cap.as_secs()).unwrap() + 300),
                "the kubelet signer keeps its cap"
            );
        }
    }

    /// RC16FB-01-B: like upstream (which checks only the signer and the
    /// usages), an approved organization-only request is signed.
    #[test]
    fn rc17_fb01b_client_signer_signs_a_request_without_common_name() {
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let cfg = CsrControllerConfig::default();
        let subject = rk_authn::encode_subject_name(
            "",
            &["team".to_owned()],
            &rk_authn::SubjectAttributes::default(),
        );
        let c = client_request(&subject, &[]);
        let out = sign_request(&ca, &c, &cfg);
        assert!(
            matches!(out, SignOutcome::Issued { .. }),
            "an organization-only client request is signed: {out:?}"
        );
        let pem = match out {
            SignOutcome::Issued { pem, .. } => Some(pem),
            _ => None,
        }
        .unwrap();
        let der = rk_authn::decode_pem_all(&pem, "CERTIFICATE")
            .unwrap()
            .remove(0);
        let cert = rk_authn::parse_certificate(&der).unwrap();
        assert_eq!(cert.subject_cn, None);
        assert_eq!(cert.subject_orgs, vec!["team".to_owned()]);
        assert_eq!(cert.subject_der, subject);
        assert!(cert.has_client_auth_eku() && !cert.is_ca());
    }

    /// RC16FB-01-C: upstream `authority.Sign` carries the request's
    /// `pkix.Name` subject and its DNS, e-mail, IP and URI SANs.
    #[test]
    fn rc17_fb01c_client_signer_keeps_the_subject_and_every_san() {
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let cfg = CsrControllerConfig::default();
        let attrs = rk_authn::SubjectAttributes {
            country: vec!["US".to_owned()],
            province: vec!["Texas".to_owned()],
            locality: vec!["Austin".to_owned()],
            street_address: vec!["1 Main St".to_owned()],
            postal_code: vec!["78701".to_owned()],
            organizational_unit: vec!["ops".to_owned(), "sre & on-call".to_owned()],
            serial_number: Some("42".to_owned()),
        };
        let orgs = ["ops".to_owned(), "dev".to_owned()];
        let subject = rk_authn::encode_subject_name("alice", &orgs, &attrs);
        let dns = vec!["alice.example.com".to_owned()];
        let emails = vec!["alice@example.com".to_owned()];
        let ips: Vec<std::net::IpAddr> =
            vec!["10.0.0.7".parse().unwrap(), "fd00::7".parse().unwrap()];
        let uris = vec!["spiffe://cluster.local/ns/default/sa/alice".to_owned()];
        let c = client_request(
            &subject,
            &[rk_authn::subject_alt_name_extension_all(
                &dns, &emails, &ips, &uris,
            )],
        );
        let out = sign_request(&ca, &c, &cfg);
        assert!(
            matches!(out, SignOutcome::Issued { .. }),
            "a valid client request is signed: {out:?}"
        );
        let pem = match out {
            SignOutcome::Issued { pem, .. } => Some(pem),
            _ => None,
        }
        .unwrap();
        let der = rk_authn::decode_pem_all(&pem, "CERTIFICATE")
            .unwrap()
            .remove(0);
        let cert = rk_authn::parse_certificate(&der).unwrap();
        // Repeated values come back in Go's DER `SET OF` order (sorted by
        // the encoded attribute, so by length first), as upstream decodes
        // them: `dev` before `ops`, the shorter `ops` before `sre & on-call`.
        assert_eq!(cert.subject_cn.as_deref(), Some("alice"));
        assert_eq!(cert.subject_orgs, ["dev", "ops"]);
        assert_eq!(
            rk_authn::parse_name_attributes(&cert.subject_der).unwrap(),
            attrs
        );
        assert_eq!(cert.subject_der, subject, "same Name encoding as requested");
        assert!(!cert.san_is_critical(), "a subject names the holder");
        assert_eq!(cert.dns_names, dns);
        assert_eq!(cert.email_addresses, emails);
        assert_eq!(cert.ip_addresses, ips);
        assert_eq!(cert.uris, uris);
        assert!(cert.has_client_auth_eku() && !cert.is_ca());
    }

    /// RC16FB-01-D: a signing error that is not the request's fault (here
    /// the CA is not yet valid at the controller's clock) never stores a
    /// terminal `Failed`; an invalid request still does.
    #[test]
    fn rc17_fb01d_transient_signing_error_is_not_terminal() {
        let cfg = CsrControllerConfig::default();
        let future = rk_authn::FixedClock::new(unix_now() + 7200);
        let not_yet_valid = ClusterCa::generate(&CaBootstrapConfig::default(), &future).unwrap();
        let subject =
            rk_authn::encode_subject_name("alice", &[], &rk_authn::SubjectAttributes::default());
        let mut c = client_request(&subject, &[]);
        let out = sign_request(&not_yet_valid, &c, &cfg);
        assert!(
            !matches!(
                out,
                SignOutcome::Failed(_) | SignOutcome::Issued { .. } | SignOutcome::NotOurs
            ),
            "a transient signing error must be retried, not Failed: {out:?}"
        );
        c.spec.usages = vec![usages::SERVER_AUTH.to_owned()];
        assert_eq!(
            sign_request(&not_yet_valid, &c, &cfg),
            SignOutcome::Failed("invalid usage for client certificate: server auth".to_owned())
        );
    }

    /// RC16FB-01-D: the retried request is issued, unchanged, once signing
    /// works.
    #[test]
    fn rc17_fb01d_retried_request_is_issued_once_the_ca_is_valid() {
        let cfg = CsrControllerConfig::default();
        let t0 = unix_now();
        let ca = ClusterCa::generate(
            &CaBootstrapConfig::default(),
            &rk_authn::FixedClock::new(t0),
        )
        .unwrap();
        let subject =
            rk_authn::encode_subject_name("alice", &[], &rk_authn::SubjectAttributes::default());
        let c = client_request(&subject, &[]);
        let early = rk_authn::FixedClock::new(t0 - 3600);
        assert!(
            matches!(
                sign_request_at(&ca, &c, &cfg, &early),
                SignOutcome::Retry(ref m) if m.contains("not yet valid")
            ),
            "{:?}",
            sign_request_at(&ca, &c, &cfg, &early)
        );
        let later = rk_authn::FixedClock::new(t0 + 60);
        assert!(matches!(
            sign_request_at(&ca, &c, &cfg, &later),
            SignOutcome::Issued { .. }
        ));
    }

    /// RC16FB-01-J: the client signer issues until the second before the CA
    /// expires (the leaf clipped to the CA), and at and after the CA's
    /// `notAfter` returns a retryable signing error instead of an expiring
    /// certificate (upstream `!now.Before(signerNotAfter)`).
    #[test]
    fn rc17_fb01j_client_signer_retries_at_and_after_ca_expiry() {
        let t0 = unix_now();
        let ca = ClusterCa::generate(
            &CaBootstrapConfig::default(),
            &rk_authn::FixedClock::new(t0),
        )
        .unwrap();
        let end = ca.not_after_unix();
        let subject =
            rk_authn::encode_subject_name("alice", &[], &rk_authn::SubjectAttributes::default());
        let c = client_request(&subject, &[]);
        let cfg = CsrControllerConfig::default();
        match sign_request_at(&ca, &c, &cfg, &rk_authn::FixedClock::new(end - 1)) {
            SignOutcome::Issued { not_after_unix, .. } => assert_eq!(not_after_unix, end),
            other => panic!("one second before expiry is signed: {other:?}"),
        }
        for at in [end, end + 1] {
            let out = sign_request_at(&ca, &c, &cfg, &rk_authn::FixedClock::new(at));
            assert!(
                matches!(out, SignOutcome::Retry(ref m) if m.contains("the signer has expired")),
                "at {} the signer has expired: {out:?}",
                at - end
            );
        }
    }

    /// RC16FB-01-F: a SAN-only request with an empty subject is signed with
    /// an empty subject and a CRITICAL subjectAltName (Go
    /// `buildCertExtensions`, RFC 5280 4.2.1.6).
    #[test]
    fn rc17_fb01f_san_only_request_gets_a_critical_san() {
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let uris = vec!["spiffe://cluster.local/ns/default/sa/bot".to_owned()];
        let empty = rk_authn::encode_subject_name("", &[], &rk_authn::SubjectAttributes::default());
        let c = client_request(
            &empty,
            &[rk_authn::subject_alt_name_extension_all(
                &[],
                &[],
                &[],
                &uris,
            )],
        );
        let pem = match sign_request(&ca, &c, &CsrControllerConfig::default()) {
            SignOutcome::Issued { pem, .. } => Some(pem),
            _ => None,
        }
        .unwrap();
        let der = rk_authn::decode_pem_all(&pem, "CERTIFICATE")
            .unwrap()
            .remove(0);
        let cert = rk_authn::parse_certificate(&der).unwrap();
        assert_eq!(cert.subject_der, [0x30, 0x00]);
        assert_eq!(cert.uris, uris);
        assert!(cert.san_is_critical());
    }

    /// RC16FB-01-G: repeated signing errors back a request off 200 ms,
    /// 400 ms, ... capped at 1000 s (upstream's per-item exponential
    /// backoff), other retries keep the 1 s interval without resetting the
    /// count, requests back off independently, and completion forgets the
    /// request so a later failure starts at 200 ms again.
    #[tokio::test(start_paused = true)]
    async fn rc17_fb01g_signing_errors_back_off_per_request_and_recover() {
        use tokio::time::{Instant, advance};
        let ms = Duration::from_millis;
        let mut q = CsrRetryQueue::default();
        assert_eq!(q.next_due(), None);
        let mut expected = ms(200);
        for _ in 0..16 {
            let now = Instant::now();
            q.record("r", ReconcileOutcome::SigningRetry, now);
            assert_eq!(q.next_due(), Some(now + expected));
            advance(expected - ms(1)).await;
            assert!(q.due(Instant::now()).is_empty());
            advance(ms(1)).await;
            assert_eq!(q.due(Instant::now()), ["r"]);
            expected = (expected * 2).min(CSR_SIGNING_BACKOFF_MAX);
        }
        assert_eq!(expected, Duration::from_secs(1000));

        // A plain retry waits 1 s and keeps the failure count; another
        // request's schedule is its own.
        let now = Instant::now();
        q.record("r", ReconcileOutcome::Retry, now);
        q.record("k", ReconcileOutcome::SigningRetry, now);
        assert_eq!(q.next_due(), Some(now + ms(200)));
        advance(ms(200)).await;
        assert_eq!(q.due(Instant::now()), ["k"]);
        advance(ms(800)).await;
        assert_eq!(q.due(Instant::now()), ["k", "r"]);
        let now = Instant::now();
        q.record("r", ReconcileOutcome::SigningRetry, now);
        q.record("k", ReconcileOutcome::Done, now);
        assert_eq!(q.next_due(), Some(now + CSR_SIGNING_BACKOFF_MAX));

        // Recovery: once signed the request is forgotten; a new failure
        // starts over at 200 ms.
        q.record("r", ReconcileOutcome::Done, now);
        assert_eq!(q.next_due(), None);
        q.record("r", ReconcileOutcome::SigningRetry, now);
        assert_eq!(q.next_due(), Some(now + ms(200)));

        // RC16FB-01-L: a request deleted at the 1000 s cap is forgotten; a
        // new request reusing the name starts at 200 ms, and another due
        // request keeps its own schedule.
        for _ in 0..16 {
            q.record("r", ReconcileOutcome::SigningRetry, now);
        }
        q.record("o", ReconcileOutcome::Retry, now);
        assert_eq!(q.next_due(), Some(now + CSR_RETRY_INTERVAL));
        q.forget("r");
        q.record("r", ReconcileOutcome::SigningRetry, now);
        assert_eq!(q.next_due(), Some(now + ms(200)));
        advance(CSR_RETRY_INTERVAL).await;
        assert_eq!(q.due(Instant::now()), ["o", "r"]);
    }

    /// RC16FB-01: an approved `kubernetes.io/kube-apiserver-client` request
    /// is signed with the request's subject (upstream `isKubeAPIServerClient`
    /// and `PermissiveSigningPolicy`), never as a CA; invalid usages get
    /// `Failed`; the lifetime follows `expirationSeconds` within `[10 min,
    /// max]` with upstream's `notAfter` backdate for long-lived certificates.
    #[test]
    fn rc16fb_01_kube_apiserver_client_signer_follows_upstream() {
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let cfg = CsrControllerConfig::default();
        let g = rk_authn::generate_csr_with_extensions(
            "alice",
            &["dev".to_owned(), "ops".to_owned()],
            &[rk_authn::csr::basic_constraints_extension(true)],
        )
        .unwrap();
        let mut c = csr("a", "admin", &[], SIGNER_KUBE_APISERVER_CLIENT);
        c.spec.request = Some(g.csr_pem.into_bytes());
        c.spec.usages = vec![
            usages::DIGITAL_SIGNATURE.to_owned(),
            usages::KEY_ENCIPHERMENT.to_owned(),
            usages::CLIENT_AUTH.to_owned(),
        ];
        let issued = |c: &CertificateSigningRequest| {
            let pem = match sign_request(&ca, c, &cfg) {
                SignOutcome::Issued { pem, .. } => Some(pem),
                _ => None,
            }
            .unwrap();
            let der = rk_authn::decode_pem_all(&pem, "CERTIFICATE")
                .unwrap()
                .remove(0);
            rk_authn::parse_certificate(&der).unwrap()
        };
        // Short-lived (3600 s < 8 h): no notAfter backdate.
        let cert = issued(&c);
        assert_eq!(cert.subject_cn.as_deref(), Some("alice"));
        assert_eq!(cert.subject_orgs, vec!["dev".to_owned(), "ops".to_owned()]);
        assert!(!cert.is_ca(), "a requested cA=TRUE is never granted");
        assert!(cert.has_client_auth_eku() && !cert.has_server_auth_eku());
        assert!(cert.key_usage().contains(
            rk_authn::KeyUsageBits::DIGITAL_SIGNATURE | rk_authn::KeyUsageBits::KEY_ENCIPHERMENT
        ));
        assert_eq!(cert.not_after_unix - cert.not_before_unix, 3600 + 300);
        // Unset: the signer maximum, notAfter backdated by 5 min.
        c.spec.expiration_seconds = None;
        let cert = issued(&c);
        assert_eq!(
            cert.not_after_unix - cert.not_before_unix,
            i64::try_from(DEFAULT_MAX_DURATION.as_secs()).unwrap()
        );
        // Above the maximum: capped (and backdated).
        c.spec.expiration_seconds = Some(i32::MAX);
        let cert = issued(&c);
        assert_eq!(
            cert.not_after_unix - cert.not_before_unix,
            i64::try_from(DEFAULT_MAX_DURATION.as_secs()).unwrap()
        );
        // Only `client auth` is required; the optional usages may be absent.
        c.spec.usages = vec![usages::CLIENT_AUTH.to_owned()];
        assert!(issued(&c).has_client_auth_eku());
        // Upstream `validAPIServerClientUsages` failures.
        for (bad, want) in [
            (
                vec![usages::DIGITAL_SIGNATURE, usages::SERVER_AUTH],
                "invalid usage for client certificate: server auth",
            ),
            (
                vec![usages::CLIENT_AUTH, "signing"],
                "invalid usage for client certificate: signing",
            ),
            (
                vec![usages::DIGITAL_SIGNATURE, usages::KEY_ENCIPHERMENT],
                "missing required usage for client certificate: client auth",
            ),
        ] {
            c.spec.usages = bad.iter().map(|u| (*u).to_owned()).collect();
            assert_eq!(
                sign_request(&ca, &c, &cfg),
                SignOutcome::Failed(want.to_owned())
            );
        }
    }

    #[test]
    fn approves_and_signs_first_csr_block_with_trailing_data() {
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let cfg = CsrControllerConfig::default();
        let first = rk_authn::generate_node_client_csr("node-trail").unwrap();
        let second = rk_authn::generate_node_client_csr("other-node").unwrap();

        let mut payload = first.csr_pem.into_bytes();
        payload.extend_from_slice(second.csr_pem.as_bytes());
        payload.extend_from_slice(&[0xFF, 0xFE, 0x80]);

        let c = CertificateSigningRequest {
            spec: CertificateSigningRequestSpec {
                request: Some(payload.clone()),
                signer_name: SIGNER_KUBE_APISERVER_CLIENT_KUBELET.to_owned(),
                usages: vec![
                    usages::DIGITAL_SIGNATURE.to_owned(),
                    usages::CLIENT_AUTH.to_owned(),
                ],
                username: "system:node:node-trail".to_owned(),
                groups: vec![NODES_GROUP.to_owned()],
                expiration_seconds: Some(3600),
                ..CertificateSigningRequestSpec::default()
            },
            ..CertificateSigningRequest::default()
        };

        // Approver recognizes self-renewal and bootstrap requests from the first block.
        assert_eq!(
            approval_path(&c, &cfg),
            Some((ApprovalPath::SelfNode, "node-trail".to_owned()))
        );
        let mut boot = c.clone();
        boot.spec.username = "system:bootstrap:abcdef".to_owned();
        boot.spec.groups = vec![GROUP_BOOTSTRAPPERS.to_owned()];
        assert_eq!(
            approval_path(&boot, &cfg),
            Some((ApprovalPath::Bootstrap, "node-trail".to_owned()))
        );

        // Public-key extraction and issued_for_node inspect the first block too.
        assert_eq!(request_public_key_hex(&c), hex(&first.public_key));
        let mut issued = c.clone();
        issued.metadata.name = "csr-1".to_owned();
        issued.status.certificate = Some(b"pem".to_vec());
        assert!(issued_for_node(&issued, "csr-2", "node-trail"));
        assert!(!issued_for_node(&issued, "csr-2", "other-node"));

        // Signer issues a certificate for the first block's key and node identity.
        let pem = match sign_request(&ca, &c, &cfg) {
            SignOutcome::Issued { pem, .. } => pem,
            other => panic!("expected Issued, got {other:?}"),
        };
        let der = rk_authn::decode_pem_all(&pem, "CERTIFICATE")
            .unwrap()
            .remove(0);
        let cert = rk_authn::parse_certificate(&der).unwrap();
        assert_eq!(cert.subject_cn.as_deref(), Some("system:node:node-trail"));
        assert_eq!(cert.subject_orgs, vec![NODES_GROUP.to_owned()]);
        assert_eq!(cert.subject_public_key, first.public_key);

        // Wrong first PEM block type followed by a valid CSR is never
        // signed: like upstream (`signer.go:168-171`), a request that does
        // not parse is a retryable error, not a signed certificate.
        let mut wrong_first = rk_authn::encode_pem("CERTIFICATE", &[0x30, 0x00]).into_bytes();
        wrong_first.extend_from_slice(&payload);
        let mut bad = c;
        bad.spec.request = Some(wrong_first);
        assert!(approval_path(&bad, &cfg).is_none());
        assert!(matches!(
            sign_request(&ca, &bad, &cfg),
            SignOutcome::Retry(_)
        ));
    }

    /// A fresh issuance record of `pem` for request digest `request`
    /// (fingerprint `fp`), valid until `not_after`.
    fn issuance(fp: &str, request: &str, pem: &str, not_after: i64) -> IssuedRecord {
        IssuedRecord {
            fingerprint: CertFingerprint {
                sha256: fp.to_owned(),
                not_after,
            },
            issued: Some((pem.to_owned(), request.to_owned())),
        }
    }

    /// R5 P1-1: a claim persisted before fingerprints were tracked (no
    /// marker, no fingerprints, no recovery records) is migrated by its live
    /// owner's first authenticated self-renewal (created at/after
    /// `claimedAt`, claim unexpired); every claim written since is tracked,
    /// so a takeover's empty generation is NEVER migrated by an old owner.
    #[test]
    fn legacy_claim_is_migrated_by_the_live_owners_self_renewal() {
        let mut legacy = claim("u1", 2_000, 100, 3);
        legacy.cert_fingerprints.clear();
        legacy.fingerprints_tracked = false;
        legacy.legacy_owner_migration_pending = true;
        legacy.owner_public_key = KEY_A.to_owned();
        let cm = legacy.to_config_map(&claim_name("n").unwrap());
        assert!(
            !cm.data
                .as_ref()
                .unwrap()
                .contains_key(CLAIM_KEY_FINGERPRINTS_TRACKED)
        );
        let parsed = NodeClaim::from_config_map(&cm).unwrap();
        assert!(parsed.is_legacy());
        let key_a = key_digest(KEY_A);
        let renew = |created| ClaimIssuer::SelfRenewal {
            csr_uid: "r",
            key_hex: "key-r",
            created,
            presented: FP_OLD,
            presented_key: &key_a,
        };
        let pinned = renew(500)
            .next(Some(parsed.clone()), "n", i64::MIN, 600)
            .unwrap()
            .unwrap();
        assert!(pinned.has_fingerprint(FP_OLD) && !pinned.is_legacy());
        assert_eq!(
            (pinned.csr_uid.as_str(), pinned.owner_generation),
            ("u1", 3)
        );
        // Persisted with the marker: no second migration of another cert.
        let round = NodeClaim::from_config_map(&pinned.to_config_map("x")).unwrap();
        assert!(round.fingerprints_tracked && !round.legacy_owner_migration_pending);
        let other = ClaimIssuer::SelfRenewal {
            csr_uid: "r2",
            key_hex: "key-r2",
            created: 500,
            presented: FP_CURRENT,
            presented_key: &key_a,
        };
        assert!(other.next(Some(round), "n", 3_000, 600).is_err());
        // Never: before claimedAt, after expiry, without a stamped
        // fingerprint, or for another node.
        assert!(
            renew(50)
                .next(Some(parsed.clone()), "n", 3_000, 600)
                .is_err()
        );
        assert!(
            renew(500)
                .next(Some(parsed.clone()), "n", 3_000, 2_001)
                .is_err()
        );
        let unstamped = ClaimIssuer::SelfRenewal {
            csr_uid: "r",
            key_hex: "key-r",
            created: 500,
            presented: "",
            presented_key: &key_a,
        };
        assert!(
            unstamped
                .next(Some(parsed.clone()), "n", 3_000, 600)
                .is_err()
        );
        assert!(
            renew(500)
                .next(Some(parsed.clone()), "m", 3_000, 600)
                .is_err()
        );
        // A takeover starts a TRACKED empty generation: not legacy.
        let op = ClaimIssuer::Operator {
            csr_uid: "m",
            key_hex: "key-m",
        };
        let taken = op.next(Some(parsed), "n", 9_000, 5_000).unwrap().unwrap();
        assert!(taken.cert_fingerprints.is_empty() && !taken.is_legacy());
        assert!(renew(5_100).next(Some(taken), "n", 9_000, 5_100).is_err());
    }

    /// R5 P1-2: recovery records are keyed by request digest: a later
    /// issuance (e.g. operator-approved) never displaces an earlier still
    /// valid one; expired records are pruned, at most
    /// [`MAX_CLAIM_RECOVERIES`] kept; a takeover clears them.
    #[test]
    fn recovery_records_are_keyed_by_request_digest() {
        let req = |i: usize| format!("{i:064x}");
        let mut c = claim("u1", 50_000, 100, 3);
        c.record(&issuance(FP_OLD, &req(1), "RENEWAL", 9_000), 1_000);
        c.record(&issuance(FP_CURRENT, &req(2), "OPERATOR", 8_000), 1_000);
        assert_eq!(c.issued_recoveries[&req(1)].cert_pem, "RENEWAL");
        assert_eq!(c.issued_recoveries[&req(2)].cert_pem, "OPERATOR");
        let cm = c.to_config_map(&claim_name("n").unwrap());
        assert_eq!(NodeClaim::from_config_map(&cm), Some(c.clone()));
        // Expired ones pruned on the next write.
        c.record(&issuance(FP_OLD, &req(3), "LATER", 20_000), 8_500);
        assert!(!c.issued_recoveries.contains_key(&req(2)));
        assert!(c.issued_recoveries.contains_key(&req(1)));
        for i in 10..(10 + MAX_CLAIM_RECOVERIES + 4) {
            let fp = format!("{:064x}", i + 1_000);
            let not_after = 30_000 + i64::try_from(i).unwrap();
            c.record(&issuance(&fp, &req(i), "X", not_after), 8_500);
        }
        assert_eq!(c.issued_recoveries.len(), MAX_CLAIM_RECOVERIES);
        assert!(
            !c.issued_recoveries.contains_key(&req(1)),
            "earliest dropped"
        );
        // A takeover (new generation) clears them.
        let op = ClaimIssuer::Operator {
            csr_uid: "m",
            key_hex: "key-m",
        };
        let taken = op.next(Some(c), "n", 90_000, 60_000).unwrap().unwrap();
        assert!(taken.issued_recoveries.is_empty());
        // Malformed JSON or a non-digest key makes the claim malformed.
        let mut bad = cm;
        for broken in ["{", r#"{"zz":{"certPem":"P","notAfter":1}}"#] {
            bad.data
                .as_mut()
                .unwrap()
                .insert(CLAIM_KEY_ISSUED_RECOVERIES.to_owned(), broken.to_owned());
            assert_eq!(NodeClaim::from_config_map(&bad), None, "{broken}");
        }
    }

    /// R5 P1-3: a backfill against a claim naming ANOTHER node is stale
    /// (never `Covered`, never rewritten to name this node).
    #[test]
    fn backfill_rejects_a_claim_naming_another_node() {
        let mut c = claim("u1", 2_000, 0, 1);
        c.node = "other".to_owned();
        let back = ClaimIssuer::Backfill {
            csr_uid: "old",
            key_hex: "key-old",
            created: 10,
        };
        let why = back.next(Some(c.clone()), "n", 1_000, 500).unwrap_err();
        assert!(why.contains("names another node"), "{why}");
        assert!(back.next(Some(c), "n", 9_000, 500).is_err());
    }

    /// R6 P1-1: legacy migration is cryptographically bound to
    /// `ownerPublicKey`. An interrupted takeover left a claim with an
    /// advanced `ownerGeneration`, the NEW owner B's key, no fingerprints and
    /// no tracking marker: the OLD owner A's self-renewal — created at/after
    /// `claimedAt` and authenticated by A's still valid certificate — is
    /// denied (key mismatch), while B's renewal migrates and is approved.
    #[test]
    fn interrupted_takeover_legacy_migration_requires_the_owner_key() {
        let mut cm = claim("u-b", 9_000, 1_000, 4).to_config_map(&claim_name("n").unwrap());
        let data = cm.data.as_mut().unwrap();
        for k in [
            CLAIM_KEY_CERT_FINGERPRINTS,
            CLAIM_KEY_FINGERPRINTS_TRACKED,
            CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING,
        ] {
            data.remove(k);
        }
        data.insert(CLAIM_KEY_OWNER_PUBLIC_KEY.to_owned(), KEY_B.to_owned());
        let held = NodeClaim::from_config_map(&cm).unwrap();
        assert!(held.is_legacy() && held.legacy_owner_migration_pending);
        assert_eq!(held.owner_generation, 4);
        let (key_a, key_b) = (key_digest(KEY_A), key_digest(KEY_B));
        let renew = |presented, presented_key| ClaimIssuer::SelfRenewal {
            csr_uid: "r",
            key_hex: "",
            created: 1_500,
            presented,
            presented_key,
        };
        // Old owner A: later timestamp, valid certificate, wrong key pair.
        let why = renew(FP_OLD, key_a.as_str())
            .next(Some(held.clone()), "n", i64::MIN, 1_600)
            .unwrap_err();
        assert!(why.contains("stale self-renewal"), "{why}");
        // Unstamped key or an empty ownerPublicKey never migrates.
        assert!(
            renew(FP_OLD, "")
                .next(Some(held.clone()), "n", i64::MIN, 1_600)
                .is_err()
        );
        let mut keyless = held.clone();
        keyless.owner_public_key.clear();
        assert!(
            renew(FP_CURRENT, key_b.as_str())
                .next(Some(keyless), "n", i64::MIN, 1_600)
                .is_err()
        );
        // Owner B (matching ownerPublicKey) migrates and renews.
        let pinned = renew(FP_CURRENT, key_b.as_str())
            .next(Some(held), "n", i64::MIN, 1_600)
            .unwrap()
            .unwrap();
        assert!(pinned.has_fingerprint(FP_CURRENT) && !pinned.is_legacy());
        assert_eq!(pinned.owner_generation, 4);
        let round = NodeClaim::from_config_map(&pinned.to_config_map("x")).unwrap();
        assert_eq!(round, pinned);
        // After migration A still cannot renew (not a recorded fingerprint).
        assert!(
            renew(FP_OLD, key_a.as_str())
                .next(Some(round.clone()), "n", 9_500, 1_700)
                .is_err()
        );
        assert!(
            renew(FP_CURRENT, key_b.as_str())
                .next(Some(round), "n", 9_500, 1_700)
                .is_ok()
        );
    }

    /// R6 P1-2: `legacyOwnerMigrationPending` is tracked separately from
    /// `certFingerprints` / `issuedRecoveries`. An R4 claim (CSR already
    /// GC'd) records an unrelated operator-approved certificate (and a
    /// backfill): the live legacy owner (matching `ownerPublicKey`) STILL
    /// migrates its own certificate and renews, clearing the flag; a
    /// non-owner key is still rejected.
    #[test]
    fn legacy_owner_migration_survives_unrelated_issuances() {
        let mut cm = claim("u1", 9_000, 100, 2).to_config_map(&claim_name("n").unwrap());
        let data = cm.data.as_mut().unwrap();
        for k in [
            CLAIM_KEY_CERT_FINGERPRINTS,
            CLAIM_KEY_FINGERPRINTS_TRACKED,
            CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING,
        ] {
            data.remove(k);
        }
        data.insert(CLAIM_KEY_OWNER_PUBLIC_KEY.to_owned(), KEY_A.to_owned());
        let legacy = NodeClaim::from_config_map(&cm).unwrap();
        assert!(legacy.is_legacy());

        // An operator issues an unrelated certificate for the same live node
        // (claim unexpired: owner kept, certificate recorded), then a
        // backfill of another issued request is recorded too.
        let op = ClaimIssuer::Operator {
            csr_uid: "m",
            key_hex: "04cc",
        };
        let mut after = op
            .next(Some(legacy.clone()), "n", 9_500, 500)
            .unwrap()
            .unwrap_or_else(|| legacy.clone());
        let fp_operator = format!("{:064x}", 0x0e);
        after.record(
            &issuance(&fp_operator, &format!("{:064x}", 7), "OP", 9_500),
            500,
        );
        let back = ClaimIssuer::Backfill {
            csr_uid: "old",
            key_hex: "",
            created: 200,
        };
        let mut after = back
            .next(Some(after.clone()), "n", 9_600, 600)
            .unwrap()
            .unwrap_or(after);
        after.record(
            &IssuedRecord {
                fingerprint: CertFingerprint {
                    sha256: format!("{:064x}", 0x0f),
                    not_after: 9_600,
                },
                issued: None,
            },
            600,
        );
        assert!(after.fingerprints_tracked && !after.cert_fingerprints.is_empty());
        assert!(!after.issued_recoveries.is_empty());
        let stored = after.to_config_map("x");
        assert_eq!(
            stored.data.as_ref().unwrap()[CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING],
            "true"
        );
        let after = NodeClaim::from_config_map(&stored).unwrap();
        assert!(
            after.is_legacy(),
            "unrelated issuances keep the migration pending"
        );

        let renew = |presented, presented_key| ClaimIssuer::SelfRenewal {
            csr_uid: "r",
            key_hex: "",
            created: 700,
            presented,
            presented_key,
        };
        // A non-owner key pair is rejected.
        let key_b = key_digest(KEY_B);
        assert!(
            renew(FP_OLD, key_b.as_str())
                .next(Some(after.clone()), "n", i64::MIN, 800)
                .is_err()
        );
        // The live legacy owner migrates, clearing the flag, and renews.
        let key_a = key_digest(KEY_A);
        let pinned = renew(FP_OLD, key_a.as_str())
            .next(Some(after), "n", i64::MIN, 800)
            .unwrap()
            .unwrap();
        assert!(pinned.has_fingerprint(FP_OLD) && pinned.has_fingerprint(&fp_operator));
        let pinned = NodeClaim::from_config_map(&pinned.to_config_map("x")).unwrap();
        assert!(!pinned.legacy_owner_migration_pending);
        assert!(
            renew(FP_OLD, key_a.as_str())
                .next(Some(pinned.clone()), "n", 9_900, 900)
                .is_ok()
        );
        // A generation advance (takeover) also ends a pending migration.
        let taken = op.next(Some(legacy), "n", 20_000, 9_800).unwrap().unwrap();
        assert!(!taken.is_legacy() && taken.owner_generation == 3);
    }

    /// R7 P1-2: a claim persisted by R6 — tracked (it recorded an
    /// UNRELATED operator certificate) but WITHOUT the
    /// `legacyOwnerMigrationPending` key — is still pending: a non-owner key
    /// is denied, the bootstrap owner key (matching `ownerPublicKey`)
    /// migrates exactly once (flag persisted `"false"`), and afterwards an
    /// unrecorded certificate, even of the owner key, is denied.
    #[test]
    fn persisted_r6_claim_without_pending_flag_allows_one_owner_migration() {
        let fp_operator = format!("{:064x}", 0x0e);
        let mut r6 = claim("u1", 9_000, 100, 2);
        r6.owner_public_key = KEY_A.to_owned();
        r6.cert_fingerprints = vec![CertFingerprint {
            sha256: fp_operator.clone(),
            not_after: 9_000,
        }];
        let mut cm = r6.to_config_map(&claim_name("n").unwrap());
        let data = cm.data.as_mut().unwrap();
        assert_eq!(data[CLAIM_KEY_FINGERPRINTS_TRACKED], "true");
        data.remove(CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING);
        let held = NodeClaim::from_config_map(&cm).unwrap();
        assert!(held.fingerprints_tracked && held.has_fingerprint(&fp_operator));
        assert!(
            held.is_legacy(),
            "absent flag => pending, even when tracked"
        );

        let renew = |presented, presented_key| ClaimIssuer::SelfRenewal {
            csr_uid: "r",
            key_hex: "",
            created: 500,
            presented,
            presented_key,
        };
        let (key_a, key_b) = (key_digest(KEY_A), key_digest(KEY_B));
        // 1. A non-owner key pair is denied.
        let why = renew(FP_OLD, key_b.as_str())
            .next(Some(held.clone()), "n", i64::MIN, 600)
            .unwrap_err();
        assert!(why.contains("stale self-renewal"), "{why}");
        // ... also before claimedAt or once expired (all guards kept).
        let early = ClaimIssuer::SelfRenewal {
            csr_uid: "r",
            key_hex: "",
            created: 50,
            presented: FP_OLD,
            presented_key: &key_a,
        };
        assert!(early.next(Some(held.clone()), "n", i64::MIN, 600).is_err());
        assert!(
            renew(FP_OLD, key_a.as_str())
                .next(Some(held.clone()), "n", i64::MIN, 9_001)
                .is_err()
        );
        // 2. The bootstrap owner key migrates once, flag persisted "false".
        let pinned = renew(FP_OLD, key_a.as_str())
            .next(Some(held), "n", i64::MIN, 600)
            .unwrap()
            .unwrap();
        assert!(pinned.has_fingerprint(FP_OLD) && pinned.has_fingerprint(&fp_operator));
        let stored = pinned.to_config_map("x");
        assert_eq!(
            stored.data.as_ref().unwrap()[CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING],
            "false"
        );
        let done = NodeClaim::from_config_map(&stored).unwrap();
        assert!(!done.is_legacy());
        assert!(
            renew(FP_OLD, key_a.as_str())
                .next(Some(done.clone()), "n", 9_500, 700)
                .is_ok()
        );
        // 3. Afterwards an unrecorded certificate — even of the owner key —
        // is denied.
        assert!(
            renew(FP_CURRENT, key_a.as_str())
                .next(Some(done), "n", i64::MIN, 700)
                .is_err()
        );
    }

    /// A CA-signed kubelet client certificate for `cn` over `public_key`,
    /// issued by `ca` at unix `at` for `secs` seconds.
    fn client_cert(ca: &ClusterCa, cn: &str, public_key: &[u8], at: i64, secs: u64) -> String {
        ca.sign_public_key(
            &LeafCertSpec::client(cn, vec![NODES_GROUP.to_owned()]).with_validity_secs(secs),
            public_key,
            &rk_authn::FixedClock::new(at),
        )
        .unwrap()
        .cert_pem
    }

    /// R7 P1-1: only a currently valid, CA-chained kubelet CLIENT leaf of
    /// `system:node:<node>` (in `system:nodes`) is accepted for pinning —
    /// PEM (also a kubelet cert + key file) or DER; another node's, an
    /// expired, a foreign-CA, a CA or a malformed certificate is rejected.
    #[test]
    fn installed_certificate_verification_is_strict() {
        let now = unix_now();
        let day_ago = rk_authn::FixedClock::new(now - 86_400);
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &day_ago).unwrap();
        let other_ca = ClusterCa::generate(&CaBootstrapConfig::default(), &day_ago).unwrap();
        let rotated = rk_authn::generate_node_client_csr("n").unwrap();
        let installed = client_cert(&ca, "system:node:n", &rotated.public_key, now, 3_600);
        let ca_pem = Some(ca.cert_pem());
        let verify = |pem: &str, node: &str, ca: Option<&str>| {
            verify_installed_certificate(pem.as_bytes(), node, ca, now)
        };
        assert!(matches!(
            verify(&installed, "m", ca_pem),
            Err(PinError::WrongSubject { .. })
        ));
        let not_a_node = client_cert(&ca, "alice", &rotated.public_key, now, 3_600);
        assert!(matches!(
            verify(&not_a_node, "n", ca_pem),
            Err(PinError::WrongSubject { .. })
        ));
        let expired = client_cert(&ca, "system:node:n", &rotated.public_key, now - 7_200, 600);
        assert!(matches!(
            verify(&expired, "n", ca_pem),
            Err(PinError::NotValid { .. })
        ));
        assert!(matches!(
            verify(&installed, "n", Some(other_ca.cert_pem())),
            Err(PinError::Untrusted(_))
        ));
        assert!(matches!(
            verify("garbage", "n", ca_pem),
            Err(PinError::MalformedCertificate(_))
        ));
        assert!(matches!(
            verify(ca.cert_pem(), "n", None),
            Err(PinError::MalformedCertificate(_))
        ));
        // A PEM (also a kubelet cert + key file) and its DER both verify.
        let fp = verify(&installed, "n", ca_pem).unwrap();
        let with_key = format!("{installed}{}", rotated.key_pem.as_str());
        assert_eq!(verify(&with_key, "n", ca_pem).unwrap(), fp);
        let der = rk_authn::decode_pem_all(&installed, "CERTIFICATE")
            .unwrap()
            .remove(0);
        assert_eq!(
            verify_installed_certificate(&der, "n", None, now).unwrap(),
            fp
        );
        assert_eq!(fp.sha256, cert_sha256(&installed));
    }

    /// R7 P1-1: an R4 legacy node whose self-renewal ROTATED its key (claim
    /// kept the bootstrap `ownerPublicKey`, CSR garbage-collected) is denied
    /// automatic renewal; an operator pins the installed certificate (subject,
    /// validity, CA chain and `ownerGeneration` verified) and the node then
    /// renews as itself.
    #[test]
    fn operator_pins_the_installed_certificate_of_a_rotated_key_legacy_node() {
        let now = unix_now();
        let day_ago = rk_authn::FixedClock::new(now - 86_400);
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &day_ago).unwrap();
        let boot = rk_authn::generate_node_client_csr("n").unwrap();
        let rotated = rk_authn::generate_node_client_csr("n").unwrap();
        let installed = client_cert(&ca, "system:node:n", &rotated.public_key, now, 3_600);
        let installed_fp = cert_sha256(&installed);
        let mut legacy = claim("u1", now + 3_000, now - 1_000, 5);
        legacy.owner_public_key = hex(&boot.public_key);
        legacy.cert_fingerprints.clear();
        legacy.fingerprints_tracked = false;
        legacy.legacy_owner_migration_pending = true;
        let rotated_key = rk_authn::public_key_sha256_hex(&rotated.public_key);
        let renew = |created| ClaimIssuer::SelfRenewal {
            csr_uid: "r",
            key_hex: "",
            created,
            presented: &installed_fp,
            presented_key: &rotated_key,
        };
        // 1. Automatic migration stays strict: rotated key != ownerPublicKey.
        assert!(!legacy.owner_key_matches(&rotated_key));
        let why = renew(now)
            .next(Some(legacy.clone()), "n", i64::MIN, now)
            .unwrap_err();
        assert!(why.contains("stale self-renewal"), "{why}");

        let fp = verify_installed_certificate(installed.as_bytes(), "n", Some(ca.cert_pem()), now)
            .unwrap();
        assert_eq!(fp.sha256, installed_fp);

        // 2. A stale ownerGeneration (or a claim naming another node) is
        // rejected.
        assert_eq!(
            legacy.pin_installed("n", &fp, 4, now),
            Err(PinError::StaleOwnerGeneration {
                expected: 4,
                actual: 5
            })
        );
        let mut elsewhere = legacy.clone();
        elsewhere.node = "m".to_owned();
        assert!(matches!(
            elsewhere.pin_installed("n", &fp, 5, now),
            Err(PinError::ClaimMalformed(_))
        ));

        // 4. Pinned: recorded, tracked, migration ended, owner kept.
        let pinned = legacy.pin_installed("n", &fp, 5, now).unwrap();
        assert!(pinned.has_fingerprint(&installed_fp) && pinned.fingerprints_tracked);
        assert!(!pinned.is_legacy());
        assert_eq!(
            (
                pinned.csr_uid.as_str(),
                pinned.owner_generation,
                pinned.claimed_at,
                pinned.owner_public_key.as_str()
            ),
            ("u1", 5, now - 1_000, legacy.owner_public_key.as_str())
        );
        assert!(pinned.expires_at >= fp.not_after);
        let stored = pinned.to_config_map("x");
        assert_eq!(
            stored.data.as_ref().unwrap()[CLAIM_KEY_LEGACY_OWNER_MIGRATION_PENDING],
            "false"
        );
        let round = NodeClaim::from_config_map(&stored).unwrap();
        assert_eq!(round, pinned);
        // The rotated-key node now renews as itself.
        assert!(renew(now).next(Some(round), "n", now + 3_600, now).is_ok());
    }

    fn cert_sha256(pem: &str) -> String {
        rk_authn::sha256_hex(
            &rk_authn::decode_pem_all(pem, "CERTIFICATE")
                .unwrap()
                .remove(0),
        )
    }

    /// R2 P1-6: valid RSA/SHA-256 and Ed25519 kubelet-serving CSRs must sign
    /// cleanly and preserve their subject public keys in the issued certificate.
    #[test]
    fn r2_p1_6_sign_request_accepts_rsa_and_ed25519_kubelet_serving_csrs() {
        const RSA_SERVING_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIICpzCCAY8CAQAwNjEVMBMGA1UECgwMc3lzdGVtOm5vZGVzMR0wGwYDVQQDDBRz
eXN0ZW06bm9kZTpyc2Etbm9kZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoC
ggEBALXg9SkkI0zrb1WM6mox5v/qRP9yXF9JrpsFuCO6oYuu0R5P7qte5SoQj0j8
/06KsvDDDI5nFKw++PeQKEvZnNCfZT7XuG8q8HTGrLRMYh9ZGvd0LLke3P7Vy4XT
6E/nQl2RnSVxU+F5Pjy3FOYKdomDsu8N++D968jwviXBYHX82neBQ6H5nLilvHXn
xAsWh4To9xvgP9vcH1t+qk64CuZTRt/i1T6XWFfPv2QvHk2PH/ll7ddsaRt5z0wu
2yCQ5WpTzhBgB9EKUAD8DR4risZrgxwa+5G7NWoWjA7kHhQHki+7PZiXUaChOKUo
26Kav6UZl4kjoM11g9nQLfYjH+UCAwEAAaAsMCoGCSqGSIb3DQEJDjEdMBswGQYD
VR0RBBIwEIIIcnNhLW5vZGWHBAoAAAkwDQYJKoZIhvcNAQELBQADggEBAFtuHv6A
sWXGbm2SPnByP0ZpR2zcmjkcd15UPNfHMiaxLVKpk8yXgPQjrtGP2PBC8m+pS/TA
+47WsL0gMUus+93uH4gcaykLL2VWK+ocUoL1M5nrWAu5FS+rTqpQdKfyegIiQ1+d
ZVNoYw3r0ptaoStWctYI9GzN7lAtdg87RgZ8/krTRJgqvCJh5vifNE3ZICNKCcuu
zWCin4p9B8N3Da6S6QsKQOrTislrQHl4KxxmT7hrNuBHhqg4ru2UR/kOgPIa2iA5
LUNmyMhNTa4K+Z3rtyw+t/IwutTtVbbcWYFcn05CS90Ia08fPWIP3LIZIvIRx4M9
R5VAGcTrzTNM7dE=
-----END CERTIFICATE REQUEST-----
";
        const ED25519_SERVING_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIHgMIGTAgEAMDUxFTATBgNVBAoMDHN5c3RlbTpub2RlczEcMBoGA1UEAwwTc3lz
dGVtOm5vZGU6ZWQtbm9kZTAqMAUGAytlcAMhACkcEl0cRTbrNGDNpKmjUhsys04b
LUKOR2WbN2GuBSrwoCswKQYJKoZIhvcNAQkOMRwwGjAYBgNVHREEETAPggdlZC1u
b2RlhwQKAAAKMAUGAytlcANBAP11uDJH2PmH/vfbSf3LyslpxmhQuTAE+NAV6/gz
K8ZGx13t8woSCXvOpX8bapuLsycq57IbRAk8bWNkurWxBA4=
-----END CERTIFICATE REQUEST-----
";
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let cfg = CsrControllerConfig::default();
        for (label, pem, want_cn, want_dns) in [
            ("rsa", RSA_SERVING_CSR, "system:node:rsa-node", "rsa-node"),
            (
                "ed25519",
                ED25519_SERVING_CSR,
                "system:node:ed-node",
                "ed-node",
            ),
        ] {
            let req = CertificateSigningRequest {
                spec: CertificateSigningRequestSpec {
                    request: Some(pem.as_bytes().to_vec()),
                    signer_name: SIGNER_KUBELET_SERVING.to_owned(),
                    usages: vec![
                        rk_authn::csr::usages::DIGITAL_SIGNATURE.to_owned(),
                        rk_authn::csr::usages::SERVER_AUTH.to_owned(),
                    ],
                    ..CertificateSigningRequestSpec::default()
                },
                ..CertificateSigningRequest::default()
            };
            match sign_request(&ca, &req, &cfg) {
                SignOutcome::Issued { pem: cert_pem, .. } => {
                    let der = rk_authn::decode_pem_all(&cert_pem, "CERTIFICATE")
                        .unwrap()
                        .remove(0);
                    let parsed_cert = rk_authn::parse_certificate(&der).unwrap();
                    assert_eq!(parsed_cert.subject_cn.as_deref(), Some(want_cn), "{label}");
                    assert!(
                        parsed_cert.dns_names.iter().any(|d| d == want_dns),
                        "{label}: {:?}",
                        parsed_cert.dns_names
                    );
                    let parsed_csr = rk_authn::parse_csr_pem(pem.as_bytes()).unwrap();
                    assert_eq!(
                        parsed_cert.subject_public_key, parsed_csr.public_key,
                        "{label}: issued cert must carry CSR public key"
                    );
                }
                other => panic!("{label}: expected SignOutcome::Issued, got {other:?}"),
            }
        }
    }

    /// R2 P1-7: CSR cleaner matches upstream `cleaner.go`: 24h from approval for
    /// approved-unissued, condition timestamps for issued/denied/failed, and
    /// certificate expiry.
    #[test]
    fn r2_p1_7_csr_cleaner_uses_upstream_condition_timestamps_and_expiry() {
        let cfg = CsrControllerConfig::default();
        let base = 1_700_000_000i64;
        let fixed_clock = rk_authn::FixedClock::new(base - 1_200);
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &fixed_clock).unwrap();
        let cond_at = |t: &str, at: i64| CertificateSigningRequestCondition {
            type_: t.to_owned(),
            status: "True".to_owned(),
            last_update_time: Time::from_unix_seconds(at),
            last_transition_time: Time::from_unix_seconds(at),
            ..CertificateSigningRequestCondition::default()
        };

        // 1. Approved unissued CSR created 2h ago, approved 10s ago: MUST NOT be cleaned!
        let mut approved_unissued = csr(
            "a",
            "system:node:a",
            &[NODES_GROUP],
            SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
        );
        approved_unissued.metadata.creation_timestamp = Time::from_unix_seconds(base - 7_200);
        approved_unissued
            .status
            .conditions
            .push(cond_at("Approved", base - 10));
        assert!(
            !gc_due(&approved_unissued, base, &cfg),
            "freshly approved unissued CSR created 2h ago must not be cleaned"
        );
        assert!(
            !gc_due(&approved_unissued, base - 10 + 24 * 3_600 - 1, &cfg),
            "approved unissued CSR gets full 24h from approval timestamp"
        );
        assert!(
            gc_due(&approved_unissued, base - 10 + 24 * 3_600 + 1, &cfg),
            "approved unissued CSR is cleaned after 24h from approval"
        );

        // 2. Denied / Failed CSRs created 3h ago but transitioned 10s ago: use condition time!
        for kind in ["Denied", "Failed"] {
            let mut c = csr(
                "b",
                "system:node:b",
                &[NODES_GROUP],
                SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
            );
            c.metadata.creation_timestamp = Time::from_unix_seconds(base - 10_800);
            c.status.conditions.push(cond_at(kind, base - 10));
            assert!(
                !gc_due(&c, base, &cfg),
                "{kind} CSR transitioned 10s ago must not be cleaned yet"
            );
            assert!(
                gc_due(&c, base - 10 + 3_600 + 1, &cfg),
                "{kind} CSR must be cleaned 1h after condition lastUpdateTime"
            );
        }

        // 3. Issued CSR whose certificate is expired: cleaned even if approved 10s ago!
        let leaf = ca
            .sign_leaf(
                &LeafCertSpec::client("system:node:c", vec![NODES_GROUP.to_owned()])
                    .with_validity_secs(600),
                &fixed_clock,
            )
            .unwrap();
        let mut issued_expired = csr(
            "c",
            "system:node:c",
            &[NODES_GROUP],
            SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
        );
        issued_expired.metadata.creation_timestamp = Time::from_unix_seconds(base - 30);
        issued_expired
            .status
            .conditions
            .push(cond_at("Approved", base - 10));
        issued_expired.status.certificate = Some(leaf.cert_pem.into_bytes());
        assert!(
            gc_due(&issued_expired, base, &cfg),
            "issued CSR with expired certificate must be cleaned"
        );
    }

    /// R3b P1-5 (controller side): Go's year-one zero time (`0001-01-01T00:00:00Z`,
    /// Unix `-62135596800`) on `lastUpdateTime` or `creationTimestamp` must NOT
    /// cause the cleaner to treat a freshly approved CSR as immediately ancient.
    #[test]
    fn r3b_p1_5_csr_cleaner_ignores_go_year_one_zero_time() {
        let cfg = CsrControllerConfig::default();
        let base = 1_700_000_000i64;
        assert!(Time::ZERO.is_zero());
        assert_eq!(Time::ZERO.unix_seconds(), -62_135_596_800);

        // Freshly approved unissued CSR whose Approved condition has Time::ZERO.
        let mut approved_zero = csr(
            "z-unissued",
            "system:node:z-unissued",
            &[NODES_GROUP],
            SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
        );
        approved_zero.metadata.creation_timestamp = Time::from_unix_seconds(base - 10);
        approved_zero
            .status
            .conditions
            .push(CertificateSigningRequestCondition {
                type_: "Approved".to_owned(),
                status: "True".to_owned(),
                reason: "KubectlApprove".to_owned(),
                last_update_time: Time::ZERO,
                last_transition_time: Time::ZERO,
                ..CertificateSigningRequestCondition::default()
            });
        assert!(
            !gc_due(&approved_zero, base, &cfg),
            "freshly approved unissued CSR with Go zero lastUpdateTime must not be swept"
        );

        // Issued CSR whose Approved condition has Time::ZERO (and valid unexpired cert).
        let fixed_clock = rk_authn::FixedClock::new(base - 60);
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &fixed_clock).unwrap();
        let leaf = ca
            .sign_leaf(
                &LeafCertSpec::client("system:node:z-issued", vec![NODES_GROUP.to_owned()])
                    .with_validity_secs(3600),
                &fixed_clock,
            )
            .unwrap();
        let mut issued_zero = approved_zero.clone();
        issued_zero.status.certificate = Some(leaf.cert_pem.into_bytes());
        assert!(
            !gc_due(&issued_zero, base, &cfg),
            "freshly approved issued CSR with Go zero lastUpdateTime must not be swept"
        );

        // Denied / Failed with Time::ZERO must not be treated as ancient either.
        for kind in ["Denied", "Failed"] {
            let mut c = csr(
                "z-term",
                "system:node:z-term",
                &[NODES_GROUP],
                SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
            );
            c.status
                .conditions
                .push(CertificateSigningRequestCondition {
                    type_: kind.to_owned(),
                    status: "True".to_owned(),
                    last_update_time: Time::ZERO,
                    ..CertificateSigningRequestCondition::default()
                });
            assert!(
                !gc_due(&c, base, &cfg),
                "{kind} CSR with Go zero lastUpdateTime must not be swept"
            );
        }

        // Pending CSR with Time::ZERO creationTimestamp is also not swept.
        let mut pending_zero = csr(
            "z-pending",
            "system:node:z-pending",
            &[NODES_GROUP],
            SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
        );
        pending_zero.metadata.creation_timestamp = Time::ZERO;
        assert!(
            !gc_due(&pending_zero, base, &cfg),
            "pending CSR with Go zero creationTimestamp must not be swept"
        );
    }

    /// R3b P1-4: `effective_requester_path` preserves auto-approval paths for
    /// SAR-approved requesters outside `system:nodes` and `system:bootstrappers`.
    #[test]
    fn r3b_p1_4_effective_requester_path_preserves_auto_approval_outside_default_groups() {
        let mut boot = csr(
            "sar-boot",
            "provisioner-bot",
            &["custom:provisioners"],
            SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
        );
        assert_eq!(requester_path(&boot), None);
        assert_eq!(effective_requester_path(&boot), None);

        let (reason, msg) = approval_message(ApprovalPath::Bootstrap);
        boot.status
            .conditions
            .push(condition("Approved", reason, msg));
        assert_eq!(requester_path(&boot), None);
        assert_eq!(
            effective_requester_path(&boot),
            Some((ApprovalPath::Bootstrap, "sar-boot".to_owned()))
        );

        let mut self_csr = csr(
            "sar-self",
            "system:node:sar-self",
            &["custom:nodes"],
            SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
        );
        assert_eq!(requester_path(&self_csr), None);
        let (reason, msg) = approval_message(ApprovalPath::SelfNode);
        self_csr
            .status
            .conditions
            .push(condition("Approved", reason, msg));
        assert_eq!(
            effective_requester_path(&self_csr),
            Some((ApprovalPath::SelfNode, "sar-self".to_owned()))
        );

        // Manual operator approval for a non-default requester still resolves to None (Operator).
        let mut manual = csr(
            "manual-node",
            "cluster-admin",
            &["system:masters"],
            SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
        );
        manual.status.conditions.push(condition(
            "Approved",
            "KubectlApprove",
            "Approved by operator",
        ));
        assert_eq!(effective_requester_path(&manual), None);
    }
}
