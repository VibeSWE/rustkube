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
//! request only after that claim is confirmed persisted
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
//! `kube-apiserver-client-kubelet` or `kubelet-serving` is re-validated and
//! signed by the cluster CA for `min(spec.expirationSeconds, max)` with a
//! time-ordered serial ([`rk_authn::ClusterCa::sign_public_key`]); an
//! invalid approved request gets a `Failed` condition instead.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rk_api_certificates::{CertificateSigningRequest, CertificateSigningRequestCondition};
use rk_api_core::{ConfigMap, Node};
use rk_api_meta::Time;
use rk_authn::csr::{NODE_CN_PREFIX, NODES_GROUP};
use rk_authn::{
    ClusterCa, LeafCertSpec, LeafKeyUsage, SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
    SIGNER_KUBELET_SERVING, SystemClock,
};
use rk_client_api::{
    CreateOptions, DeleteOptions, GetOptions, Identity, ListOptions, NamespaceScope, ObjectRef,
    RequestContext, RkClient, Subresource, UpdateOptions,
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
/// Extra lifetime of a fresh claim beyond the requested certificate
/// validity (covers signing latency until `expiresAt` is set to the exact
/// `notAfter`).
pub const CLAIM_SLACK: Duration = Duration::from_secs(300);

/// Approver / signer configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsrControllerConfig {
    /// Upper bound of every issued certificate's lifetime.
    pub max_duration: Duration,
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
            approve_bootstrap: true,
            completed_ttl: DEFAULT_COMPLETED_TTL,
            pending_ttl: DEFAULT_PENDING_TTL,
            gc_interval: DEFAULT_GC_INTERVAL,
            reserved_node_names: Vec::new(),
        }
    }
}

/// `true` when `csr`, created at unix `created`, is due for deletion at unix
/// `now` (see the module docs).
#[must_use]
pub fn gc_due(csr: &CertificateSigningRequest, now: i64, cfg: &CsrControllerConfig) -> bool {
    let created = csr.metadata.creation_timestamp.unix_seconds();
    let ttl = if is_finished(csr) || has_condition(csr, "Approved") {
        cfg.completed_ttl
    } else {
        cfg.pending_ttl
    };
    let ttl = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
    now.saturating_sub(created) >= ttl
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
    let parsed = rk_authn::parse_csr_pem(csr.spec.request.as_deref()?).ok()?;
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
}

impl NodeClaim {
    /// Parses a claim `ConfigMap` (`None`: not a well-formed claim). The
    /// epoch keys are optional (R2 claims predate them).
    #[must_use]
    pub fn from_config_map(cm: &ConfigMap) -> Option<Self> {
        let data = cm.data.as_ref()?;
        let optional = |key: &str| data.get(key).map(String::as_str);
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
        })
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
        cm.data = Some(data);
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

/// Hex of the (self-signature verified) public key of `csr`'s PKCS#10
/// request (empty when unparseable).
#[must_use]
pub fn request_public_key_hex(csr: &CertificateSigningRequest) -> String {
    csr.spec
        .request
        .as_deref()
        .and_then(|r| rk_authn::parse_csr_pem(r).ok())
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
                }));
            }
            // Expired claim of another request: take it over, starting a
            // NEW ownership period.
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
    /// A self-renewal (`selfnodeclient`) created at unix `created`: it is
    /// only issued while the claim's ownership period began at or before
    /// `created` (a claim taken over by another worker AFTER the renewal
    /// was requested makes the renewal stale).
    SelfRenewal {
        /// CSR `metadata.uid`.
        csr_uid: &'a str,
        /// [`request_public_key_hex`] of the request.
        key_hex: &'a str,
        /// CSR `creationTimestamp` (unix seconds).
        created: i64,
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
    /// raises `expiresAt` of an existing claim, or creates one whose period
    /// began at `created`.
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

    /// The claim this issuer creates when none exists.
    fn fresh(&self, node: &str, not_after: i64, now: i64) -> NodeClaim {
        let (csr_uid, key_hex) = self.owner();
        let claimed_at = match *self {
            // The renewing node's lineage began no later than its request.
            Self::SelfRenewal { created, .. } | Self::Backfill { created, .. } => created.min(now),
            Self::Bootstrap { .. } | Self::Operator { .. } => now,
        };
        NodeClaim {
            node: node.to_owned(),
            csr_uid: csr_uid.to_owned(),
            expires_at: not_after,
            claimed_at,
            owner_generation: 1,
            owner_public_key: key_hex.to_owned(),
        }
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
        let Some(held) = held else {
            return match self {
                // A malformed claim already blocks every bootstrap.
                Self::Backfill { .. } => Ok(None),
                _ => Err(format!(
                    "the node-identity claim of {node:?} is malformed; an operator must repair \
                     or delete it"
                )),
            };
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
            Self::SelfRenewal { created, .. } => {
                if held.claimed_at > created {
                    Err(format!(
                        "stale self-renewal: node identity {node:?} was claimed by a new owner at \
                         unix {} (ownership generation {}, csr uid {:?}) after this request was \
                         created at unix {created}",
                        held.claimed_at, held.owner_generation, held.csr_uid
                    ))
                } else {
                    Ok(extend(held))
                }
            }
            Self::Operator { .. } => {
                if held.expires_at < now && !held.owned_by(csr_uid, key_hex) {
                    Ok(Some(NodeClaim {
                        owner_generation: held.owner_generation.saturating_add(1),
                        ..self.fresh(node, not_after, now)
                    }))
                } else {
                    Ok(extend(held))
                }
            }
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
/// [`ClaimIssuer`]), and any change is written with the read's
/// `resourceVersion` as precondition, so an owner change between the check
/// and the write is re-verified rather than overwritten. A claim that
/// already covers `not_after` cannot be taken over before `not_after`, so
/// no write is needed then.
pub async fn extend_claim<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node: &str,
    issuer: ClaimIssuer<'_>,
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
                let fresh = issuer.fresh(node, not_after, now);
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
        let next = match issuer.next(NodeClaim::from_config_map(&cm.0), node, not_after, now) {
            Err(why) => return ExtendOutcome::Stale(why),
            Ok(None) => return ExtendOutcome::Covered,
            Ok(Some(next)) => next,
        };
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
/// covered by a durable claim while it may still be valid
/// (`now < notAfter + CLAIM_SLACK`, see [`ClaimIssuer::Backfill`]): R2
/// requests issued before every issuance was claimed get their claim
/// backfilled before CSR garbage collection may delete them. `true` when
/// covered (or nothing to cover), `false` on a transient API error.
pub async fn backfill_issued_claim<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    csr: &CertificateSigningRequest,
    now: i64,
) -> bool {
    if csr.spec.signer_name != SIGNER_KUBE_APISERVER_CLIENT_KUBELET {
        return true;
    }
    let Some(pem) = csr.status.certificate.as_deref().filter(|c| !c.is_empty()) else {
        return true;
    };
    let Some((node, not_after)) = issued_node_identity(pem) else {
        return true;
    };
    let slack = i64::try_from(CLAIM_SLACK.as_secs()).unwrap_or(i64::MAX);
    if now >= not_after.saturating_add(slack) || claim_name(&node).is_none() {
        return true;
    }
    let key_hex = request_public_key_hex(csr);
    let issuer = ClaimIssuer::Backfill {
        csr_uid: &csr.metadata.uid,
        key_hex: &key_hex,
        created: csr.metadata.creation_timestamp.unix_seconds(),
    };
    !matches!(
        extend_claim(client, ctx, &node, issuer, not_after, now).await,
        ExtendOutcome::Transient
    )
}

/// CSR garbage collection of one request ([`gc_due`] at unix `now`): an
/// issued kubelet client request is deleted only AFTER its certificate's
/// claim is confirmed persisted ([`backfill_issued_claim`]), so deleting
/// it never makes a still-valid identity claimable. `true` when deleted.
pub async fn collect_csr_at<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &CsrControllerConfig,
    csr: &CertificateSigningRequest,
    now: i64,
) -> bool {
    if !gc_due(csr, now, cfg) || !backfill_issued_claim(client, ctx, csr, now).await {
        return false;
    }
    client
        .delete_typed::<CsrObj>(
            ctx,
            NamespaceScope::Cluster,
            &csr.metadata.name,
            &DeleteOptions::default(),
        )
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
    approval_path(csr, cfg).map(|(path, _)| match path {
        ApprovalPath::SelfNode => (
            "AutoApproved",
            "Auto approving self kubelet client certificate after SubjectAccessReview.",
        ),
        ApprovalPath::Bootstrap => (
            "AutoApproved",
            "Auto approving kubelet client certificate after SubjectAccessReview.",
        ),
    })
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
            .and_then(|r| rk_authn::parse_csr_pem(r).ok())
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
    match client
        .get_typed::<Kube<Node>>(ctx, NamespaceScope::Cluster, node, &GetOptions::default())
        .await
    {
        Ok(_) => return Some(true),
        Err(e) if e.is_not_found() => {}
        Err(_) => return None,
    }
    let csrs = client
        .list_typed::<CsrObj>(ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .ok()?;
    Some(csrs.items.iter().any(|c| issued_for_node(&c.0, name, node)))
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
    /// Not a signer this controller serves.
    NotOurs,
}

/// The lifetime a certificate issued for `csr` gets:
/// `min(spec.expirationSeconds, max)` clamped to at least [`MIN_DURATION`].
#[must_use]
pub fn issued_validity(csr: &CertificateSigningRequest, cfg: &CsrControllerConfig) -> Duration {
    let requested = csr
        .spec
        .expiration_seconds
        .and_then(|s| u64::try_from(s).ok())
        .map_or(cfg.max_duration, Duration::from_secs);
    requested.clamp(MIN_DURATION, cfg.max_duration.max(MIN_DURATION))
}

/// Signs `csr` with `ca` (see the module docs).
#[must_use]
pub fn sign_request(
    ca: &ClusterCa,
    csr: &CertificateSigningRequest,
    cfg: &CsrControllerConfig,
) -> SignOutcome {
    let signer = csr.spec.signer_name.as_str();
    if signer != SIGNER_KUBE_APISERVER_CLIENT_KUBELET && signer != SIGNER_KUBELET_SERVING {
        return SignOutcome::NotOurs;
    }
    let Some(request) = csr.spec.request.as_deref() else {
        return SignOutcome::Failed("spec.request is empty".to_owned());
    };
    let parsed = match rk_authn::parse_csr_pem(request) {
        Ok(p) => p,
        Err(e) => return SignOutcome::Failed(format!("invalid certificate request: {e}")),
    };
    let validity = issued_validity(csr, cfg);
    let spec = if signer == SIGNER_KUBE_APISERVER_CLIENT_KUBELET {
        match rk_authn::validate_kubelet_client_csr(&parsed, &csr.spec.usages) {
            Ok(node) => LeafCertSpec::client(
                format!("{NODE_CN_PREFIX}{node}"),
                vec![NODES_GROUP.to_owned()],
            ),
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
            }
            Err(e) => return SignOutcome::Failed(e),
        }
    }
    .with_validity_secs(validity.as_secs());
    match ca.sign_public_key(&spec, &parsed.public_key, &SystemClock) {
        Ok(issued) => SignOutcome::Issued {
            pem: issued.cert_pem,
            not_after_unix: issued.not_after_unix,
        },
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

/// Bootstrap verdict for `node`: `Ok(())` when the requesting CSR holds
/// (or just acquired) the node-identity claim, `Err(message)` to deny /
/// fail it. `None` on a transient API error (the caller retries).
async fn bootstrap_identity_verdict<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &CsrControllerConfig,
    csr: &CertificateSigningRequest,
    node: &str,
    now: i64,
) -> Option<Result<(), String>> {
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
    if node_identity_claimed(client, ctx, node, &csr.metadata.name).await? {
        return Some(Err(
            "a bootstrap token may not request the identity of an existing node; \
             the node must renew with its own client certificate"
                .to_owned(),
        ));
    }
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
        ClaimOutcome::Ours => Some(Ok(())),
        ClaimOutcome::Theirs(c) => Some(Err(format!(
            "node identity {node:?} is claimed by another request (csr uid {:?}) until \
             unix {}",
            c.csr_uid, c.expires_at
        ))),
    }
}

/// Self-renewal (`selfnodeclient`) verdict for `node`: `Err(message)` when
/// the node identity's claim was taken over by a NEW owner after `csr` was
/// created (the claim's `claimedAt` is later than the request's
/// `creationTimestamp`), so a renewal queued under an expired ownership
/// period is never approved / issued for its old requester. `None` on a
/// transient API error.
async fn self_renewal_verdict<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    csr: &CertificateSigningRequest,
    node: &str,
) -> Option<Result<(), String>> {
    let Some(name) = claim_name(node) else {
        return Some(Err(format!(
            "node name {node:?} is not a claimable DNS subdomain"
        )));
    };
    let cm = match client
        .get_typed::<Kube<ConfigMap>>(ctx, claim_scope(), &name, &GetOptions::default())
        .await
    {
        Ok(cm) => cm,
        Err(e) if e.is_not_found() => return Some(Ok(())),
        Err(_) => return None,
    };
    let key_hex = request_public_key_hex(csr);
    let issuer = ClaimIssuer::SelfRenewal {
        csr_uid: &csr.metadata.uid,
        key_hex: &key_hex,
        created: csr.metadata.creation_timestamp.unix_seconds(),
    };
    // `not_after = i64::MIN`: only the owner / epoch check matters here.
    Some(
        issuer
            .next(NodeClaim::from_config_map(&cm.0), node, i64::MIN, 0)
            .map(drop),
    )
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
) -> Option<Result<(), String>> {
    match path {
        ApprovalPath::Bootstrap => {
            bootstrap_identity_verdict(client, ctx, cfg, csr, node, now).await
        }
        ApprovalPath::SelfNode => self_renewal_verdict(client, ctx, csr, node).await,
    }
}

/// Covers the freshly signed kubelet client certificate `pem` of `csr`
/// with the claim of the node its subject names ([`extend_claim`], owner
/// verified for the requester class): `Some(None)` when covered,
/// `Some(Some(why))` when the certificate must not be published, `None`
/// on a transient API error.
async fn claim_for_issuance<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    csr: &CertificateSigningRequest,
    requester: Option<&(ApprovalPath, String)>,
    pem: &str,
    now: i64,
) -> Option<Option<String>> {
    let Some((node, not_after)) = issued_node_identity(pem.as_bytes()) else {
        return Some(Some(
            "issued certificate has no system:node subject".to_owned(),
        ));
    };
    let key_hex = request_public_key_hex(csr);
    let (csr_uid, created) = (
        csr.metadata.uid.as_str(),
        csr.metadata.creation_timestamp.unix_seconds(),
    );
    let issuer = match requester {
        Some((ApprovalPath::Bootstrap, _)) => ClaimIssuer::Bootstrap {
            csr_uid,
            key_hex: &key_hex,
        },
        Some((ApprovalPath::SelfNode, _)) => ClaimIssuer::SelfRenewal {
            csr_uid,
            key_hex: &key_hex,
            created,
        },
        None => ClaimIssuer::Operator {
            csr_uid,
            key_hex: &key_hex,
        },
    };
    match extend_claim(client, ctx, &node, issuer, not_after, now).await {
        ExtendOutcome::Covered => Some(None),
        ExtendOutcome::Stale(why) => Some(Some(why)),
        ExtendOutcome::Transient => None,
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

/// [`reconcile_csr`] with an explicit unix `now` for claim expiry.
pub async fn reconcile_csr_at<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    ca: &ClusterCa,
    cfg: &CsrControllerConfig,
    name: &str,
    now: i64,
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
            // every issuance was claimed) keeps a durable claim while valid.
            return backfill_issued_claim(client, ctx, &csr.0, now).await;
        }
        let target = ObjectRef::new(
            <CsrObj as rk_client_api::ResourceObject>::gvr(),
            NamespaceScope::Cluster,
            name,
        );
        let requester = requester_path(&csr.0);
        if !is_approved(&csr.0) {
            let Some((path, node)) = approval_path(&csr.0, cfg) else {
                return true;
            };
            // The claim is durably created BEFORE the approval is written.
            let Some(verdict) = identity_verdict(client, ctx, cfg, &csr.0, path, &node, now).await
            else {
                return false;
            };
            let denied = verdict.is_err();
            csr.0.status.conditions.push(match verdict {
                Err(message) => condition("Denied", REASON_NODE_IDENTITY_CLAIMED, &message),
                Ok(()) => {
                    let (reason, message) = approval_decision(&csr.0, cfg).unwrap_or((
                        "AutoApproved",
                        "Auto approving kubelet client certificate after SubjectAccessReview.",
                    ));
                    condition("Approved", reason, message)
                }
            });
            match client
                .update_subresource_typed(
                    ctx,
                    &target,
                    &Subresource::Custom("approval".to_owned()),
                    &csr,
                    &UpdateOptions::default(),
                )
                .await
            {
                Ok(updated) => csr = updated,
                Err(e) if e.is_conflict() => continue,
                Err(_) => return false,
            }
            if denied {
                return true;
            }
        } else if let Some((path, node)) = &requester {
            // An approved bootstrap request (e.g. a retry after interrupted
            // issuance) must STILL hold its claim before it is signed; an
            // approved self-renewal must still belong to the CURRENT
            // ownership period.
            match identity_verdict(client, ctx, cfg, &csr.0, *path, node, now).await {
                Some(Ok(())) => {}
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
            SignOutcome::Issued { pem, .. } => {
                // EVERY kubelet client certificate (bootstrap, self-renewal
                // or operator-approved) is covered by the claim of the node
                // named in the ISSUED certificate for its full validity,
                // verified against the claim's CURRENT owner, BEFORE the
                // certificate becomes visible (independent of CSR GC).
                let stale = if csr.0.spec.signer_name == SIGNER_KUBE_APISERVER_CLIENT_KUBELET {
                    let Some(stale) =
                        claim_for_issuance(client, ctx, &csr.0, requester.as_ref(), &pem, now)
                            .await
                    else {
                        return false;
                    };
                    stale
                } else {
                    None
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
    let ctx = RequestContext::new(csr_controller_identity());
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
    let mut retry = tokio::time::interval(Duration::from_secs(1));
    let mut gc = tokio::time::interval(cfg.gc_interval.max(Duration::from_millis(10)));
    let mut pending: Vec<String> = Vec::new();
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
                Some(InformerEvent::Deleted(_)) => None,
                None => break,
            },
            _ = retry.tick() => {
                let names = core::mem::take(&mut pending);
                for n in names {
                    if !reconcile_csr(&client, &ctx, &ca, &cfg, &n).await {
                        pending.push(n);
                    }
                }
                None
            }
        };
        if let Some(name) = name {
            if !reconcile_csr(&client, &ctx, &ca, &cfg, &name).await && !pending.contains(&name) {
                pending.push(name);
            }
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
        // GC: pending 24h, completed 1h after creation.
        b.metadata.creation_timestamp = Time::from_unix_seconds(1_000);
        assert!(!gc_due(&b, 1_000 + 3_600, &cfg));
        assert!(gc_due(&b, 1_000 + 24 * 3_600, &cfg));
        issued.metadata.creation_timestamp = Time::from_unix_seconds(1_000);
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
        }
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
        assert_eq!(back.next(None, "n", 9_000, 5_000), Ok(None));
        assert!(op.next(None, "n", 9_000, 5_000).is_err());
        assert_eq!(back.fresh("n", 9_000, 5_000).claimed_at, 10);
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
}
