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
//!   — but ONLY for a node name nobody holds yet: when a `Node` of that
//!   name exists, or another CSR already obtained a certificate for
//!   `system:node:<name>`, the request is **Denied**
//!   (`NodeIdentityAlreadyClaimed`), so a stolen or second bootstrap token
//!   can never mint credentials for (hijack) an existing node. Existing
//!   nodes renew strictly as themselves (`selfnodeclient`), which needs no
//!   bootstrap token at all.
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

use std::sync::Arc;
use std::time::Duration;

use rk_api_certificates::{CertificateSigningRequest, CertificateSigningRequestCondition};
use rk_api_core::Node;
use rk_api_meta::Time;
use rk_authn::csr::{NODE_CN_PREFIX, NODES_GROUP};
use rk_authn::{
    ClusterCa, LeafCertSpec, LeafKeyUsage, SIGNER_KUBE_APISERVER_CLIENT_KUBELET,
    SIGNER_KUBELET_SERVING, SystemClock,
};
use rk_client_api::{
    DeleteOptions, GetOptions, Identity, ListOptions, NamespaceScope, ObjectRef, RequestContext,
    RkClient, Subresource, UpdateOptions,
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

/// Approver / signer configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
}

impl Default for CsrControllerConfig {
    fn default() -> Self {
        Self {
            max_duration: DEFAULT_MAX_DURATION,
            approve_bootstrap: true,
            completed_ttl: DEFAULT_COMPLETED_TTL,
            pending_ttl: DEFAULT_PENDING_TTL,
            gc_interval: DEFAULT_GC_INTERVAL,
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

/// The auto-approval policy `csr` matches and the node name it requests
/// (`None`: leave it pending). A [`ApprovalPath::Bootstrap`] match must
/// still pass [`node_identity_claimed`] before it is approved.
#[must_use]
pub fn approval_path(
    csr: &CertificateSigningRequest,
    cfg: &CsrControllerConfig,
) -> Option<(ApprovalPath, String)> {
    if is_finished(csr) || is_approved(csr) {
        return None;
    }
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
    if cfg.approve_bootstrap && in_group(GROUP_BOOTSTRAPPERS) {
        return Some((ApprovalPath::Bootstrap, node.to_owned()));
    }
    None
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

/// Validates and signs an approved `csr`: `Ok(pem)` with the issued
/// certificate, `Err(reason)` when the request is invalid for its signer
/// (the caller records a `Failed` condition), or `Ok(None)`-equivalent
/// [`SignOutcome::NotOurs`] for foreign signers.
#[derive(Debug, PartialEq, Eq)]
pub enum SignOutcome {
    /// PEM certificate to store in `status.certificate`.
    Issued(String),
    /// The approved request is invalid for its signer.
    Failed(String),
    /// Not a signer this controller serves.
    NotOurs,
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
    let requested = csr
        .spec
        .expiration_seconds
        .and_then(|s| u64::try_from(s).ok())
        .map_or(cfg.max_duration, Duration::from_secs);
    let validity = requested.clamp(MIN_DURATION, cfg.max_duration.max(MIN_DURATION));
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
        Ok(issued) => SignOutcome::Issued(issued.cert_pem),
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
            return true;
        }
        let target = ObjectRef::new(
            <CsrObj as rk_client_api::ResourceObject>::gvr(),
            NamespaceScope::Cluster,
            name,
        );
        if !is_approved(&csr.0) {
            let Some((path, node)) = approval_path(&csr.0, cfg) else {
                return true;
            };
            let claimed = match path {
                ApprovalPath::SelfNode => false,
                ApprovalPath::Bootstrap => {
                    match node_identity_claimed(client, ctx, &node, name).await {
                        Some(c) => c,
                        None => return false,
                    }
                }
            };
            let verdict = if claimed {
                condition(
                    "Denied",
                    REASON_NODE_IDENTITY_CLAIMED,
                    "a bootstrap token may not request the identity of an existing node; \
                     the node must renew with its own client certificate",
                )
            } else {
                let (reason, message) = approval_decision(&csr.0, cfg).unwrap_or((
                    "AutoApproved",
                    "Auto approving kubelet client certificate after SubjectAccessReview.",
                ));
                condition("Approved", reason, message)
            };
            csr.0.status.conditions.push(verdict);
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
            if claimed {
                return true;
            }
        }
        match sign_request(ca, &csr.0, cfg) {
            SignOutcome::NotOurs => return true,
            SignOutcome::Issued(pem) => csr.0.status.certificate = Some(pem.into_bytes()),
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
                    if gc_due(&c.0, now, &cfg) {
                        let _gone = client
                            .delete_typed::<CsrObj>(
                                &ctx,
                                NamespaceScope::Cluster,
                                &c.0.metadata.name,
                                &DeleteOptions::default(),
                            )
                            .await;
                    }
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
            ..cfg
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
        let pem = match sign_request(&ca, &c, &cfg) {
            SignOutcome::Issued(pem) => Some(pem),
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
