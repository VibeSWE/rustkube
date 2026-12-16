//! ServiceAccount token controller (upstream
//! `pkg/controller/serviceaccount/tokens_controller.go`, v1.37.3): populates
//! legacy `kubernetes.io/service-account-token` Secrets and removes them
//! once their ServiceAccount is gone.
//!
//! For every Secret of type
//! [`SECRET_TYPE_SERVICE_ACCOUNT_TOKEN`](rk_authn::SECRET_TYPE_SERVICE_ACCOUNT_TOKEN)
//! annotated with [`SA_NAME_ANNOTATION`]:
//! * if its ServiceAccount does not exist, or exists with a UID other than
//!   the Secret's [`SA_UID_ANNOTATION`] (when set), the Secret is deleted
//!   (UID precondition; upstream `deleteToken`);
//! * otherwise, re-reading the live Secret (upstream
//!   `generateTokenIfNeeded`), missing data is filled in: `ca.crt` (the
//!   cluster root CA, when it differs), `namespace`, and `token` — a legacy
//!   token ([`rk_authn::ServiceAccountTokenAuthenticator::issue_legacy_token`])
//!   signed with the ServiceAccount key, recording the ServiceAccount's UID
//!   in [`SA_UID_ANNOTATION`]. An existing token is never replaced.
//!
//! Deleting a ServiceAccount requeues every token Secret naming it (upstream
//! `syncServiceAccount` → `deleteTokens`). Deleting a token Secret removes
//! it from the `secrets` list of the live ServiceAccount it named (upstream
//! `syncSecret` → `removeSecretReference`, `tokens_controller.go:305`):
//! only when that ServiceAccount's UID is the one the Secret recorded (if
//! any), with the live `resourceVersion` (a conflict retries).
//!
//! Not ported: no token Secret is ever auto-created (upstream
//! `LegacyServiceAccountTokenNoAutoGeneration`, GA).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_core::{Secret, ServiceAccount};
use rk_authn::{
    LEGACY_TOKEN_INVALID_SINCE_LABEL, LEGACY_TOKEN_LAST_USED_LABEL,
    SECRET_TYPE_SERVICE_ACCOUNT_TOKEN, ServiceAccountTokenAuthenticator,
};
use rk_client_api::{GetOptions, NamespaceScope, RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::{ControllerContext, is_conflict, is_not_found};
use crate::workloads::common::delete_precondition;

type SecretObj = Kube<Secret>;
type SaObj = Kube<ServiceAccount>;

/// Upstream controller name.
pub const CONTROLLER_NAME: &str = "serviceaccount-token-controller";
/// Secret annotation naming the ServiceAccount (upstream
/// `ServiceAccountNameKey`).
pub const SA_NAME_ANNOTATION: &str = "kubernetes.io/service-account.name";
/// Secret annotation recording the ServiceAccount UID (upstream
/// `ServiceAccountUIDKey`).
pub const SA_UID_ANNOTATION: &str = "kubernetes.io/service-account.uid";
/// `data` key of the token.
pub const DATA_TOKEN: &str = "token";
/// `data` key of the root CA bundle.
pub const DATA_CA_CRT: &str = "ca.crt";
/// `data` key of the namespace.
pub const DATA_NAMESPACE: &str = "namespace";

fn annotation<'a>(s: &'a Secret, key: &str) -> &'a str {
    s.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(key))
        .map_or("", String::as_str)
}

/// `true` for a Secret this controller manages.
#[must_use]
pub fn is_token_secret(s: &Secret) -> bool {
    s.type_ == SECRET_TYPE_SERVICE_ACCOUNT_TOKEN && !annotation(s, SA_NAME_ANNOTATION).is_empty()
}

/// Upstream `getServiceAccount`'s match: same name, and the same UID when
/// the Secret records one.
#[must_use]
pub fn secret_matches_service_account(s: &Secret, sa: &ServiceAccount) -> bool {
    let uid = annotation(s, SA_UID_ANNOTATION);
    annotation(s, SA_NAME_ANNOTATION) == sa.metadata.name
        && s.metadata.namespace == sa.metadata.namespace
        && (uid.is_empty() || uid == sa.metadata.uid)
}

fn data<'a>(s: &'a Secret, key: &str) -> &'a [u8] {
    s.data
        .as_ref()
        .and_then(|d| d.get(key))
        .and_then(Option::as_deref)
        .unwrap_or_default()
}

/// Upstream `generateTokenIfNeeded`'s `needsCA || needsNamespace ||
/// needsToken`.
#[must_use]
pub fn needs_update(s: &Secret, root_ca: &[u8]) -> bool {
    (!root_ca.is_empty() && data(s, DATA_CA_CRT) != root_ca)
        || data(s, DATA_NAMESPACE).is_empty()
        || data(s, DATA_TOKEN).is_empty()
}

/// What a deleted token Secret named (upstream's secret queue key carries
/// the Secret's UID, here the [`DeletedTokens`] key, and its `saName` /
/// `saUID`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct DeletedToken {
    sa_name: String,
    sa_uid: String,
}

/// Deleted token Secrets awaiting reference removal, by `(namespace, name)`
/// and then by the deleted Secret's UID: each lifetime of a reused name is
/// its own tombstone (upstream's queue key carries the UID), retired only
/// once ITS cleanup succeeded (F-253).
type DeletedTokens = Arc<Mutex<BTreeMap<(String, String), BTreeMap<String, DeletedToken>>>>;

/// Populates legacy ServiceAccount token Secrets.
pub struct ServiceAccountTokenController<C, S> {
    ctx: ControllerContext<C, S>,
    secrets: Lister<SecretObj>,
    sas: Lister<SaObj>,
    issuer: Arc<ServiceAccountTokenAuthenticator>,
    root_ca: Vec<u8>,
    deleted: DeletedTokens,
}

impl<C, S> core::fmt::Debug for ServiceAccountTokenController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServiceAccountTokenController")
            .finish_non_exhaustive()
    }
}

impl<C, S> ServiceAccountTokenController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the controller; `root_ca` is written as `ca.crt`.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        secrets: &SharedIndexInformer<SecretObj>,
        sas: &SharedIndexInformer<SaObj>,
        issuer: Arc<ServiceAccountTokenAuthenticator>,
        root_ca: Vec<u8>,
    ) -> Self {
        Self {
            ctx,
            secrets: secrets.lister(),
            sas: sas.lister(),
            issuer,
            root_ca,
            deleted: DeletedTokens::default(),
        }
    }

    /// Wires token Secret changes and ServiceAccount deletions.
    ///
    /// # Errors
    /// Propagates [`Controller::new`] errors.
    pub fn into_controller(
        self,
        config: ControllerConfig,
        secrets: &SharedIndexInformer<SecretObj>,
        sas: &SharedIndexInformer<SaObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let secret_lister = secrets.lister();
        let deleted = Arc::clone(&self.deleted);
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(secrets, move |ev: &InformerEvent<SecretObj>| match ev {
            InformerEvent::Deleted(s) => {
                if !is_token_secret(s) {
                    return None;
                }
                let (ns, name) = (&s.metadata.namespace, &s.metadata.name);
                deleted
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .entry((ns.clone(), name.clone()))
                    .or_default()
                    .insert(
                        s.metadata.uid.clone(),
                        DeletedToken {
                            sa_name: annotation(s, SA_NAME_ANNOTATION).to_owned(),
                            sa_uid: annotation(s, SA_UID_ANNOTATION).to_owned(),
                        },
                    );
                Some(ObjectKey::namespaced(ns, name))
            }
            ev => {
                let s = ev.object();
                is_token_secret(s)
                    .then(|| ObjectKey::namespaced(&s.metadata.namespace, &s.metadata.name))
            }
        });
        ctrl.watch_informer_many(sas, move |ev: &InformerEvent<SaObj>| {
            let InformerEvent::Deleted(sa) = ev else {
                return Vec::new();
            };
            secret_lister
                .list_all()
                .iter()
                .filter(|s| is_token_secret(s) && secret_matches_service_account(s, sa))
                .map(|s| ObjectKey::namespaced(&s.metadata.namespace, &s.metadata.name))
                .collect::<Vec<_>>()
        });
        Ok(ctrl)
    }

    /// Upstream `getServiceAccount(.., fetchOnCacheMiss=true)`.
    async fn service_account(&self, s: &Secret) -> Result<Option<ServiceAccount>, ControllerError> {
        let ns = &s.metadata.namespace;
        let name = annotation(s, SA_NAME_ANNOTATION);
        if let Some(sa) = self.sas.get(ns, name) {
            if secret_matches_service_account(s, &sa) {
                return Ok(Some(sa.0.clone()));
            }
        }
        match self
            .ctx
            .client
            .get_typed::<SaObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(ns.clone()),
                name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(sa) => Ok(secret_matches_service_account(s, &sa).then_some(sa.0)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(ControllerError::reconcile(format!(
                "get serviceaccount {ns}/{name}: {e}"
            ))),
        }
    }

    async fn sync(&self, ns: &str, name: &str) -> Result<ReconcileAction, ControllerError> {
        let gone = self
            .deleted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(ns.to_owned(), name.to_owned()))
            .unwrap_or_default();
        let cached = self.secrets.get(ns, name);
        let mut retry: Option<Result<ReconcileAction, ControllerError>> = None;
        for (uid, tomb) in gone {
            // Upstream `getSecret(.., uid)`: a Secret recreated under the
            // name since is another Secret; the deleted one's reference goes.
            if cached.as_ref().is_some_and(|c| c.metadata.uid == uid) {
                continue;
            }
            let action = self.remove_secret_reference(ns, name, &tomb).await;
            if matches!(action, Ok(ReconcileAction::Done)) {
                continue;
            }
            // Retried: keep THIS deleted Secret's tombstone (a newer
            // deletion under the name never replaces it).
            self.deleted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry((ns.to_owned(), name.to_owned()))
                .or_default()
                .entry(uid)
                .or_insert(tomb);
            if !matches!(retry, Some(Err(_))) {
                retry = Some(action);
            }
        }
        if let Some(action) = retry {
            return action;
        }
        let Some(cached) = cached else {
            return Ok(ReconcileAction::Done);
        };
        if !is_token_secret(&cached) {
            return Ok(ReconcileAction::Done);
        }
        let Some(sa) = self.service_account(&cached).await? else {
            return self.delete_token(&cached).await;
        };
        if !needs_update(&cached, &self.root_ca) {
            return Ok(ReconcileAction::Done);
        }
        self.generate_if_needed(&cached, &sa).await
    }

    /// Upstream `removeSecretReference`: drops `secret` from the `secrets`
    /// of the LIVE ServiceAccount the deleted Secret named, unless that
    /// ServiceAccount is gone, has another UID than the Secret recorded, or
    /// no longer lists it. The update carries the live `resourceVersion`;
    /// a conflict requeues (upstream `RetryOnConflict`).
    async fn remove_secret_reference(
        &self,
        ns: &str,
        secret: &str,
        gone: &DeletedToken,
    ) -> Result<ReconcileAction, ControllerError> {
        let mut sa = match self
            .ctx
            .client
            .get_typed::<SaObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(ns.to_owned()),
                &gone.sa_name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(sa) => sa.0,
            Err(e) if e.is_not_found() => return Ok(ReconcileAction::Done),
            Err(e) => {
                return Err(ControllerError::reconcile(format!(
                    "get serviceaccount {ns}/{}: {e}",
                    gone.sa_name
                )));
            }
        };
        if (!gone.sa_uid.is_empty() && gone.sa_uid != sa.metadata.uid)
            || !sa.secrets.iter().any(|r| r.name == secret)
        {
            return Ok(ReconcileAction::Done);
        }
        sa.secrets.retain(|r| r.name != secret);
        match self
            .ctx
            .sink
            .update_typed(&self.ctx.request, &Kube::new(sa), &UpdateOptions::default())
            .await
        {
            Ok(_) => Ok(ReconcileAction::Done),
            Err(e) if is_not_found(&e) => Ok(ReconcileAction::Done),
            Err(e) if is_conflict(&e) => Ok(ReconcileAction::Requeue),
            Err(e) => Err(ControllerError::reconcile(format!(
                "remove secret {ns}/{secret} from serviceaccount {}: {e}",
                gone.sa_name
            ))),
        }
    }

    async fn delete_token(&self, s: &Secret) -> Result<ReconcileAction, ControllerError> {
        let res = self
            .ctx
            .sink
            .delete_typed::<SecretObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(s.metadata.namespace.clone()),
                &s.metadata.name,
                &delete_precondition(&s.metadata, false),
            )
            .await;
        match res {
            Ok(_) => Ok(ReconcileAction::Done),
            Err(e) if is_not_found(&e) || is_conflict(&e) => Ok(ReconcileAction::Done),
            Err(e) => Err(ControllerError::reconcile(format!(
                "delete token secret {}/{}: {e}",
                s.metadata.namespace, s.metadata.name
            ))),
        }
    }

    async fn generate_if_needed(
        &self,
        cached: &Secret,
        sa: &ServiceAccount,
    ) -> Result<ReconcileAction, ControllerError> {
        let (ns, name) = (&cached.metadata.namespace, &cached.metadata.name);
        let live = match self
            .ctx
            .client
            .get_typed::<SecretObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(ns.clone()),
                name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(s) => s.0,
            Err(e) if e.is_not_found() => return Ok(ReconcileAction::Done),
            Err(e) => {
                return Err(ControllerError::reconcile(format!(
                    "get token secret {ns}/{name}: {e}"
                )));
            }
        };
        // Upstream `generateTokenIfNeeded`: a live Secret that changed since
        // the cached read (e.g. re-annotated to another ServiceAccount) is
        // skipped; its update event requeues it against the new cache, so a
        // token is only ever signed for the ServiceAccount it names now.
        if live.metadata.uid != cached.metadata.uid
            || live.metadata.resource_version != cached.metadata.resource_version
            || !needs_update(&live, &self.root_ca)
        {
            return Ok(ReconcileAction::Done);
        }
        let mut secret = live;
        let data = secret.data.get_or_insert_with(BTreeMap::new);
        if !self.root_ca.is_empty() {
            data.insert(DATA_CA_CRT.to_owned(), Some(self.root_ca.clone()));
        }
        if data
            .get(DATA_NAMESPACE)
            .and_then(Option::as_ref)
            .is_none_or(Vec::is_empty)
        {
            data.insert(DATA_NAMESPACE.to_owned(), Some(ns.as_bytes().to_vec()));
        }
        if data
            .get(DATA_TOKEN)
            .and_then(Option::as_ref)
            .is_none_or(Vec::is_empty)
        {
            let token = self
                .issuer
                .issue_legacy_token(ns, &sa.metadata.name, &sa.metadata.uid, name)
                .map_err(|e| ControllerError::reconcile(format!("sign token {ns}/{name}: {e}")))?;
            data.insert(DATA_TOKEN.to_owned(), Some(token.into_bytes()));
            let ann = secret
                .metadata
                .annotations
                .get_or_insert_with(BTreeMap::new);
            ann.insert(SA_NAME_ANNOTATION.to_owned(), sa.metadata.name.clone());
            ann.insert(SA_UID_ANNOTATION.to_owned(), sa.metadata.uid.clone());
        }
        match self
            .ctx
            .sink
            .update_typed(
                &self.ctx.request,
                &Kube::new(secret),
                &UpdateOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(ReconcileAction::Done),
            // Gone, or changed since the read: the watch event requeues it.
            Err(e) if is_not_found(&e) || is_conflict(&e) => Ok(ReconcileAction::Done),
            Err(e) => Err(ControllerError::reconcile(format!(
                "update token secret {ns}/{name}: {e}"
            ))),
        }
    }
}

impl<C, S> Reconciler<ObjectKey> for ServiceAccountTokenController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        self.sync(key.namespace(), key.name()).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn secret(ann: &[(&str, &str)], data: &[(&str, &[u8])]) -> Secret {
        let mut s = Secret {
            type_: SECRET_TYPE_SERVICE_ACCOUNT_TOKEN.to_owned(),
            ..Secret::default()
        };
        s.metadata.namespace = "ns".to_owned();
        s.metadata.annotations = Some(
            ann.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
        s.data = Some(
            data.iter()
                .map(|(k, v)| ((*k).to_owned(), Some(v.to_vec())))
                .collect(),
        );
        s
    }

    fn sa(name: &str, uid: &str) -> ServiceAccount {
        let mut sa = ServiceAccount::default();
        sa.metadata.name = name.to_owned();
        sa.metadata.namespace = "ns".to_owned();
        sa.metadata.uid = uid.to_owned();
        sa
    }

    #[test]
    fn only_annotated_service_account_token_secrets_are_managed() {
        assert!(is_token_secret(&secret(&[(SA_NAME_ANNOTATION, "a")], &[])));
        assert!(!is_token_secret(&secret(&[], &[])));
        let mut opaque = secret(&[(SA_NAME_ANNOTATION, "a")], &[]);
        opaque.type_ = "Opaque".to_owned();
        assert!(!is_token_secret(&opaque));
    }

    /// Upstream `getServiceAccount`: name must match; UID only when the
    /// Secret records one.
    #[test]
    fn service_account_match_table() {
        let cases = [
            (
                secret(&[(SA_NAME_ANNOTATION, "a")], &[]),
                sa("a", "u1"),
                true,
            ),
            (
                secret(&[(SA_NAME_ANNOTATION, "b")], &[]),
                sa("a", "u1"),
                false,
            ),
            (
                secret(&[(SA_NAME_ANNOTATION, "a"), (SA_UID_ANNOTATION, "u1")], &[]),
                sa("a", "u1"),
                true,
            ),
            (
                secret(&[(SA_NAME_ANNOTATION, "a"), (SA_UID_ANNOTATION, "u0")], &[]),
                sa("a", "u1"),
                false,
            ),
        ];
        for (i, (s, a, want)) in cases.iter().enumerate() {
            assert_eq!(secret_matches_service_account(s, a), *want, "case {i}");
        }
    }

    /// Upstream `TestTokenCreation` "needs" cases: missing token, namespace
    /// or (when configured) a stale `ca.crt`.
    #[test]
    fn needs_update_table() {
        let full: [(&str, &[u8]); 3] = [
            (DATA_TOKEN, b"t"),
            (DATA_NAMESPACE, b"ns"),
            (DATA_CA_CRT, b"CA"),
        ];
        assert!(!needs_update(&secret(&[], &full), b"CA"));
        assert!(needs_update(&secret(&[], &full), b"NEW-CA"));
        assert!(!needs_update(&secret(&[], &full), b""));
        for missing in 0..3 {
            let mut d = full.to_vec();
            d.remove(missing);
            assert!(needs_update(&secret(&[], &d), b"CA"), "missing {missing}");
        }
        let no_ca = full.get(..2).unwrap();
        assert!(
            !needs_update(&secret(&[], no_ca), b""),
            "no root CA: ca.crt optional"
        );
    }

    #[test]
    fn legacy_token_cleaner_marks_clears_and_deletes_unused_secrets() {
        let now = 1_750_000_000i64; // 2025-06-15
        let period = DEFAULT_LEGACY_TOKEN_CLEAN_UP_PERIOD_SECS; // 365 days

        // Recently used -> NoOp.
        let mut fresh = secret(&[(SA_NAME_ANNOTATION, "app")], &[(DATA_TOKEN, b"tok")]);
        fresh.metadata.labels = Some(BTreeMap::from([(
            LEGACY_TOKEN_LAST_USED_LABEL.to_owned(),
            "2025-06-01".to_owned(),
        )]));
        assert_eq!(
            evaluate_legacy_token_cleanup(&fresh, now, period),
            LegacyTokenCleanerDecision::NoOp
        );

        // Unused for > 365 days -> MarkInvalidSince(today).
        let mut stale = secret(&[(SA_NAME_ANNOTATION, "app")], &[(DATA_TOKEN, b"tok")]);
        stale.metadata.labels = Some(BTreeMap::from([(
            LEGACY_TOKEN_LAST_USED_LABEL.to_owned(),
            "2024-01-01".to_owned(),
        )]));
        assert_eq!(
            evaluate_legacy_token_cleanup(&stale, now, period),
            LegacyTokenCleanerDecision::MarkInvalidSince("2025-06-15".to_owned())
        );

        // Marked invalid > 365 days ago -> DeleteSecret.
        let mut expired = secret(&[(SA_NAME_ANNOTATION, "app")], &[(DATA_TOKEN, b"tok")]);
        expired.metadata.labels = Some(BTreeMap::from([
            (
                LEGACY_TOKEN_LAST_USED_LABEL.to_owned(),
                "2023-01-01".to_owned(),
            ),
            (
                LEGACY_TOKEN_INVALID_SINCE_LABEL.to_owned(),
                "2024-06-01".to_owned(),
            ),
        ]));
        assert_eq!(
            evaluate_legacy_token_cleanup(&expired, now, period),
            LegacyTokenCleanerDecision::DeleteSecret
        );

        // Used again after invalid-since was stamped -> ClearInvalidSince.
        let mut revived = secret(&[(SA_NAME_ANNOTATION, "app")], &[(DATA_TOKEN, b"tok")]);
        revived.metadata.labels = Some(BTreeMap::from([
            (
                LEGACY_TOKEN_LAST_USED_LABEL.to_owned(),
                "2025-06-10".to_owned(),
            ),
            (
                LEGACY_TOKEN_INVALID_SINCE_LABEL.to_owned(),
                "2025-06-01".to_owned(),
            ),
        ]));
        assert_eq!(
            evaluate_legacy_token_cleanup(&revived, now, period),
            LegacyTokenCleanerDecision::ClearInvalidSince
        );
    }
}

/// Upstream `legacy-serviceaccount-token-cleaner-controller` name.
pub const LEGACY_TOKEN_CLEANER_CONTROLLER_NAME: &str =
    "legacy-serviceaccount-token-cleaner-controller";
/// Default cleanup period (365 days, matching upstream `CleanUpPeriod`).
pub const DEFAULT_LEGACY_TOKEN_CLEAN_UP_PERIOD_SECS: i64 = 365 * 86_400;

/// Action computed by [`evaluate_legacy_token_cleanup`] for one legacy token Secret.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LegacyTokenCleanerDecision {
    /// Leave the Secret untouched.
    NoOp,
    /// Stamp `kubernetes.io/legacy-token-invalid-since=<YYYY-MM-DD>`.
    MarkInvalidSince(String),
    /// Remove `kubernetes.io/legacy-token-invalid-since` (token was used again).
    ClearInvalidSince,
    /// Delete the expired, unused legacy token Secret.
    DeleteSecret,
}

/// Pure decision function implementing upstream
/// `pkg/controller/serviceaccount/legacy_serviceaccount_token_cleaner.go`.
#[must_use]
pub fn evaluate_legacy_token_cleanup(
    secret: &Secret,
    now_unix: i64,
    clean_up_period_secs: i64,
) -> LegacyTokenCleanerDecision {
    if !is_token_secret(secret) || secret.metadata.deletion_timestamp.is_some() {
        return LegacyTokenCleanerDecision::NoOp;
    }
    let labels = secret.metadata.labels.as_ref();
    let last_used = labels
        .and_then(|m| m.get(LEGACY_TOKEN_LAST_USED_LABEL))
        .and_then(|s| parse_yyyy_mm_dd_unix(s));
    let invalid_since = labels
        .and_then(|m| m.get(LEGACY_TOKEN_INVALID_SINCE_LABEL))
        .and_then(|s| parse_yyyy_mm_dd_unix(s));

    if let Some(inv_ts) = invalid_since {
        if last_used.is_some_and(|lu| lu > inv_ts) {
            return LegacyTokenCleanerDecision::ClearInvalidSince;
        }
        if now_unix.saturating_sub(inv_ts) >= clean_up_period_secs {
            return LegacyTokenCleanerDecision::DeleteSecret;
        }
        return LegacyTokenCleanerDecision::NoOp;
    }

    let reference_ts = last_used.or_else(|| {
        let ts = secret.metadata.creation_timestamp;
        (!ts.is_zero()).then(|| ts.unix_seconds())
    });
    if let Some(ref_ts) = reference_ts {
        if now_unix.saturating_sub(ref_ts) >= clean_up_period_secs {
            return LegacyTokenCleanerDecision::MarkInvalidSince(format_yyyy_mm_dd(now_unix));
        }
    }
    LegacyTokenCleanerDecision::NoOp
}

/// Controller marking and cleaning up unused legacy ServiceAccount token Secrets.
pub struct LegacyTokenCleanerController<C, S> {
    ctx: ControllerContext<C, S>,
    secrets: Lister<SecretObj>,
    clean_up_period_secs: i64,
}

impl<C, S> core::fmt::Debug for LegacyTokenCleanerController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LegacyTokenCleanerController")
            .field("clean_up_period_secs", &self.clean_up_period_secs)
            .finish_non_exhaustive()
    }
}

impl<C, S> LegacyTokenCleanerController<C, S>
where
    C: RkClient + 'static,
    S: WriteSink + 'static,
{
    /// Constructs a [`LegacyTokenCleanerController`] with the given cleanup period (seconds).
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        secret_informer: &SharedIndexInformer<SecretObj>,
        clean_up_period_secs: i64,
    ) -> Self {
        Self {
            ctx,
            secrets: secret_informer.lister(),
            clean_up_period_secs,
        }
    }

    async fn reconcile_impl(&self, key: ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let ns = key.namespace();
        let name = key.name();
        if ns.is_empty() {
            return Ok(ReconcileAction::Done);
        }
        let Some(obj) = self.secrets.get(ns, name) else {
            return Ok(ReconcileAction::Done);
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        match evaluate_legacy_token_cleanup(&obj.0, now, self.clean_up_period_secs) {
            LegacyTokenCleanerDecision::NoOp => Ok(ReconcileAction::Done),
            LegacyTokenCleanerDecision::MarkInvalidSince(date) => {
                let mut updated = obj.0.clone();
                updated
                    .metadata
                    .labels
                    .get_or_insert_with(BTreeMap::new)
                    .insert(LEGACY_TOKEN_INVALID_SINCE_LABEL.to_owned(), date);
                self.update_secret(updated).await
            }
            LegacyTokenCleanerDecision::ClearInvalidSince => {
                let mut updated = obj.0.clone();
                if let Some(labels) = updated.metadata.labels.as_mut() {
                    labels.remove(LEGACY_TOKEN_INVALID_SINCE_LABEL);
                }
                self.update_secret(updated).await
            }
            LegacyTokenCleanerDecision::DeleteSecret => {
                match self
                    .ctx
                    .sink
                    .delete_typed::<SecretObj>(
                        &self.ctx.request,
                        NamespaceScope::namespaced(ns.to_owned()),
                        name,
                        &delete_precondition(&obj.0.metadata, false),
                    )
                    .await
                {
                    Ok(_) => Ok(ReconcileAction::Done),
                    Err(e) if is_not_found(&e) || is_conflict(&e) => Ok(ReconcileAction::Done),
                    Err(e) => Err(ControllerError::reconcile(format!(
                        "delete legacy token secret {ns}/{name}: {e}"
                    ))),
                }
            }
        }
    }

    async fn update_secret(&self, secret: Secret) -> Result<ReconcileAction, ControllerError> {
        let ns = secret.metadata.namespace.clone();
        let name = secret.metadata.name.clone();
        match self
            .ctx
            .sink
            .update_typed(
                &self.ctx.request,
                &Kube::new(secret),
                &UpdateOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(ReconcileAction::Done),
            Err(e) if is_not_found(&e) || is_conflict(&e) => Ok(ReconcileAction::Done),
            Err(e) => Err(ControllerError::reconcile(format!(
                "update legacy token secret {ns}/{name}: {e}"
            ))),
        }
    }
}

impl<C, S> Reconciler<ObjectKey> for LegacyTokenCleanerController<C, S>
where
    C: RkClient + 'static,
    S: WriteSink + 'static,
{
    fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> impl core::future::Future<Output = Result<ReconcileAction, ControllerError>> + Send {
        self.reconcile_impl(key)
    }
}

fn parse_yyyy_mm_dd_unix(s: &str) -> Option<i64> {
    let mut parts = s.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400)
}

fn format_yyyy_mm_dd(unix_secs: i64) -> String {
    let z = unix_secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}
