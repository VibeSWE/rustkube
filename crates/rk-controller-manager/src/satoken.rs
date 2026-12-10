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
//! `syncServiceAccount` → `deleteTokens`).
//!
//! Not ported: no token Secret is ever auto-created (upstream
//! `LegacyServiceAccountTokenNoAutoGeneration`, GA), and deleting a token
//! Secret does not edit the ServiceAccount's `secrets` list (upstream
//! `removeSecretReference`).

use std::collections::BTreeMap;
use std::sync::Arc;

use rk_api_core::{Secret, ServiceAccount};
use rk_authn::{SECRET_TYPE_SERVICE_ACCOUNT_TOKEN, ServiceAccountTokenAuthenticator};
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

/// Populates legacy ServiceAccount token Secrets.
pub struct ServiceAccountTokenController<C, S> {
    ctx: ControllerContext<C, S>,
    secrets: Lister<SecretObj>,
    sas: Lister<SaObj>,
    issuer: Arc<ServiceAccountTokenAuthenticator>,
    root_ca: Vec<u8>,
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
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(secrets, |ev: &InformerEvent<SecretObj>| match ev {
            InformerEvent::Deleted(_) => None,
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
        let Some(cached) = self.secrets.get(ns, name) else {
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
#[allow(clippy::unwrap_used)]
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
}
