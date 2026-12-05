//! ServiceAccounts controller (upstream `pkg/controller/serviceaccount/
//! serviceaccounts_controller.go`): ensures every active namespace owns the
//! `default` ServiceAccount, recreating it after deletion. Creation is
//! idempotent (`AlreadyExists` is success) and a terminating namespace
//! (the `NamespaceTerminating` status cause from namespace-lifecycle
//! admission) is skipped silently; every other `Forbidden` is retried.

use std::sync::Arc;

use rk_api_core::{Namespace, ServiceAccount};
use rk_client_api::{CreateOptions, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::{ControllerContext, is_already_exists, is_namespace_terminating, is_not_found};

type NsObj = Kube<Namespace>;
type SaObj = Kube<ServiceAccount>;

/// Name of the per-namespace default ServiceAccount.
pub const DEFAULT_SERVICE_ACCOUNT: &str = "default";

/// ServiceAccounts reconciler (keyed by namespace).
pub struct ServiceAccountController<C, S> {
    ctx: ControllerContext<C, S>,
    ns_lister: Lister<NsObj>,
    sa_lister: Lister<SaObj>,
    names: Arc<[String]>,
}

impl<C, S> core::fmt::Debug for ServiceAccountController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServiceAccountController")
            .field("names", &self.names)
            .finish_non_exhaustive()
    }
}

impl<C, S> ServiceAccountController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler ensuring the `default` ServiceAccount.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        ns_informer: &SharedIndexInformer<NsObj>,
        sa_informer: &SharedIndexInformer<SaObj>,
    ) -> Self {
        Self {
            ctx,
            ns_lister: ns_informer.lister(),
            sa_lister: sa_informer.lister(),
            names: Arc::from(vec![DEFAULT_SERVICE_ACCOUNT.to_owned()]),
        }
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        ns_informer: &SharedIndexInformer<NsObj>,
        sa_informer: &SharedIndexInformer<SaObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let names = Arc::clone(&self.names);
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(ns_informer, |ev: &InformerEvent<NsObj>| {
            Some(ObjectKey::cluster(&ev.object().metadata.name))
        });
        ctrl.watch_informer(sa_informer, move |ev: &InformerEvent<SaObj>| match ev {
            // Only deletions of a managed account need action (upstream `serviceAccountDeleted`).
            InformerEvent::Deleted(sa) if names.iter().any(|n| *n == sa.metadata.name) => {
                Some(ObjectKey::cluster(&sa.metadata.namespace))
            }
            _ => None,
        });
        Ok(ctrl)
    }

    async fn sync(&self, ns_name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(ns) = self.ns_lister.get_cluster(ns_name) else {
            return Ok(ReconcileAction::Done);
        };
        if ns.metadata.deletion_timestamp.is_some() {
            return Ok(ReconcileAction::Done);
        }
        for name in self.names.iter() {
            if self.sa_lister.get(ns_name, name).is_some() {
                continue;
            }
            let mut sa = ServiceAccount::default();
            sa.metadata.name.clone_from(name);
            ns_name.clone_into(&mut sa.metadata.namespace);
            match self
                .ctx
                .sink
                .create_typed(&self.ctx.request, &Kube::new(sa), &CreateOptions::default())
                .await
            {
                Ok(_) => {}
                // Upstream: AlreadyExists is success and only the
                // `NamespaceTerminating` admission denial is skipped; any other
                // 403 (quota, RBAC) is a failure retried with backoff.
                Err(e)
                    if is_already_exists(&e)
                        || is_namespace_terminating(&e)
                        || is_not_found(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(ReconcileAction::Done)
    }
}

impl<C, S> Reconciler<ObjectKey> for ServiceAccountController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        self.sync(key.name()).await
    }
}
