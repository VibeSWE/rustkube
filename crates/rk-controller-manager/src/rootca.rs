//! Root-CA certificate publisher (upstream `pkg/controller/certificates/
//! rootcacertpublisher/publisher.go`): publishes the cluster CA bundle as the
//! `kube-root-ca.crt` ConfigMap (`data["ca.crt"]`) in every active namespace
//! and heals drift — deletion, tampered data, or missing description
//! annotation — on the next event. Repairs replace only `data` (exactly
//! `{"ca.crt": <bundle>}`, like upstream) and preserve `binaryData`.

use std::collections::BTreeMap;
use std::sync::Arc;

use rk_api_core::{ConfigMap, Namespace};
use rk_client_api::{CreateOptions, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::util::{
    ControllerContext, is_already_exists, is_conflict, is_namespace_terminating, is_not_found,
};

type NsObj = Kube<Namespace>;
type CmObj = Kube<ConfigMap>;

/// Published ConfigMap name.
pub const ROOT_CA_CONFIGMAP: &str = "kube-root-ca.crt";
/// Data key carrying the PEM bundle.
pub const ROOT_CA_KEY: &str = "ca.crt";
/// Description annotation key.
pub const DESCRIPTION_ANNOTATION: &str = "kubernetes.io/description";
/// Description annotation value (upstream wording).
pub const DESCRIPTION: &str = "Contains a CA bundle that can be used to verify the kube-apiserver when using internal endpoints such as the internal service IP or kubernetes.default.svc. No other usage is guaranteed across distributions of Kubernetes clusters.";

/// Root-CA publisher reconciler (keyed by namespace).
pub struct RootCaPublisher<C, S> {
    ctx: ControllerContext<C, S>,
    ns_lister: Lister<NsObj>,
    cm_lister: Lister<CmObj>,
    root_ca: Arc<str>,
}

impl<C, S> core::fmt::Debug for RootCaPublisher<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RootCaPublisher")
            .field("root_ca_len", &self.root_ca.len())
            .finish_non_exhaustive()
    }
}

/// `true` when `cm` already carries exactly the desired data + annotation.
#[must_use]
pub fn configmap_up_to_date(cm: &ConfigMap, root_ca: &str) -> bool {
    let data_ok = cm
        .data
        .as_ref()
        .is_some_and(|d| d.len() == 1 && d.get(ROOT_CA_KEY).is_some_and(|v| v == root_ca));
    data_ok && cm.metadata.annotation(DESCRIPTION_ANNOTATION) == Some(DESCRIPTION)
}

impl<C, S> RootCaPublisher<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the publisher for PEM bundle `root_ca`.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        ns_informer: &SharedIndexInformer<NsObj>,
        cm_informer: &SharedIndexInformer<CmObj>,
        root_ca: impl Into<Arc<str>>,
    ) -> Self {
        Self {
            ctx,
            ns_lister: ns_informer.lister(),
            cm_lister: cm_informer.lister(),
            root_ca: root_ca.into(),
        }
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        ns_informer: &SharedIndexInformer<NsObj>,
        cm_informer: &SharedIndexInformer<CmObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer(ns_informer, |ev: &InformerEvent<NsObj>| {
            Some(ObjectKey::cluster(&ev.object().metadata.name))
        });
        ctrl.watch_informer(cm_informer, |ev: &InformerEvent<CmObj>| {
            let cm = ev.object();
            (cm.metadata.name == ROOT_CA_CONFIGMAP)
                .then(|| ObjectKey::cluster(&cm.metadata.namespace))
        });
        Ok(ctrl)
    }

    fn desired_data(&self) -> BTreeMap<String, String> {
        BTreeMap::from([(ROOT_CA_KEY.to_owned(), self.root_ca.to_string())])
    }

    async fn sync(&self, ns_name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(ns) = self.ns_lister.get_cluster(ns_name) else {
            return Ok(ReconcileAction::Done);
        };
        if ns.metadata.deletion_timestamp.is_some() {
            return Ok(ReconcileAction::Done);
        }
        let res = match self.cm_lister.get(ns_name, ROOT_CA_CONFIGMAP) {
            None => {
                // Upstream: don't retry a create if the namespace doesn't exist
                // or is terminating — but every other error (quota, RBAC) is
                // returned and retried with backoff.
                let mut cm = ConfigMap::default();
                ROOT_CA_CONFIGMAP.clone_into(&mut cm.metadata.name);
                ns_name.clone_into(&mut cm.metadata.namespace);
                cm.metadata.annotations = Some(BTreeMap::from([(
                    DESCRIPTION_ANNOTATION.to_owned(),
                    DESCRIPTION.to_owned(),
                )]));
                cm.data = Some(self.desired_data());
                match self
                    .ctx
                    .sink
                    .create_typed(&self.ctx.request, &Kube::new(cm), &CreateOptions::default())
                    .await
                {
                    Ok(_) => Ok(()),
                    Err(e) if is_not_found(&e) || is_namespace_terminating(&e) => {
                        return Ok(ReconcileAction::Done);
                    }
                    Err(e) => Err(e),
                }
            }
            Some(cm) if configmap_up_to_date(&cm, &self.root_ca) => Ok(()),
            Some(cm) => {
                // Upstream repair: replace `data` with exactly `{ca.crt}` and
                // leave every other field — including `binaryData` — intact.
                let desired_data = self.desired_data();
                let mut desired_ann = cm.metadata.annotations.clone().unwrap_or_default();
                desired_ann.insert(DESCRIPTION_ANNOTATION.to_owned(), DESCRIPTION.to_owned());
                let mut meta = crate::patch::meta_precondition(&cm.metadata);
                if let Some(diff) = crate::patch::string_map_diff(
                    cm.metadata.annotations.as_ref(),
                    Some(&desired_ann),
                ) {
                    meta.insert("annotations".to_owned(), serde_json::Value::Object(diff));
                }
                let mut root = serde_json::Map::new();
                root.insert("metadata".to_owned(), serde_json::Value::Object(meta));
                if let Some(diff) =
                    crate::patch::string_map_diff(cm.data.as_ref(), Some(&desired_data))
                {
                    root.insert("data".to_owned(), serde_json::Value::Object(diff));
                }
                let bytes = crate::patch::encode_root(root)?;
                crate::patch::send_object_patch::<S, ConfigMap>(
                    &self.ctx.sink,
                    &self.ctx.request,
                    &cm.metadata,
                    bytes,
                    || {
                        let mut updated = (*cm).clone().into_inner();
                        updated.data = Some(desired_data);
                        updated.metadata.annotations = Some(desired_ann);
                        Kube::new(updated)
                    },
                )
                .await
                .map(|_| ())
            }
        };
        match res {
            Ok(()) => Ok(ReconcileAction::Done),
            Err(e) if is_already_exists(&e) || is_conflict(&e) => Ok(ReconcileAction::Requeue),
            Err(e) if is_not_found(&e) => Ok(ReconcileAction::Done),
            Err(e) => Err(e),
        }
    }
}

impl<C, S> Reconciler<ObjectKey> for RootCaPublisher<C, S>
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drift_detection() {
        let mut cm = ConfigMap::default();
        assert!(!configmap_up_to_date(&cm, "pem"));
        cm.data = Some(BTreeMap::from([(ROOT_CA_KEY.to_owned(), "pem".to_owned())]));
        assert!(!configmap_up_to_date(&cm, "pem"));
        cm.metadata.annotations = Some(BTreeMap::from([(
            DESCRIPTION_ANNOTATION.to_owned(),
            DESCRIPTION.to_owned(),
        )]));
        assert!(configmap_up_to_date(&cm, "pem"));
        assert!(!configmap_up_to_date(&cm, "other"));
    }
}
