//! Bounded-concurrency, wave-preserving batch apply and delete helpers.

use std::collections::BTreeMap;
use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::client::{
    DEFAULT_BATCH_CONCURRENCY, DeleteOptions, KubeClient, PatchOptions, PatchType, RawResponse,
};
use crate::error::{ClientError, ClientErrorKind, err_cold};
use crate::url::Gvr;

/// One object participating in a batch apply or delete operation.
#[derive(Clone, Debug)]
pub struct BatchObject {
    /// Target resource identity.
    pub gvr: Gvr,
    /// Namespace for namespaced resources (`None` for cluster-scoped).
    pub namespace: Option<String>,
    /// Object metadata name.
    pub name: String,
    /// Serialized request body (used by apply).
    pub body: Vec<u8>,
}

impl BatchObject {
    /// Creates a new batch object.
    #[must_use]
    pub fn new(
        gvr: Gvr,
        namespace: Option<String>,
        name: impl Into<String>,
        body: Vec<u8>,
    ) -> Self {
        Self {
            gvr,
            namespace,
            name: name.into(),
            body,
        }
    }
}

/// Options for bounded concurrent server-side apply batches.
#[derive(Clone, Debug)]
pub struct ApplyBatchOptions {
    /// Patch options applied to every object.
    pub patch: PatchOptions,
    /// Maximum in-flight requests (bounded by a semaphore); values below 1 behave as 1.
    pub concurrency: usize,
}

impl Default for ApplyBatchOptions {
    fn default() -> Self {
        Self {
            patch: PatchOptions {
                patch_type: PatchType::Apply,
                field_manager: Some("kctl-client".to_owned()),
                ..PatchOptions::default()
            },
            concurrency: DEFAULT_BATCH_CONCURRENCY,
        }
    }
}

/// Options for bounded concurrent delete batches.
#[derive(Clone, Debug)]
pub struct DeleteBatchOptions {
    /// Delete options applied to every object.
    pub delete: DeleteOptions,
    /// Maximum in-flight requests (bounded by a semaphore); values below 1 behave as 1.
    pub concurrency: usize,
}

impl Default for DeleteBatchOptions {
    fn default() -> Self {
        Self {
            delete: DeleteOptions::default(),
            concurrency: DEFAULT_BATCH_CONCURRENCY,
        }
    }
}

/// Returns the automatic ordering wave for a resource.
///
/// Wave `0` contains cluster prerequisites (`Namespaces`, `CustomResourceDefinitions`,
/// `APIService`, and cluster-scoped RBAC/storage prerequisites). Wave `1` contains the
/// remaining namespaced and workload resources.
#[must_use]
pub fn batch_wave_for_gvr(gvr: &Gvr) -> u8 {
    let resource = gvr.resource.as_str();
    let group = gvr.group.as_str();
    if resource == "namespaces"
        || (group == "apiextensions.k8s.io" && resource == "customresourcedefinitions")
        || (group == "apiregistration.k8s.io" && resource == "apiservices")
        || (group == "rbac.authorization.k8s.io"
            && matches!(resource, "clusterroles" | "clusterrolebindings"))
        || (group == "storage.k8s.io" && resource == "storageclasses")
        || (group == "scheduling.k8s.io" && resource == "priorityclasses")
    {
        0
    } else {
        1
    }
}

fn group_waves(objects: &[BatchObject]) -> BTreeMap<u8, Vec<usize>> {
    let mut waves: BTreeMap<u8, Vec<usize>> = BTreeMap::new();
    for (index, object) in objects.iter().enumerate() {
        waves
            .entry(batch_wave_for_gvr(&object.gvr))
            .or_default()
            .push(index);
    }
    waves
}

impl KubeClient {
    /// Applies a batch of objects using bounded concurrency while preserving phase waves.
    ///
    /// Each wave is fully completed before the next wave starts, so Namespaces and CRDs
    /// (wave `0`) are applied before namespaced workloads (wave `1`). Results are returned in
    /// the same order as `objects`.
    ///
    /// # Errors
    /// Returns the first [`ClientError`] encountered (in deterministic input order within the
    /// failing wave).
    pub async fn apply_batch(
        &self,
        objects: &[BatchObject],
        opts: &ApplyBatchOptions,
    ) -> Result<Vec<RawResponse>, ClientError> {
        let mut results: Vec<Option<RawResponse>> = (0..objects.len()).map(|_| None).collect();
        let concurrency = opts.concurrency.max(1);
        for (_wave, indices) in group_waves(objects) {
            let semaphore = Arc::new(Semaphore::new(concurrency));
            let mut handles = Vec::with_capacity(indices.len());
            for index in indices {
                let Some(object) = objects.get(index).cloned() else {
                    return Err(err_cold(
                        ClientErrorKind::Join,
                        "batch object index out of bounds",
                    ));
                };
                let client = self.clone();
                let patch_options = opts.patch.clone();
                let permit_source = Arc::clone(&semaphore);
                let handle = tokio::spawn(async move {
                    let _permit = permit_source.acquire_owned().await.map_err(|_err| {
                        err_cold(ClientErrorKind::Join, "batch semaphore was closed")
                    })?;
                    client
                        .patch(
                            &object.gvr,
                            object.namespace.as_deref(),
                            &object.name,
                            &object.body,
                            &patch_options,
                        )
                        .await
                });
                handles.push((index, handle));
            }
            for (index, handle) in handles {
                match handle.await {
                    Ok(Ok(response)) => {
                        if let Some(slot) = results.get_mut(index) {
                            *slot = Some(response);
                        }
                    }
                    Ok(Err(err)) => return Err(err),
                    Err(join_err) => {
                        return Err(err_cold(
                            ClientErrorKind::Join,
                            format!("batch apply task failed: {join_err}"),
                        ));
                    }
                }
            }
        }
        collect_results(results)
    }

    /// Deletes a batch of objects using bounded concurrency while preserving phase waves.
    ///
    /// Results are returned in the same order as `objects`.
    ///
    /// # Errors
    /// Returns the first [`ClientError`] encountered (in deterministic input order within the
    /// failing wave).
    pub async fn delete_batch(
        &self,
        objects: &[BatchObject],
        opts: &DeleteBatchOptions,
    ) -> Result<Vec<RawResponse>, ClientError> {
        let mut results: Vec<Option<RawResponse>> = (0..objects.len()).map(|_| None).collect();
        let concurrency = opts.concurrency.max(1);
        for (_wave, indices) in group_waves(objects) {
            let semaphore = Arc::new(Semaphore::new(concurrency));
            let mut handles = Vec::with_capacity(indices.len());
            for index in indices {
                let Some(object) = objects.get(index).cloned() else {
                    return Err(err_cold(
                        ClientErrorKind::Join,
                        "batch object index out of bounds",
                    ));
                };
                let client = self.clone();
                let delete_options = opts.delete.clone();
                let permit_source = Arc::clone(&semaphore);
                let handle = tokio::spawn(async move {
                    let _permit = permit_source.acquire_owned().await.map_err(|_err| {
                        err_cold(ClientErrorKind::Join, "batch semaphore was closed")
                    })?;
                    client
                        .delete(
                            &object.gvr,
                            object.namespace.as_deref(),
                            &object.name,
                            &delete_options,
                        )
                        .await
                });
                handles.push((index, handle));
            }
            for (index, handle) in handles {
                match handle.await {
                    Ok(Ok(response)) => {
                        if let Some(slot) = results.get_mut(index) {
                            *slot = Some(response);
                        }
                    }
                    Ok(Err(err)) => return Err(err),
                    Err(join_err) => {
                        return Err(err_cold(
                            ClientErrorKind::Join,
                            format!("batch delete task failed: {join_err}"),
                        ));
                    }
                }
            }
        }
        collect_results(results)
    }
}

fn collect_results(results: Vec<Option<RawResponse>>) -> Result<Vec<RawResponse>, ClientError> {
    let mut output = Vec::with_capacity(results.len());
    for slot in results {
        let Some(response) = slot else {
            return Err(err_cold(
                ClientErrorKind::Join,
                "batch completed without a response for an object",
            ));
        };
        output.push(response);
    }
    Ok(output)
}
