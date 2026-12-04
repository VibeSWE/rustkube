//! `coordination.k8s.io/v1` node Lease heartbeat
//! (`kube-node-lease/<nodeName>`), upstream `nodelease` controller semantics:
//!
//! * first renew: `GET`; `404` → `Create` (owner-referenced to the Node);
//! * steady state: optimistic `Update` of the cached lease (zero `GET`s);
//! * `409 Conflict` → refetch and retry with the fresh `resourceVersion`;
//! * `404` on update (lease deleted out from under us) → recreate;
//! * every renewal stamps `holderIdentity`, `leaseDurationSeconds` and a
//!   `renewTime` from the injectable [`crate::clock::Clock`].

use std::sync::{Mutex, PoisonError};

use rk_api_coordination::{Lease, LeaseSpec};
use rk_api_meta::OwnerReference;
use rk_client_api::{
    CreateOptions, GetOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions,
};

use crate::api::{LeaseObj, Typed, to_micro_time};
use crate::clock::SharedClock;
use crate::config::defaults::NODE_LEASE_NAMESPACE;
use crate::error::{Error, ErrorKind, Result, err};

/// Max attempts per renewal (upstream `maxUpdateRetries`).
pub const MAX_LEASE_RETRIES: usize = 5;

/// What a renewal did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseOutcome {
    /// Lease did not exist and was created.
    Created,
    /// Cached lease updated in one round trip.
    Renewed,
    /// Update hit `409`; refetched and renewed.
    RecoveredConflict,
}

/// Node lease controller.
#[derive(Debug)]
pub struct LeaseController {
    node_name: String,
    node_uid: Mutex<String>,
    duration_seconds: i32,
    clock: SharedClock,
    cached: Mutex<Option<Lease>>,
}

impl LeaseController {
    /// New controller for `node_name`.
    #[must_use]
    pub fn new(node_name: impl Into<String>, duration_seconds: i32, clock: SharedClock) -> Self {
        Self {
            node_name: node_name.into(),
            node_uid: Mutex::new(String::new()),
            duration_seconds,
            clock,
            cached: Mutex::new(None),
        }
    }

    /// Sets the Node UID used for the lease's owner reference; the next
    /// renewal rewrites the reference of an existing Lease.
    pub fn set_node_uid(&self, uid: &str) {
        uid.clone_into(&mut self.node_uid.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Last lease written (or read) by this controller.
    #[must_use]
    pub fn cached(&self) -> Option<Lease> {
        self.cached
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn owner(&self) -> Vec<OwnerReference> {
        let uid = self
            .node_uid
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if uid.is_empty() {
            return Vec::new();
        }
        vec![OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Node".to_owned(),
            name: self.node_name.clone(),
            uid,
            controller: None,
            block_owner_deletion: None,
        }]
    }

    /// Stamps the renewal fields onto `lease`.
    fn stamp(&self, mut lease: Lease) -> Lease {
        let now = to_micro_time(self.clock.now());
        lease.metadata.name.clone_from(&self.node_name);
        NODE_LEASE_NAMESPACE.clone_into(&mut lease.metadata.namespace);
        lease.spec.holder_identity = Some(self.node_name.clone());
        lease.spec.lease_duration_seconds = Some(self.duration_seconds);
        lease.spec.renew_time = Some(now);
        if lease.spec.acquire_time.is_none() {
            lease.spec.acquire_time = Some(now);
        }
        // The Node owner reference always tracks the *current* Node UID: after
        // a re-registration (Node deleted + recreated) a stale reference would
        // let the garbage collector delete the live heartbeat Lease.
        let owner = self.owner();
        if !owner.is_empty() {
            lease
                .metadata
                .owner_references
                .retain(|r| !(r.kind == "Node" && r.api_version == "v1"));
            lease.metadata.owner_references.extend(owner);
        }
        lease
    }

    fn store(&self, l: Lease) {
        *self.cached.lock().unwrap_or_else(PoisonError::into_inner) = Some(l);
    }

    fn forget(&self) {
        *self.cached.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    async fn create<C: RkClient>(&self, client: &C, ctx: &RequestContext) -> Result<Lease> {
        let fresh = self.stamp(Lease {
            spec: LeaseSpec::default(),
            ..Lease::default()
        });
        let created = client
            .create_typed(ctx, &Typed(fresh), &CreateOptions::default())
            .await
            .map_err(|e| Error::api("create lease", e))?;
        Ok(created.0)
    }

    async fn get<C: RkClient>(&self, client: &C, ctx: &RequestContext) -> Result<Option<Lease>> {
        match client
            .get_typed::<LeaseObj>(
                ctx,
                NamespaceScope::namespaced(NODE_LEASE_NAMESPACE),
                &self.node_name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(l) => Ok(Some(l.0)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(Error::api("get lease", e)),
        }
    }

    /// One renewal (see module docs).
    ///
    /// # Errors
    /// API failures after [`MAX_LEASE_RETRIES`] attempts.
    pub async fn renew<C: RkClient>(
        &self,
        client: &C,
        ctx: &RequestContext,
    ) -> Result<LeaseOutcome> {
        let mut conflicted = false;
        let mut base = self.cached();
        for _ in 0..MAX_LEASE_RETRIES {
            let current = match base.take() {
                Some(l) => l,
                None => match self.get(client, ctx).await? {
                    Some(l) => l,
                    None => match self.create(client, ctx).await {
                        Ok(l) => {
                            self.store(l);
                            return Ok(LeaseOutcome::Created);
                        }
                        Err(e)
                            if e.api_error()
                                .is_some_and(rk_client_api::ClientError::is_already_exists) =>
                        {
                            continue;
                        }
                        Err(e) => return Err(e),
                    },
                },
            };
            let next = self.stamp(current);
            match client
                .update_typed(ctx, &Typed(next), &UpdateOptions::default())
                .await
            {
                Ok(l) => {
                    self.store(l.0);
                    return Ok(if conflicted {
                        LeaseOutcome::RecoveredConflict
                    } else {
                        LeaseOutcome::Renewed
                    });
                }
                Err(e) if e.is_conflict() => {
                    conflicted = true;
                    self.forget();
                }
                Err(e) if e.is_not_found() => {
                    self.forget();
                }
                Err(e) => {
                    self.forget();
                    return Err(Error::api("update lease", e));
                }
            }
        }
        Err(err(ErrorKind::Api, "lease renewal: retries exhausted"))
    }
}
